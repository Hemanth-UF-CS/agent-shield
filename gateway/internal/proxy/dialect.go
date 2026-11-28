package proxy

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
)

// A dialect knows where text lives in one API's request and response bodies.
// Bodies are handled as generic JSON so fields the gateway does not know
// about (new parameters, vendor extensions) pass through untouched.
type dialect interface {
	name() string
	// parse extracts the model, stream flag and inspectable text. Each
	// segment's Index is its position in the returned refs slice.
	parse(body map[string]any) (*parsed, error)
	// responseTexts returns pointers to text in a non-streaming response.
	responseTexts(body map[string]any) []textRef
	// streamDelta extracts the text increment from one SSE event; key
	// identifies the output channel (choice index / content block).
	streamDelta(ev sseEvent, body map[string]any) (key string, text string, ok bool)
	setStreamDelta(body map[string]any, text string)
	// streamEnd reports whether ev closes the channel identified by key.
	streamEnd(ev sseEvent, body map[string]any) (key string, end bool)
	errorBody(status int, code, msg string) []byte
}

type parsed struct {
	Model    string
	Stream   bool
	Segments []inspect.Segment
	refs     []textRef
}

// textRef is a settable location of a string inside decoded JSON.
type textRef struct {
	get func() string
	set func(string)
}

func fieldRef(m map[string]any, key string) textRef {
	return textRef{get: func() string { s, _ := m[key].(string); return s }, set: func(v string) { m[key] = v }}
}

func indexRef(a []any, i int) textRef {
	return textRef{get: func() string { s, _ := a[i].(string); return s }, set: func(v string) { a[i] = v }}
}

func (p *parsed) add(src inspect.Source, ref textRef) {
	t := ref.get()
	if t == "" {
		return
	}
	p.Segments = append(p.Segments, inspect.Segment{Index: len(p.refs), Source: src, Text: t})
	p.refs = append(p.refs, ref)
}

func (p *parsed) applyRedactions(red map[int]string) {
	for i, t := range red {
		if i >= 0 && i < len(p.refs) {
			p.refs[i].set(t)
		}
	}
}

var errBadRequest = errors.New("malformed request body")

// ---- OpenAI: /v1/chat/completions and /v1/completions --------------------

type openAI struct{}

func (openAI) name() string { return "openai" }

func roleSource(role string) inspect.Source {
	switch role {
	case "system", "developer":
		return inspect.SourceSystem
	case "assistant":
		return inspect.SourceAssistant
	case "tool", "function":
		return inspect.SourceTool
	default:
		return inspect.SourceUser
	}
}

func (openAI) parse(body map[string]any) (*parsed, error) {
	p := &parsed{}
	p.Model, _ = body["model"].(string)
	p.Stream, _ = body["stream"].(bool)
	if msgs, ok := body["messages"]; ok {
		arr, ok := msgs.([]any)
		if !ok {
			return nil, fmt.Errorf("%w: messages must be an array", errBadRequest)
		}
		for _, m := range arr {
			msg, ok := m.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%w: message must be an object", errBadRequest)
			}
			role, _ := msg["role"].(string)
			src := roleSource(role)
			switch c := msg["content"].(type) {
			case string:
				p.add(src, fieldRef(msg, "content"))
			case []any:
				for _, part := range c {
					if pm, ok := part.(map[string]any); ok && pm["type"] == "text" {
						p.add(src, fieldRef(pm, "text"))
					}
				}
			}
			// Arguments the model chose for tool calls can carry exfiltrated
			// data on their way back through the conversation.
			if calls, ok := msg["tool_calls"].([]any); ok {
				for _, c := range calls {
					if cm, ok := c.(map[string]any); ok {
						if fn, ok := cm["function"].(map[string]any); ok {
							p.add(inspect.SourceAssistant, fieldRef(fn, "arguments"))
						}
					}
				}
			}
		}
		return p, nil
	}
	switch pr := body["prompt"].(type) {
	case string:
		p.add(inspect.SourceUser, fieldRef(body, "prompt"))
	case []any:
		for i := range pr {
			if _, ok := pr[i].(string); ok {
				p.add(inspect.SourceUser, indexRef(pr, i))
			}
		}
	case nil:
		return nil, fmt.Errorf("%w: need messages or prompt", errBadRequest)
	default:
		return nil, fmt.Errorf("%w: unsupported prompt type", errBadRequest)
	}
	return p, nil
}

func (openAI) responseTexts(body map[string]any) []textRef {
	var out []textRef
	choices, _ := body["choices"].([]any)
	for _, c := range choices {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		if msg, ok := cm["message"].(map[string]any); ok {
			if _, ok := msg["content"].(string); ok {
				out = append(out, fieldRef(msg, "content"))
			}
		}
		if _, ok := cm["text"].(string); ok {
			out = append(out, fieldRef(cm, "text"))
		}
	}
	return out
}

func firstChoice(body map[string]any) (map[string]any, string) {
	choices, _ := body["choices"].([]any)
	if len(choices) == 0 {
		return nil, ""
	}
	cm, _ := choices[0].(map[string]any)
	if cm == nil {
		return nil, ""
	}
	idx := fmt.Sprint(cm["index"])
	return cm, idx
}

func (openAI) streamDelta(_ sseEvent, body map[string]any) (string, string, bool) {
	cm, idx := firstChoice(body)
	if cm == nil {
		return "", "", false
	}
	if d, ok := cm["delta"].(map[string]any); ok {
		if s, ok := d["content"].(string); ok {
			return idx, s, true
		}
		return idx, "", false
	}
	if s, ok := cm["text"].(string); ok {
		return idx, s, true
	}
	return idx, "", false
}

func (openAI) setStreamDelta(body map[string]any, text string) {
	cm, _ := firstChoice(body)
	if cm == nil {
		return
	}
	if d, ok := cm["delta"].(map[string]any); ok {
		d["content"] = text
		return
	}
	cm["text"] = text
}

func (openAI) streamEnd(_ sseEvent, body map[string]any) (string, bool) {
	cm, idx := firstChoice(body)
	if cm == nil {
		return "", false
	}
	fr, ok := cm["finish_reason"]
	return idx, ok && fr != nil
}

func (openAI) errorBody(_ int, code, msg string) []byte {
	b, _ := json.Marshal(map[string]any{"error": map[string]any{
		"message": msg, "type": "agentshield_policy_violation", "code": code}})
	return b
}

// ---- Anthropic: /v1/messages ---------------------------------------------

type anthropic struct{}

func (anthropic) name() string { return "anthropic" }

func (anthropic) parse(body map[string]any) (*parsed, error) {
	p := &parsed{}
	p.Model, _ = body["model"].(string)
	p.Stream, _ = body["stream"].(bool)
	switch s := body["system"].(type) {
	case string:
		p.add(inspect.SourceSystem, fieldRef(body, "system"))
	case []any:
		addBlocks(p, s, inspect.SourceSystem)
	}
	msgs, ok := body["messages"].([]any)
	if !ok {
		return nil, fmt.Errorf("%w: messages must be an array", errBadRequest)
	}
	for _, m := range msgs {
		msg, ok := m.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: message must be an object", errBadRequest)
		}
		src := roleSource(fmt.Sprint(msg["role"]))
		switch c := msg["content"].(type) {
		case string:
			p.add(src, fieldRef(msg, "content"))
		case []any:
			addBlocks(p, c, src)
		}
	}
	return p, nil
}

// addBlocks walks Anthropic content blocks. tool_result blocks hold what a
// tool returned (file contents, web pages, command output): that is where
// indirect injection arrives in coding agents, so it is tagged SourceTool.
func addBlocks(p *parsed, blocks []any, src inspect.Source) {
	for _, b := range blocks {
		bm, ok := b.(map[string]any)
		if !ok {
			continue
		}
		switch bm["type"] {
		case "text":
			p.add(src, fieldRef(bm, "text"))
		case "tool_result":
			switch c := bm["content"].(type) {
			case string:
				p.add(inspect.SourceTool, fieldRef(bm, "content"))
			case []any:
				addBlocks(p, c, inspect.SourceTool)
			}
		case "tool_use":
			// tool inputs are objects; inspect their string leaves
			if in, ok := bm["input"].(map[string]any); ok {
				addStringLeaves(p, in, inspect.SourceAssistant, 0)
			}
		}
	}
}

func addStringLeaves(p *parsed, m map[string]any, src inspect.Source, depth int) {
	if depth > 8 {
		return
	}
	for k, v := range m {
		switch t := v.(type) {
		case string:
			p.add(src, fieldRef(m, k))
		case map[string]any:
			addStringLeaves(p, t, src, depth+1)
		}
	}
}

func (anthropic) responseTexts(body map[string]any) []textRef {
	var out []textRef
	content, _ := body["content"].([]any)
	for _, c := range content {
		if cm, ok := c.(map[string]any); ok && cm["type"] == "text" {
			out = append(out, fieldRef(cm, "text"))
		}
	}
	return out
}

func (anthropic) streamDelta(ev sseEvent, body map[string]any) (string, string, bool) {
	if ev.Event != "content_block_delta" && body["type"] != "content_block_delta" {
		return "", "", false
	}
	d, _ := body["delta"].(map[string]any)
	if d == nil || d["type"] != "text_delta" {
		return "", "", false
	}
	s, ok := d["text"].(string)
	return fmt.Sprint(body["index"]), s, ok
}

func (anthropic) setStreamDelta(body map[string]any, text string) {
	if d, ok := body["delta"].(map[string]any); ok {
		d["text"] = text
	}
}

func (anthropic) streamEnd(ev sseEvent, body map[string]any) (string, bool) {
	if ev.Event == "content_block_stop" || body["type"] == "content_block_stop" {
		return fmt.Sprint(body["index"]), true
	}
	return "", false
}

func (anthropic) errorBody(_ int, code, msg string) []byte {
	b, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]any{
		"type": "permission_error", "message": msg, "agentshield_code": code}})
	return b
}
