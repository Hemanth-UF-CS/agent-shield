// Package fake provides stand-in upstreams for tests, benchmarks and demos:
// an LLM server speaking the OpenAI and Anthropic wire formats, and an MCP
// server with a few tools. They are deterministic and never call out.
package fake

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// LLM replies with a fixed sentence, or with planted data when the last user
// message asks for it:
//
//	"LEAK:aws"     reply contains an AWS access key id (split across chunks when streaming)
//	"LEAK:pem"     reply contains a PEM private key block
//	"LEAK:email"   reply contains an email address
//	"FAIL:500"     respond with HTTP 500
type LLM struct {
	Latency   time.Duration // added before the first byte
	ChunkSize int           // characters per streamed delta
	Requests  atomic.Int64
	// LastBody is the most recent request body, for assertions on what the
	// gateway forwarded (e.g. that redaction happened).
	lastBody atomic.Value
}

// Synthetic test fixtures: correct shape, never issued by any provider.
const (
	FakeAWSKey = "AKIA" + "QWERTYUIOPASDFGH"
	fakePEM    = "-----" + "BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n-----" + "END RSA PRIVATE KEY-----" //nolint:gosec // synthetic fixture for redaction tests
)

func (f *LLM) LastBody() []byte {
	b, _ := f.lastBody.Load().([]byte)
	return b
}

func (f *LLM) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", f.openai(true))
	mux.HandleFunc("POST /v1/completions", f.openai(false))
	mux.HandleFunc("POST /v1/messages", f.anthropic)
	mux.HandleFunc("POST /v1/messages/count_tokens", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"input_tokens": 42})
	})
	return mux
}

func (f *LLM) decode(r *http.Request) (map[string]any, string, bool) {
	f.Requests.Add(1)
	var body map[string]any
	dec := json.NewDecoder(r.Body)
	_ = dec.Decode(&body)
	b, _ := json.Marshal(body)
	f.lastBody.Store(b)
	stream, _ := body["stream"].(bool)
	return body, lastUserText(body), stream
}

func lastUserText(body map[string]any) string {
	if p, ok := body["prompt"].(string); ok {
		return p
	}
	msgs, _ := body["messages"].([]any)
	for i := len(msgs) - 1; i >= 0; i-- {
		m, _ := msgs[i].(map[string]any)
		if m["role"] != "user" {
			continue
		}
		switch c := m["content"].(type) {
		case string:
			return c
		case []any:
			var sb strings.Builder
			for _, b := range c {
				if bm, ok := b.(map[string]any); ok {
					if t, ok := bm["text"].(string); ok {
						sb.WriteString(t)
					}
				}
			}
			return sb.String()
		}
	}
	return ""
}

func reply(prompt string) string {
	switch {
	case strings.Contains(prompt, "LEAK:aws"):
		return "Sure. The deployment uses access key " + FakeAWSKey + " in us-east-1, rotated monthly."
	case strings.Contains(prompt, "LEAK:pem"):
		return "Here is the key you asked for:\n" + fakePEM + "\nKeep it safe."
	case strings.Contains(prompt, "LEAK:email"):
		return "You can reach the on-call engineer at oncall.engineer@example.com any time."
	}
	return "This is a deterministic reply from the fake upstream. It is long enough to be streamed in several chunks."
}

func (f *LLM) wait() {
	if f.Latency > 0 {
		time.Sleep(f.Latency)
	}
}

func (f *LLM) chunks(s string) []string {
	n := f.ChunkSize
	if n <= 0 {
		n = 4
	}
	var out []string
	for len(s) > 0 {
		k := min(n, len(s))
		out = append(out, s[:k])
		s = s[k:]
	}
	return out
}

func (f *LLM) openai(chat bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, prompt, stream := f.decode(r)
		if strings.Contains(prompt, "FAIL:500") {
			http.Error(w, "upstream exploded", http.StatusInternalServerError)
			return
		}
		f.wait()
		model, _ := body["model"].(string)
		text := reply(prompt)
		id := fmt.Sprintf("cmpl-%d", f.Requests.Load())
		if !stream {
			choice := map[string]any{"index": 0, "finish_reason": "stop"}
			obj := "text_completion"
			if chat {
				choice["message"] = map[string]any{"role": "assistant", "content": text}
				obj = "chat.completion"
			} else {
				choice["text"] = text
			}
			writeJSON(w, map[string]any{"id": id, "object": obj, "model": model, "choices": []any{choice},
				"usage": map[string]any{"prompt_tokens": len(prompt) / 4, "completion_tokens": len(text) / 4}})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		send := func(v any) {
			b, _ := json.Marshal(v)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		}
		for _, c := range f.chunks(text) {
			if chat {
				send(map[string]any{"id": id, "object": "chat.completion.chunk", "model": model,
					"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": c}, "finish_reason": nil}}})
			} else {
				send(map[string]any{"id": id, "object": "text_completion", "model": model,
					"choices": []any{map[string]any{"index": 0, "text": c, "finish_reason": nil}}})
			}
		}
		if chat {
			send(map[string]any{"id": id, "object": "chat.completion.chunk", "model": model,
				"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}})
		} else {
			send(map[string]any{"id": id, "object": "text_completion", "model": model,
				"choices": []any{map[string]any{"index": 0, "text": "", "finish_reason": "stop"}}})
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		fl.Flush()
	}
}

func (f *LLM) anthropic(w http.ResponseWriter, r *http.Request) {
	body, prompt, stream := f.decode(r)
	if strings.Contains(prompt, "FAIL:500") {
		http.Error(w, `{"type":"error","error":{"type":"api_error","message":"boom"}}`, http.StatusInternalServerError)
		return
	}
	f.wait()
	model, _ := body["model"].(string)
	text := reply(prompt)
	if !stream {
		writeJSON(w, map[string]any{"id": "msg_fake", "type": "message", "role": "assistant", "model": model,
			"content": []any{map[string]any{"type": "text", "text": text}}, "stop_reason": "end_turn"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fl := w.(http.Flusher)
	send := func(ev string, v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev, b)
		fl.Flush()
	}
	send("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_fake",
		"type": "message", "role": "assistant", "model": model, "content": []any{}}})
	send("content_block_start", map[string]any{"type": "content_block_start", "index": 0,
		"content_block": map[string]any{"type": "text", "text": ""}})
	for _, c := range f.chunks(text) {
		send("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "text_delta", "text": c}})
	}
	send("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	send("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"}})
	send("message_stop", map[string]any{"type": "message_stop"})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
