package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
)

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOpenAIChatParse(t *testing.T) {
	body := decode(t, `{"model":"gpt-4o","stream":true,"messages":[
		{"role":"system","content":"be nice"},
		{"role":"user","content":[{"type":"text","text":"hi"},{"type":"image_url","image_url":{"url":"x"}}]},
		{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{\"q\":1}"}}]},
		{"role":"tool","tool_call_id":"c1","content":"tool says hi"}]}`)
	p, err := openAI{}.parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if p.Model != "gpt-4o" || !p.Stream {
		t.Fatalf("model/stream: %+v", p)
	}
	want := []struct {
		src  inspect.Source
		text string
	}{{inspect.SourceSystem, "be nice"}, {inspect.SourceUser, "hi"}, {inspect.SourceAssistant, `{"q":1}`},
		{inspect.SourceTool, "tool says hi"}}
	if len(p.Segments) != len(want) {
		t.Fatalf("segments %+v", p.Segments)
	}
	for i, w := range want {
		if p.Segments[i].Source != w.src || p.Segments[i].Text != w.text || p.Segments[i].Index != i {
			t.Errorf("segment %d = %+v, want %+v", i, p.Segments[i], w)
		}
	}
}

func TestRedactionRewritesOnlyTargetedFields(t *testing.T) {
	body := decode(t, `{"model":"m","temperature":0.2,"messages":[{"role":"user","content":"a"},{"role":"user","content":[{"type":"text","text":"b"}]}],"x_vendor":{"k":1}}`)
	p, _ := openAI{}.parse(body)
	p.applyRedactions(map[int]string{1: "B!"})
	out, _ := json.Marshal(body)
	s := string(out)
	if !strings.Contains(s, `"text":"B!"`) || !strings.Contains(s, `"content":"a"`) {
		t.Fatalf("rewrite wrong: %s", s)
	}
	if !strings.Contains(s, `"x_vendor":{"k":1}`) || !strings.Contains(s, `"temperature":0.2`) {
		t.Fatalf("unknown fields lost: %s", s)
	}
}

func TestOpenAICompletionsPromptForms(t *testing.T) {
	p, err := openAI{}.parse(decode(t, `{"model":"m","prompt":"once upon"}`))
	if err != nil || len(p.Segments) != 1 || p.Segments[0].Source != inspect.SourceUser {
		t.Fatalf("string prompt: %+v %v", p, err)
	}
	p, err = openAI{}.parse(decode(t, `{"model":"m","prompt":["a","b"]}`))
	if err != nil || len(p.Segments) != 2 {
		t.Fatalf("array prompt: %+v %v", p, err)
	}
	if _, err := (openAI{}).parse(decode(t, `{"model":"m"}`)); err == nil {
		t.Fatal("missing prompt and messages should error")
	}
	if _, err := (openAI{}).parse(decode(t, `{"model":"m","messages":"nope"}`)); err == nil {
		t.Fatal("non-array messages should error")
	}
}

func TestAnthropicParseToolResults(t *testing.T) {
	body := decode(t, `{"model":"claude-sonnet-4","system":[{"type":"text","text":"sys"}],"messages":[
		{"role":"user","content":"read the file"},
		{"role":"assistant","content":[{"type":"text","text":"ok"},{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"/x","opts":{"enc":"utf8"}}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"FILE BODY"}]},{"type":"tool_result","tool_use_id":"t2","content":"plain result"}]}]}`)
	p, err := anthropic{}.parse(body)
	if err != nil {
		t.Fatal(err)
	}
	bySource := map[inspect.Source][]string{}
	for _, s := range p.Segments {
		bySource[s.Source] = append(bySource[s.Source], s.Text)
	}
	if strings.Join(bySource[inspect.SourceTool], "|") != "FILE BODY|plain result" {
		t.Fatalf("tool results: %v", bySource[inspect.SourceTool])
	}
	if strings.Join(bySource[inspect.SourceSystem], "") != "sys" {
		t.Fatalf("system: %v", bySource)
	}
	if len(bySource[inspect.SourceAssistant]) != 3 { // "ok", file_path, enc
		t.Fatalf("assistant segments: %v", bySource[inspect.SourceAssistant])
	}
}

func TestResponseTexts(t *testing.T) {
	oa := decode(t, `{"choices":[{"message":{"content":"hello"}},{"text":"world"}]}`)
	refs := openAI{}.responseTexts(oa)
	if len(refs) != 2 || refs[0].get() != "hello" || refs[1].get() != "world" {
		t.Fatal("openai response texts")
	}
	an := decode(t, `{"content":[{"type":"text","text":"a"},{"type":"tool_use","name":"x"},{"type":"text","text":"b"}]}`)
	if refs := (anthropic{}).responseTexts(an); len(refs) != 2 {
		t.Fatal("anthropic response texts")
	}
}

func TestStreamDeltaRoundTrip(t *testing.T) {
	chunk := decode(t, `{"choices":[{"index":0,"delta":{"content":"abc"},"finish_reason":null}]}`)
	k, text, ok := openAI{}.streamDelta(sseEvent{}, chunk)
	if !ok || text != "abc" || k != "0" {
		t.Fatalf("delta %q %q %v", k, text, ok)
	}
	openAI{}.setStreamDelta(chunk, "XYZ")
	if _, text, _ = (openAI{}).streamDelta(sseEvent{}, chunk); text != "XYZ" {
		t.Fatal("set delta failed")
	}
	end := decode(t, `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`)
	if _, ended := (openAI{}).streamEnd(sseEvent{}, end); !ended {
		t.Fatal("finish_reason should end stream")
	}

	ad := decode(t, `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}`)
	if _, text, ok := (anthropic{}).streamDelta(sseEvent{Event: "content_block_delta"}, ad); !ok || text != "hi" {
		t.Fatal("anthropic delta")
	}
	tool := decode(t, `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{"}}`)
	if _, _, ok := (anthropic{}).streamDelta(sseEvent{Event: "content_block_delta"}, tool); ok {
		t.Fatal("input_json_delta is not text")
	}
}

func TestSSEReaderParsesEvents(t *testing.T) {
	raw := ": comment\n\nevent: a\ndata: {\"x\":1}\n\ndata: line1\ndata: line2\n\ndata: [DONE]\n\n"
	r := newSSEReader(strings.NewReader(raw))
	var got []sseEvent
	for {
		ev, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ev)
	}
	if len(got) != 3 || got[0].Event != "a" || string(got[1].Data) != "line1\nline2" || string(got[2].Data) != "[DONE]" {
		t.Fatalf("events %+v", got)
	}
}

func TestSSEReaderHandlesCRLFAndNoTrailingBlank(t *testing.T) {
	r := newSSEReader(strings.NewReader("data: one\r\n\r\ndata: two"))
	ev, _ := r.Next()
	if string(ev.Data) != "one" {
		t.Fatalf("crlf: %q", ev.Data)
	}
	ev, err := r.Next()
	if err != nil || string(ev.Data) != "two" {
		t.Fatalf("unterminated final event: %q %v", ev.Data, err)
	}
}

func TestWriteSSERoundTrip(t *testing.T) {
	var b bytes.Buffer
	_ = writeSSE(&b, sseEvent{Event: "content_block_delta", Data: []byte("x\ny")})
	ev, err := newSSEReader(&b).Next()
	if err != nil || ev.Event != "content_block_delta" || string(ev.Data) != "x\ny" {
		t.Fatalf("round trip: %+v %v", ev, err)
	}
}
