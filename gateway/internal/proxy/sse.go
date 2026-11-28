package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// sseEvent is one server-sent event. Only the fields LLM APIs use are kept.
type sseEvent struct {
	Event string
	Data  []byte
}

// sseReader parses an SSE stream (WHATWG spec subset: event, data; comments
// and id/retry are ignored). Multiple data lines are joined with "\n".
type sseReader struct {
	r *bufio.Reader
}

func newSSEReader(r io.Reader) *sseReader {
	return &sseReader{r: bufio.NewReaderSize(r, 64<<10)}
}

const maxSSELine = 4 << 20

func (s *sseReader) Next() (sseEvent, error) {
	var ev sseEvent
	var data [][]byte
	have := false
	for {
		line, err := s.readLine()
		if err != nil {
			if errors.Is(err, io.EOF) && have {
				ev.Data = bytes.Join(data, []byte("\n"))
				return ev, nil
			}
			return ev, err
		}
		if len(line) == 0 {
			if !have {
				continue
			}
			ev.Data = bytes.Join(data, []byte("\n"))
			return ev, nil
		}
		if line[0] == ':' {
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "event":
			ev.Event = string(value)
			have = true
		case "data":
			data = append(data, append([]byte(nil), value...))
			have = true
		}
	}
}

func (s *sseReader) readLine() ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := s.r.ReadLine()
		if err != nil {
			return nil, err
		}
		buf = append(buf, chunk...)
		if len(buf) > maxSSELine {
			return nil, errLineTooLong
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

type sseErr string

func (e sseErr) Error() string { return string(e) }

const errLineTooLong = sseErr("sse line too long")

func writeSSE(w io.Writer, ev sseEvent) error {
	var b bytes.Buffer
	if ev.Event != "" {
		b.WriteString("event: ")
		b.WriteString(ev.Event)
		b.WriteByte('\n')
	}
	for _, line := range bytes.Split(ev.Data, []byte("\n")) {
		b.WriteString("data: ")
		b.Write(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	_, err := w.Write(b.Bytes())
	return err
}
