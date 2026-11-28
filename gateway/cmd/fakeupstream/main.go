// Command fakeupstream serves the fake LLM and MCP servers for local demos
// and benchmarks.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/fake"
)

func main() {
	llmAddr := flag.String("llm", ":8001", "fake LLM listen address")
	mcpAddr := flag.String("mcp", ":8002", "fake MCP listen address")
	latency := flag.Duration("latency", 0, "delay before each LLM response")
	chunk := flag.Int("chunk", 4, "characters per streamed delta")
	flag.Parse()

	llm := &fake.LLM{Latency: *latency, ChunkSize: *chunk}
	m := &fake.MCP{}
	go func() {
		log.Printf("fake MCP on %s", *mcpAddr)
		log.Fatal((&http.Server{Addr: *mcpAddr, Handler: m.Handler(), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe())
	}()
	log.Printf("fake LLM on %s (latency %s)", *llmAddr, *latency)
	log.Fatal((&http.Server{Addr: *llmAddr, Handler: llm.Handler(), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe())
}
