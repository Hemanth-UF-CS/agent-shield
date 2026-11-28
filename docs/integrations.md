# Integrations

The gateway speaks the providers' own wire formats, so clients only change a
base URL and an API key. Upstream provider keys stay in the gateway's
environment (`api_key_env` in the config).

## Claude Code

Model traffic goes through the Anthropic route, which inspects `tool_result`
blocks: file contents, command output and fetched pages that Claude Code
feeds back to the model, which is where indirect injection arrives.

```bash
export ANTHROPIC_BASE_URL=http://localhost:8080/anthropic
export ANTHROPIC_AUTH_TOKEN=ask_demo-app_...      # gateway key, not an Anthropic key
claude
```

Gateway config for a real upstream:

```yaml
upstreams:
  - {name: anthropic, url: "https://api.anthropic.com", dialect: anthropic, api_key_env: ANTHROPIC_API_KEY}
tenants:
  - id: dev
    upstreams: {anthropic: anthropic}
    policy:
      models: ["claude-*"]
```

MCP servers that speak Streamable HTTP can be put behind the tool proxy:

```bash
claude mcp add --transport http repo http://localhost:8080/mcp/repo \
  --header "Authorization: Bearer ask_demo-app_..."
```

`tools/list` then shows only the tools the key's role may call, and denied
calls come back as JSON-RPC errors the agent can read.

## nanoserve

[nanoserve](https://github.com/Hemanth-UF-CS/nanoserve) serves an
OpenAI-style `/v1/completions` endpoint (with SSE streaming), so it works
as an `openai`-dialect upstream:

```yaml
upstreams:
  - {name: nanoserve, url: "http://localhost:8001"}
tenants:
  - id: lab
    upstreams: {openai: nanoserve}
    policy: {models: ["nanoserve*"]}
```

```bash
curl -N http://localhost:8080/v1/completions -H "Authorization: Bearer $KEY" \
  -d '{"model":"nanoserve-arith","prompt":"12+30=","max_tokens":4,"stream":true}'
```

The completions path, including streaming redaction, is covered by
`TestCompletionsEndpointStreamsForNanoserve` against a fake with
nanoserve's response shape.

## VoiceCoder

VoiceCoder's OpenAI provider (`packages/core/src/llm/openai.ts`) takes a
`baseUrl` and sends `Authorization: Bearer <apiKey>` to
`${baseUrl}/chat/completions`. Pointing it at the gateway:

```ts
new OpenAIProvider({ apiKey: process.env.AGENTSHIELD_KEY!, baseUrl: "http://localhost:8080/v1" })
```

Spoken commands then pass prompt-injection and secret checks before
reaching the model. The VS Code extension does not yet expose `baseUrl` as
a setting, so this currently needs a one-line change there.

## Any OpenAI SDK

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8080/v1", api_key="ask_demo-app_...")
```

A blocked request raises the SDK's `PermissionDeniedError` with the
gateway's reason code in the message.
