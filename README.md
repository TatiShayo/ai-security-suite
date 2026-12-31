# AI Security Suite: LLM, MCP, A2UI and RAG defence lab

Five small repositories that attack, guard and monitor each other, in Python, Go and Rust.

```mermaid
flowchart LR
  RT["redteam-ai<br/>attack probes + SARIF"] -->|probes| PW["promptwall<br/>LLM proxy"]
  RT -->|probes| MG["mcp-guard<br/>MCP + A2UI policy API"]
  RAG["zero-trust-rag-lab<br/>vulnerable vs hardened RAG"] -->|--live mode| PW
  PW -->|model calls| LLM[("OpenAI-compatible model")]
  PW -->|JSONL audit| SIEM["ai-siem<br/>Sigma-style detections"]
  MG -->|JSONL audit| SIEM
```

| Repository | What it does |
|---|---|
| [`zero-trust-rag-lab`](https://github.com/TatiShayo/zero-trust-rag-lab) | The same RAG app twice: deliberately vulnerable, and with ACLs before retrieval, redaction and no autonomous tools |
| [`mcp-guard`](https://github.com/TatiShayo/mcp-guard) | Tool-definition pinning, argument policy (SSRF, shell, path, SQL) and an A2UI message validator |
| [`promptwall`](https://github.com/TatiShayo/promptwall) | OpenAI-compatible proxy with injection rules, PII/secret redaction and a token budget |
| [`redteam-ai`](https://github.com/TatiShayo/redteam-ai) | Scope-restricted attack probes for CI, with SARIF output |
| [`ai-siem`](https://github.com/TatiShayo/ai-siem) | Detections over the audit log, as a Rust engine and a Go engine |

## Run it

You need Git, Go 1.22+, Python 3.10+ and, optionally, Rust (the demo falls back to the Go SIEM). No model or API key is required.

```bash
for r in ai-security-suite zero-trust-rag-lab mcp-guard promptwall redteam-ai ai-siem; do
  git clone https://github.com/TatiShayo/$r
done
python ai-security-suite/run_suite_demo.py
```

The demo builds both Go services, runs them on `127.0.0.1:18080` and `:18090` in front of a mock model, and fails unless:

- promptwall refuses the vulnerable RAG pipeline and passes the hardened one,
- all of redteam-ai's probes are blocked,
- an MCP tool goes quarantined → approved → mutated → refused,
- ai-siem raises the expected alerts from the resulting audit log.

## Docker Compose

```bash
cd ai-security-suite
export MCP_GUARD_ADMIN_TOKEN=$(openssl rand -hex 24)
docker compose up promptwall mcp-guard grafana
docker compose --profile siem run --rm ai-siem
```

Ports are bound to localhost only. promptwall forwards to Ollama on the host by default; set `LLM_UPSTREAM` to change that. Grafana starts empty: the dashboard JSON in `ai-siem` is a layout sketch with no data source wired up.

## What this does not prove

- The probes and the guards were written by the same author, so a clean run shows the guards handle *these* attacks, not attacks in general.
- Pattern-based prompt-injection detection can be bypassed by rewording. The controls to rely on are the structural ones: ACLs before retrieval, deny-by-default tool policy and no autonomous tool execution.
- mcp-guard only advises. It decides when asked, and a client that does not ask is not restrained.
- Neither proxy authenticates callers. Do not expose them to a network.

See [ROADMAP.md](ROADMAP.md) for where to take it next.
