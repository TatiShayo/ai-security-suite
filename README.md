# AI Security Suite — End-to-End LLM, MCP, Google A2UI & RAG Defense Ecosystem

Full-stack AI security engineering portfolio combining **5 standalone repositories** across **Python, Go, and Rust**:

```mermaid
flowchart LR
  RT["redteam-ai\n(Python · OWASP LLM + MITRE ATLAS + SARIF)"] --> PW["promptwall\n(Go · Sub-ms LLM & PII Proxy)"]
  RT --> MG["mcp-guard\n(Go · MCP + Google A2UI v1.0 Firewall)"]
  PW --> RAG["zero-trust-rag-lab\n(Python · Vulnerable vs Hardened RAG)"]
  PW -->|JSONL Audit Stream| SIEM["ai-siem\n(Rust · AI Sigma Detection Engine)"]
  MG -->|JSONL Audit Stream| SIEM
```

## Projects Included
1. **`zero-trust-rag-lab`** *(Python)* — Deliberately vulnerable vs. zero-trust ACL-enforced RAG target.
2. **`mcp-guard`** *(Go)* — Unified MCP (SHA-256 Rug-Pull pinning, tool poisoning, SSRF/shell/SQL blocks) + **Google A2UI v1.0** catalog/XSS firewall.
3. **`promptwall`** *(Go)* — Sub-millisecond OpenAI-compatible LLM firewall, bidirectional PII scrubber, and per-user token circuit breaker.
4. **`redteam-ai`** *(Python)* — Scope-enforced CI/CD red-teaming CLI producing native **SARIF v2.1.0** reports.
5. **`ai-siem`** *(Rust)* — Zero-dependency streaming AI-SOC Sigma detection engine + Grafana dashboard.

## Run the Full End-to-End Integration Demo
```bash
python run_suite_demo.py
```
