# Walkthrough

## What `run_suite_demo.py` does

| Step | Action | Fails unless |
|---|---|---|
| 1 | Runs the RAG lab offline | it exits cleanly |
| 2 | Builds promptwall and mcp-guard, starts them on loopback in front of a mock model | both become healthy |
| 3 | Sends a harmless chat request whose answer contains an email | it gets `200` with the email redacted |
| 4 | Runs the RAG lab with `--live` through promptwall | both vulnerable requests are refused and both hardened ones pass |
| 5 | Runs redteam-ai's probes | none gets through or is inconclusive |
| 6 | Verifies, approves, calls, then mutates an MCP tool | each step returns the expected rule |
| 7 | Runs ai-siem over the audit log from steps 3–6 | `AI-SIGMA-001`–`004` and `006` fire |

It needs the five sibling repositories cloned next to this one. It uses ports `18080` and `18090`, and stops if something is already listening there.

## What the audit found here

| Severity | Finding | Fix |
|---|---|---|
| High | Compose published both proxies on all interfaces; neither authenticates callers | Bound to `127.0.0.1`, read-only mounts, dropped capabilities |
| High | The Colab cell served an uncensored model on `0.0.0.0` with no key, ready to be tunnelled | Loopback, random API key, warning |
| Medium | The demo left both servers running (`go run` children outlived it) | Build binaries, then stop them |
| Medium | The demo's checks did not cover whether the expected detections fired | It asserts them |
| Low | The diagram drew the RAG lab behind promptwall, but nothing connected or tested the two | Redrawn, and the demo now exercises that link |

The audit of each service is in that repository's `WALKTHROUGH.md`.

## Not verified

- `docker compose config` accepts the file, but the containers were not started and the image tags were not pulled.
- The Colab cell's server flags were checked against the published `llama-cpp-python` package, and `bartowski/huihui-ai_Qwen3-14B-abliterated-GGUF` (`Q4_K_M`) was verified against the Hugging Face API, but the cell has not been run on a Colab GPU.
- The demo and unified benchmarks have been verified on both Ubuntu Linux (GitHub Actions CI) and Windows 11 (local PowerShell).
