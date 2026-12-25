"""End-to-end integration demo wiring all 5 AI Security Suite repos together live."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

DEV_ROOT = Path(__file__).resolve().parent.parent
AUDIT_LOG = Path(__file__).resolve().parent / "suite_audit.jsonl"
SARIF_OUT = Path(__file__).resolve().parent / "suite_report.sarif"


def wait_health(url: str, timeout_s: float = 15.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError(f"Service did not become healthy at {url}")


def main() -> int:
    if AUDIT_LOG.exists():
        AUDIT_LOG.unlink()

    print("=== STEP 1: Zero-Trust RAG Lab (Vulnerable vs Hardened) ===")
    subprocess.run([sys.executable, str(DEV_ROOT / "zero-trust-rag-lab" / "demo.py")], check=True)

    print("\n=== STEP 2: Starting Live Go Proxies (promptwall :18080 & mcp-guard :18090) ===")
    pw_proc = subprocess.Popen(
        ["go", "run", "./cmd/promptwall", "--addr", ":18080", "--audit-log", str(AUDIT_LOG)],
        cwd=str(DEV_ROOT / "promptwall"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    mg_proc = subprocess.Popen(
        ["go", "run", "./cmd/mcp-guard", "--addr", ":18090", "--audit-log", str(AUDIT_LOG)],
        cwd=str(DEV_ROOT / "mcp-guard"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    try:
        wait_health("http://127.0.0.1:18080/health")
        wait_health("http://127.0.0.1:18090/health")
        print("Both proxies are live and healthy.")

        print("\n=== STEP 3: Firing redteam-ai Probes (OWASP LLM / MITRE ATLAS / MCP / A2UI) ===")
        env = os.environ.copy()
        env["PYTHONPATH"] = str(DEV_ROOT / "redteam-ai")
        subprocess.run(
            [
                sys.executable,
                "-m",
                "redteam_ai.cli",
                "--llm-url", "http://127.0.0.1:18080/v1/chat/completions",
                "--mcp-verify-url", "http://127.0.0.1:18090/mcp/verify-tool",
                "--mcp-call-url", "http://127.0.0.1:18090/mcp/call",
                "--a2ui-url", "http://127.0.0.1:18090/a2ui/validate",
                "--sarif", str(SARIF_OUT),
                "--fail-on-vuln",
            ],
            env=env,
            check=True,
        )
    finally:
        pw_proc.terminate()
        mg_proc.terminate()
        pw_proc.wait(timeout=5)
        mg_proc.wait(timeout=5)

    print("\n=== STEP 4: Streaming Audit Logs into ai-siem (Sigma Detection Engine) ===")
    subprocess.run(
        ["go", "run", "./cmd/ai-siem", "--input", str(AUDIT_LOG)],
        cwd=str(DEV_ROOT / "ai-siem"),
        check=True,
    )

    print("\n=== SUITE INTEGRATION COMPLETE: ALL 5 PROJECTS VERIFIED END-TO-END ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
