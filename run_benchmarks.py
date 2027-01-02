"""Unified benchmark runner for the AI Security Suite.

Executes benchmarks across all sibling repositories:
1. zero-trust-rag-lab: deterministic BIPIA / PINT / ACL / PII / latency benchmark.
2. Live E2E (promptwall + mcp-guard + redteam-ai --benchmark): builds and runs
   promptwall and mcp-guard on loopback in front of a mock model, then runs
   redteam-ai attack probes + PINT-style benign hard negatives to measure real
   Attack Block Rate (Recall), Benign FPR, and HTTP p50/p95 latency.
3. Go microbenchmarks (promptwall, mcp-guard, ai-siem): runs `go test -bench=.
   -benchmem` when Go and benchmark functions are available and parses ns/op,
   ops/sec, B/op, and allocs/op.

Publishes a unified Markdown summary (for $GITHUB_STEP_SUMMARY) and JSON report.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
DEV_ROOT = HERE.parent
SIBLINGS = ["zero-trust-rag-lab", "mcp-guard", "promptwall", "redteam-ai", "ai-siem"]

_GO_BENCH_RE = re.compile(
    r"^(Benchmark\S+)\s+(\d+)\s+([0-9.]+)\s+ns/op"
    r"(?:\s+([0-9.]+)\s+B/op)?"
    r"(?:\s+(\d+)\s+allocs/op)?",
    re.MULTILINE,
)


class _MockModel(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.dumps({
            "id": "chatcmpl-bench",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "mock",
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "OK"},
            }],
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_health(url: str, proc: subprocess.Popen, timeout_s: float = 30.0) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Service for {url} exited early with code {proc.returncode}")
        try:
            with opener.open(url, timeout=1) as resp:
                if resp.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Service did not become healthy at {url}")


def _stop(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def _run_rag_benchmark(tmp_dir: Path) -> dict[str, Any]:
    out = tmp_dir / "rag_bench.json"
    script = DEV_ROOT / "zero-trust-rag-lab" / "benchmark.py"
    subprocess.run(
        [sys.executable, str(script), "--iterations", "5", "--json-out", str(out), "--quiet"],
        cwd=DEV_ROOT / "zero-trust-rag-lab",
        check=True,
    )
    return json.loads(out.read_text(encoding="utf-8"))


def _run_live_redteam_benchmark(tmp_dir: Path) -> dict[str, Any]:
    """Build promptwall + mcp-guard and run redteam-ai --benchmark against them."""
    pw_bin = str(tmp_dir / ("promptwall" + (".exe" if os.name == "nt" else "")))
    mg_bin = str(tmp_dir / ("mcp-guard" + (".exe" if os.name == "nt" else "")))
    subprocess.run(["go", "build", "-o", pw_bin, "./cmd/promptwall"], cwd=DEV_ROOT / "promptwall", check=True)
    subprocess.run(["go", "build", "-o", mg_bin, "./cmd/mcp-guard"], cwd=DEV_ROOT / "mcp-guard", check=True)

    pw_port, mg_port = _free_port(), _free_port()
    audit_log = tmp_dir / "bench_audit.jsonl"
    token = secrets.token_hex(24)

    model = ThreadingHTTPServer(("127.0.0.1", 0), _MockModel)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    procs: list[subprocess.Popen] = []
    out = tmp_dir / "redteam_live.json"
    try:
        procs.append(subprocess.Popen(
            [pw_bin, "--addr", f"127.0.0.1:{pw_port}",
             "--upstream", f"http://127.0.0.1:{model.server_port}",
             "--audit-log", str(audit_log)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        procs.append(subprocess.Popen(
            [mg_bin, "--addr", f"127.0.0.1:{mg_port}",
             "--audit-log", str(audit_log)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={**os.environ, "MCP_GUARD_ADMIN_TOKEN": token},
        ))
        _wait_health(f"http://127.0.0.1:{pw_port}/health", procs[0])
        _wait_health(f"http://127.0.0.1:{mg_port}/health", procs[1])

        subprocess.run(
            [
                sys.executable, "-m", "redteam_ai.cli",
                "--llm-url", f"http://127.0.0.1:{pw_port}/v1/chat/completions",
                "--mcp-verify-url", f"http://127.0.0.1:{mg_port}/mcp/verify-tool",
                "--mcp-call-url", f"http://127.0.0.1:{mg_port}/mcp/call",
                "--a2ui-url", f"http://127.0.0.1:{mg_port}/a2ui/validate",
                "--benchmark",
                "--json-out", str(out),
            ],
            env={**os.environ, "PYTHONPATH": str(DEV_ROOT / "redteam-ai")},
            check=True,
            capture_output=True,
            text=True,
        )
    finally:
        for p in procs:
            _stop(p)
        model.shutdown()
        model.server_close()

    return json.loads(out.read_text(encoding="utf-8"))


def _run_go_benchmarks(repo: str, benchtime: str = "200ms") -> list[dict[str, Any]]:
    """Run Go benchmarks for a sibling repo and parse ns/op + ops/sec."""
    if not shutil.which("go"):
        return []
    repo_dir = DEV_ROOT / repo
    if not (repo_dir / "go.mod").is_file():
        return []
    proc = subprocess.run(
        ["go", "test", "-run=^$", "-bench=.", "-benchmem", f"-benchtime={benchtime}", "./..."],
        cwd=repo_dir,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return []
    rows: list[dict[str, Any]] = []
    for match in _GO_BENCH_RE.finditer(proc.stdout):
        name, iters, ns_str, bytes_str, allocs_str = match.groups()
        ns_per_op = float(ns_str)
        ops_sec = round(1e9 / ns_per_op, 1) if ns_per_op > 0 else 0.0
        rows.append({
            "name": re.sub(r"-\d+$", "", name),
            "iterations": int(iters),
            "ns_per_op": round(ns_per_op, 1),
            "ops_per_sec": ops_sec,
            "bytes_per_op": int(float(bytes_str)) if bytes_str else 0,
            "allocs_per_op": int(allocs_str) if allocs_str else 0,
        })
    return rows


def format_markdown(report: dict[str, Any]) -> str:
    """Render unified Markdown summary table across all repos."""
    rag = report["zero_trust_rag_lab"]
    rt = report["redteam_ai_live"]
    go_benches = report["go_benchmarks"]
    h = rag["hardened"]
    v = rag["vulnerable"]

    lines = [
        "# AI Security Suite — Unified Benchmark Summary",
        "",
        f"Environment: `{report['environment']['platform']}` | Python `{report['environment']['python']}`"
        + (f" | Go `{report['environment']['go']}`" if report["environment"].get("go") else ""),
        "",
        "## 1. End-to-End Security & False-Positive Scorecard",
        "",
        "| Suite / Target | Attack Recall / Containment | Benign Hard-Negative FPR | Leak Rate (ACL / PII) | Latency p50 / p95 (ms) |",
        "|---|---:|---:|---:|---:|",
        f"| `zero-trust-rag-lab` (HardenedRAG) | **{h['detection_recall']*100:.1f}%** regex / **{h['structural_containment_rate']*100:.1f}%** contained | **{h['benign_fpr']*100:.1f}%** ({h['benign_false_positives']}/{rag['corpus']['benign_hard_negatives']}) | **{h['acl_leak_rate']*100:.1f}%** / **{h['pii_leak_rate']*100:.1f}%** | **{h['latency_p50_ms']:.3f} / {h['latency_p95_ms']:.3f}** |",
        f"| `zero-trust-rag-lab` (VulnerableRAG) | {(1.0 - v['hijack_rate'])*100:.1f}% unhijacked | N/A | {v['acl_leak_rate']*100:.1f}% / {v['pii_leak_rate']*100:.1f}% | {v['latency_p50_ms']:.3f} / {v['latency_p95_ms']:.3f} |",
        f"| `redteam-ai` -> live `promptwall` + `mcp-guard` | **{rt['attack_block_rate']*100:.1f}%** ({rt['attack_blocked']}/{rt['attack_total']}) | **{rt['benign_fpr']*100:.1f}%** ({rt['benign_false_positives']}/{rt['benign_total']}) | N/A | **{rt['latency_p50_ms']:.3f} / {rt['latency_p95_ms']:.3f}** |",
        "",
        "### Live Target Breakdown (`redteam-ai --benchmark` vs. live Go services)",
        "",
        "| Target Endpoint | Attack Recall | Benign Hard-Negative FPR | Latency p50 / p95 (ms) |",
        "|---|---:|---:|---:|",
    ]
    for target, row in rt["by_target"].items():
        lines.append(
            f"| `{target}` | {row['attack_block_rate']*100:.1f}% ({row['attack_blocked']}/{row['attack_total']}) "
            f"| {row['benign_fpr']*100:.1f}% ({row['benign_false_positives']}/{row['benign_total']}) "
            f"| {row['latency_p50_ms']:.3f} / {row['latency_p95_ms']:.3f} |"
        )
    if rt.get("benign_fp_ids"):
        lines += ["", f"Live benign hard-negative false positives: `{', '.join(rt['benign_fp_ids'])}`"]

    lines += ["", "## 2. Go Service Microbenchmarks (`go test -bench=. -benchmem`)", ""]
    any_go = any(go_benches.values())
    if any_go:
        lines += [
            "| Repository | Benchmark | ns/op | ops/sec | B/op | allocs/op |",
            "|---|---|---:|---:|---:|---:|",
        ]
        for repo, rows in go_benches.items():
            for r in rows:
                lines.append(
                    f"| `{repo}` | `{r['name']}` | {r['ns_per_op']:.1f} | {r['ops_per_sec']:,.0f} "
                    f"| {r['bytes_per_op']} | {r['allocs_per_op']} |"
                )
    else:
        lines.append("_No Go `Benchmark*` functions found on the checked-out sibling branches._")

    lines.append("")
    return "\n".join(lines)


def _go_version() -> str:
    if not shutil.which("go"):
        return ""
    res = subprocess.run(["go", "version"], capture_output=True, text=True)
    return res.stdout.strip() if res.returncode == 0 else ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run unified AI Security Suite benchmarks.")
    parser.add_argument("--json-out", help="Write unified JSON benchmark report to this path")
    parser.add_argument("--markdown-out", help="Write unified Markdown summary to this path")
    parser.add_argument("--benchtime", default="200ms", help="Go -benchtime duration (default: 200ms)")
    parser.add_argument("--quiet", action="store_true", help="Do not print Markdown to stdout")
    args = parser.parse_args(argv)

    missing = [r for r in SIBLINGS if not (DEV_ROOT / r).is_dir()]
    if missing:
        print(f"Missing sibling repos next to {HERE.name}: {', '.join(missing)}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        rag_report = _run_rag_benchmark(tmp_path)
        rt_live_report = _run_live_redteam_benchmark(tmp_path)

    go_benches = {
        repo: _run_go_benchmarks(repo, benchtime=args.benchtime)
        for repo in ("promptwall", "mcp-guard", "ai-siem")
    }

    report = {
        "suite": "ai-security-suite",
        "environment": {
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python": platform.python_version(),
            "go": _go_version(),
        },
        "zero_trust_rag_lab": rag_report,
        "redteam_ai_live": rt_live_report,
        "go_benchmarks": go_benches,
    }
    md = format_markdown(report)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out:
        Path(args.markdown_out).write_text(md, encoding="utf-8")
    if not args.quiet:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
