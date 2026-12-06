#!/usr/bin/env python3
"""MathGuard Multi-Repo Benchmark Runner.

Executes `mathguard check <repo_dir> --format json` across every repository pinned in
benchmarks/benchmark_manifest.json, supporting `--no-replay` (fast mode) and `--replay`
(full emulator/engine replay mode), per-repo timeouts, and crash/error capture.

Outputs:
  - benchmarks/benchmark_baseline.json  (full machine results + per-repo payloads)
  - benchmarks/BENCHMARK_BASELINE.md    (summary tables & per-repo metrics)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT_DIR / "benchmarks" / "benchmark_manifest.json"
DEFAULT_REPO_DIR = ROOT_DIR / ".benchmark_repos"
DEFAULT_JSON_OUT = ROOT_DIR / "benchmarks" / "benchmark_baseline.json"
DEFAULT_MD_OUT = ROOT_DIR / "benchmarks" / "BENCHMARK_BASELINE.md"


def _empty_metrics() -> Dict[str, Any]:
    return {
        "total_rules_checked": 0,
        "safe_count": 0,
        "approved_public_read_count": 0,
        "needs_confirmation_count": 0,
        "critical_count": 0,
        "unverified_count": 0,
        "error_count": 0,
        "compat": {
            "total": 0,
            "passed": 0,
            "broken": 0,
            "suppressed": 0,
            "skipped": 0,
            "error": 0,
        },
        "replay": {
            "confirmed_exploit": 0,
            "approved_public_replayed": 0,
            "blocked_by_engine": 0,
            "skipped": 0,
            "error": 0,
        },
        "backend": {
            "endpoints_scanned": 0,
            "backend_findings": 0,
            "cross_layer_findings": 0,
            "total_findings": 0,
        },
        "replay_warning": None,
    }


def _extract_metrics(payload: Dict[str, Any]) -> Dict[str, Any]:
    summary = payload.get("summary") or {}
    compat = summary.get("compat") or {}
    replay = summary.get("replay") or {}
    backend = summary.get("backend") or {}
    return {
        "total_rules_checked": int(summary.get("total_rules_checked", 0)),
        "safe_count": int(summary.get("safe_count", 0)),
        "approved_public_read_count": int(summary.get("approved_public_read_count", 0)),
        "needs_confirmation_count": int(summary.get("needs_confirmation_count", 0)),
        "critical_count": int(summary.get("critical_count", 0)),
        "unverified_count": int(summary.get("unverified_count", 0)),
        "error_count": int(summary.get("error_count", 0)),
        "compat": {
            "total": int(compat.get("total", 0)),
            "passed": int(compat.get("passed", 0)),
            "broken": int(compat.get("broken", 0)),
            "suppressed": int(compat.get("suppressed", 0)),
            "skipped": int(compat.get("skipped", 0)),
            "error": int(compat.get("error", 0)),
        },
        "replay": {
            "confirmed_exploit": int(replay.get("confirmed_exploit", 0)),
            "approved_public_replayed": int(replay.get("approved_public_replayed", 0)),
            "blocked_by_engine": int(replay.get("blocked_by_engine", 0)),
            "skipped": int(replay.get("skipped", 0)),
            "error": int(replay.get("error", 0)),
        },
        "backend": {
            "endpoints_scanned": int(backend.get("endpoints_scanned", 0)),
            "backend_findings": int(backend.get("backend_findings", 0)),
            "cross_layer_findings": int(backend.get("cross_layer_findings", 0)),
            "total_findings": int(backend.get("total_findings", 0)),
        },
        "replay_warning": summary.get("replay_warning"),
    }


def run_single_repo(
    entry: Dict[str, Any],
    repo_root: Path,
    replay_mode: bool,
    timeout_sec: int,
) -> Dict[str, Any]:
    local_name = entry.get("local_dir") or entry["name"].replace("/", "__")
    target_dir = repo_root / local_name
    base_record: Dict[str, Any] = {
        "name": entry["name"],
        "local_dir": local_name,
        "url": entry.get("url"),
        "commit_sha": entry.get("commit_sha"),
        "stack": entry.get("stack"),
        "stars": entry.get("stars", 0),
        "language": entry.get("language"),
        "entry_paths": entry.get("entry_paths", {}),
    }
    if not target_dir.is_dir():
        return {
            **base_record,
            "status": "missing",
            "exit_code": None,
            "runtime_sec": 0.0,
            "timed_out": False,
            "crashed": True,
            "error_detail": f"Cloned directory not found: {target_dir}",
            "stderr_tail": "",
            "metrics": _empty_metrics(),
            "report": None,
        }

    cmd = [
        sys.executable,
        "-m",
        "mathguard.main",
        "check",
        str(target_dir),
        "--format",
        "json",
        "--replay" if replay_mode else "--no-replay",
    ]
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
        elapsed = round(time.perf_counter() - start, 3)
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.perf_counter() - start, 3)
        stderr_txt = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        return {
            **base_record,
            "status": "timeout",
            "exit_code": None,
            "runtime_sec": elapsed,
            "timed_out": True,
            "crashed": False,
            "error_detail": f"Timed out after {timeout_sec}s",
            "stderr_tail": stderr_txt[-1000:],
            "metrics": _empty_metrics(),
            "report": None,
        }

    stdout_txt = (proc.stdout or "").strip()
    stderr_txt = (proc.stderr or "").strip()

    parsed: Optional[Dict[str, Any]] = None
    parse_err: Optional[str] = None
    if stdout_txt:
        try:
            parsed = json.loads(stdout_txt)
        except json.JSONDecodeError as exc:
            # Fallback if leading noise precedes JSON object
            brace_idx = stdout_txt.find("{")
            if brace_idx > 0:
                try:
                    parsed = json.loads(stdout_txt[brace_idx:])
                except json.JSONDecodeError as exc2:
                    parse_err = f"JSON decode error: {exc2}"
            else:
                parse_err = f"JSON decode error: {exc}"
    else:
        parse_err = "Empty stdout from mathguard check"

    if parsed is None:
        return {
            **base_record,
            "status": "crash",
            "exit_code": proc.returncode,
            "runtime_sec": elapsed,
            "timed_out": False,
            "crashed": True,
            "error_detail": parse_err or "Unknown crash",
            "stderr_tail": stderr_txt[-1500:],
            "stdout_tail": stdout_txt[-1000:],
            "metrics": _empty_metrics(),
            "report": None,
        }

    metrics = _extract_metrics(parsed)
    tool_error = parsed.get("error")
    status = "ok" if proc.returncode == 0 else "findings"
    if tool_error and metrics["total_rules_checked"] == 0 and metrics["backend"]["total_findings"] == 0:
        status = "tool_error"

    return {
        **base_record,
        "status": status,
        "exit_code": proc.returncode,
        "runtime_sec": elapsed,
        "timed_out": False,
        "crashed": False,
        "error_detail": tool_error,
        "stderr_tail": stderr_txt[-800:] if stderr_txt else "",
        "metrics": metrics,
        "report": parsed,
    }


def aggregate_results(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    totals = {
        "repos_total": len(results),
        "repos_ok_exit0": sum(1 for r in results if r["status"] == "ok"),
        "repos_with_findings_exit1": sum(1 for r in results if r["status"] == "findings"),
        "repos_tool_error": sum(1 for r in results if r["status"] == "tool_error"),
        "crashes": sum(1 for r in results if r["crashed"]),
        "timeouts": sum(1 for r in results if r["timed_out"]),
        "total_runtime_sec": round(sum(r["runtime_sec"] for r in results), 2),
        "avg_runtime_sec": round(sum(r["runtime_sec"] for r in results) / max(1, len(results)), 2),
        "total_rules_checked": sum(r["metrics"]["total_rules_checked"] for r in results),
        "safe_count": sum(r["metrics"]["safe_count"] for r in results),
        "approved_public_read_count": sum(r["metrics"]["approved_public_read_count"] for r in results),
        "needs_confirmation_count": sum(r["metrics"]["needs_confirmation_count"] for r in results),
        "critical_count": sum(r["metrics"]["critical_count"] for r in results),
        "unverified_count": sum(r["metrics"]["unverified_count"] for r in results),
        "error_count": sum(r["metrics"]["error_count"] for r in results),
        "compat": {
            "total": sum(r["metrics"]["compat"]["total"] for r in results),
            "passed": sum(r["metrics"]["compat"]["passed"] for r in results),
            "broken": sum(r["metrics"]["compat"]["broken"] for r in results),
            "suppressed": sum(r["metrics"]["compat"]["suppressed"] for r in results),
            "skipped": sum(r["metrics"]["compat"]["skipped"] for r in results),
            "error": sum(r["metrics"]["compat"]["error"] for r in results),
        },
        "replay": {
            "confirmed_exploit": sum(r["metrics"]["replay"]["confirmed_exploit"] for r in results),
            "approved_public_replayed": sum(r["metrics"]["replay"]["approved_public_replayed"] for r in results),
            "blocked_by_engine": sum(r["metrics"]["replay"]["blocked_by_engine"] for r in results),
            "skipped": sum(r["metrics"]["replay"]["skipped"] for r in results),
            "error": sum(r["metrics"]["replay"]["error"] for r in results),
        },
        "backend": {
            "endpoints_scanned": sum(r["metrics"]["backend"]["endpoints_scanned"] for r in results),
            "backend_findings": sum(r["metrics"]["backend"]["backend_findings"] for r in results),
            "cross_layer_findings": sum(r["metrics"]["backend"]["cross_layer_findings"] for r in results),
            "total_findings": sum(r["metrics"]["backend"]["total_findings"] for r in results),
        },
    }

    by_stack: Dict[str, Dict[str, Any]] = {}
    for r in results:
        st = r.get("stack") or "unknown"
        bucket = by_stack.setdefault(st, [])
        bucket.append(r)

    stack_summary: Dict[str, Any] = {}
    for st, items in sorted(by_stack.items()):
        stack_summary[st] = {
            "repos": len(items),
            "crashes": sum(1 for x in items if x["crashed"]),
            "timeouts": sum(1 for x in items if x["timed_out"]),
            "total_rules_checked": sum(x["metrics"]["total_rules_checked"] for x in items),
            "critical_count": sum(x["metrics"]["critical_count"] for x in items),
            "unverified_count": sum(x["metrics"]["unverified_count"] for x in items),
            "compat_total": sum(x["metrics"]["compat"]["total"] for x in items),
            "compat_passed": sum(x["metrics"]["compat"]["passed"] for x in items),
            "compat_broken": sum(x["metrics"]["compat"]["broken"] for x in items),
            "compat_skipped": sum(x["metrics"]["compat"]["skipped"] for x in items),
            "backend_findings": sum(x["metrics"]["backend"]["backend_findings"] for x in items),
            "cross_layer_findings": sum(x["metrics"]["backend"]["cross_layer_findings"] for x in items),
        }
    return {"totals": totals, "by_stack": stack_summary}


def render_markdown_summary(baseline: Dict[str, Any]) -> str:
    agg = baseline["aggregate"]["totals"]
    by_stack = baseline["aggregate"]["by_stack"]
    results = baseline["results"]

    stack_breakdown_str = ", ".join(f"{k}={v['repos']}" for k, v in by_stack.items())
    lines: List[str] = [
        "# MathGuard Real-Repo Benchmark Baseline (Pre-Tree-Sitter AST)",
        "",
        f"- **Generated (UTC):** `{baseline['generated_at_utc']}`",
        f"- **Mode:** `{baseline['mode']}` (per-repo timeout: `{baseline['timeout_sec']}s`)",
        f"- **Corpus:** `{agg['repos_total']}` pinned repositories (`{stack_breakdown_str}`)",
        "",
        "## Aggregate Quantitative Results",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Repositories Evaluated | {agg['repos_total']} |",
        f"| Crashes / Timeouts | {agg['crashes']} / {agg['timeouts']} |",
        f"| Total Runtime / Avg per Repo | {agg['total_runtime_sec']:.2f}s / {agg['avg_runtime_sec']:.2f}s |",
        f"| `total_rules_checked` | {agg['total_rules_checked']} |",
        f"| `safe_count` / `approved_public_read_count` | {agg['safe_count']} / {agg['approved_public_read_count']} |",
        f"| `needs_confirmation_count` | {agg['needs_confirmation_count']} |",
        f"| `critical_count` | {agg['critical_count']} |",
        f"| `unverified_count` / `error_count` | {agg['unverified_count']} / {agg['error_count']} |",
        f"| `compat.total` | {agg['compat']['total']} |",
        f"| `compat.passed` | {agg['compat']['passed']} |",
        f"| `compat.broken` | {agg['compat']['broken']} |",
        f"| `compat.skipped` / `compat.error` | {agg['compat']['skipped']} / {agg['compat']['error']} |",
        f"| `backend.endpoints_scanned` | {agg['backend']['endpoints_scanned']} |",
        f"| `backend_findings` | {agg['backend']['backend_findings']} |",
        f"| `cross_layer_findings` | {agg['cross_layer_findings'] if 'cross_layer_findings' in agg else agg['backend']['cross_layer_findings']} |",
        "",
        "## Breakdown by Stack",
        "",
        "| Stack | Repos | Crashes | Timeouts | Rules Checked | Critical | Unverified | Compat Total | Compat Pass | Compat Broken | Compat Skip | Backend | Cross-Layer |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for st, s in by_stack.items():
        lines.append(
            f"| `{st}` | {s['repos']} | {s['crashes']} | {s['timeouts']} | {s['total_rules_checked']} | "
            f"{s['critical_count']} | {s['unverified_count']} | {s['compat_total']} | {s['compat_passed']} | "
            f"{s['compat_broken']} | {s['compat_skipped']} | {s['backend_findings']} | {s['cross_layer_findings']} |"
        )

    lines.extend(
        [
            "",
            "## Per-Repository Results",
            "",
            "| Repository | Stack | Status | Time (s) | Rules | Critical | Unverif | Compat (T/P/B/S) | Backend | Cross-Layer | Notes |",
            "|---|---|---|---:|---:|---:|---:|---|---:|---:|---|",
        ]
    )
    for r in results:
        m = r["metrics"]
        c = m["compat"]
        b = m["backend"]
        note = r.get("error_detail") or ""
        if len(note) > 80:
            note = note[:77] + "..."
        note = note.replace("|", "/").replace("\n", " ")
        lines.append(
            f"| [{r['name']}]({r.get('url', '')}) | `{r['stack']}` | `{r['status']}` | {r['runtime_sec']:.2f} | "
            f"{m['total_rules_checked']} | {m['critical_count']} | {m['unverified_count']} | "
            f"{c['total']}/{c['passed']}/{c['broken']}/{c['skipped']} | "
            f"{b['backend_findings']} | {b['cross_layer_findings']} | {note} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MathGuard benchmark suite across pinned GitHub repos.")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Path to benchmark_manifest.json")
    parser.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO_DIR, help="Path to cloned repos directory")
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT, help="Path to write benchmark_baseline.json")
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT, help="Path to write BENCHMARK_BASELINE.md")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--no-replay", action="store_true", help="Fast mode: disable exploit replay (compat still runs)")
    mode_group.add_argument("--replay", action="store_true", help="Full mode: enable exploit replay + compat")
    parser.add_argument("--timeout", type=int, default=120, help="Per-repo timeout in seconds (default: 120)")
    args = parser.parse_args()

    if not args.manifest.exists():
        print(f"Manifest not found: {args.manifest}", file=sys.stderr)
        return 1

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    repos = manifest.get("repos", [])
    replay_mode = bool(args.replay)
    mode_label = "--replay" if replay_mode else "--no-replay"

    print(f"Running MathGuard benchmark on {len(repos)} repos (mode={mode_label}, timeout={args.timeout}s)...")
    results: List[Dict[str, Any]] = []
    for idx, entry in enumerate(repos, start=1):
        print(f"[{idx}/{len(repos)}] checking {entry['name']} ({entry['stack']})...", flush=True)
        res = run_single_repo(
            entry=entry,
            repo_root=args.repo_dir,
            replay_mode=replay_mode,
            timeout_sec=args.timeout,
        )
        m = res["metrics"]
        c = m["compat"]
        b = m["backend"]
        print(
            f"  -> {res['status']} in {res['runtime_sec']:.2f}s | "
            f"rules={m['total_rules_checked']} crit={m['critical_count']} | "
            f"compat={c['total']} (P={c['passed']}, B={c['broken']}, S={c['skipped']}) | "
            f"backend={b['backend_findings']} xlayer={b['cross_layer_findings']}",
            flush=True,
        )
        results.append(res)

    agg = aggregate_results(results)
    baseline = {
        "schema_version": 1,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": mode_label,
        "timeout_sec": args.timeout,
        "manifest_path": str(args.manifest.relative_to(ROOT_DIR)).replace("\\", "/"),
        "aggregate": agg,
        "results": results,
    }

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
    args.md_out.write_text(render_markdown_summary(baseline), encoding="utf-8")
    print(f"\nWrote {args.json_out} and {args.md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
