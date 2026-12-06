#!/usr/bin/env python3
"""Read-only shortlist helper for manual maintainer outreach review.

Reads a MathGuard benchmark JSON report (default: benchmarks/benchmark_step6.json)
or scans a directory of local cloned repositories in read-only mode, then prints
the highest-confidence, source-linkable findings with `repo`, `file:line`, `title`,
and `fix_advice`. Never mutates repositories or posts issues/PRs/messages.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_BENCHMARK_JSON = ROOT_DIR / "benchmarks" / "benchmark_step6.json"

_PRIORITY_BY_ISSUE = {
    "CROSS_LAYER_SPLIT_PROTECTION": 1,
    "BACKEND_UNVERIFIED_WEBHOOK": 2,
    "BACKEND_ADMIN_NO_ROLE_CHECK": 3,
    "BACKEND_TRUSTED_CLIENT_INPUT": 4,
    "BACKEND_CALLABLE_EXPOSED_TO_CLIENT": 5,
    "BACKEND_UNAUTH_ENDPOINT": 6,
    "COMPAT_BROKEN": 7,
    "RULE_CRITICAL": 8,
}


def _to_repo_relative(raw_path: str, local_dir_hint: Optional[str] = None) -> str:
    norm = str(raw_path or "").replace("\\", "/")
    if not norm:
        return "unknown"
    marker = "/.benchmark_repos/"
    if marker in norm:
        tail = norm.split(marker, 1)[1]
        if "/" in tail:
            return tail.split("/", 1)[1]
        return tail
    if local_dir_hint:
        hint = local_dir_hint.replace("\\", "/").strip("/")
        if f"/{hint}/" in norm:
            return norm.split(f"/{hint}/", 1)[1]
    return norm.lstrip("./")


def _extract_findings_from_report(
    repo_name: str,
    repo_url: Optional[str],
    commit_sha: Optional[str],
    local_dir: Optional[str],
    stars: int,
    report: Dict[str, Any],
) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    def _github_link(rel_path: str, line_no: int) -> Optional[str]:
        if repo_url and commit_sha and rel_path and rel_path != "unknown":
            return f"{repo_url.rstrip('/')}/blob/{commit_sha}/{rel_path}#L{max(1, line_no)}"
        return None

    for fd in report.get("cross_layer_findings") or []:
        issue = str(fd.get("issue_type") or "CROSS_LAYER_SPLIT_PROTECTION")
        rel_p = _to_repo_relative(fd.get("raw_file_path") or fd.get("file_path") or "", local_dir)
        ln = max(1, int(fd.get("line_no") or 1))
        items.append(
            {
                "priority": _PRIORITY_BY_ISSUE.get(issue, 5),
                "severity": str(fd.get("severity") or "CRITICAL").upper(),
                "category": issue,
                "repo": repo_name,
                "stars": stars,
                "file_line": f"{rel_p}:{ln}",
                "source_url": _github_link(rel_p, ln),
                "title": fd.get("title") or issue,
                "fix_advice": fd.get("fix_advice") or "",
            }
        )

    for fd in report.get("backend_findings") or []:
        issue = str(fd.get("issue_type") or "BACKEND_UNAUTH_ENDPOINT")
        rel_p = _to_repo_relative(fd.get("raw_file_path") or fd.get("file_path") or "", local_dir)
        ln = max(1, int(fd.get("line_no") or 1))
        items.append(
            {
                "priority": _PRIORITY_BY_ISSUE.get(issue, 6),
                "severity": str(fd.get("severity") or "HIGH").upper(),
                "category": issue,
                "repo": repo_name,
                "stars": stars,
                "file_line": f"{rel_p}:{ln}",
                "source_url": _github_link(rel_p, ln),
                "title": fd.get("title") or issue,
                "fix_advice": fd.get("fix_advice") or "",
            }
        )

    for fl in report.get("compat_findings") or []:
        if fl.get("replay_status") != "COMPAT_BROKEN":
            continue
        details = str(fl.get("replay_details") or "")
        # Prioritize explicit missing RLS / default-deny and unprivileged role denials
        is_rls_missing = "default-deny" in details.lower() or "no create policy" in details.lower()
        rel_p = _to_repo_relative(fl.get("raw_file_path") or fl.get("file_path") or "", local_dir)
        ln = max(1, int(fl.get("line_no") or 1))
        op = str(fl.get("operation") or "").upper()
        tgt = fl.get("doc_path_template") or fl.get("collection_path") or ""
        items.append(
            {
                "priority": 4 if is_rls_missing else _PRIORITY_BY_ISSUE["COMPAT_BROKEN"],
                "severity": "HIGH" if is_rls_missing else "MEDIUM",
                "category": "COMPAT_BROKEN",
                "repo": repo_name,
                "stars": stars,
                "file_line": f"{rel_p}:{ln}",
                "source_url": _github_link(rel_p, ln),
                "title": f"Client {op} on '{tgt}' denied by DB policy ({details[:120]})",
                "fix_advice": f"Add or align the database policy covering {op} on '{tgt}' for actor '{fl.get('actor_scope', 'self')}'.",
            }
        )

    for rf in report.get("rule_findings") or []:
        if str(rf.get("severity") or "").upper() != "CRITICAL":
            continue
        if rf.get("replay_status") == "BLOCKED_BY_ENGINE":
            continue
        rel_p = _to_repo_relative(rf.get("raw_file_path") or rf.get("file_path") or "", local_dir)
        ln = max(1, int(rf.get("line_no") or 1))
        op = str(rf.get("operation") or "").upper()
        tbl = rf.get("table_name") or ""
        advice = rf.get("fix_advice") or {}
        fix_txt = advice.get("suggested_fix_code") or advice.get("impact_summary") or rf.get("classification_reason") or ""
        items.append(
            {
                "priority": _PRIORITY_BY_ISSUE["RULE_CRITICAL"],
                "severity": "CRITICAL",
                "category": "RULE_CRITICAL",
                "repo": repo_name,
                "stars": stars,
                "file_line": f"{rel_p}:{ln}",
                "source_url": _github_link(rel_p, ln),
                "title": f"[{tbl} / {op}] {rf.get('classification_reason') or rf.get('invariant_sql') or 'Policy invariant violated'}",
                "fix_advice": str(fix_txt).replace("\n", " ")[:240],
            }
        )

    return items


def collect_from_benchmark_json(json_path: Path) -> List[Dict[str, Any]]:
    data = json.loads(json_path.read_text(encoding="utf-8"))
    all_items: List[Dict[str, Any]] = []
    for entry in data.get("results") or []:
        rep = entry.get("report")
        if not isinstance(rep, dict):
            continue
        all_items.extend(
            _extract_findings_from_report(
                repo_name=str(entry.get("name") or entry.get("local_dir") or "unknown"),
                repo_url=entry.get("url"),
                commit_sha=entry.get("commit_sha"),
                local_dir=entry.get("local_dir"),
                stars=int(entry.get("stars") or 0),
                report=rep,
            )
        )
    return all_items


def collect_from_local_repos(scan_dir: Path) -> List[Dict[str, Any]]:
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from mathguard.src.check_runner import run_check_analysis
    from mathguard.src.ci_formatter import build_json_report

    all_items: List[Dict[str, Any]] = []
    for child in sorted(scan_dir.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        outcome = run_check_analysis([str(child)], replay=False)
        report = build_json_report(
            command="check",
            target=str(child),
            exit_code=outcome.exit_code,
            results=outcome.results,
            compat_flows=outcome.compat_flows,
            backend_report=outcome.backend_report,
        )
        all_items.extend(
            _extract_findings_from_report(
                repo_name=child.name.replace("__", "/"),
                repo_url=None,
                commit_sha=None,
                local_dir=child.name,
                stars=0,
                report=report,
            )
        )
    return all_items


def select_top_findings(
    items: List[Dict[str, Any]],
    repo_filter: Optional[str] = None,
    max_per_repo: int = 3,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    filtered = items
    if repo_filter:
        rf = repo_filter.lower()
        filtered = [it for it in filtered if rf in it["repo"].lower()]

    # Sort by priority (lower = higher confidence), then stars descending, then repo/file_line
    filtered.sort(key=lambda it: (it["priority"], -it["stars"], it["repo"], it["file_line"]))

    selected: List[Dict[str, Any]] = []
    per_repo_counts: Dict[str, int] = {}
    seen_keys = set()
    for it in filtered:
        key = (it["repo"], it["file_line"], it["category"], it["title"])
        if key in seen_keys:
            continue
        cnt = per_repo_counts.get(it["repo"], 0)
        if max_per_repo > 0 and cnt >= max_per_repo:
            continue
        seen_keys.add(key)
        per_repo_counts[it["repo"]] = cnt + 1
        selected.append(it)
        if len(selected) >= limit:
            break
    return selected


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only shortlist of high-confidence MathGuard findings for manual review.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_BENCHMARK_JSON,
        help=f"Benchmark JSON path (default: {DEFAULT_BENCHMARK_JSON})",
    )
    parser.add_argument(
        "--scan-dir",
        type=Path,
        default=None,
        help="Optional directory of locally cloned repos to scan read-only instead of reading --input JSON.",
    )
    parser.add_argument("--repo", type=str, default=None, help="Filter by repository name substring.")
    parser.add_argument("--max-per-repo", type=int, default=3, help="Max findings per repo (default: 3, 0=unlimited).")
    parser.add_argument("--limit", type=int, default=20, help="Total findings to display (default: 20).")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="Output format.")
    args = parser.parse_args()

    if args.scan_dir is not None:
        if not args.scan_dir.is_dir():
            print(f"Error: scan directory not found: {args.scan_dir}", file=sys.stderr)
            return 1
        items = collect_from_local_repos(args.scan_dir)
    else:
        if not args.input.is_file():
            print(f"Error: benchmark JSON not found: {args.input}", file=sys.stderr)
            return 1
        items = collect_from_benchmark_json(args.input)

    top = select_top_findings(
        items,
        repo_filter=args.repo,
        max_per_repo=args.max_per_repo,
        limit=args.limit,
    )

    if args.format == "json":
        print(json.dumps(top, indent=2))
        return 0

    if not top:
        print("No matching findings found.")
        return 0

    for idx, it in enumerate(top, start=1):
        print(f"{idx:2d}. [{it['severity']}] {it['category']} | {it['repo']} ({it['stars']}*)")
        print(f"    Location: {it['file_line']}")
        if it.get("source_url"):
            print(f"    Link:     {it['source_url']}")
        print(f"    Title:    {it['title']}")
        print(f"    Fix:      {it['fix_advice']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
