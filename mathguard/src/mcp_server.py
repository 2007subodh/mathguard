"""Zero-Dependency Stdio MCP (Model Context Protocol) Server for MathGuard.

Exposes MathGuard verification and remediation planning tools over JSON-RPC 2.0
stdio (`mathguard mcp`) so AI coding agents (Cursor, Windsurf, Claude Code, Antigravity)
can invoke formal rule verification and pre-deploy checks directly.
"""

import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from .check_runner import CheckRunOutcome, run_check_analysis
from .ci_formatter import (
    MATHGUARD_VERSION,
    build_json_report,
    infer_result_line_no,
    normalize_sarif_uri,
)
from .fix_advisor import generate_fix_advice
from .policy_classifier import (
    SEVERITY_APPROVED_PUBLIC_READ,
    SEVERITY_CRITICAL,
    SEVERITY_ERROR,
    SEVERITY_NEEDS_CONFIRMATION,
    SEVERITY_SAFE,
    SEVERITY_UNVERIFIED,
)
from .repo_scanner import IGNORED_DIRS


MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "mathguard_check",
        "description": (
            "Run MathGuard's pre-deploy security gate on a directory or file: formal Z3 rule "
            "verification, batched real-engine exploit replay, extracted app-flow compatibility, "
            "and full-stack backend/cross-layer security audit."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to repository directory or .rules/.sql file to audit.",
                },
                "replay": {
                    "type": "boolean",
                    "description": "Whether to replay Z3 counterexamples in Firestore Emulator / Postgres.",
                    "default": True,
                },
                "compat": {
                    "type": "boolean",
                    "description": "Whether to run extracted client app-flow compatibility checks.",
                    "default": True,
                },
                "backend": {
                    "type": "boolean",
                    "description": "Audit backend endpoints & cross-layer rules (auto-detected if omitted).",
                },
                "strict_replay": {
                    "type": "boolean",
                    "description": "Fail check if emulator/Postgres replay runtime is unavailable or skips.",
                    "default": False,
                },
                "lockfile": {
                    "type": "string",
                    "description": "Optional custom path to .mathguard.yml rule lockfile.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "mathguard_verify_file",
        "description": (
            "Formally verify and classify a single .rules or .sql policy file with Z3 SMT solver."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to a .rules or .sql file.",
                },
                "auto_laws": {
                    "type": "boolean",
                    "description": "Enable automatic offline Universal Security Laws.",
                    "default": True,
                },
                "replay": {
                    "type": "boolean",
                    "description": "Replay Z3 counterexamples against real engine if available.",
                    "default": False,
                },
                "lockfile": {
                    "type": "string",
                    "description": "Optional custom path to .mathguard.yml rule lockfile.",
                },
            },
            "required": ["file_path"],
        },
    },
    {
        "name": "mathguard_fix_plan",
        "description": (
            "Generate a prioritized security remediation plan with plain-English impact summaries, "
            "syntax-correct SQL/Firestore rule patches, and AI coding prompts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to repository directory or .rules/.sql file.",
                },
                "lockfile": {
                    "type": "string",
                    "description": "Optional custom path to .mathguard.yml rule lockfile.",
                },
                "include_backend": {
                    "type": "boolean",
                    "description": "Include backend Cloud Function/API & cross-layer remediation items.",
                    "default": True,
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "mathguard_verify_patch",
        "description": (
            "Closed-loop patch verification: stage a proposed patch into an isolated temporary workspace "
            "without modifying files on disk, run Z3 + optional emulator replay + client compat + backend "
            "checks, and return safe_to_apply with before-vs-after deltas, regressions, and counterexamples."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {
                    "type": "string",
                    "description": "Path to repository directory or .rules/.sql policy file.",
                },
                "file_path": {
                    "type": "string",
                    "description": "Path (relative to target_path or absolute) of the file being patched.",
                },
                "patched_content": {
                    "type": "string",
                    "description": "Proposed full updated file content, unified diff patch, or SEARCH/REPLACE block.",
                },
                "replay": {
                    "type": "boolean",
                    "description": "Whether to replay Z3 counterexamples in Firestore Emulator / Postgres.",
                    "default": True,
                },
                "compat": {
                    "type": "boolean",
                    "description": "Whether to run extracted client app-flow compatibility checks.",
                },
                "backend": {
                    "type": "boolean",
                    "description": "Audit backend endpoints & cross-layer rules (auto-detected if omitted).",
                },
                "strict_replay": {
                    "type": "boolean",
                    "description": "Fail check if emulator/Postgres replay runtime is unavailable or skips.",
                    "default": False,
                },
                "lockfile": {
                    "type": "string",
                    "description": "Optional custom path to .mathguard.yml rule lockfile.",
                },
            },
            "required": ["target_path", "file_path", "patched_content"],
        },
    },
]


def _run_tool_mathguard_check(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    path = args.get("path")
    if not path or not isinstance(path, str):
        return {"error": "Missing required string argument 'path'."}, True
    if not os.path.exists(path):
        return {"error": f"Target path does not exist: {path}"}, True

    replay = args.get("replay", True)
    compat = args.get("compat", None if os.path.isdir(path) else False)
    backend = args.get("backend", None)
    strict_replay = bool(args.get("strict_replay", False))
    lockfile = args.get("lockfile")

    with contextlib.redirect_stdout(io.StringIO()):
        outcome = run_check_analysis(
            target_paths=[path],
            lockfile_path=lockfile,
            auto_laws=True,
            use_ai=False,
            replay=bool(replay) if replay is not None else True,
            compat=compat,
            backend=backend,
            strict_replay=strict_replay,
        )

    if outcome.error_message and not outcome.results and outcome.backend_report is None:
        return {"error": outcome.error_message}, True

    report = build_json_report(
        command="check",
        target=path,
        exit_code=outcome.exit_code,
        results=outcome.results,
        compat_flows=outcome.compat_flows,
        backend_report=outcome.backend_report,
        replay_warning=outcome.replay_warning,
        extra={
            "critical_rule_count": outcome.critical_rule_count,
            "broken_compat_count": outcome.broken_compat_count,
            "backend_vuln_count": outcome.backend_vuln_count,
            "strict_replay_failed": outcome.strict_replay_failed,
        },
    )
    return report, False


def _run_tool_mathguard_verify_file(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    file_path = args.get("file_path")
    if not file_path or not isinstance(file_path, str):
        return {"error": "Missing required string argument 'file_path'."}, True
    if not os.path.isfile(file_path):
        return {"error": f"Target file does not exist: {file_path}"}, True

    auto_laws = bool(args.get("auto_laws", True))
    replay = bool(args.get("replay", False))
    lockfile = args.get("lockfile")

    with contextlib.redirect_stdout(io.StringIO()):
        outcome = run_check_analysis(
            target_paths=[file_path],
            lockfile_path=lockfile,
            auto_laws=auto_laws,
            use_ai=False,
            replay=replay,
            compat=False,
            backend=False,
            strict_replay=False,
        )

    if outcome.error_message and not outcome.results:
        return {"error": outcome.error_message}, True

    report = build_json_report(
        command="verify",
        target=file_path,
        exit_code=outcome.exit_code,
        results=outcome.results,
        compat_flows=[],
        backend_report=None,
        replay_warning=outcome.replay_warning,
    )
    return report, False


def _run_tool_mathguard_fix_plan(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    path = args.get("path")
    if not path or not isinstance(path, str):
        return {"error": "Missing required string argument 'path'."}, True
    if not os.path.exists(path):
        return {"error": f"Target path does not exist: {path}"}, True

    lockfile = args.get("lockfile")
    include_backend = bool(args.get("include_backend", True))

    with contextlib.redirect_stdout(io.StringIO()):
        outcome = run_check_analysis(
            target_paths=[path],
            lockfile_path=lockfile,
            auto_laws=True,
            use_ai=False,
            replay=False,
            compat=False,
            backend=None if (include_backend and os.path.isdir(path)) else False,
            strict_replay=False,
        )

    if outcome.error_message and not outcome.results and outcome.backend_report is None:
        return {"error": outcome.error_message}, True

    fixes: List[Dict[str, Any]] = []
    line_cache: Dict[str, List[str]] = {}

    for r in outcome.results:
        if r.severity in (SEVERITY_SAFE, SEVERITY_APPROVED_PUBLIC_READ):
            continue
        advice = r.fix_advice or generate_fix_advice(r, r.sensitive_fields_leaked)
        priority = (
            1 if r.severity == SEVERITY_CRITICAL else (3 if r.severity == SEVERITY_NEEDS_CONFIRMATION else 4)
        )
        fixes.append(
            {
                "priority": priority,
                "layer": "database_rule",
                "severity": r.severity,
                "target": r.table_name,
                "policy_name": r.policy_name,
                "operation": r.operation,
                "file_path": normalize_sarif_uri(r.file_path),
                "line_no": infer_result_line_no(r, line_cache=line_cache),
                "category": getattr(advice, "category", "RULE_SECURITY_ISSUE"),
                "impact_summary": getattr(advice, "impact_summary", r.plain_english or ""),
                "suggested_fix_code": getattr(advice, "suggested_fix_code", ""),
                "ai_prompt": getattr(advice, "ai_prompt", ""),
            }
        )

    if outcome.backend_report is not None:
        for fd in outcome.backend_report.cross_layer_findings:
            fixes.append(
                {
                    "priority": 1 if str(fd.severity).upper() == "CRITICAL" else 2,
                    "layer": "cross_layer",
                    "severity": str(fd.severity).upper(),
                    "target": fd.target_entity or fd.endpoint_name,
                    "policy_name": fd.endpoint_name,
                    "operation": "endpoint",
                    "file_path": normalize_sarif_uri(fd.file_path),
                    "line_no": max(1, int(fd.line_no or 1)),
                    "category": fd.issue_type,
                    "impact_summary": fd.impact or fd.description,
                    "suggested_fix_code": fd.fix_advice,
                    "ai_prompt": f"Fix {fd.issue_type} at {fd.file_path}:{fd.line_no}: {fd.fix_advice}",
                }
            )
        for fd in outcome.backend_report.backend_findings:
            fixes.append(
                {
                    "priority": 1 if str(fd.severity).upper() == "CRITICAL" else 2,
                    "layer": "backend_endpoint",
                    "severity": str(fd.severity).upper(),
                    "target": fd.endpoint_name,
                    "policy_name": fd.endpoint_name,
                    "operation": fd.framework,
                    "file_path": normalize_sarif_uri(fd.file_path),
                    "line_no": max(1, int(fd.line_no or 1)),
                    "category": fd.issue_type,
                    "impact_summary": fd.impact or fd.description,
                    "suggested_fix_code": fd.fix_advice,
                    "ai_prompt": f"Fix {fd.issue_type} in {fd.endpoint_name} ({fd.file_path}:{fd.line_no}): {fd.fix_advice}",
                }
            )

    fixes.sort(key=lambda item: (item["priority"], item["file_path"], item["line_no"]))

    return {
        "tool": "mathguard",
        "target": normalize_sarif_uri(path),
        "total_fixes": len(fixes),
        "critical_count": sum(1 for fx in fixes if fx["severity"] == "CRITICAL"),
        "high_count": sum(1 for fx in fixes if fx["severity"] == "HIGH"),
        "fixes": fixes,
    }, False


_HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")
_SEARCH_REPLACE_RE = re.compile(
    r"<<<<<<<\s*SEARCH\r?\n([\s\S]*?)\r?\n=======\r?\n([\s\S]*?)\r?\n>>>>>>>\s*REPLACE",
    re.MULTILINE,
)


def _apply_unified_diff(original_text: str, diff_text: str) -> str:
    """Applies a unified diff patch cleanly to original_text."""
    orig_lines = original_text.splitlines()
    diff_lines = diff_text.splitlines()

    # Locate hunks
    hunks: List[Tuple[int, List[str]]] = []
    idx = 0
    while idx < len(diff_lines):
        m = _HUNK_HEADER_RE.match(diff_lines[idx])
        if m:
            old_start = max(1, int(m.group(1)))
            idx += 1
            hunk_body: List[str] = []
            while idx < len(diff_lines):
                ln = diff_lines[idx]
                if _HUNK_HEADER_RE.match(ln) or ln.startswith(("diff --git ", "--- ", "+++ ")):
                    break
                if ln.startswith((" ", "+", "-")):
                    hunk_body.append(ln)
                elif ln == "\\ No newline at end of file":
                    pass
                else:
                    break
                idx += 1
            hunks.append((old_start, hunk_body))
        else:
            idx += 1

    if not hunks:
        raise ValueError("Unified diff contains no valid @@ hunk headers.")

    out_lines: List[str] = []
    cursor = 0  # 0-based index into orig_lines

    for old_start, body in hunks:
        expected_old = [ln[1:] for ln in body if ln.startswith((" ", "-"))]
        expected_new = [ln[1:] for ln in body if ln.startswith((" ", "+"))]

        target_pos = max(0, old_start - 1)
        matched_pos: Optional[int] = None
        if expected_old:
            # Check exact line offset first, then search nearby
            if orig_lines[target_pos : target_pos + len(expected_old)] == expected_old:
                matched_pos = target_pos
            else:
                for cand in range(cursor, len(orig_lines) - len(expected_old) + 1):
                    if orig_lines[cand : cand + len(expected_old)] == expected_old:
                        matched_pos = cand
                        break
        else:
            matched_pos = min(len(orig_lines), max(cursor, target_pos))

        if matched_pos is None:
            raise ValueError(f"Unified diff hunk at line {old_start} did not match file content.")
        if matched_pos < cursor:
            raise ValueError(f"Overlapping unified diff hunk at line {old_start}.")

        out_lines.extend(orig_lines[cursor:matched_pos])
        out_lines.extend(expected_new)
        cursor = matched_pos + len(expected_old)

    out_lines.extend(orig_lines[cursor:])
    trailing_nl = "\n" if (original_text.endswith("\n") or diff_text.endswith("\n")) else ""
    return "\n".join(out_lines) + trailing_nl


def _apply_patched_content(original_text: str, patched_content: str) -> str:
    """Applies full-file replacement, unified diff, or SEARCH/REPLACE block to original_text."""
    if _SEARCH_REPLACE_RE.search(patched_content):
        updated = original_text
        for m in _SEARCH_REPLACE_RE.finditer(patched_content):
            search_blk, replace_blk = m.group(1), m.group(2)
            if search_blk not in updated:
                raise ValueError("SEARCH block not found in target file.")
            updated = updated.replace(search_blk, replace_blk, 1)
        return updated

    stripped_lines = [ln for ln in patched_content.splitlines() if ln.strip()]
    has_diff_hdr = any(
        ln.startswith(("--- ", "+++ ", "diff --git ")) for ln in stripped_lines[:6]
    )
    has_hunk = any(_HUNK_HEADER_RE.match(ln) for ln in stripped_lines)
    if has_hunk and (has_diff_hdr or stripped_lines[0].startswith("@@ ")):
        return _apply_unified_diff(original_text, patched_content)

    return patched_content


def _rel_uri(file_path: str, base_dir: str) -> str:
    if not file_path:
        return "unknown"
    try:
        abs_base = os.path.abspath(base_dir)
        abs_file = os.path.abspath(file_path)
        rel = os.path.relpath(abs_file, abs_base)
        if not rel.startswith("..") and not os.path.isabs(rel):
            return rel.replace("\\", "/")
    except ValueError:
        pass
    return normalize_sarif_uri(file_path)


def _extract_active_findings(outcome: CheckRunOutcome) -> Dict[Tuple[str, ...], Dict[str, Any]]:
    """Extracts canonical active findings keyed by stable identity across before/after runs."""
    findings: Dict[Tuple[str, ...], Dict[str, Any]] = {}
    base_dir = outcome.repo_dir
    line_cache: Dict[str, List[str]] = {}

    for r in outcome.results:
        sev = getattr(r, "severity", SEVERITY_SAFE)
        rep_st = getattr(r, "replay_status", None)
        if sev in (SEVERITY_SAFE, SEVERITY_APPROVED_PUBLIC_READ, SEVERITY_NEEDS_CONFIRMATION):
            continue
        if rep_st == "BLOCKED_BY_ENGINE":
            continue
        if sev not in (SEVERITY_CRITICAL, SEVERITY_UNVERIFIED, SEVERITY_ERROR):
            continue

        rel_p = _rel_uri(getattr(r, "file_path", ""), base_dir)
        table_name = getattr(r, "table_name", "") or ""
        op = getattr(r, "operation", "") or ""
        clause = getattr(r, "clause", "") or ""
        pol_name = getattr(r, "policy_name", "") or ""
        key = ("database_rule", rel_p, table_name, op, clause, pol_name)

        cex_details = [
            {
                "name": d.name,
                "sort": d.sort,
                "value": d.value if isinstance(d.value, (bool, int, float, str, type(None))) else str(d.value),
                "display": d.display,
            }
            for d in (getattr(r, "counterexample_details", None) or [])
        ]
        advice = getattr(r, "fix_advice", None)
        findings[key] = {
            "layer": "database_rule",
            "severity": sev,
            "file_path": rel_p,
            "line_no": infer_result_line_no(r, line_cache=line_cache),
            "target": table_name,
            "operation": op,
            "clause": clause,
            "policy_name": pol_name,
            "status": getattr(r, "status", ""),
            "replay_status": rep_st,
            "replay_details": getattr(r, "replay_details", None),
            "reason": getattr(r, "classification_reason", None) or getattr(r, "error", None) or getattr(r, "invariant_sql", ""),
            "counterexample": getattr(r, "counterexample", None),
            "counterexample_details": cex_details,
            "fix_advice": getattr(advice, "suggested_fix_code", None) if advice is not None else None,
        }

    for fl in outcome.compat_flows:
        f_st = getattr(fl, "replay_status", None)
        if f_st not in ("COMPAT_BROKEN", "COMPAT_ERROR"):
            continue
        rel_p = _rel_uri(getattr(fl, "file_path", ""), base_dir)
        doc_tmpl = getattr(fl, "doc_path_template", "") or ""
        op = getattr(fl, "operation", "") or ""
        actor = getattr(fl, "actor_scope", "") or ""
        key = ("compat", rel_p, doc_tmpl, op, actor)
        findings[key] = {
            "layer": "compat",
            "severity": "CRITICAL" if f_st == "COMPAT_BROKEN" else "ERROR",
            "file_path": rel_p,
            "line_no": max(1, int(getattr(fl, "line_no", 1) or 1)),
            "target": doc_tmpl,
            "matched_rule_path": getattr(fl, "matched_rule_path", None),
            "operation": op,
            "actor_scope": actor,
            "status": f_st,
            "replay_status": f_st,
            "replay_details": getattr(fl, "replay_details", None),
            "payload_keys": list(getattr(fl, "payload_keys", None) or []),
            "query_filters": list(getattr(fl, "query_filters", None) or []),
        }

    if outcome.backend_report is not None:
        for fd in list(outcome.backend_report.backend_findings) + list(outcome.backend_report.cross_layer_findings):
            layer = "cross_layer" if fd in outcome.backend_report.cross_layer_findings else "backend"
            rel_p = _rel_uri(getattr(fd, "file_path", ""), base_dir)
            issue = getattr(fd, "issue_type", "") or ""
            ep_name = getattr(fd, "endpoint_name", "") or ""
            tgt_ent = getattr(fd, "target_entity", "") or ""
            tgt_fld = getattr(fd, "target_field", "") or ""
            key = (layer, issue, rel_p, ep_name, tgt_ent, tgt_fld)
            findings[key] = {
                "layer": layer,
                "severity": str(getattr(fd, "severity", "HIGH")).upper(),
                "file_path": rel_p,
                "line_no": max(1, int(getattr(fd, "line_no", 1) or 1)),
                "target": tgt_ent or ep_name,
                "target_field": tgt_fld or None,
                "endpoint_name": ep_name,
                "issue_type": issue,
                "status": issue,
                "reason": getattr(fd, "description", "") or getattr(fd, "title", ""),
                "fix_advice": getattr(fd, "fix_advice", None),
            }

    return findings


def _run_tool_mathguard_verify_patch(args: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    target_path = args.get("target_path")
    file_path = args.get("file_path")
    patched_content = args.get("patched_content")

    if not target_path or not isinstance(target_path, str):
        return {"error": "Missing required string argument 'target_path'."}, True
    if not os.path.exists(target_path):
        return {"error": f"Target path does not exist: {target_path}"}, True
    if not file_path or not isinstance(file_path, str):
        return {"error": "Missing required string argument 'file_path'."}, True
    if patched_content is None or not isinstance(patched_content, str):
        return {"error": "Missing required string argument 'patched_content'."}, True

    abs_target = os.path.abspath(target_path)
    is_dir = os.path.isdir(abs_target)

    replay = args.get("replay", True)
    compat = args.get("compat", None if is_dir else False)
    backend = args.get("backend", None)
    strict_replay = bool(args.get("strict_replay", False))
    lockfile = args.get("lockfile")

    # Resolve relative target file path within target_path safely
    if is_dir:
        if os.path.isabs(file_path):
            rel_file = os.path.relpath(os.path.abspath(file_path), abs_target)
        else:
            rel_file = os.path.normpath(file_path)
        if rel_file.startswith("..") or os.path.isabs(rel_file):
            return {"error": f"file_path '{file_path}' escapes target_path '{target_path}'."}, True
    else:
        abs_fp = os.path.abspath(file_path) if os.path.isabs(file_path) else os.path.abspath(os.path.join(os.path.dirname(abs_target), file_path))
        if abs_fp != abs_target and os.path.basename(file_path) != os.path.basename(abs_target):
            return {"error": f"file_path '{file_path}' does not match target file '{target_path}'."}, True
        rel_file = os.path.basename(abs_target)

    # 1. Run baseline check on unmodified target (read-only)
    with contextlib.redirect_stdout(io.StringIO()):
        before_outcome = run_check_analysis(
            target_paths=[abs_target],
            lockfile_path=lockfile,
            auto_laws=True,
            use_ai=False,
            replay=bool(replay) if replay is not None else True,
            compat=compat,
            backend=backend,
            strict_replay=strict_replay,
        )

    # 2. Stage copy in isolated temp workspace (NEVER mutate original repo on disk)
    ignore_names = set(IGNORED_DIRS) | {".mathguard_cache", ".firebase"}

    def _copy_ignore(_src: str, names: List[str]) -> List[str]:
        return [n for n in names if n in ignore_names]

    with tempfile.TemporaryDirectory(prefix="mathguard_patch_") as tmp_dir:
        if is_dir:
            staged_target = os.path.join(tmp_dir, "repo")
            shutil.copytree(abs_target, staged_target, ignore=_copy_ignore, symlinks=False)
            staged_file = os.path.join(staged_target, rel_file)
            staged_lockfile = lockfile
            if lockfile:
                abs_lock = os.path.abspath(lockfile)
                try:
                    lock_rel = os.path.relpath(abs_lock, abs_target)
                    if not lock_rel.startswith("..") and not os.path.isabs(lock_rel):
                        staged_lockfile = os.path.join(staged_target, lock_rel)
                except ValueError:
                    pass
        else:
            staged_target = os.path.join(tmp_dir, rel_file)
            shutil.copy2(abs_target, staged_target)
            staged_file = staged_target
            staged_lockfile = lockfile
            if not staged_lockfile:
                sibling_lock = os.path.join(os.path.dirname(abs_target), ".mathguard.yml")
                if os.path.isfile(sibling_lock):
                    staged_sibling_lock = os.path.join(tmp_dir, ".mathguard.yml")
                    shutil.copy2(sibling_lock, staged_sibling_lock)
                    staged_lockfile = staged_sibling_lock

        orig_file_text = ""
        if os.path.isfile(staged_file):
            with open(staged_file, "r", encoding="utf-8", errors="ignore") as f:
                orig_file_text = f.read()

        try:
            new_file_text = _apply_patched_content(orig_file_text, patched_content)
        except ValueError as exc:
            return {"error": f"Failed to apply patch to '{rel_file}': {exc}"}, True

        os.makedirs(os.path.dirname(staged_file), exist_ok=True)
        with open(staged_file, "w", encoding="utf-8") as f:
            f.write(new_file_text)

        with contextlib.redirect_stdout(io.StringIO()):
            after_outcome = run_check_analysis(
                target_paths=[staged_target],
                lockfile_path=staged_lockfile,
                auto_laws=True,
                use_ai=False,
                replay=bool(replay) if replay is not None else True,
                compat=compat,
                backend=backend,
                strict_replay=strict_replay,
            )

    if after_outcome.error_message and not after_outcome.results and after_outcome.backend_report is None:
        return {"error": after_outcome.error_message}, True

    before_map = _extract_active_findings(before_outcome)
    after_map = _extract_active_findings(after_outcome)

    fixed_findings = [before_map[k] for k in before_map if k not in after_map]
    remaining_findings = [after_map[k] for k in after_map if k in before_map]
    newly_introduced_regressions = [after_map[k] for k in after_map if k not in before_map]

    safe_to_apply = bool(after_outcome.exit_code == 0 and len(newly_introduced_regressions) == 0)

    before_json = build_json_report(
        command="check",
        target=target_path,
        exit_code=before_outcome.exit_code,
        results=before_outcome.results,
        compat_flows=before_outcome.compat_flows,
        backend_report=before_outcome.backend_report,
        replay_warning=before_outcome.replay_warning,
    )
    after_json = build_json_report(
        command="check",
        target=target_path,
        exit_code=after_outcome.exit_code,
        results=after_outcome.results,
        compat_flows=after_outcome.compat_flows,
        backend_report=after_outcome.backend_report,
        replay_warning=after_outcome.replay_warning,
    )

    return {
        "tool": "mathguard",
        "command": "verify_patch",
        "target_path": normalize_sarif_uri(target_path),
        "file_path": normalize_sarif_uri(rel_file),
        "safe_to_apply": safe_to_apply,
        "disk_mutated": False,
        "exit_code": after_outcome.exit_code,
        "before": {
            "exit_code": before_outcome.exit_code,
            "critical_rule_count": before_outcome.critical_rule_count,
            "broken_compat_count": before_outcome.broken_compat_count,
            "backend_vuln_count": before_outcome.backend_vuln_count,
            "active_findings_count": len(before_map),
            "summary": before_json["summary"],
        },
        "after": {
            "exit_code": after_outcome.exit_code,
            "critical_rule_count": after_outcome.critical_rule_count,
            "broken_compat_count": after_outcome.broken_compat_count,
            "backend_vuln_count": after_outcome.backend_vuln_count,
            "active_findings_count": len(after_map),
            "summary": after_json["summary"],
        },
        "delta": {
            "fixed_findings": fixed_findings,
            "remaining_findings": remaining_findings,
            "newly_introduced_regressions": newly_introduced_regressions,
        },
        "fixed_findings": fixed_findings,
        "remaining_findings": remaining_findings,
        "newly_introduced_regressions": newly_introduced_regressions,
        "replay_warning": after_outcome.replay_warning,
    }, False


_TOOL_DISPATCH = {
    "mathguard_check": _run_tool_mathguard_check,
    "mathguard_verify_file": _run_tool_mathguard_verify_file,
    "mathguard_fix_plan": _run_tool_mathguard_fix_plan,
    "mathguard_verify_patch": _run_tool_mathguard_verify_patch,
}


def _jsonrpc_result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def handle_jsonrpc_message(msg: Any) -> Optional[Dict[str, Any]]:
    """Processes a single parsed JSON-RPC 2.0 request or notification."""
    if not isinstance(msg, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")

    req_id = msg.get("id")
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing 'method'.")

    params = msg.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object.")

    # Notifications (no id) must not emit responses
    if req_id is None and method.startswith("notifications/"):
        return None
    if method == "notifications/initialized":
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion")
        proto = client_proto if isinstance(client_proto, str) and client_proto else MCP_PROTOCOL_VERSION
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": proto,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": "mathguard",
                    "version": MATHGUARD_VERSION,
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(tool_name, str) or tool_name not in _TOOL_DISPATCH:
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Tool arguments must be a JSON object.")

        try:
            payload, is_err = _TOOL_DISPATCH[tool_name](arguments)
        except Exception as exc:
            payload = {"error": f"Tool '{tool_name}' failed: {exc}"}
            is_err = True

        result_obj = {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(payload, indent=2),
                }
            ],
            "structuredContent": payload,
            "isError": is_err,
        }
        return _jsonrpc_result(req_id, result_obj)

    if req_id is None:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def _read_next_frame(in_stream: BinaryIO) -> Optional[Tuple[str, str]]:
    """Reads either a newline-delimited JSON line or a Content-Length LSP/MCP frame."""
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return None
        stripped = raw_line.strip()
        if not stripped:
            continue

        lower = stripped.lower()
        if lower.startswith(b"content-length:"):
            try:
                content_length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return "lsp", ""
            # Consume remaining headers until empty line
            while True:
                hdr_line = in_stream.readline()
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            body = in_stream.read(content_length)
            return "lsp", body.decode("utf-8", errors="replace")

        return "line", stripped.decode("utf-8", errors="replace")


def _write_frame(out_stream: BinaryIO, payload: Dict[str, Any], framing: str = "line") -> None:
    encoded = json.dumps(payload).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        out_stream.write(header + encoded)
    else:
        out_stream.write(encoded + b"\n")
    out_stream.flush()


def serve_stdio(
    in_stream: Optional[BinaryIO] = None,
    out_stream: Optional[BinaryIO] = None,
) -> int:
    """Runs the blocking MCP JSON-RPC 2.0 loop over stdin/stdout until EOF."""
    bin_in = in_stream or sys.stdin.buffer
    bin_out = out_stream or sys.stdout.buffer

    while True:
        frame = _read_next_frame(bin_in)
        if frame is None:
            break
        framing, raw_json = frame
        if not raw_json.strip():
            _write_frame(
                bin_out,
                _jsonrpc_error(None, -32700, "Parse error: empty message frame."),
                framing=framing,
            )
            continue

        try:
            msg = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            _write_frame(
                bin_out,
                _jsonrpc_error(None, -32700, f"Parse error: {exc}"),
                framing=framing,
            )
            continue

        response = handle_jsonrpc_message(msg)
        if response is not None:
            _write_frame(bin_out, response, framing=framing)

    return 0


if __name__ == "__main__":
    sys.exit(serve_stdio())
