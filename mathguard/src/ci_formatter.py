"""Machine-Readable CI & SARIF v2.1.0 Formatter for MathGuard.

Produces strictly valid JSON and SARIF v2.1.0 outputs across MathGuard subcommands
(`check`, `verify`, `discover`, `review --non-interactive`, `compat`, `backend`)
without terminal banners, ANSI escapes, or Rich line-wrapping on stdout.
"""

import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .policy_classifier import (
    SEVERITY_APPROVED_PUBLIC_READ,
    SEVERITY_CRITICAL,
    SEVERITY_ERROR,
    SEVERITY_NEEDS_CONFIRMATION,
    SEVERITY_SAFE,
    SEVERITY_UNVERIFIED,
)


SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
MATHGUARD_VERSION = "0.1.1"


def normalize_sarif_uri(file_path: str, base_dir: Optional[str] = None) -> str:
    """Converts a host file path into a normalized forward-slash SARIF URI."""
    raw = str(file_path or "").strip()
    if not raw:
        return "unknown"
    if base_dir:
        try:
            abs_base = os.path.abspath(base_dir)
            abs_file = os.path.abspath(raw)
            rel = os.path.relpath(abs_file, abs_base)
            if not rel.startswith("..") and not os.path.isabs(rel):
                return rel.replace("\\", "/")
        except ValueError:
            pass
    norm = raw.replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    return norm


def _read_lines_cached(file_path: str, cache: Dict[str, List[str]]) -> List[str]:
    if file_path in cache:
        return cache[file_path]
    lines: List[str] = []
    if file_path and os.path.isfile(file_path):
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.read().splitlines()
        except OSError:
            lines = []
    cache[file_path] = lines
    return lines


def _strip_rules_comments_per_line(lines: List[str]) -> List[str]:
    """Strips // and /* ... */ comments outside string literals while preserving exact 1-based line indices."""
    stripped: List[str] = []
    in_block_comment = False
    for line in lines:
        out: List[str] = []
        i = 0
        n = len(line)
        in_quote: Optional[str] = None
        while i < n:
            c = line[i]
            if in_block_comment:
                if line[i : i + 2] == "*/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_quote:
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(line[i])
                elif c == in_quote:
                    in_quote = None
                i += 1
                continue
            if c in ("'", '"'):
                in_quote = c
                out.append(c)
                i += 1
                continue
            if line[i : i + 2] == "//":
                break
            if line[i : i + 2] == "/*":
                in_block_comment = True
                i += 2
                continue
            out.append(c)
            i += 1
        stripped.append("".join(out))
    return stripped


def _normalize_rules_match_path(raw_path: str) -> str:
    """Strips Firestore service root wrappers so nested paths align with VerificationResult.table_name."""
    cleaned = "/" + "/".join(seg for seg in str(raw_path or "").strip().split("/") if seg)
    for prefix in ("/databases/{database}/documents", "/b/{bucket}/o"):
        if cleaned == prefix:
            return prefix
        if cleaned.startswith(prefix + "/"):
            return cleaned[len(prefix) :]
    return cleaned


def _extract_match_path_span(clean_line: str) -> Optional[Tuple[int, int, str]]:
    """Finds `match <path>` while skipping wildcard `{var}` braces inside the path segment."""
    m = re.search(r"\bmatch\s+(?=/)", clean_line)
    if not m:
        return None
    p = m.end()
    n = len(clean_line)
    while p < n:
        c = clean_line[p]
        if c == "{":
            close_idx = clean_line.find("}", p + 1)
            if close_idx == -1:
                break
            p = close_idx + 1
            continue
        if c.isspace() or c in (";",):
            break
        p += 1
    seg = clean_line[m.end() : p].strip()
    if not seg:
        return None
    return m.start(), p, seg


def _index_rules_file(lines: List[str]) -> Dict[str, Any]:
    """Builds a brace-balanced index of nested Firestore `match` blocks and direct owning lines."""
    clean_lines = _strip_rules_comments_per_line(lines)
    blocks: List[Dict[str, Any]] = []
    active_stack: List[Dict[str, Any]] = []
    line_owner: Dict[int, int] = {}
    brace_depth = 0
    pending_match: Optional[Tuple[str, int]] = None

    def _push_match_block(raw_seg: str, hdr_line: int, open_depth: int) -> None:
        seg = "/" + "/".join(p for p in raw_seg.strip().split("/") if p)
        parent_path = active_stack[-1]["raw_path"] if active_stack else ""
        if parent_path in ("", "/databases/{database}/documents", "/b/{bucket}/o"):
            cum_raw = seg
        else:
            cum_raw = parent_path.rstrip("/") + seg
        norm_path = _normalize_rules_match_path(cum_raw)
        canon_path = re.sub(r"\{[^}]+\}", "{*}", norm_path)
        blk = {
            "idx": len(blocks),
            "raw_path": cum_raw,
            "norm_path": norm_path,
            "canon_path": canon_path,
            "start_line": hdr_line,
            "end_line": len(clean_lines),
            "open_depth": open_depth,
        }
        blocks.append(blk)
        active_stack.append(blk)

    for ln_no, cl in enumerate(clean_lines, start=1):
        line_owner[ln_no] = active_stack[-1]["idx"] if active_stack else -1

        span = _extract_match_path_span(cl)
        scan_line = cl
        if span is not None:
            m_start, path_end, seg_text = span
            pending_match = (seg_text, ln_no)
            # Exclude `match <path>` wildcards from structural block brace counting
            scan_line = (" " * path_end) + cl[path_end:]

        i = 0
        n = len(scan_line)
        in_quote: Optional[str] = None
        while i < n:
            c = scan_line[i]
            if in_quote:
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == in_quote:
                    in_quote = None
                i += 1
                continue
            if c in ("'", '"'):
                in_quote = c
            elif c == "{":
                brace_depth += 1
                if pending_match is not None:
                    seg_txt, hdr_ln = pending_match
                    pending_match = None
                    _push_match_block(seg_txt, hdr_ln, brace_depth)
                    line_owner[ln_no] = active_stack[-1]["idx"]
            elif c == "}":
                if active_stack and brace_depth == active_stack[-1]["open_depth"]:
                    popped = active_stack.pop()
                    popped["end_line"] = ln_no
                brace_depth = max(0, brace_depth - 1)
            i += 1

    return {
        "clean_lines": clean_lines,
        "blocks": blocks,
        "line_owner": line_owner,
    }


def _find_firestore_rule_line(
    file_path: str,
    lines: List[str],
    table_name: str,
    op: str,
    cache: Dict[str, Any],
) -> int:
    """Locates exact `allow <op>` or `match` header line inside nested Firestore `.rules` blocks."""
    idx_key = f"__rules_idx__:{file_path}:{len(lines)}"
    if idx_key not in cache:
        cache[idx_key] = _index_rules_file(lines)
    idx_data = cache[idx_key]
    blocks = idx_data["blocks"]
    clean_lines = idx_data["clean_lines"]
    line_owner = idx_data["line_owner"]

    target_norm = _normalize_rules_match_path(table_name)
    target_canon = re.sub(r"\{[^}]+\}", "{*}", target_norm)

    matched_block = None
    for blk in blocks:
        if blk["norm_path"] == target_norm:
            matched_block = blk
            break
    if matched_block is None:
        for blk in blocks:
            if blk["canon_path"] == target_canon:
                matched_block = blk
                break
    if matched_block is None:
        # Tail-collection fallback when rules path omits wildcard or uses deeper suffix
        target_literals = [s for s in target_norm.strip("/").split("/") if s and not s.startswith("{")]
        if target_literals:
            tail_lit = target_literals[-1]
            for blk in blocks:
                blk_lits = [s for s in blk["norm_path"].strip("/").split("/") if s and not s.startswith("{")]
                if blk_lits and blk_lits[-1] == tail_lit:
                    matched_block = blk
                    break

    if matched_block is None:
        return 1

    if op:
        op_l = op.lower()
        exact_map = {
            "get": {"get"},
            "list": {"list"},
            "read": {"read"},
            "create": {"create"},
            "update": {"update"},
            "delete": {"delete"},
            "write": {"write"},
        }
        broad_map = {
            "get": {"read"},
            "list": {"read"},
            "read": {"get", "list"},
            "create": {"write"},
            "update": {"write"},
            "delete": {"write"},
            "write": {"create", "update", "delete"},
        }
        exact_ops = exact_map.get(op_l, {op_l})
        broad_ops = broad_map.get(op_l, set())

        first_broad_line = 0
        start_ln = matched_block["start_line"]
        end_ln = matched_block["end_line"]
        blk_idx = matched_block["idx"]
        allow_start_re = re.compile(r"^\s*allow\b([\s\S]*)")

        ln = start_ln
        while ln <= end_ln:
            if line_owner.get(ln) == blk_idx:
                cl = clean_lines[ln - 1]
                am = allow_start_re.match(cl)
                if am:
                    hdr_buf = am.group(1)
                    look_ln = ln
                    while ":" not in hdr_buf and look_ln < end_ln:
                        look_ln += 1
                        if line_owner.get(look_ln) == blk_idx:
                            hdr_buf += " " + clean_lines[look_ln - 1]
                        else:
                            break
                    if ":" in hdr_buf:
                        ops_part = hdr_buf.split(":", 1)[0].lower()
                        declared_ops = set(re.findall(r"\b(?:read|write|get|list|create|update|delete)\b", ops_part))
                        if declared_ops & exact_ops:
                            return ln
                        if not first_broad_line and (declared_ops & broad_ops):
                            first_broad_line = ln
            ln += 1

        if first_broad_line:
            return first_broad_line

    return max(1, int(matched_block["start_line"]))


def infer_result_line_no(result: Any, line_cache: Optional[Dict[str, Any]] = None) -> int:
    """Resolves a best-effort 1-based line number for a SQL or Firestore rule finding."""
    explicit = getattr(result, "line_no", None)
    if isinstance(explicit, int) and explicit >= 1:
        return explicit

    file_path = getattr(result, "file_path", "") or ""
    cache = line_cache if line_cache is not None else {}
    lines = _read_lines_cached(file_path, cache)
    if not lines:
        return 1

    policy_name = str(getattr(result, "policy_name", "") or "")
    table_name = str(getattr(result, "table_name", "") or "")
    op = str(getattr(result, "operation", "") or "").lower()
    is_rules_file = file_path.lower().endswith(".rules")

    # 1. Exact policy name lookup for SQL CREATE POLICY only (skip Firestore `allow ...` strings)
    if (
        not is_rules_file
        and policy_name
        and not policy_name.lower().startswith(("allow ", "allow_", "missing_", "view_", "func_", "security_", "firestore"))
    ):
        pat = re.compile(rf"\b{re.escape(policy_name)}\b", re.IGNORECASE)
        for idx, line in enumerate(lines, start=1):
            if pat.search(line):
                return idx

    # 2. Firestore rules: nested brace-balanced `match` block + `allow <op>:` lookup
    if is_rules_file and table_name:
        return _find_firestore_rule_line(file_path, lines, table_name, op, cache)

    # 3. SQL fallback: CREATE TABLE <table_name> or CREATE POLICY ... ON <table_name>
    if table_name:
        tbl_short = table_name.split(".")[-1]
        tbl_pat = re.compile(rf'\b(?:ON|TABLE|VIEW|FUNCTION)\s+(?:"?\w+"?\.)?"?{re.escape(tbl_short)}"?\b', re.IGNORECASE)
        for idx, line in enumerate(lines, start=1):
            if tbl_pat.search(line):
                return idx

    return 1


def _serialize_fix_advice(advice: Any) -> Optional[Dict[str, str]]:
    if advice is None:
        return None
    if isinstance(advice, dict):
        return {
            "category": str(advice.get("category", "")),
            "impact_summary": str(advice.get("impact_summary", "")),
            "suggested_fix_code": str(advice.get("suggested_fix_code", "")),
            "ai_prompt": str(advice.get("ai_prompt", "")),
        }
    return {
        "category": str(getattr(advice, "category", "")),
        "impact_summary": str(getattr(advice, "impact_summary", "")),
        "suggested_fix_code": str(getattr(advice, "suggested_fix_code", "")),
        "ai_prompt": str(getattr(advice, "ai_prompt", "")),
    }


def serialize_verification_result(
    result: Any,
    line_cache: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    """Serializes a VerificationResult into plain JSON-compatible types."""
    counterexample = getattr(result, "counterexample", None)
    clean_cex = None
    if isinstance(counterexample, dict):
        clean_cex = {str(k): _json_safe_value(v) for k, v in counterexample.items()}

    return {
        "file_path": normalize_sarif_uri(getattr(result, "file_path", "")),
        "raw_file_path": getattr(result, "file_path", ""),
        "line_no": infer_result_line_no(result, line_cache=line_cache),
        "table_name": getattr(result, "table_name", ""),
        "target_type": getattr(result, "target_type", ""),
        "policy_name": getattr(result, "policy_name", ""),
        "operation": getattr(result, "operation", ""),
        "clause": getattr(result, "clause", ""),
        "is_safe": bool(getattr(result, "is_safe", False)),
        "status": getattr(result, "status", ""),
        "severity": getattr(result, "severity", SEVERITY_SAFE),
        "source": getattr(result, "source", "EXPLICIT"),
        "policy_sql": getattr(result, "policy_sql", ""),
        "invariant_sql": getattr(result, "invariant_sql", ""),
        "plain_english": getattr(result, "plain_english", None),
        "description": getattr(result, "description", None),
        "classification_reason": getattr(result, "classification_reason", None),
        "sensitive_fields_leaked": list(getattr(result, "sensitive_fields_leaked", None) or []),
        "counterexample": clean_cex,
        "replay_status": getattr(result, "replay_status", None),
        "replay_details": getattr(result, "replay_details", None),
        "stale_approval": bool(getattr(result, "stale_approval", False)),
        "suppression": _json_safe_value(getattr(result, "suppression", None)),
        "solve_time_ms": round(float(getattr(result, "solve_time_ms", 0.0) or 0.0), 3),
        "error": getattr(result, "error", None),
        "fix_advice": _serialize_fix_advice(getattr(result, "fix_advice", None)),
    }


def serialize_compat_flow(flow: Any) -> Dict[str, Any]:
    """Serializes an AppFlowSpec into plain JSON-compatible types."""
    return {
        "flow_id": getattr(flow, "flow_id", ""),
        "file_path": normalize_sarif_uri(getattr(flow, "file_path", "")),
        "raw_file_path": getattr(flow, "file_path", ""),
        "line_no": max(1, int(getattr(flow, "line_no", 1) or 1)),
        "collection_path": getattr(flow, "collection_path", ""),
        "doc_path_template": getattr(flow, "doc_path_template", ""),
        "matched_rule_path": getattr(flow, "matched_rule_path", None),
        "operation": getattr(flow, "operation", ""),
        "actor_scope": getattr(flow, "actor_scope", ""),
        "expect": getattr(flow, "expect", "allow"),
        "replay_status": getattr(flow, "replay_status", None),
        "replay_details": getattr(flow, "replay_details", None),
        "suppression": _json_safe_value(getattr(flow, "suppression", None)),
        "rules_file": getattr(flow, "rules_file", None),
        "examples": list(getattr(flow, "examples", None) or []),
    }


def serialize_backend_finding(finding: Any, layer: str = "backend") -> Dict[str, Any]:
    """Serializes a BackendFinding (endpoint or cross-layer) into JSON-compatible dict."""
    return {
        "layer": layer,
        "issue_type": getattr(finding, "issue_type", ""),
        "severity": getattr(finding, "severity", "HIGH"),
        "file_path": normalize_sarif_uri(getattr(finding, "file_path", "")),
        "raw_file_path": getattr(finding, "file_path", ""),
        "line_no": max(1, int(getattr(finding, "line_no", 1) or 1)),
        "endpoint_name": getattr(finding, "endpoint_name", ""),
        "framework": getattr(finding, "framework", ""),
        "title": getattr(finding, "title", ""),
        "description": getattr(finding, "description", ""),
        "impact": getattr(finding, "impact", ""),
        "fix_advice": getattr(finding, "fix_advice", ""),
        "target_entity": getattr(finding, "target_entity", None),
        "target_field": getattr(finding, "target_field", None),
        "client_callsites": list(getattr(finding, "client_callsites", None) or []),
        "suppression": _json_safe_value(getattr(finding, "suppression", None)),
    }


def _json_safe_value(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, list):
        return [_json_safe_value(x) for x in val]
    if isinstance(val, dict):
        return {str(k): _json_safe_value(v) for k, v in val.items()}
    return str(val)


def collect_applied_suppressions(
    results: Optional[Sequence[Any]] = None,
    compat_flows: Optional[Sequence[Any]] = None,
    backend_report: Any = None,
) -> List[Dict[str, Any]]:
    """Collects all applied inline `mathguard-allow` suppressions across rules, compat, and backend."""
    applied: List[Dict[str, Any]] = []

    for r in (results or []):
        sup = getattr(r, "suppression", None)
        if isinstance(sup, dict) and sup.get("status") == "applied":
            applied.append(
                {
                    "category": sup.get("category", "public-read"),
                    "reason": sup.get("reason", ""),
                    "file_path": normalize_sarif_uri(sup.get("file_path", getattr(r, "file_path", ""))),
                    "line_no": max(1, int(sup.get("line_no", 1) or 1)),
                    "target_line_no": max(1, int(sup.get("target_line_no", sup.get("line_no", 1)) or 1)),
                    "target": sup.get("target", getattr(r, "table_name", "")),
                    "operation": sup.get("operation", getattr(r, "operation", "")),
                    "finding_type": "RULE_POLICY",
                }
            )

    for fl in (compat_flows or []):
        if getattr(fl, "replay_status", None) == "COMPAT_SUPPRESSED":
            sup = getattr(fl, "suppression", None)
            if isinstance(sup, dict):
                applied.append(
                    {
                        "category": sup.get("category", "compat"),
                        "reason": sup.get("reason", ""),
                        "file_path": normalize_sarif_uri(sup.get("file_path", getattr(fl, "file_path", ""))),
                        "line_no": max(1, int(sup.get("line_no", 1) or 1)),
                        "target_line_no": max(1, int(sup.get("target_line_no", getattr(fl, "line_no", 1)) or 1)),
                        "target": sup.get("target", getattr(fl, "doc_path_template", "")),
                        "operation": sup.get("operation", getattr(fl, "operation", "")),
                        "finding_type": "COMPAT_BROKEN",
                    }
                )

    if backend_report is not None:
        for fd in (getattr(backend_report, "suppressed_findings", []) or []):
            sup = getattr(fd, "suppression", None)
            if isinstance(sup, dict):
                applied.append(
                    {
                        "category": sup.get("category", "cross-layer"),
                        "reason": sup.get("reason", ""),
                        "file_path": normalize_sarif_uri(sup.get("file_path", getattr(fd, "file_path", ""))),
                        "line_no": max(1, int(sup.get("line_no", 1) or 1)),
                        "target_line_no": max(1, int(sup.get("target_line_no", getattr(fd, "line_no", 1)) or 1)),
                        "target": sup.get("target", getattr(fd, "endpoint_name", "")),
                        "operation": sup.get("operation", getattr(fd, "framework", "")),
                        "finding_type": getattr(fd, "issue_type", "BACKEND_ISSUE"),
                    }
                )

    return applied


def build_json_report(
    command: str,
    target: str,
    exit_code: int,
    results: Optional[Sequence[Any]] = None,
    compat_flows: Optional[Sequence[Any]] = None,
    backend_report: Any = None,
    replay_warning: Optional[str] = None,
    suppression_warnings: Optional[Sequence[Dict[str, Any]]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Constructs the structured JSON report payload across MathGuard scans."""
    line_cache: Dict[str, List[str]] = {}
    rule_items = [serialize_verification_result(r, line_cache=line_cache) for r in (results or [])]
    compat_items = [serialize_compat_flow(f) for f in (compat_flows or [])]

    ep_findings: List[Dict[str, Any]] = []
    xl_findings: List[Dict[str, Any]] = []
    endpoints_count = 0
    if backend_report is not None:
        endpoints_count = len(getattr(backend_report, "endpoints", []) or [])
        ep_findings = [
            serialize_backend_finding(fd, layer="backend")
            for fd in (getattr(backend_report, "backend_findings", []) or [])
        ]
        xl_findings = [
            serialize_backend_finding(fd, layer="cross_layer")
            for fd in (getattr(backend_report, "cross_layer_findings", []) or [])
        ]

    safe_count = sum(
        1
        for r in rule_items
        if r["severity"] == SEVERITY_SAFE or r["replay_status"] == "BLOCKED_BY_ENGINE"
    )
    approved_public_count = sum(
        1 for r in rule_items if r["severity"] == SEVERITY_APPROVED_PUBLIC_READ
    )
    needs_confirm_count = sum(
        1
        for r in rule_items
        if r["severity"] == SEVERITY_NEEDS_CONFIRMATION and r["replay_status"] != "BLOCKED_BY_ENGINE"
    )
    critical_count = sum(
        1
        for r in rule_items
        if r["severity"] == SEVERITY_CRITICAL and r["replay_status"] != "BLOCKED_BY_ENGINE"
    )
    unverified_count = sum(1 for r in rule_items if r["severity"] == SEVERITY_UNVERIFIED)
    error_count = sum(1 for r in rule_items if r["severity"] == SEVERITY_ERROR)
    stale_approvals_count = sum(1 for r in rule_items if r.get("stale_approval"))

    confirmed_exploit = sum(
        1
        for r in rule_items
        if r["replay_status"] == "CONFIRMED_EXPLOIT"
        and r["severity"] not in (SEVERITY_APPROVED_PUBLIC_READ, SEVERITY_SAFE)
    )
    approved_public_replayed = sum(
        1
        for r in rule_items
        if r["severity"] == SEVERITY_APPROVED_PUBLIC_READ
        and r["replay_status"] in ("CONFIRMED_EXPLOIT", "REPLAY_APPROVED_PUBLIC")
    )
    blocked_by_engine = sum(1 for r in rule_items if r["replay_status"] == "BLOCKED_BY_ENGINE")
    replay_skipped = sum(1 for r in rule_items if r["replay_status"] == "REPLAY_SKIPPED")
    replay_error = sum(1 for r in rule_items if r["replay_status"] == "REPLAY_ERROR")

    compat_passed = sum(1 for f in compat_items if f["replay_status"] == "COMPAT_PASS")
    compat_broken = sum(1 for f in compat_items if f["replay_status"] == "COMPAT_BROKEN")
    compat_suppressed = sum(1 for f in compat_items if f["replay_status"] == "COMPAT_SUPPRESSED")
    compat_skipped = sum(1 for f in compat_items if f["replay_status"] == "COMPAT_SKIPPED")
    compat_error = sum(1 for f in compat_items if f["replay_status"] == "COMPAT_ERROR")

    applied_suppressions = collect_applied_suppressions(
        results=results,
        compat_flows=compat_flows,
        backend_report=backend_report,
    )
    warnings_list: List[Dict[str, Any]] = list(suppression_warnings or [])
    if suppression_warnings is None:
        # Also include rejected rule suppressions & backend suppression warnings when caller calls build_json_report directly
        for r in (results or []):
            sup = getattr(r, "suppression", None)
            if isinstance(sup, dict) and sup.get("status") == "rejected":
                warnings_list.append(
                    {
                        "file_path": normalize_sarif_uri(sup.get("file_path", getattr(r, "file_path", ""))),
                        "line_no": max(1, int(sup.get("line_no", 1) or 1)),
                        "category": sup.get("category", ""),
                        "message": sup.get("rejection_reason", "Inline suppression refused by safety guardrails."),
                    }
                )
        if backend_report is not None:
            warnings_list.extend(list(getattr(backend_report, "suppression_warnings", []) or []))

    payload: Dict[str, Any] = {
        "tool": "mathguard",
        "version": MATHGUARD_VERSION,
        "command": command,
        "target": normalize_sarif_uri(target) if target else ".",
        "exit_code": int(exit_code),
        "summary": {
            "total_rules_checked": len(rule_items),
            "safe_count": safe_count,
            "approved_public_read_count": approved_public_count,
            "needs_confirmation_count": needs_confirm_count,
            "critical_count": critical_count,
            "unverified_count": unverified_count,
            "error_count": error_count,
            "stale_approvals_count": stale_approvals_count,
            "suppressed_count": len(applied_suppressions),
            "suppression_warnings_count": len(warnings_list),
            "replay": {
                "confirmed_exploit": confirmed_exploit,
                "approved_public_replayed": approved_public_replayed,
                "blocked_by_engine": blocked_by_engine,
                "skipped": replay_skipped,
                "error": replay_error,
            },
            "compat": {
                "total": len(compat_items),
                "passed": compat_passed,
                "broken": compat_broken,
                "suppressed": compat_suppressed,
                "skipped": compat_skipped,
                "error": compat_error,
            },
            "backend": {
                "endpoints_scanned": endpoints_count,
                "backend_findings": len(ep_findings),
                "cross_layer_findings": len(xl_findings),
                "total_findings": len(ep_findings) + len(xl_findings),
            },
            "replay_warning": replay_warning,
        },
        "rule_findings": rule_items,
        "compat_findings": compat_items,
        "backend_findings": ep_findings,
        "cross_layer_findings": xl_findings,
        "suppressions": applied_suppressions,
        "suppression_warnings": warnings_list,
    }
    if extra:
        payload.update(extra)
        co_meta = extra.get("changed_only")
        if isinstance(co_meta, dict) and co_meta.get("summary") is not None:
            payload["summary"]["changed_only_summary"] = co_meta.get("summary")
    return payload


def _register_sarif_rule(
    rules_by_id: Dict[str, Dict[str, Any]],
    rule_id: str,
    name: str,
    short_description: str,
    default_level: str = "error",
) -> None:
    if rule_id in rules_by_id:
        return
    rules_by_id[rule_id] = {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": short_description},
        "defaultConfiguration": {"level": default_level},
    }


def _make_sarif_location(
    file_path: str,
    line_no: int,
    base_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    uri = normalize_sarif_uri(file_path, base_dir=base_dir)
    return [
        {
            "physicalLocation": {
                "artifactLocation": {
                    "uri": uri,
                    "uriBaseId": "%SRCROOT%",
                },
                "region": {
                    "startLine": max(1, int(line_no or 1)),
                },
            }
        }
    ]


def build_sarif_report(
    command: str,
    target: str,
    exit_code: int,
    results: Optional[Sequence[Any]] = None,
    compat_flows: Optional[Sequence[Any]] = None,
    backend_report: Any = None,
    base_dir: Optional[str] = None,
    properties_extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Builds a SARIF v2.1.0 report compatible with GitHub Code Scanning."""
    resolved_base = base_dir
    if not resolved_base and target and os.path.isdir(target):
        resolved_base = target
    elif not resolved_base and target and os.path.isfile(target):
        resolved_base = os.path.dirname(os.path.abspath(target))

    line_cache: Dict[str, List[str]] = {}
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    # 1. Database Rule & Policy Verification Results
    for res in (results or []):
        sev = getattr(res, "severity", SEVERITY_SAFE)
        replay_status = getattr(res, "replay_status", None)
        sup_info = getattr(res, "suppression", None)
        is_suppressed = isinstance(sup_info, dict) and sup_info.get("status") == "applied"
        if sev == SEVERITY_SAFE or replay_status == "BLOCKED_BY_ENGINE":
            continue
        if sev == SEVERITY_APPROVED_PUBLIC_READ and not is_suppressed:
            continue

        if is_suppressed:
            rule_id = "MG-RULE-INLINE-APPROVED-READ"
            rule_name = "InlineApprovedPublicRead"
            short_desc = "Public or mixed-field read explicitly approved via inline mathguard-allow comment."
            level = "note"
        elif sev == SEVERITY_CRITICAL:
            rule_id = "MG-RULE-CRITICAL"
            rule_name = "CriticalSecurityRuleVulnerability"
            short_desc = "Database policy violates safety invariant (Critical security vulnerability)."
            level = "error"
        elif sev == SEVERITY_NEEDS_CONFIRMATION:
            rule_id = "MG-RULE-NEEDS-CONFIRMATION"
            rule_name = "UnconfirmedPublicOrSocialRead"
            short_desc = "Read rule exposes cross-user data without explicit review approval."
            level = "warning"
        elif sev == SEVERITY_UNVERIFIED:
            rule_id = "MG-RULE-UNVERIFIED"
            rule_name = "UnsupportedPolicySyntax"
            short_desc = "Policy contains syntax constructs not compiled to Z3."
            level = "warning"
        elif sev == SEVERITY_ERROR:
            rule_id = "MG-RULE-ERROR"
            rule_name = "VerificationEngineError"
            short_desc = "Verification engine could not decide safety invariant."
            level = "warning"
        else:
            continue

        _register_sarif_rule(rules_by_id, rule_id, rule_name, short_desc, default_level=level)

        table_name = getattr(res, "table_name", "") or "unknown"
        policy_name = getattr(res, "policy_name", "") or "policy"
        reason = (
            getattr(res, "classification_reason", None)
            or getattr(res, "plain_english", None)
            or getattr(res, "description", None)
            or getattr(res, "invariant_sql", "")
        )
        msg_parts = [f"[{table_name} / {policy_name}] {reason}"]
        if replay_status == "CONFIRMED_EXPLOIT" and not is_suppressed:
            msg_parts.append("(Verified live exploit in real database emulator)")
        cex = getattr(res, "counterexample", None)
        if isinstance(cex, dict) and cex and not is_suppressed:
            preview = ", ".join(f"{k}={v}" for k, v in list(cex.items())[:5])
            msg_parts.append(f"Counterexample: {preview}")
        fix_adv = getattr(res, "fix_advice", None)
        if fix_adv is not None and getattr(fix_adv, "ai_prompt", None) and not is_suppressed:
            msg_parts.append(f"Fix: {fix_adv.ai_prompt}")

        line_no = infer_result_line_no(res, line_cache=line_cache)
        entry: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": " | ".join(msg_parts)},
            "locations": _make_sarif_location(
                getattr(res, "file_path", ""),
                line_no,
                base_dir=resolved_base,
            ),
        }
        if is_suppressed:
            entry["suppressions"] = [
                {
                    "kind": "inSource",
                    "justification": str(sup_info.get("reason", "")),
                }
            ]
        sarif_results.append(entry)

    # 2. App-Flow Compatibility Findings (including suppressed flows with SARIF inSource metadata)
    for flow in (compat_flows or []):
        f_status = getattr(flow, "replay_status", None)
        if f_status not in ("COMPAT_BROKEN", "COMPAT_ERROR", "COMPAT_SUPPRESSED"):
            continue
        is_suppressed = f_status == "COMPAT_SUPPRESSED"
        is_broken = f_status in ("COMPAT_BROKEN", "COMPAT_SUPPRESSED")
        rule_id = "MG-COMPAT-BROKEN" if is_broken else "MG-COMPAT-ERROR"
        rule_name = "BrokenAppCompatibilityFlow" if is_broken else "AppCompatibilityCheckError"
        short_desc = (
            "Real client database operation was denied by security rules."
            if is_broken
            else "App compatibility check encountered an execution error."
        )
        level = "note" if is_suppressed else ("error" if is_broken else "warning")
        _register_sarif_rule(rules_by_id, rule_id, rule_name, short_desc, default_level="error" if is_broken else "warning")

        msg = (
            f"Client {getattr(flow, 'operation', '')} on '{getattr(flow, 'doc_path_template', '')}' "
            f"(actor={getattr(flow, 'actor_scope', '')}) returned {f_status}"
        )
        details = getattr(flow, "replay_details", None)
        if details:
            msg = f"{msg}: {details}"
        flow_entry: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": _make_sarif_location(
                getattr(flow, "file_path", ""),
                getattr(flow, "line_no", 1),
                base_dir=resolved_base,
            ),
        }
        flow_sup = getattr(flow, "suppression", None)
        if is_suppressed and isinstance(flow_sup, dict):
            flow_entry["suppressions"] = [
                {
                    "kind": "inSource",
                    "justification": str(flow_sup.get("reason", "")),
                }
            ]
        sarif_results.append(flow_entry)

    # 3. Backend Endpoint & Cross-Layer Findings (active + inSource suppressed)
    if backend_report is not None:
        all_backend = (
            [(fd, "backend", False) for fd in (getattr(backend_report, "backend_findings", []) or [])]
            + [(fd, "cross_layer", False) for fd in (getattr(backend_report, "cross_layer_findings", []) or [])]
            + [(fd, "suppressed", True) for fd in (getattr(backend_report, "suppressed_findings", []) or [])]
        )
        for fd, layer, is_sup in all_backend:
            issue = getattr(fd, "issue_type", "BACKEND_ISSUE")
            rule_id = f"MG-{issue.replace('_', '-')}"
            sev_raw = str(getattr(fd, "severity", "HIGH")).upper()
            default_lvl = "error" if sev_raw == "CRITICAL" or "SPLIT_PROTECTION" in issue else "warning"
            level = "note" if is_sup else default_lvl
            _register_sarif_rule(
                rules_by_id,
                rule_id,
                issue,
                getattr(fd, "title", issue),
                default_level=default_lvl,
            )
            msg = (
                f"[{getattr(fd, 'endpoint_name', '')} ({getattr(fd, 'framework', '')})] "
                f"{getattr(fd, 'title', '')}: {getattr(fd, 'description', '')} "
                f"Fix: {getattr(fd, 'fix_advice', '')}"
            )
            fd_entry: Dict[str, Any] = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": _make_sarif_location(
                    getattr(fd, "file_path", ""),
                    getattr(fd, "line_no", 1),
                    base_dir=resolved_base,
                ),
            }
            fd_sup = getattr(fd, "suppression", None)
            if is_sup and isinstance(fd_sup, dict):
                fd_entry["suppressions"] = [
                    {
                        "kind": "inSource",
                        "justification": str(fd_sup.get("reason", "")),
                    }
                ]
            sarif_results.append(fd_entry)

    applied_suppressions = collect_applied_suppressions(
        results=results,
        compat_flows=compat_flows,
        backend_report=backend_report,
    )

    critical_count = sum(
        1
        for res in (results or [])
        if getattr(res, "severity", SEVERITY_SAFE) == SEVERITY_CRITICAL
        and getattr(res, "replay_status", None) != "BLOCKED_BY_ENGINE"
    )
    compat_broken_count = sum(
        1 for flow in (compat_flows or []) if getattr(flow, "replay_status", None) == "COMPAT_BROKEN"
    )
    backend_vuln_count = 0
    if backend_report is not None:
        backend_vuln_count = len(getattr(backend_report, "backend_findings", []) or []) + len(
            getattr(backend_report, "cross_layer_findings", []) or []
        )

    run_properties: Dict[str, Any] = {
        "command": command,
        "exitCode": int(exit_code),
        "rulesChecked": len(results or []),
        "criticalCount": critical_count,
        "compatTotal": len(compat_flows or []),
        "compatBrokenCount": compat_broken_count,
        "backendVulnCount": backend_vuln_count,
        "suppressedCount": len(applied_suppressions),
    }
    if properties_extra:
        run_properties.update(properties_extra)

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MathGuard",
                        "version": MATHGUARD_VERSION,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
                "properties": run_properties,
            }
        ],
    }


def write_or_print_machine_report(
    payload: Dict[str, Any],
    output_path: Optional[str] = None,
    emit_stdout: bool = True,
) -> str:
    """Serializes payload cleanly to JSON text, writes --output if given, and prints raw stdout."""
    rendered = json.dumps(payload, indent=2)
    if output_path:
        parent = os.path.dirname(os.path.abspath(output_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(rendered + "\n")
    if emit_stdout:
        sys.stdout.write(rendered + "\n")
        sys.stdout.flush()
    return rendered
