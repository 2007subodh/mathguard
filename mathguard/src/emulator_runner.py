"""Hybrid Exploit Replay Runner for MathGuard (Firestore Rules Emulator + Pluggable PostgreSQL).

Translates Z3 SMT counterexamples (BUG FOUND / SAT) into batched concrete test payloads
and executes them against the real database engine in a single emulator/session boot per run.
Distinguishes confirmed live exploits from Z3 static-approximation false alarms cleanly
and reports skipped/error states without silent suppression.
"""

import glob
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .verifier import VerificationResult

logger = logging.getLogger("mathguard.replay")

REPLAY_CONFIRMED_EXPLOIT = "CONFIRMED_EXPLOIT"
REPLAY_BLOCKED_BY_ENGINE = "BLOCKED_BY_ENGINE"
REPLAY_SKIPPED = "REPLAY_SKIPPED"
REPLAY_ERROR = "REPLAY_ERROR"

_PKG_CACHE_BASE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    ".mathguard_cache",
    "firestore_replay",
)
_CACHE_BASE = os.environ.get("MATHGUARD_REPLAY_CACHE_DIR") or _PKG_CACHE_BASE


def get_replay_harness_dir(harness_dir: Optional[str] = None) -> str:
    """Resolves the Firestore replay harness directory, honoring MATHGUARD_REPLAY_CACHE_DIR."""
    if harness_dir and harness_dir != _CACHE_BASE:
        return harness_dir
    return os.environ.get("MATHGUARD_REPLAY_CACHE_DIR") or _CACHE_BASE

_SYNTHETIC_SUFFIXES = (
    "_is_null",
    "_size",
    "_hasAny",
    "_hasOnly",
    "_hasAll",
    "_matches",
    "_startsWith",
    "_endsWith",
    "_contains",
    "_trim",
    "_lower",
    "_upper",
    "_toLower",
    "_toUpper",
)

_SYNTHETIC_PREFIXES = (
    "auth_",
    "path_",
    "changed_",
    "doc_has_",
    "new_has_",
    "has_ref_",
    "exists_",
    "list_",
    "in_",
    "is_list_",
    "is_map_",
    "is_int_",
    "is_number_",
    "is_float_",
    "is_bool_",
    "is_string_",
    "is_timestamp_",
    "call_",
    "storage_",
)


def _resolve_executable(name: str) -> Optional[str]:
    """Finds an executable cleanly across POSIX and Windows (.cmd/.exe)."""
    found = shutil.which(name)
    if found:
        return found
    if os.name == "nt":
        for ext in (".cmd", ".bat", ".exe"):
            found = shutil.which(f"{name}{ext}")
            if found:
                return found
    return None


def _build_subprocess_cmd(exe_path: str, args: List[str]) -> List[str]:
    """Wraps Windows .cmd/.bat shims cleanly with cmd.exe /c without shell=True."""
    if os.name == "nt" and exe_path.lower().endswith((".cmd", ".bat")):
        return ["cmd.exe", "/c", exe_path, *args]
    return [exe_path, *args]


def _find_free_port() -> int:
    """Finds an available ephemeral localhost TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _is_host_port_reachable(host: str, port: int, timeout: float = 0.5) -> bool:
    """Checks whether a TCP endpoint is already accepting connections."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_emulator_host(emulator_host: Optional[str]) -> Optional[Tuple[str, int]]:
    """Parses host:port string such as FIRESTORE_EMULATOR_HOST."""
    raw = emulator_host or os.environ.get("FIRESTORE_EMULATOR_HOST")
    if not raw or ":" not in raw:
        return None
    host, _, port_str = raw.rpartition(":")
    try:
        port = int(port_str)
        if host and port > 0:
            return host, port
    except ValueError:
        pass
    return None


def _ensure_harness_files(harness_dir: str) -> Tuple[str, str]:
    """Ensures minimal package.json and runner.mjs exist in harness_dir."""
    os.makedirs(harness_dir, exist_ok=True)
    pkg_path = os.path.join(harness_dir, "package.json")
    runner_path = os.path.join(harness_dir, "runner.mjs")

    pkg_runner_src = os.path.join(_PKG_CACHE_BASE, "runner.mjs")
    pkg_json_src = os.path.join(_PKG_CACHE_BASE, "package.json")
    if not os.path.exists(pkg_path) and os.path.exists(pkg_json_src):
        shutil.copyfile(pkg_json_src, pkg_path)

    if not os.path.exists(pkg_path):
        pkg_data = {
            "name": "mathguard-firestore-replay",
            "version": "1.0.0",
            "private": True,
            "type": "module",
            "description": "MathGuard ephemeral Firestore Security Rules exploit replay harness",
            "dependencies": {
                "@firebase/rules-unit-testing": "^4.0.0",
                "firebase": "^11.0.0",
            },
        }
        with open(pkg_path, "w", encoding="utf-8") as f:
            json.dump(pkg_data, f, indent=2)

    if not os.path.exists(runner_path) and os.path.exists(pkg_runner_src):
        shutil.copyfile(pkg_runner_src, runner_path)

    if not os.path.exists(runner_path):
        raise FileNotFoundError(
            f"Missing Firestore replay harness script at '{runner_path}'."
        )
    return pkg_path, runner_path


def ensure_firestore_harness_ready(
    harness_dir: str = _CACHE_BASE,
    auto_install: bool = True,
    emulator_host: Optional[str] = None,
) -> Tuple[bool, str]:
    """Checks Node, Firebase CLI, Java, and `@firebase/rules-unit-testing` availability."""
    harness_dir = get_replay_harness_dir(harness_dir)
    node_exe = _resolve_executable("node")
    if not node_exe:
        return False, "Node.js binary not found on PATH."

    running_hp = _parse_emulator_host(emulator_host)
    reuse_running = bool(running_hp and _is_host_port_reachable(running_hp[0], running_hp[1]))
    if not reuse_running:
        firebase_exe = _resolve_executable("firebase")
        cached_jar = _find_cached_firestore_jar()
        if not firebase_exe and not cached_jar:
            return False, "Firebase CLI (`firebase`) not found on PATH and no running FIRESTORE_EMULATOR_HOST detected."

        java_exe = _resolve_executable("java")
        if not java_exe:
            return False, "Java runtime (`java`) not found on PATH (required by Firebase Firestore Emulator)."

    try:
        _, _ = _ensure_harness_files(harness_dir)
    except Exception as exc:
        return False, str(exc)

    rut_dir = os.path.join(harness_dir, "node_modules", "@firebase", "rules-unit-testing")
    if not os.path.isdir(rut_dir):
        if not auto_install:
            return False, "@firebase/rules-unit-testing is not installed in MathGuard replay cache."
        npm_exe = _resolve_executable("npm")
        if not npm_exe:
            return False, "npm binary not found; cannot install @firebase/rules-unit-testing."
        try:
            proc = subprocess.run(
                _build_subprocess_cmd(npm_exe, ["install", "--prefer-offline", "--no-audit", "--no-fund"]),
                cwd=harness_dir,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if proc.returncode != 0 or not os.path.isdir(rut_dir):
                err = (proc.stderr or proc.stdout or "").strip()[:300]
                return False, f"npm install failed: {err or 'unknown error'}"
        except Exception as exc:
            return False, f"npm install failed: {exc}"

    return True, ""


def _is_storage_rules_result(result: VerificationResult) -> bool:
    """Detects whether a VerificationResult came from Firebase Cloud Storage rules."""
    cex = result.counterexample or {}
    if any(k.startswith("storage_") for k in cex):
        return True
    if result.file_path and os.path.exists(result.file_path):
        try:
            with open(result.file_path, "r", encoding="utf-8", errors="ignore") as f:
                head = f.read(1024)
            if "service firebase.storage" in head:
                return True
        except OSError:
            pass
    return False


def _pick_distinct_uid(
    raw_uid: Any,
    is_authenticated: Any,
    forbidden_uids: Set[str],
) -> Optional[str]:
    """Resolves caller UID cleanly; non-empty authenticated callers get a valid distinct UID."""
    if is_authenticated is False:
        return None
    if isinstance(raw_uid, str) and raw_uid.strip():
        return raw_uid.strip()
    candidate = "attacker_uid"
    idx = 1
    while candidate in forbidden_uids:
        candidate = f"attacker_uid_{idx}"
        idx += 1
    return candidate


def _extract_rules_metadata(file_path: str) -> Dict[str, Any]:
    """Parses .rules file once to map rules -> inlined external lookups and nested map paths."""
    if not file_path or not os.path.exists(file_path):
        return {"by_path_op": {}, "rules_text": ""}

    from .firebase_loader import _collect_external_lookups, _normalize_ref_path, parse_firestore_rules_with_context

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        rules_text = f.read()

    _, _, allow_rules, _, _ = parse_firestore_rules_with_context(rules_text, file_path=file_path, include_trust=False)
    by_path_op: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for r in allow_rules:
        raw_lookups = _collect_external_lookups(r.condition_ast) if r.condition_ast is not None else []
        lookups = [
            (lkind, _normalize_ref_path(raw_p), ref_field, lnode)
            for lkind, raw_p, ref_field, lnode in raw_lookups
        ]
        nested_paths: Dict[str, List[str]] = {}
        inlined_s = ""
        # Scan rule text for .get(['a', 'b'], ...) nested map lookups to reconstruct nested dicts cleanly
        for m in re.finditer(r"\.get\s*\(\s*\[([^\]]+)\]", r.condition_raw or ""):
            parts = re.findall(r"['\"]([^'\"]+)['\"]", m.group(1))
            if len(parts) >= 2:
                flat_key = re.sub(r"[^a-zA-Z0-9_]+", "_", "_".join(parts)).strip("_")
                if flat_key:
                    nested_paths[flat_key] = parts

        # Also extract array/map list elements from lookups if `.get(['stats', 'tuned_in'], 0)` appears in inlined helpers
        if r.condition_ast is not None:
            from .firebase_loader import expr_to_firestore_str
            inlined_s = expr_to_firestore_str(r.condition_ast)
            for m in re.finditer(r"\.get\s*\(\s*\[([^\]]+)\]", inlined_s):
                parts = re.findall(r"['\"]([^'\"]+)['\"]", m.group(1))
                if len(parts) >= 2:
                    flat_key = re.sub(r"[^a-zA-Z0-9_]+", "_", "_".join(parts)).strip("_")
                    if flat_key:
                        nested_paths[flat_key] = parts

        meta = {
            "wildcards": list(r.wildcards),
            "lookups": lookups,
            "nested_paths": nested_paths,
            "condition_raw": r.condition_raw or "",
            "inlined_str": inlined_s,
            "condition_ast": r.condition_ast,
        }
        for op in r.operations:
            by_path_op[(r.path, op)] = meta

    is_storage = "service firebase.storage" in rules_text[:1024]
    return {"by_path_op": by_path_op, "rules_text": rules_text, "is_storage": is_storage}


def _set_nested_field(target: Dict[str, Any], field_key: str, value: Any, nested_paths: Dict[str, List[str]]) -> None:
    """Assigns value either flat or as a nested map if rule accesses it via .get(['a', 'b'], ...)."""
    if field_key in nested_paths:
        cur = target
        parts = nested_paths[field_key]
        for seg in parts[:-1]:
            existing = cur.get(seg)
            if not isinstance(existing, dict):
                cur[seg] = {}
            cur = cur[seg]
        cur[parts[-1]] = value
    else:
        target[field_key] = value


def _reconstruct_field_value(
    prefix: str,
    field_key: str,
    raw_val: Any,
    cex: Dict[str, Any],
    caller_uid: Optional[str],
    size_hint: Optional[int] = None,
) -> Any:
    """Reconstructs concrete Python/JSON field value honoring Z3 null/list/map/membership hints."""
    var_name = f"{prefix}{field_key}"
    if cex.get(f"{var_name}_is_null") is True:
        return None

    if cex.get(f"is_map_{var_name}") is True:
        return {}

    is_list = cex.get(f"is_list_{var_name}") is True
    target_size = size_hint
    if target_size is None and f"{var_name}_size" in cex and isinstance(cex[f"{var_name}_size"], int):
        target_size = cex[f"{var_name}_size"]
        is_list = True

    in_true = False
    in_false = False
    for k, v in cex.items():
        if k.startswith("in_") and k.endswith(f"_in_{var_name}"):
            is_list = True
            if v is True:
                in_true = True
            elif v is False:
                in_false = True

    if is_list:
        n = 0 if target_size is None else max(0, min(int(target_size), 25))
        items: List[Any] = []
        if in_true and caller_uid:
            items.append(caller_uid)
        filler_idx = 0
        while len(items) < n:
            filler = f"elem_{filler_idx}"
            filler_idx += 1
            if in_false and filler == caller_uid:
                continue
            items.append(filler)
        if in_true and caller_uid and caller_uid not in items:
            items = [caller_uid] + items[: max(0, n - 1)]
        if in_false and caller_uid:
            items = [x for x in items if x != caller_uid]
        return items

    if cex.get(f"is_timestamp_{var_name}") is True:
        return {"__mathguard_type__": "timestamp", "millis": 1700000000000}

    return raw_val


def _is_plain_doc_field(prefix: str, key: str) -> Optional[str]:
    """Extracts field name if key is `<prefix><field>` rather than a synthetic Z3 helper variable."""
    if not key.startswith(prefix):
        return None
    if prefix == "doc_" and key.startswith("doc_has_"):
        return None
    if prefix == "new_" and key.startswith("new_has_"):
        return None
    suffix = key[len(prefix):]
    if not suffix or suffix.endswith(_SYNTHETIC_SUFFIXES):
        return None
    return suffix


def _resolve_doc_and_collection_path(
    rule_path: str,
    cex: Dict[str, Any],
    wildcards: List[str],
) -> Tuple[str, str, Dict[str, str]]:
    """Converts a Firestore match template and Z3 path_* assignments into concrete paths."""
    resolved_wc: Dict[str, str] = {}
    for idx, w in enumerate(wildcards):
        val = cex.get(f"path_{w}")
        if not isinstance(val, str) or not val.strip() or "/" in val:
            val = f"w_{w}_{idx}"
        resolved_wc[w] = val

    raw_segments = [s for s in rule_path.strip("/").split("/") if s]
    concrete_segments: List[str] = []
    wc_counter = 0

    for seg in raw_segments:
        if seg.startswith("{") and seg.endswith("}"):
            inner = seg[1:-1]
            if inner.endswith("=**"):
                wname = inner[:-3]
                val = resolved_wc.get(wname) or cex.get(f"path_{wname}")
                if not isinstance(val, str) or not val.strip() or "/" in val:
                    val = f"item_{wc_counter}"
                resolved_wc[wname] = val
                concrete_segments.append(val)
            else:
                val = resolved_wc.get(inner) or cex.get(f"path_{inner}")
                if not isinstance(val, str) or not val.strip() or "/" in val:
                    val = f"id_{wc_counter}"
                resolved_wc[inner] = val
                concrete_segments.append(val)
            wc_counter += 1
        else:
            concrete_segments.append(seg)

    if len(concrete_segments) % 2 == 1:
        col_path = "/".join(concrete_segments)
        doc_path = f"{col_path}/target_doc_1"
    else:
        doc_path = "/".join(concrete_segments)
        col_path = "/".join(concrete_segments[:-1]) if len(concrete_segments) >= 2 else doc_path

    return doc_path, col_path, resolved_wc


def _substitute_ref_path(
    norm_ref_path: str,
    caller_uid: Optional[str],
    resolved_wc: Dict[str, str],
) -> Optional[str]:
    """Substitutes $(request.auth.uid) and $(wildcard) placeholders inside a get()/exists() path."""
    path_str = norm_ref_path.strip("/")
    if not path_str:
        return None

    if "$(request.auth.uid)" in path_str:
        if not caller_uid:
            return None
        path_str = path_str.replace("$(request.auth.uid)", caller_uid)

    def _repl_wc(m: re.Match) -> str:
        key = m.group(1).strip()
        if key == "request.auth.uid":
            return caller_uid or "unauth_caller"
        if key in resolved_wc:
            return resolved_wc[key]
        return f"ref_{re.sub(r'[^a-zA-Z0-9_]+', '_', key).strip('_') or 'id'}"

    path_str = re.sub(r"\$\(([^)]+)\)", _repl_wc, path_str)
    segments = [s for s in path_str.split("/") if s]
    if len(segments) % 2 != 0 or any("$" in s for s in segments):
        return None
    return "/".join(segments)


def translate_counterexample_to_firestore_case(
    result: VerificationResult,
    rules_meta: Dict[str, Any],
    case_id: str = "0",
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Translates a Firestore VerificationResult + Z3 counterexample into a single replay test case."""
    if _is_storage_rules_result(result):
        return None, "Cloud Storage rules replay is outside Firestore Emulator scope."

    cex = result.counterexample
    if not cex or not isinstance(cex, dict):
        return None, "No Z3 counterexample payload (structural or trust-graph finding)."

    raw_op = (result.operation or "read").lower().strip()
    if raw_op not in ("read", "get", "list", "create", "update", "delete", "write"):
        return None, f"Unsupported Firestore operation '{raw_op}' for replay."

    by_path_op = rules_meta.get("by_path_op", {})
    rule_info = by_path_op.get((result.table_name, raw_op))
    if rule_info is None:
        for (rp, rop), info in by_path_op.items():
            if rp == result.table_name:
                rule_info = info
                break
    rule_info = rule_info or {"wildcards": [], "lookups": [], "nested_paths": {}, "condition_raw": ""}

    wildcards: List[str] = list(rule_info.get("wildcards", []))
    if not wildcards:
        wildcards = re.findall(r"\{([a-zA-Z0-9_]+)(?:=\*\*)?\}", result.table_name)

    doc_path, col_path, resolved_wc = _resolve_doc_and_collection_path(result.table_name, cex, wildcards)
    nested_paths: Dict[str, List[str]] = dict(rule_info.get("nested_paths", {}))

    # Avoid choosing an empty/colliding UID for authenticated exploits
    forbidden_uids: Set[str] = set(resolved_wc.values())
    for k, v in cex.items():
        if isinstance(v, str) and v and k.startswith(("doc_", "path_")):
            forbidden_uids.add(v)

    caller_uid = _pick_distinct_uid(
        cex.get("auth_uid"),
        cex.get("auth_is_authenticated"),
        forbidden_uids,
    )

    policy_and_inv = f"{result.policy_sql or ''}\n{result.invariant_sql or ''}\n{rule_info.get('condition_raw', '')}"

    auth_obj: Optional[Dict[str, Any]] = None
    if caller_uid is not None:
        token_claims: Dict[str, Any] = {}
        for k, v in cex.items():
            if k.startswith("auth_token_"):
                claim = k[len("auth_token_"):]
                if (
                    v not in (False, "", None)
                    or re.search(rf"token\.{re.escape(claim)}\b", policy_and_inv)
                ):
                    token_claims[claim] = v
        auth_obj = {"uid": caller_uid, "token": token_claims}

    # Collect doc_* fields for target doc seeding
    doc_fields_in_cex: Set[str] = set()
    for k in cex:
        fname = _is_plain_doc_field("doc_", k)
        if fname:
            doc_fields_in_cex.add(fname)
        elif k.startswith("is_list_doc_"):
            doc_fields_in_cex.add(k[len("is_list_doc_"):])
        elif k.startswith("doc_has_") and cex[k] is True:
            doc_fields_in_cex.add(k[len("doc_has_"):])
        else:
            m_in = re.match(r"^in_.+?_in_doc_(.+)$", k)
            if m_in:
                doc_fields_in_cex.add(m_in.group(1))

    seed_doc_data: Dict[str, Any] = {}
    for fname in sorted(doc_fields_in_cex):
        if cex.get(f"doc_has_{fname}") is False:
            continue
        raw_val = cex.get(f"doc_{fname}", "")
        has_explicit_flag = (f"doc_has_{fname}" in cex and cex[f"doc_has_{fname}"] is True)
        is_referenced = bool(re.search(rf"\b{re.escape(fname)}\b", policy_and_inv))
        is_list_or_typed = (
            f"is_list_doc_{fname}" in cex
            or f"is_map_doc_{fname}" in cex
            or f"doc_{fname}_size" in cex
            or any(k.startswith("in_") and k.endswith(f"_in_doc_{fname}") for k in cex)
        )
        is_non_default = raw_val not in ("", 0, False, None)
        if not (has_explicit_flag or is_referenced or is_list_or_typed or is_non_default):
            continue

        val = _reconstruct_field_value("doc_", fname, raw_val, cex, caller_uid)
        _set_nested_field(seed_doc_data, fname, val, nested_paths)

    # Collect new_* fields for create/update payload
    new_fields_in_cex: Set[str] = set()
    for k in cex:
        fname = _is_plain_doc_field("new_", k)
        if fname:
            new_fields_in_cex.add(fname)
        elif k.startswith("is_list_new_"):
            new_fields_in_cex.add(k[len("is_list_new_"):])
        elif k.startswith("new_has_") and cex[k] is True:
            new_fields_in_cex.add(k[len("new_has_"):])
        elif k.startswith("changed_") and cex[k] is True:
            new_fields_in_cex.add(k[len("changed_"):])
        else:
            m_in = re.match(r"^in_.+?_in_new_(.+)$", k)
            if m_in:
                new_fields_in_cex.add(m_in.group(1))

    create_payload: Dict[str, Any] = {}
    for fname in sorted(new_fields_in_cex):
        if cex.get(f"new_has_{fname}") is False:
            continue
        raw_val = cex.get(f"new_{fname}", "")
        has_explicit_flag = (f"new_has_{fname}" in cex and cex[f"new_has_{fname}"] is True)
        is_changed = cex.get(f"changed_{fname}") is True
        is_referenced = bool(re.search(rf"\b{re.escape(fname)}\b", policy_and_inv))
        is_list_or_typed = (
            f"is_list_new_{fname}" in cex
            or f"is_map_new_{fname}" in cex
            or f"new_{fname}_size" in cex
            or any(k.startswith("in_") and k.endswith(f"_in_new_{fname}") for k in cex)
        )
        is_non_default = raw_val not in ("", 0, False, None)
        if not (has_explicit_flag or is_changed or is_referenced or is_list_or_typed or is_non_default):
            continue

        val = _reconstruct_field_value("new_", fname, raw_val, cex, caller_uid)
        _set_nested_field(create_payload, fname, val, nested_paths)

    # Determine write_mode and update_payload faithfully
    uses_resource = "resource.data" in (result.policy_sql or "") or any(k.startswith("changed_") for k in cex)
    write_mode = "update" if (raw_op == "update" or (raw_op == "write" and uses_resource)) else "create"

    payload: Dict[str, Any] = {}
    if raw_op == "create" or (raw_op == "write" and write_mode == "create"):
        payload = create_payload
    elif raw_op == "update" or (raw_op == "write" and write_mode == "update"):
        for fname in sorted(new_fields_in_cex):
            if cex.get(f"new_has_{fname}") is False:
                continue
            is_changed = cex.get(f"changed_{fname}")
            doc_val = seed_doc_data.get(fname)
            new_val = create_payload.get(fname)
            if fname in create_payload and (
                is_changed is True
                or (is_changed is None and new_val != doc_val)
                or (fname not in seed_doc_data and cex.get(f"new_has_{fname}") is True)
            ):
                # Ensure diff().affectedKeys() actually observes a modification when Z3 set changed_<f>==True
                if is_changed is True and fname in seed_doc_data and seed_doc_data[fname] == new_val:
                    if cex.get(f"doc_has_{fname}") is not True:
                        seed_doc_data.pop(fname, None)
                    elif isinstance(new_val, bool):
                        new_val = not new_val
                    elif isinstance(new_val, int):
                        new_val = new_val + 1
                    elif isinstance(new_val, str):
                        new_val = f"{new_val}_mod"
                _set_nested_field(payload, fname, new_val, nested_paths)

        if not payload and "hasOnly(" not in (result.policy_sql or ""):
            payload["_mathguard_probe"] = "exploit_probe"

    # Seed documents: target doc (when operation reads or mutates an existing document) + external lookup refs
    seed_docs_by_path: Dict[str, Dict[str, Any]] = {}
    if raw_op in ("read", "get", "list", "delete", "update") or (raw_op == "write" and write_mode == "update"):
        seed_docs_by_path[doc_path] = seed_doc_data

    for lkind, norm_ref_path, ref_field, _ in rule_info.get("lookups", []):
        ref_doc_path = _substitute_ref_path(norm_ref_path, caller_uid, resolved_wc)
        if not ref_doc_path:
            continue
        clean_p = re.sub(r"[^a-zA-Z0-9]+", "_", norm_ref_path.strip("/")).strip("_") or "doc"

        if lkind == "exists":
            ex_val = cex.get(f"exists_{clean_p}")
            if ex_val is False:
                seed_docs_by_path.pop(ref_doc_path, None)
            elif ex_val is True:
                seed_docs_by_path.setdefault(ref_doc_path, {"_mathguard_exists": True})
            continue

        if lkind == "not_exists":
            continue

        target_ref_dict = seed_docs_by_path.setdefault(ref_doc_path, {})
        if not ref_field:
            continue

        clean_f = re.sub(r"[^a-zA-Z0-9_]+", "_", ref_field).strip("_")
        ref_var = f"ref_{clean_p}_{clean_f}"
        raw_ref_val = cex.get(ref_var)
        has_list_ref = (
            f"is_list_{ref_var}" in cex
            or f"{ref_var}_size" in cex
            or any(k.startswith("in_") and k.endswith(f"_in_{ref_var}") for k in cex)
        )
        if raw_ref_val is not None or has_list_ref:
            ref_val = _reconstruct_field_value(
                f"ref_{clean_p}_",
                clean_f,
                raw_ref_val if raw_ref_val is not None else "",
                cex,
                caller_uid,
            )
            _set_nested_field(target_ref_dict, clean_f, ref_val, nested_paths)

    seed_docs = [{"path": p, "data": d} for p, d in seed_docs_by_path.items()]

    return {
        "case_id": case_id,
        "operation": raw_op,
        "write_mode": write_mode,
        "target_path": doc_path,
        "collection_path": col_path,
        "auth": auth_obj,
        "seed_docs": seed_docs,
        "payload": payload,
    }, None


def _find_cached_firestore_jar() -> Optional[str]:
    """Locates cached Firebase Firestore Emulator JAR to avoid firebase-tools CLI wrapper overhead."""
    env_jar = (os.environ.get("MATHGUARD_FIRESTORE_JAR") or "").strip()
    if env_jar and os.path.isfile(env_jar):
        return env_jar
    cache_dir = os.path.expanduser(os.path.join("~", ".cache", "firebase", "emulators"))
    jars = sorted(glob.glob(os.path.join(cache_dir, "cloud-firestore-emulator-*.jar")))
    return jars[-1] if jars else None


def _run_batch_via_direct_jar(
    jar_path: str,
    java_exe: str,
    node_exe: str,
    runner_path: str,
    harness_dir: str,
    rules_path: str,
    batch_path: str,
    result_path: str,
    batch_payload: Dict[str, Any],
    base_env: Dict[str, str],
    timeout_seconds: int,
) -> Optional[subprocess.CompletedProcess]:
    """Boots cached Firestore emulator JAR directly on an ephemeral port and runs runner.mjs."""
    free_port = _find_free_port()
    direct_payload = dict(batch_payload)
    direct_payload["host"] = "127.0.0.1"
    direct_payload["port"] = free_port
    with open(batch_path, "w", encoding="utf-8") as bf:
        json.dump(direct_payload, bf, indent=2)

    emu_cmd = _build_subprocess_cmd(
        java_exe,
        ["-jar", jar_path, "--host", "127.0.0.1", "--port", str(free_port), "--rules", rules_path],
    )
    emu_proc = subprocess.Popen(
        emu_cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.perf_counter() + min(20.0, float(timeout_seconds))
        ready = False
        while time.perf_counter() < deadline:
            if emu_proc.poll() is not None:
                return None
            if _is_host_port_reachable("127.0.0.1", free_port, timeout=0.15):
                ready = True
                break
            time.sleep(0.05)
        if not ready:
            return None

        env = dict(base_env)
        env["FIRESTORE_EMULATOR_HOST"] = f"127.0.0.1:{free_port}"
        return subprocess.run(
            _build_subprocess_cmd(node_exe, [runner_path, batch_path, result_path]),
            cwd=harness_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    finally:
        try:
            emu_proc.terminate()
            emu_proc.wait(timeout=5)
        except Exception:
            try:
                emu_proc.kill()
            except Exception:
                pass


def _execute_firestore_replay_batch(
    rules_file_path: str,
    cases: List[Dict[str, Any]],
    harness_dir: str = _CACHE_BASE,
    emulator_host: Optional[str] = None,
    timeout_seconds: int = 120,
) -> Tuple[Dict[str, Tuple[str, str]], Optional[str]]:
    """Boots Firestore Emulator once (or reuses FIRESTORE_EMULATOR_HOST) to run all batch cases."""
    if not cases:
        return {}, None

    harness_dir = get_replay_harness_dir(harness_dir)
    ready, reason = ensure_firestore_harness_ready(
        harness_dir=harness_dir,
        auto_install=True,
        emulator_host=emulator_host,
    )
    if not ready:
        return {}, f"REPLAY_SKIPPED:{reason}"

    node_exe = _resolve_executable("node")
    if not node_exe:
        return {}, "REPLAY_SKIPPED:Node.js executable unavailable."

    runner_path = os.path.join(harness_dir, "runner.mjs")
    running_hp = _parse_emulator_host(emulator_host)
    reuse_running = bool(running_hp and _is_host_port_reachable(running_hp[0], running_hp[1]))

    with tempfile.TemporaryDirectory(prefix="mathguard_replay_") as tmp_dir:
        temp_rules_path = os.path.join(tmp_dir, "firestore.rules")
        shutil.copyfile(rules_file_path, temp_rules_path)

        batch_path = os.path.join(tmp_dir, "batch.json")
        result_path = os.path.join(tmp_dir, "result.json")

        batch_payload: Dict[str, Any] = {
            "rules_path": temp_rules_path,
            "project_id": "mathguard-replay",
            "cases": cases,
        }
        if reuse_running and running_hp:
            batch_payload["host"] = running_hp[0]
            batch_payload["port"] = running_hp[1]

        with open(batch_path, "w", encoding="utf-8") as bf:
            json.dump(batch_payload, bf, indent=2)

        env = os.environ.copy()
        env["MATHGUARD_BATCH_FILE"] = batch_path
        env["MATHGUARD_RESULT_FILE"] = result_path
        env.setdefault("CI", "true")
        env.setdefault("FIREBASE_SKIP_UPDATE_CHECK", "1")

        try:
            proc: Optional[subprocess.CompletedProcess] = None
            cached_jar = _find_cached_firestore_jar() if not reuse_running else None
            java_exe = _resolve_executable("java") if cached_jar else None
            if cached_jar and java_exe:
                proc = _run_batch_via_direct_jar(
                    jar_path=cached_jar,
                    java_exe=java_exe,
                    node_exe=node_exe,
                    runner_path=runner_path,
                    harness_dir=harness_dir,
                    rules_path=temp_rules_path,
                    batch_path=batch_path,
                    result_path=result_path,
                    batch_payload=batch_payload,
                    base_env=env,
                    timeout_seconds=timeout_seconds,
                )

            if not os.path.exists(result_path):
                max_attempts = 1 if reuse_running else 2
                for attempt in range(max_attempts):
                    if reuse_running:
                        cmd = _build_subprocess_cmd(node_exe, [runner_path, batch_path, result_path])
                    else:
                        firebase_exe = _resolve_executable("firebase")
                        if firebase_exe is None:
                            break
                        free_port = _find_free_port()
                        fb_config_path = os.path.join(tmp_dir, "firebase.json")
                        with open(fb_config_path, "w", encoding="utf-8") as fcf:
                            json.dump(
                                {
                                    "firestore": {"rules": temp_rules_path},
                                    "emulators": {
                                        "firestore": {"host": "127.0.0.1", "port": free_port},
                                        "ui": {"enabled": False},
                                    },
                                },
                                fcf,
                                indent=2,
                            )
                        node_exec_str = "node runner.mjs"
                        cmd = _build_subprocess_cmd(
                            firebase_exe,
                            [
                                "emulators:exec",
                                "--only",
                                "firestore",
                                "--config",
                                fb_config_path,
                                "--project",
                                "mathguard-replay",
                                node_exec_str,
                            ],
                        )

                    proc = subprocess.run(
                        cmd,
                        cwd=harness_dir,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=timeout_seconds,
                    )
                    if os.path.exists(result_path) or attempt + 1 >= max_attempts:
                        break
                    time.sleep(1.5)

            if not os.path.exists(result_path):
                tail = ((proc.stderr or proc.stdout) if proc is not None else "").strip()[-400:]
                rc = proc.returncode if proc is not None else -1
                return {}, f"REPLAY_ERROR:Emulator exited with code {rc} without producing replay output: {tail}"

            with open(result_path, "r", encoding="utf-8") as rf:
                res_data = json.load(rf)

            if res_data.get("fatal_error"):
                return {}, f"REPLAY_ERROR:{str(res_data['fatal_error'])[:350]}"

            outcomes: Dict[str, Tuple[str, str]] = {}
            for item in res_data.get("results", []):
                cid = str(item.get("case_id", ""))
                st = item.get("status", REPLAY_ERROR)
                dt = item.get("details", "")
                outcomes[cid] = (st, dt)
            return outcomes, None
        except subprocess.TimeoutExpired:
            return {}, f"REPLAY_ERROR:Firestore Emulator batch timed out after {timeout_seconds}s."
        except Exception as exc:
            return {}, f"REPLAY_ERROR:{exc}"


def _extract_pg_dsn() -> Optional[str]:
    """Returns configured local Postgres DSN if present in environment."""
    return (
        os.environ.get("MATHGUARD_PG_DSN")
        or os.environ.get("DATABASE_URL")
        or None
    )


def _extract_sql_setting_map(policy_sql: str) -> Dict[str, str]:
    """Maps symbolic `session_<sanitized>` back to exact PostgreSQL GUC key names."""
    mapping: Dict[str, str] = {}
    for m in re.finditer(r"current_setting\s*\(\s*'([^']+)'", policy_sql or "", re.IGNORECASE):
        raw_key = m.group(1)
        sanitized = re.sub(r"[^a-zA-Z0-9]+", "_", raw_key).strip("_")
        mapping[f"session_{sanitized}"] = raw_key
    return mapping


def _build_pg_replay_sql(result: VerificationResult, ddl_text: str) -> Tuple[Optional[str], Optional[str]]:
    """Builds a self-contained rolled-back Postgres transaction reproducing a SQL SAT counterexample."""
    cex = result.counterexample
    if not cex or not isinstance(cex, dict):
        return None, "No Z3 counterexample payload for SQL replay."

    tbl = result.table_name
    op = (result.operation or "SELECT").upper().strip()
    if op == "ALL":
        op = "SELECT"

    setting_map = _extract_sql_setting_map(result.policy_sql or "")
    row_cols: Dict[str, Any] = {}
    session_vars: Dict[str, str] = {}
    jwt_claims: Dict[str, Any] = {}

    for k, v in cex.items():
        if k.endswith("_is_null"):
            continue
        if k == "session_auth_uid":
            jwt_claims["sub"] = "" if v is None else str(v)
        elif k == "session_auth_role":
            jwt_claims["role"] = "" if v is None else str(v)
        elif k.startswith("session_jwt_"):
            jwt_claims[k[len("session_jwt_"):]] = v
        elif k in setting_map:
            session_vars[setting_map[k]] = "" if v is None else str(v)
        elif k.startswith("session_"):
            # Fallback best-effort dotted GUC key reconstruction
            session_vars[k[len("session_"):].replace("_", ".")] = "" if v is None else str(v)
        else:
            if cex.get(f"{k}_is_null") is True:
                row_cols[k] = None
            else:
                row_cols[k] = v

    def _sql_lit(val: Any) -> str:
        if val is None:
            return "NULL"
        if isinstance(val, bool):
            return "TRUE" if val else "FALSE"
        if isinstance(val, (int, float)):
            return str(val)
        return "'" + str(val).replace("'", "''") + "'"

    setup_lines = [
        ddl_text.strip(),
        "DO $$ BEGIN CREATE ROLE mathguard_attacker NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;",
        f"GRANT USAGE ON SCHEMA public TO mathguard_attacker;",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tbl} TO mathguard_attacker;",
    ]

    if op in ("SELECT", "UPDATE", "DELETE") and row_cols:
        cols_s = ", ".join(row_cols.keys())
        vals_s = ", ".join(_sql_lit(v) for v in row_cols.values())
        setup_lines.append(f"INSERT INTO {tbl} ({cols_s}) VALUES ({vals_s});")

    if jwt_claims:
        setup_lines.append(f"SET LOCAL request.jwt.claims = {_sql_lit(json.dumps(jwt_claims))};")
    for guc, gval in session_vars.items():
        safe_guc = guc.replace('"', '""')
        setup_lines.append(f'SET LOCAL "{safe_guc}" = {_sql_lit(gval)};')

    setup_lines.append("SET LOCAL ROLE mathguard_attacker;")

    if op == "SELECT":
        stmt = f"SELECT COUNT(*) FROM {tbl};"
    elif op == "INSERT":
        cols_s = ", ".join(row_cols.keys())
        vals_s = ", ".join(_sql_lit(v) for v in row_cols.values())
        stmt = f"INSERT INTO {tbl} ({cols_s}) VALUES ({vals_s});" if row_cols else f"INSERT INTO {tbl} DEFAULT VALUES;"
    elif op == "UPDATE":
        first_col = next(iter(row_cols.keys()), None)
        if first_col:
            stmt = f"UPDATE {tbl} SET {first_col} = {_sql_lit(row_cols[first_col])};"
        else:
            stmt = f"SELECT COUNT(*) FROM {tbl};"
    elif op == "DELETE":
        stmt = f"DELETE FROM {tbl};"
    else:
        return None, f"Unsupported SQL replay operation '{op}'."

    tx_sql = "\n".join(["BEGIN;", *setup_lines, stmt, "ROLLBACK;"])
    return tx_sql, None


def _replay_postgres_results(sql_results: List[VerificationResult]) -> None:
    """Replays SQL BUG FOUND (SAT) counterexamples cleanly inside rolled-back Postgres transactions."""
    if not sql_results:
        return

    dsn = _extract_pg_dsn()
    psql_exe = _resolve_executable("psql")
    pg_driver = None
    try:
        import psycopg  # type: ignore
        pg_driver = ("psycopg", psycopg)
    except ImportError:
        try:
            import psycopg2  # type: ignore
            pg_driver = ("psycopg2", psycopg2)
        except ImportError:
            pg_driver = None

    if not dsn or (pg_driver is None and psql_exe is None):
        for r in sql_results:
            r.replay_status = REPLAY_SKIPPED
            r.replay_details = (
                "No local PostgreSQL runtime/DSN available "
                "(requires DATABASE_URL or MATHGUARD_PG_DSN with psycopg/psql)."
            )
        return

    for r in sql_results:
        if not r.counterexample:
            r.replay_status = REPLAY_SKIPPED
            r.replay_details = "No Z3 counterexample payload for SQL replay."
            continue

        ddl_text = ""
        if r.file_path and os.path.exists(r.file_path):
            with open(r.file_path, "r", encoding="utf-8", errors="ignore") as f:
                ddl_text = f.read()

        tx_sql, err_reason = _build_pg_replay_sql(r, ddl_text)
        if tx_sql is None:
            r.replay_status = REPLAY_SKIPPED
            r.replay_details = err_reason
            continue

        try:
            if pg_driver is not None:
                mod_name, mod = pg_driver
                conn = mod.connect(dsn)
                try:
                    conn.autocommit = False
                    with conn.cursor() as cur:
                        cur.execute(tx_sql)
                    conn.rollback()
                finally:
                    conn.close()
                r.replay_status = REPLAY_CONFIRMED_EXPLOIT
                r.replay_details = f"PostgreSQL executed {r.operation or 'query'} cleanly under attacker role ({mod_name})."
            else:
                assert psql_exe is not None
                proc = subprocess.run(
                    _build_subprocess_cmd(psql_exe, [dsn, "-v", "ON_ERROR_STOP=1", "-c", tx_sql]),
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if proc.returncode == 0:
                    r.replay_status = REPLAY_CONFIRMED_EXPLOIT
                    r.replay_details = f"PostgreSQL (`psql`) executed {r.operation or 'query'} cleanly under attacker role."
                elif "row-level security" in (proc.stderr or "").lower() or "permission denied" in (proc.stderr or "").lower():
                    r.replay_status = REPLAY_BLOCKED_BY_ENGINE
                    r.replay_details = f"PostgreSQL denied exploit via RLS/permissions: {(proc.stderr or '').strip()[:200]}"
                else:
                    r.replay_status = REPLAY_ERROR
                    r.replay_details = f"PostgreSQL replay error: {(proc.stderr or proc.stdout or '').strip()[:250]}"
        except Exception as exc:
            msg = str(exc)
            if "row-level security" in msg.lower() or "permission denied" in msg.lower() or "42501" in msg:
                r.replay_status = REPLAY_BLOCKED_BY_ENGINE
                r.replay_details = f"PostgreSQL denied exploit via RLS/permissions: {msg[:200]}"
            else:
                r.replay_status = REPLAY_ERROR
                r.replay_details = f"PostgreSQL replay error: {msg[:250]}"


def _resolve_actor_refs(val: Any, actor_uid: Optional[str]) -> Any:
    """Replaces symbolic actor UID reference placeholders with concrete caller UID recursively."""
    uid_val = actor_uid or "unauth_actor"
    if isinstance(val, dict):
        if val.get("__mathguard_ref__") == "actor_uid":
            return uid_val
        return {k: _resolve_actor_refs(v, actor_uid) for k, v in val.items()}
    if isinstance(val, list):
        return [_resolve_actor_refs(x, actor_uid) for x in val]
    return val


def _is_moderator_capability_field(field_name: str) -> bool:
    """True for moderation-tier privilege/capability fields distinct from super-admin/admin flags."""
    fl = (field_name or "").lower()
    return any(tok in fl for tok in ("moderator", "review", "report", "staff", "canmoderate", "canreview"))


def translate_app_flow_to_firestore_case(
    flow: Any,
    rules_meta: Dict[str, Any],
    case_id: str = "compat_0",
    force_actor_scope: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Translates an AppFlowSpec into a batched Firestore Emulator compatibility case."""
    if rules_meta.get("is_storage"):
        return None, "Cloud Storage rules compatibility is outside Firestore Emulator scope."

    if not getattr(flow, "matched_rule_path", None) and not getattr(flow, "custom_seed_docs", None):
        return None, f"NO_MATCHING_RULE: '{flow.doc_path_template}' has no matching block in .rules."

    op = str(getattr(flow, "operation", "get")).lower().strip()
    if op not in ("read", "get", "list", "create", "update", "delete"):
        return None, f"Unsupported app flow operation '{op}'."

    actor_scope = str(force_actor_scope or getattr(flow, "actor_scope", "self")).lower()
    if actor_scope == "unauth":
        actor_uid: Optional[str] = None
        auth_obj: Optional[Dict[str, Any]] = None
    else:
        actor_uid = getattr(flow, "custom_actor_uid", None) or "flow_actor_uid"
        token_claims: Dict[str, Any] = {
            "email": f"{actor_uid}@mathguard.test",
            "email_verified": True,
        }
        if actor_scope == "admin":
            token_claims.update({
                "admin": True,
                "isAdmin": True,
                "isSuperAdmin": True,
                "role": "admin",
                "roles": ["admin", "moderator"],
            })
        elif actor_scope == "moderator":
            token_claims.update({
                "moderator": True,
                "isModerator": True,
                "canReviewReports": True,
                "role": "moderator",
                "roles": ["moderator"],
            })
        auth_obj = {"uid": actor_uid, "token": token_claims}

    rule_path = getattr(flow, "matched_rule_path", None) or f"/{flow.doc_path_template.strip('/')}"
    by_path_op = rules_meta.get("by_path_op", {})
    rule_info = by_path_op.get((rule_path, op))
    if rule_info is None:
        alias_op = "read" if op in ("get", "list") else ("write" if op in ("create", "update", "delete") else op)
        rule_info = by_path_op.get((rule_path, alias_op))
    if rule_info is None:
        for (rp, _), info in by_path_op.items():
            if rp == rule_path:
                rule_info = info
                break
    rule_info = rule_info or {
        "wildcards": [],
        "lookups": [],
        "nested_paths": {},
        "condition_raw": "",
        "inlined_str": "",
    }

    rule_wildcards: List[str] = list(rule_info.get("wildcards", []))
    nested_paths: Dict[str, List[str]] = dict(rule_info.get("nested_paths", {}))
    inlined_s: str = rule_info.get("inlined_str") or rule_info.get("condition_raw") or ""

    # Resolve concrete target document & collection paths and map rule wildcards cleanly
    tpl_segs = [s for s in str(flow.doc_path_template or "").strip("/").split("/") if s]
    rule_segs = [s for s in str(rule_path).strip("/").split("/") if s]
    resolved_wc: Dict[str, str] = {}
    concrete_segs: List[str] = []

    has_actor_placeholder = "{actor_uid}" in tpl_segs
    for idx, seg in enumerate(tpl_segs):
        if seg == "{actor_uid}":
            val = actor_uid or "unauth_actor"
        elif seg == "{other_uid}":
            val = "other_user_uid"
        elif "{" in seg and "}" in seg:
            def _sub_seg_var(m: re.Match) -> str:
                inner = m.group(1)
                if inner == "actor_uid":
                    return actor_uid or "unauth_actor"
                if inner == "other_uid":
                    return "other_user_uid"
                if (
                    actor_scope == "self"
                    and not has_actor_placeholder
                    and actor_uid
                    and inner.lower() in ("userid", "uid", "user_id", "ownerid", "owner_uid", "memberid", "authorid")
                ):
                    return actor_uid
                return f"flow_{re.sub(r'[^a-zA-Z0-9_]+', '_', inner).strip('_') or 'id'}_{idx}"
            val = re.sub(r"\{([^{}]+)\}", _sub_seg_var, seg)
        else:
            val = seg
        concrete_segs.append(val)

        if idx < len(rule_segs):
            rseg = rule_segs[idx]
            if rseg.startswith("{") and rseg.endswith("}"):
                wname = rseg[1:-1].replace("=**", "")
                if wname:
                    resolved_wc[wname] = val

    # Ensure rule_wildcards also populated for collectionGroup cases
    for w_idx, wname in enumerate(rule_wildcards):
        if wname not in resolved_wc:
            resolved_wc[wname] = actor_uid if (actor_scope == "self" and wname.lower() in ("userid", "uid") and actor_uid) else f"flow_{wname}_{w_idx}"

    if len(concrete_segs) % 2 == 1:
        col_path = "/".join(concrete_segs)
        doc_path = f"{col_path}/flow_doc_1"
    else:
        doc_path = "/".join(concrete_segs)
        col_path = "/".join(concrete_segs[:-1]) if len(concrete_segs) >= 2 else doc_path

    # Seed realistic baseline docs via withSecurityRulesDisabled
    from .firebase_loader import _OWNER_FIELD_CANDIDATES, _is_negative_restriction_field, _is_privilege_field

    seed_docs_by_path: Dict[str, Dict[str, Any]] = {}
    is_actor_doc = bool(actor_uid and doc_path == f"users/{actor_uid}")
    if actor_scope == "self" and actor_uid:
        owner_uid_for_target = actor_uid
    elif actor_scope in ("admin", "moderator") and actor_uid and is_actor_doc:
        owner_uid_for_target = actor_uid
    else:
        owner_uid_for_target = "other_owner_uid"

    # 1. Seed external cross-resource lookups referenced by the rule (e.g. users/$(request.auth.uid), parent rooms/posts)
    for lkind, norm_ref_path, ref_field, _ in rule_info.get("lookups", []):
        ref_doc_path = _substitute_ref_path(norm_ref_path, actor_uid, resolved_wc)
        if not ref_doc_path:
            continue
        if lkind == "not_exists":
            continue
        target_ref = seed_docs_by_path.setdefault(ref_doc_path, {})
        if not ref_field:
            if not target_ref:
                target_ref["_exists"] = True
            continue

        fl = ref_field.lower()
        is_caller_doc = "$(request.auth.uid)" in norm_ref_path
        if _is_negative_restriction_field(ref_field):
            val: Any = False if not fl.endswith("users") else []
        elif _is_privilege_field(ref_field) or any(
            k in fl for k in ("canreview", "cancreate", "canmoderate", "adminuid", "moderator", "role", "roles")
        ):
            if "uids" in fl or "admins" in fl or "mods" in fl:
                if actor_scope == "admin" and actor_uid:
                    val = [actor_uid]
                elif actor_scope == "moderator" and actor_uid and _is_moderator_capability_field(fl):
                    val = [actor_uid]
                else:
                    val = []
            elif fl == "roles":
                if actor_scope == "admin":
                    val = ["admin", "moderator"]
                elif actor_scope == "moderator":
                    val = ["moderator"]
                else:
                    val = ["user"]
            elif fl == "role":
                val = actor_scope if actor_scope in ("admin", "moderator") else "user"
            else:
                if actor_scope == "admin":
                    val = True
                elif actor_scope == "moderator":
                    val = _is_moderator_capability_field(fl)
                else:
                    val = False
        elif fl.startswith("stats") or any(k in fl for k in ("count", "limit", "total", "tuned_in")):
            val = 0
        elif fl in ("participants", "members", "invited_participants", "viewers"):
            val = [actor_uid or "anon", "other_user_uid"] if actor_scope in ("self", "admin", "moderator") else ["other_user_uid"]
        elif any(c.lower() == fl for c in _OWNER_FIELD_CANDIDATES):
            val = owner_uid_for_target if not is_caller_doc else (actor_uid or "other_user_uid")
        else:
            val = False if "disabled" in fl or fl.startswith("is") else "active"
        _set_nested_field(target_ref, ref_field, val, nested_paths)

    # Resolve client payload & query filters upfront so caller preconditions can share concrete join values
    resolved_payload = _resolve_actor_refs(getattr(flow, "written_fields", {}) or {}, actor_uid)
    resolved_filters = _resolve_actor_refs(getattr(flow, "query_filters", []) or [], actor_uid)

    # Always seed caller user profile role & unbanned fields when referenced as an external lookup by rule
    precond_target_joins: Dict[str, Any] = {}
    if actor_uid and not (op == "create" and doc_path == f"users/{actor_uid}"):
        raw_and_inlined = f"{inlined_s}\n{rule_info.get('condition_raw') or ''}"
        if (
            f"users/{actor_uid}" in seed_docs_by_path
            or "/users/$(request.auth.uid)" in inlined_s
            or re.search(
                r"\b(?:isNotBanned|isAdmin|isSuperAdmin|isModerator|isReportModerator|canReviewReports|canCreatePolls)\s*\(",
                raw_and_inlined,
            )
        ):
            udoc = seed_docs_by_path.setdefault(f"users/{actor_uid}", {})
            udoc.setdefault("isBanned", False)
            udoc.setdefault("isAdmin", actor_scope == "admin")
            udoc.setdefault("isSuperAdmin", actor_scope == "admin")
            udoc.setdefault("isModerator", actor_scope in ("admin", "moderator"))
            udoc.setdefault("canReviewReports", actor_scope in ("admin", "moderator"))
            udoc.setdefault("canCreatePolls", actor_scope == "admin")
            udoc.setdefault("role", actor_scope if actor_scope in ("admin", "moderator") else "user")
            udoc.setdefault(
                "roles",
                ["admin", "moderator"] if actor_scope == "admin" else (["moderator"] if actor_scope == "moderator" else ["user"]),
            )

        # Generic multi-hop inference for `get(/databases/.../<col>/$(request.auth.uid)).data.<field> == <expr>`
        # and symmetric `<expr> == get(/databases/.../<col>/$(request.auth.uid)).data.<field>` (already inlined by firebase_loader)
        _GET_CALLER_PAT = (
            r"get\s*\(\s*/databases/\$\(database\)/documents/([a-zA-Z0-9_]+)/\$\(request\.auth\.uid\)\s*\)"
            r"\s*\.data(?:\.([a-zA-Z0-9_]+)|\.get\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*,\s*[^)]+\))"
        )
        caller_preconds: List[Tuple[str, str, str]] = []
        for gm in re.finditer(_GET_CALLER_PAT + r"\s*(==|!=)\s*([^\n&|)]+)", raw_and_inlined):
            if gm.group(4) == "==":
                caller_preconds.append((gm.group(1), gm.group(2) or gm.group(3), gm.group(5).strip().strip("()")))
        for gm in re.finditer(r"([a-zA-Z0-9_.]+)\s*==\s*" + _GET_CALLER_PAT, raw_and_inlined):
            caller_preconds.append((gm.group(2), gm.group(3) or gm.group(4), gm.group(1).strip()))

        filter_eq_vals: Dict[str, Any] = {
            qf["field"]: qf.get("value")
            for qf in resolved_filters
            if qf.get("kind") == "where" and qf.get("op") == "==" and qf.get("field")
        }

        resolved_from_preconds: Set[Tuple[str, str]] = set()
        for caller_col, caller_fld, other_expr in caller_preconds:
            if not caller_fld:
                continue
            fl = caller_fld.lower()
            if _is_privilege_field(caller_fld) or fl in ("role", "roles", "isadmin", "issuperadmin", "ismoderator"):
                continue
            if op == "create" and doc_path == f"{caller_col}/{actor_uid}":
                continue
            cdoc = seed_docs_by_path.setdefault(f"{caller_col}/{actor_uid}", {})
            precond_key = (caller_col, caller_fld)
            str_m = re.match(r"^['\"]([^'\"]*)['\"]$", other_expr)
            tref_m = re.match(r"^(?:resource|request\.resource)\.data\.([a-zA-Z0-9_]+)$", other_expr)
            if precond_key in resolved_from_preconds:
                if tref_m and actor_scope in ("self", "admin", "moderator"):
                    t_fld = tref_m.group(1)
                    existing_val = cdoc.get(caller_fld)
                    if existing_val is not None:
                        precond_target_joins[t_fld] = existing_val
                        if op == "create" and (t_fld not in resolved_payload or resolved_payload.get(t_fld) == "sample_value"):
                            resolved_payload[t_fld] = existing_val
                continue
            if str_m:
                cdoc[caller_fld] = str_m.group(1)
                resolved_from_preconds.add(precond_key)
            elif other_expr == "true":
                cdoc[caller_fld] = True
                resolved_from_preconds.add(precond_key)
            elif other_expr == "false":
                cdoc[caller_fld] = False
                resolved_from_preconds.add(precond_key)
            elif re.match(r"^-?\d+$", other_expr):
                cdoc[caller_fld] = int(other_expr)
                resolved_from_preconds.add(precond_key)
            elif other_expr in resolved_wc and actor_scope in ("self", "admin", "moderator"):
                cdoc[caller_fld] = resolved_wc[other_expr]
                resolved_from_preconds.add(precond_key)
            elif tref_m and actor_scope in ("self", "admin", "moderator"):
                t_fld = tref_m.group(1)
                if op == "create" and t_fld in resolved_payload:
                    join_val = resolved_payload[t_fld]
                elif t_fld in filter_eq_vals:
                    join_val = filter_eq_vals[t_fld]
                else:
                    join_val = f"shared_{t_fld}_1"
                cdoc[caller_fld] = join_val
                precond_target_joins[t_fld] = join_val
                resolved_from_preconds.add(precond_key)
            elif other_expr == "null":
                continue

    if getattr(flow, "is_opaque_payload", False) and op in ("create", "update") and not resolved_payload and not getattr(flow, "custom_seed_docs", None):
        return None, "Opaque non-literal payload (e.g. .toMap() / method call); written fields could not be statically extracted."

    # 2. Seed existing target document for get / list / update / delete (never pre-seed pure create!)
    if op in ("get", "read", "list", "update", "delete"):
        target_seed: Dict[str, Any] = {}
        for j_fld, j_val in precond_target_joins.items():
            target_seed[j_fld] = j_val
        # Populate referenced owner fields and non-negative memberships found in rule condition
        for cand in _OWNER_FIELD_CANDIDATES:
            if re.search(rf"resource\.data\.{re.escape(cand)}\b|resource\.data\.get\s*\(\s*['\"]{re.escape(cand)}['\"]", inlined_s):
                target_seed[cand] = owner_uid_for_target
        for arr_field in ("participants", "members", "invited_participants", "viewers"):
            if re.search(rf"resource\.data\.{arr_field}\b|resource\.data\.get\s*\(\s*['\"]{arr_field}['\"]", inlined_s):
                target_seed[arr_field] = [actor_uid or "anon", "other_user_uid"] if actor_scope in ("self", "admin", "moderator") else ["other_user_uid"]
        for m_in in re.finditer(r"request\.auth\.uid\s+in\s+resource\.data\.([a-zA-Z0-9_]+)\b", inlined_s):
            arr_fld = m_in.group(1)
            prefix = inlined_s[max(0, m_in.start() - 6) : m_in.start()]
            if "!" not in prefix and not _is_negative_restriction_field(arr_fld):
                target_seed.setdefault(arr_fld, [actor_uid or "anon", "other_user_uid"] if actor_scope in ("self", "admin", "moderator") else ["other_user_uid"])
        for neg_arr in ("banned_users", "blocked_users"):
            if neg_arr in inlined_s:
                target_seed[neg_arr] = []

        # Preserve immutable fields required equal to existing `resource.data.<field>` during partial updates
        if op == "update":
            for m_imm in re.finditer(
                r"request\.resource\.data\.([a-zA-Z0-9_]+)\s*==\s*resource\.data\.\1\b"
                r"|request\.resource\.data\.get\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"][^)]*\)\s*==\s*resource\.data\.get\s*\(\s*['\"]\2['\"]",
                inlined_s,
            ):
                imm_fld = m_imm.group(1) or m_imm.group(2)
                if imm_fld and imm_fld not in target_seed and imm_fld not in resolved_payload:
                    if imm_fld.lower() in {c.lower() for c in _OWNER_FIELD_CANDIDATES}:
                        target_seed[imm_fld] = owner_uid_for_target
                    elif imm_fld in ("participants", "members", "invited_participants", "viewers"):
                        target_seed[imm_fld] = [actor_uid or "anon", "other_user_uid"] if actor_scope in ("self", "admin", "moderator") else ["other_user_uid"]
                    else:
                        target_seed[imm_fld] = "sample_value"

        # If client updates a list via arrayRemove, seed that element so shrink conditions match cleanly
        for pf, pv in resolved_payload.items():
            if isinstance(pv, dict) and pv.get("__mathguard_field_value__") == "arrayRemove":
                elems = list(pv.get("elements") or ["item_1"])
                target_seed[pf] = elems + ["keep_item"]

        # Seed queried filter equality fields so `list` queries find realistic docs
        for qf in resolved_filters:
            if qf.get("kind") == "where" and qf.get("op") in ("==", "<=", ">=") and qf.get("field"):
                target_seed.setdefault(qf["field"], qf.get("value"))

        if not target_seed:
            target_seed = {"userId": owner_uid_for_target, "_seeded": True}
        if actor_scope == "moderator" and not is_actor_doc:
            if "isAdmin" in inlined_s or "isSuperAdmin" in inlined_s:
                target_seed.setdefault("isAdmin", False)
                target_seed.setdefault("isSuperAdmin", False)
        seed_docs_by_path.setdefault(doc_path, {}).update(target_seed)
    elif op == "create":
        # Strict guarantee: never pre-seed the target doc being created (which would turn setDoc into update!)
        seed_docs_by_path.pop(doc_path, None)

    # Align non-literal `sample_value` payload fields with equality-constrained rule path wildcards and runtime type checks
    if op in ("create", "update"):
        raw_rule_text = f"{inlined_s}\n{rule_info.get('condition_raw') or ''}"
        if resolved_wc:
            for wm in re.finditer(
                r"\brequest\.resource\.data\.([a-zA-Z0-9_]+)\s*==\s*([a-zA-Z_][a-zA-Z0-9_]*)\b"
                r"|\b([a-zA-Z_][a-zA-Z0-9_]*)\s*==\s*request\.resource\.data\.([a-zA-Z0-9_]+)\b",
                raw_rule_text,
            ):
                pfld = wm.group(1) or wm.group(4)
                wname = wm.group(2) or wm.group(3)
                if pfld and wname in resolved_wc and pfld in resolved_payload:
                    cur_v = resolved_payload[pfld]
                    if cur_v == "sample_value" or (isinstance(cur_v, dict) and "__mathguard_type__" in cur_v):
                        resolved_payload[pfld] = resolved_wc[wname]
        for tm in re.finditer(r"\brequest\.resource\.data\.([a-zA-Z0-9_]+)\s+is\s+(map|list|int|number|bool|timestamp)\b", raw_rule_text):
            tfld, ttype = tm.group(1), tm.group(2)
            if tfld in resolved_payload and resolved_payload[tfld] == "sample_value":
                if ttype == "map":
                    resolved_payload[tfld] = {}
                elif ttype == "list":
                    resolved_payload[tfld] = []
                elif ttype in ("int", "number"):
                    resolved_payload[tfld] = 1
                elif ttype == "bool":
                    resolved_payload[tfld] = False
                elif ttype == "timestamp":
                    resolved_payload[tfld] = {"__mathguard_type__": "timestamp", "millis": 1700000000000}
        if auth_obj and "email" in resolved_payload and resolved_payload["email"] == "sample_value":
            if re.search(r"request\.resource\.data\.email\s*==\s*request\.auth\.token\.email|request\.auth\.token\.email\s*==\s*request\.resource\.data\.email", raw_rule_text):
                resolved_payload["email"] = auth_obj["token"]["email"]

    # Apply explicit developer seed_docs from .mathguard.yml if provided
    for csd in getattr(flow, "custom_seed_docs", []) or []:
        if isinstance(csd, dict) and csd.get("path"):
            resolved_sd = _resolve_actor_refs(csd.get("data", {}) or {}, actor_uid)
            seed_docs_by_path[str(csd["path"]).strip("/")] = resolved_sd

    seed_docs = [{"path": p, "data": d} for p, d in seed_docs_by_path.items()]

    return {
        "case_id": case_id,
        "operation": op,
        "target_path": doc_path,
        "collection_path": col_path,
        "is_collection_group": bool(getattr(flow, "is_collection_group", False)),
        "collection_group_name": getattr(flow, "collection_group_name", None),
        "query_filters": resolved_filters,
        "auth": auth_obj,
        "seed_docs": seed_docs,
        "payload": resolved_payload,
    }, None


def _find_sql_corpus_for_flow(sql_file_path: str) -> List[str]:
    """Finds sibling SQL migration/schema files in the same repo so tables & policies across files join cleanly."""
    if not sql_file_path or not os.path.exists(sql_file_path):
        return []
    cur = os.path.dirname(os.path.abspath(sql_file_path))
    root_dir = cur
    for _ in range(5):
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        if os.path.exists(os.path.join(cur, "package.json")) or os.path.exists(os.path.join(cur, "supabase")) or os.path.exists(os.path.join(cur, ".git")):
            root_dir = cur
            break
        cur = parent
    found: List[str] = []
    for r, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "dist", "build", ".next", "venv", ".venv")]
        for fn in sorted(files):
            if fn.endswith(".sql"):
                found.append(os.path.join(r, fn))
    return found or [sql_file_path]


def _eval_sql_expr_for_compat(
    expr_sql: str,
    table_schema: Dict[str, str],
    actor_uid: Optional[str],
    caller_role: str,
    actor_scope: str,
    bound_values: Dict[str, Any],
    helper_functions: Dict[str, Any],
) -> Optional[bool]:
    """Evaluates a SQL RLS USING/WITH CHECK expression under flow constraints via Z3. Returns True/False or None if unsupported."""
    import sqlglot
    import z3
    from .schema_loader import inline_sql_functions
    from .z3_compiler import UnsupportedSyntaxError, Z3Compiler

    try:
        inlined_sql = inline_sql_functions(expr_sql, helper_functions) if helper_functions else expr_sql
        ast_expr = sqlglot.parse_one(inlined_sql, read="postgres")
        compiler = Z3Compiler(table_schema)
        compiler.infer_types(ast_expr)
        z3_cond = compiler.compile(ast_expr)
        if not compiler.faithfully_compiled or compiler.unsupported_clauses:
            return None
    except (UnsupportedSyntaxError, Exception):
        return None

    solver = z3.Solver()
    solver.set("timeout", 2000)
    solver.add(z3_cond == True)

    # Bind auth.uid() and auth.role()
    uid_lit = actor_uid or ""
    for vname, var in compiler.variables.items():
        vl = vname.lower()
        if vl in ("session_auth_uid", "auth_uid"):
            if z3.is_string(var):
                solver.add(var == z3.StringVal(uid_lit))
        elif vl in ("session_auth_role", "auth_role"):
            if z3.is_string(var):
                solver.add(var == z3.StringVal(caller_role))
        elif vl == "session_auth_uid_is_null":
            if z3.is_bool(var):
                solver.add(var == z3.BoolVal(actor_uid is None))
        elif vl == "session_auth_role_is_null":
            if z3.is_bool(var):
                solver.add(var == z3.BoolVal(False))
        elif actor_scope != "admin" and z3.is_bool(var) and any(tok in vl for tok in ("is_admin", "isadmin", "is_super_admin", "service_role")):
            solver.add(var == z3.BoolVal(False))

    # Bind known literal fields from payload / .eq() filters
    for fld, raw_val in bound_values.items():
        if raw_val is None or isinstance(raw_val, dict):
            continue
        fl = fld.lower()
        for vname, var in compiler.variables.items():
            vl = vname.lower()
            if not vl.startswith("session_") and (vl == fl or vl.endswith(f".{fl}")):
                if z3.is_bool(var) and isinstance(raw_val, bool):
                    solver.add(var == z3.BoolVal(raw_val))
                elif z3.is_int(var) and isinstance(raw_val, int) and not isinstance(raw_val, bool):
                    solver.add(var == z3.IntVal(raw_val))
                elif z3.is_real(var) and isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
                    solver.add(var == z3.RealVal(str(raw_val)))
                elif z3.is_string(var) and isinstance(raw_val, str):
                    solver.add(var == z3.StringVal(raw_val))

    chk = solver.check()
    if chk == z3.sat:
        return True
    if chk == z3.unsat:
        return False
    return None


def _run_postgres_compat_flows(sql_flows: List[Any]) -> None:
    """Evaluates extracted Supabase/PostgreSQL client flows via live Postgres (when configured) or Z3 RLS simulation."""
    if not sql_flows:
        return
    from .app_flow_extractor import COMPAT_BROKEN, COMPAT_PASS, COMPAT_SKIPPED
    from .schema_loader import (
        extract_schemas,
        extract_sql_helper_functions,
        normalize_sql_identifier,
        parse_all_policies,
    )

    # Group by SQL corpus and aggregate schemas, RLS enablements, helpers, and policies across migrations
    corpus_cache: Dict[str, Dict[str, Any]] = {}

    def _get_corpus(sql_fp: str) -> Dict[str, Any]:
        key = os.path.dirname(os.path.abspath(sql_fp)) if sql_fp else ""
        if key in corpus_cache:
            return corpus_cache[key]
        files = _find_sql_corpus_for_flow(sql_fp)
        schemas: Dict[str, Dict[str, str]] = {}
        rls_tables: Set[str] = set()
        policies_by_tbl: Dict[str, List[Any]] = {}
        helpers: Dict[str, Any] = {}
        for sf in files:
            try:
                with open(sf, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
            except OSError:
                continue
            for t, cols in extract_schemas(txt).items():
                st = normalize_sql_identifier(t).split(".")[-1].lower()
                if st:
                    schemas.setdefault(st, {}).update(cols)
            for em in re.finditer(r"ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_\".]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", txt, re.IGNORECASE):
                st = normalize_sql_identifier(em.group(1)).split(".")[-1].lower()
                if st:
                    rls_tables.add(st)
            helpers.update(extract_sql_helper_functions(txt))
            for pol in parse_all_policies(txt):
                st = normalize_sql_identifier(pol.table).split(".")[-1].lower()
                if st:
                    policies_by_tbl.setdefault(st, []).append(pol)
        data = {
            "schemas": schemas,
            "rls_tables": rls_tables,
            "policies_by_tbl": policies_by_tbl,
            "helpers": helpers,
        }
        corpus_cache[key] = data
        return data

    for fl in sql_flows:
        tbl = (getattr(fl, "collection_path", "") or "").split(".")[-1].lower()
        op = (getattr(fl, "operation", "select") or "select").lower()
        rf = getattr(fl, "rules_file", "") or ""
        if not tbl or not rf or not os.path.exists(rf):
            fl.replay_status = COMPAT_SKIPPED
            fl.replay_details = "No SQL schema/policy file resolved for Supabase client flow."
            continue

        corpus = _get_corpus(rf)
        rls_tables = corpus["rls_tables"]
        policies = corpus["policies_by_tbl"].get(tbl, [])
        schema = corpus["schemas"].get(tbl, {})
        helpers = corpus["helpers"]

        if tbl not in rls_tables and not policies:
            fl.replay_status = COMPAT_PASS
            fl.replay_details = f"PostgreSQL table '{tbl}' does not enable RLS; client {op.upper()} is permitted."
            continue

        actor_scope = str(getattr(fl, "actor_scope", "self") or "self").lower()
        actor_uid = None if actor_scope == "unauth" else (getattr(fl, "custom_actor_uid", None) or "flow_actor_uid")
        caller_role = "anon" if actor_scope == "unauth" else "authenticated"

        bound_vals: Dict[str, Any] = dict(_resolve_actor_refs(getattr(fl, "written_fields", {}) or {}, actor_uid))
        for qf in _resolve_actor_refs(getattr(fl, "query_filters", []) or [], actor_uid):
            if qf.get("kind") == "where" and qf.get("op") == "==" and qf.get("field"):
                bound_vals.setdefault(qf["field"], qf.get("value"))

        sql_ops = ["INSERT", "UPDATE"] if op == "upsert" else [op.upper()]
        overall_broken: Optional[str] = None
        overall_skipped: Optional[str] = None
        passed_msgs: List[str] = []

        for sql_op in sql_ops:
            matching_perm = []
            matching_rest = []
            for pol in policies:
                pop = (pol.operation or "ALL").upper()
                if pop not in (sql_op, "ALL"):
                    continue
                proles = {r.lower().strip('",') for r in (pol.roles or ["public"])}
                if "public" not in proles and caller_role not in proles:
                    continue
                is_restrictive = bool(re.search(r"\bAS\s+RESTRICTIVE\b", pol.raw_block or "", re.IGNORECASE))
                if is_restrictive:
                    matching_rest.append(pol)
                else:
                    matching_perm.append(pol)

            if not matching_perm:
                overall_broken = (
                    f"Postgres RLS default-deny: ENABLE ROW LEVEL SECURITY is active on '{tbl}', "
                    f"but no CREATE POLICY allows {sql_op} for role '{caller_role}'."
                )
                break

            perm_passed = False
            perm_unknown = False
            for pol in matching_perm:
                checks: List[Optional[bool]] = []
                if sql_op in ("SELECT", "DELETE", "UPDATE") and pol.using_sql:
                    checks.append(_eval_sql_expr_for_compat(pol.using_sql, schema, actor_uid, caller_role, actor_scope, bound_vals, helpers))
                if sql_op in ("INSERT", "UPDATE"):
                    chk_sql = pol.with_check_sql or pol.using_sql
                    if chk_sql:
                        checks.append(_eval_sql_expr_for_compat(chk_sql, schema, actor_uid, caller_role, actor_scope, bound_vals, helpers))
                if not checks:
                    perm_passed = True
                    passed_msgs.append(f"policy '{pol.name}' ({sql_op})")
                    break
                if all(c is True for c in checks):
                    perm_passed = True
                    passed_msgs.append(f"policy '{pol.name}' ({sql_op})")
                    break
                if any(c is None for c in checks) and not any(c is False for c in checks):
                    perm_unknown = True

            if not perm_passed:
                if perm_unknown:
                    overall_skipped = f"Z3 RLS compatibility could not evaluate policy expression on '{tbl}' ({sql_op})."
                else:
                    overall_broken = f"Z3 RLS simulation denied client {sql_op} on '{tbl}' under role '{caller_role}' (no permissive policy satisfied)."
                    break

            for rpol in matching_rest:
                rchecks: List[Optional[bool]] = []
                if sql_op in ("SELECT", "DELETE", "UPDATE") and rpol.using_sql:
                    rchecks.append(_eval_sql_expr_for_compat(rpol.using_sql, schema, actor_uid, caller_role, actor_scope, bound_vals, helpers))
                if sql_op in ("INSERT", "UPDATE"):
                    rchk = rpol.with_check_sql or rpol.using_sql
                    if rchk:
                        rchecks.append(_eval_sql_expr_for_compat(rchk, schema, actor_uid, caller_role, actor_scope, bound_vals, helpers))
                if any(c is False for c in rchecks):
                    overall_broken = f"Z3 RLS simulation denied {sql_op} on '{tbl}' by restrictive policy '{rpol.name}'."
                    break
            if overall_broken:
                break

        if overall_broken:
            fl.replay_status = COMPAT_BROKEN
            fl.replay_details = overall_broken
        elif overall_skipped:
            fl.replay_status = COMPAT_SKIPPED
            fl.replay_details = overall_skipped
        else:
            fl.replay_status = COMPAT_PASS
            fl.replay_details = f"Z3 RLS simulation allowed client {op.upper()} on '{tbl}' ({', '.join(passed_msgs)})."


def run_hybrid_emulator_pass(
    verification_results: Optional[List[VerificationResult]] = None,
    compat_flows: Optional[List[Any]] = None,
    run_replay: bool = False,
    run_compat: bool = False,
    harness_dir: str = _CACHE_BASE,
    emulator_host: Optional[str] = None,
    firestore_batch_fn: Optional[
        Callable[[str, List[Dict[str, Any]]], Tuple[Dict[str, Tuple[str, str]], Optional[str]]]
    ] = None,
) -> None:
    """Executes exploit replay and/or app-flow compatibility checks in ONE batched emulator run per .rules file."""
    from .app_flow_extractor import COMPAT_BROKEN, COMPAT_ERROR, COMPAT_PASS, COMPAT_SKIPPED

    vr_list = list(verification_results or []) if run_replay else []
    cf_list = list(compat_flows or []) if run_compat else []

    fb_replay_by_file: Dict[str, List[VerificationResult]] = {}
    sql_replay_targets: List[VerificationResult] = []
    fb_compat_by_file: Dict[str, List[Any]] = {}
    sql_compat_flows: List[Any] = []

    for r in vr_list:
        if r.is_safe or r.status != "BUG FOUND (SAT)":
            continue
        if r.file_path and r.file_path.endswith(".rules"):
            fb_replay_by_file.setdefault(r.file_path, []).append(r)
        elif r.file_path and r.file_path.endswith(".sql"):
            sql_replay_targets.append(r)
        elif "Firestore" in (r.target_type or ""):
            fb_replay_by_file.setdefault(r.file_path or "", []).append(r)
        else:
            r.replay_status = REPLAY_SKIPPED
            r.replay_details = "Replay not supported for this target type."

    for fl in cf_list:
        rf = getattr(fl, "rules_file", None)
        if rf and str(rf).endswith(".sql"):
            sql_compat_flows.append(fl)
        elif rf:
            fb_compat_by_file.setdefault(str(rf), []).append(fl)
        else:
            fl.replay_status = COMPAT_SKIPPED
            fl.replay_details = "No target .rules file found for compatibility replay."

    all_fb_files = sorted(set(fb_replay_by_file.keys()) | set(fb_compat_by_file.keys()))
    for fpath in all_fb_files:
        f_replays = fb_replay_by_file.get(fpath, [])
        f_compats = fb_compat_by_file.get(fpath, [])

        if not fpath or not os.path.exists(fpath):
            for r in f_replays:
                r.replay_status = REPLAY_SKIPPED
                r.replay_details = f"Rules file unavailable on disk for emulator replay: '{fpath}'"
            for fl in f_compats:
                fl.replay_status = COMPAT_SKIPPED
                fl.replay_details = f"Rules file unavailable on disk for compatibility replay: '{fpath}'"
            continue

        try:
            rules_meta = _extract_rules_metadata(fpath)
        except Exception as exc:
            for r in f_replays:
                r.replay_status = REPLAY_ERROR
                r.replay_details = f"Failed to parse rules metadata for replay: {exc}"
            for fl in f_compats:
                fl.replay_status = COMPAT_ERROR
                fl.replay_details = f"Failed to parse rules metadata for compatibility replay: {exc}"
            continue

        combined_cases: List[Dict[str, Any]] = []
        replay_map: Dict[str, VerificationResult] = {}
        compat_map: Dict[str, Any] = {}
        compat_nonadmin_cids: Dict[str, str] = {}

        for idx, r in enumerate(f_replays):
            cid = f"replay:{idx}"
            tc, skip_reason = translate_counterexample_to_firestore_case(r, rules_meta, case_id=cid)
            if tc is None:
                r.replay_status = REPLAY_SKIPPED
                r.replay_details = skip_reason
            else:
                combined_cases.append(tc)
                replay_map[cid] = r

        for idx, fl in enumerate(f_compats):
            cid = f"compat:{idx}"
            tc, skip_reason = translate_app_flow_to_firestore_case(fl, rules_meta, case_id=cid)
            if tc is None:
                fl.replay_status = COMPAT_SKIPPED
                fl.replay_details = skip_reason
            else:
                combined_cases.append(tc)
                compat_map[cid] = fl
                if str(getattr(fl, "actor_scope", "self")).lower() in ("admin", "moderator") and str(getattr(fl, "expect", "allow")).lower() == "allow":
                    na_cid = f"compat_nonadmin:{idx}"
                    na_tc, _ = translate_app_flow_to_firestore_case(
                        fl,
                        rules_meta,
                        case_id=na_cid,
                        force_actor_scope="self",
                    )
                    if na_tc is not None:
                        combined_cases.append(na_tc)
                        compat_nonadmin_cids[cid] = na_cid

        if not combined_cases:
            continue

        if firestore_batch_fn is not None:
            outcomes, batch_err = firestore_batch_fn(fpath, combined_cases)
        else:
            outcomes, batch_err = _execute_firestore_replay_batch(
                fpath,
                combined_cases,
                harness_dir=harness_dir,
                emulator_host=emulator_host,
            )

        if batch_err:
            is_skip = batch_err.startswith(f"{REPLAY_SKIPPED}:")
            msg = batch_err.split(":", 1)[1].strip() if ":" in batch_err else batch_err
            for r in replay_map.values():
                r.replay_status = REPLAY_SKIPPED if is_skip else REPLAY_ERROR
                r.replay_details = msg
            for fl in compat_map.values():
                fl.replay_status = COMPAT_SKIPPED if is_skip else COMPAT_ERROR
                fl.replay_details = msg
            continue

        for cid, r in replay_map.items():
            if cid in outcomes:
                st, dt = outcomes[cid]
                r.replay_status = st
                r.replay_details = dt
            else:
                r.replay_status = REPLAY_ERROR
                r.replay_details = "No replay result returned by emulator harness for this case."

        for cid, fl in compat_map.items():
            if cid not in outcomes:
                fl.replay_status = COMPAT_ERROR
                fl.replay_details = "No compatibility result returned by emulator harness for this flow."
                continue
            raw_st, dt = outcomes[cid]
            expect = str(getattr(fl, "expect", "allow")).lower()
            if raw_st == REPLAY_CONFIRMED_EXPLOIT:
                if expect == "deny":
                    fl.replay_status = COMPAT_BROKEN
                    fl.replay_details = f"Expected PERMISSION_DENIED per lockfile app_flows, but engine allowed it: {dt}"
                else:
                    fl.replay_status = COMPAT_PASS
                    na_cid = compat_nonadmin_cids.get(cid)
                    if na_cid and na_cid in outcomes:
                        na_st, _ = outcomes[na_cid]
                        if na_st == REPLAY_BLOCKED_BY_ENGINE:
                            dt = f"{dt} (unprivileged caller properly denied)"
                        elif na_st == REPLAY_CONFIRMED_EXPLOIT:
                            dt = f"{dt} (note: unprivileged caller also permitted by rule)"
                    fl.replay_details = dt
            elif raw_st == REPLAY_BLOCKED_BY_ENGINE:
                if expect == "deny":
                    fl.replay_status = COMPAT_PASS
                    fl.replay_details = f"Denied by real engine as expected (expect: deny): {dt}"
                else:
                    fl.replay_status = COMPAT_BROKEN
                    fl.replay_details = dt
            elif raw_st == REPLAY_SKIPPED:
                fl.replay_status = COMPAT_SKIPPED
                fl.replay_details = dt
            else:
                fl.replay_status = COMPAT_ERROR
                fl.replay_details = dt

        # Resolve paired SetOptions(merge: true) upserts: if `update` on existing doc passed, missing-doc `create` denial is not a broken flow
        passed_merge_groups = {
            getattr(fl, "merge_group", None)
            for fl in compat_map.values()
            if getattr(fl, "merge_group", None)
            and str(getattr(fl, "operation", "")).lower() == "update"
            and fl.replay_status == COMPAT_PASS
        }
        if passed_merge_groups:
            for fl in compat_map.values():
                if (
                    fl.replay_status == COMPAT_BROKEN
                    and getattr(fl, "is_merge_set", False)
                    and str(getattr(fl, "operation", "")).lower() == "create"
                    and getattr(fl, "merge_group", None) in passed_merge_groups
                    and str(getattr(fl, "expect", "allow")).lower() == "allow"
                ):
                    fl.replay_status = COMPAT_PASS
                    fl.replay_details = f"Merge upsert passed via UPDATE on existing doc ({fl.replay_details})"

    if run_replay:
        _replay_postgres_results(sql_replay_targets)
    if run_compat:
        _run_postgres_compat_flows(sql_compat_flows)


def replay_verification_results(
    results: List[VerificationResult],
    harness_dir: str = _CACHE_BASE,
    emulator_host: Optional[str] = None,
    firestore_batch_fn: Optional[
        Callable[[str, List[Dict[str, Any]]], Tuple[Dict[str, Tuple[str, str]], Optional[str]]]
    ] = None,
) -> List[VerificationResult]:
    """Replays all Z3 BUG FOUND (SAT) counterexamples against real Firestore/PostgreSQL engines in batches."""
    run_hybrid_emulator_pass(
        verification_results=results,
        run_replay=True,
        run_compat=False,
        harness_dir=harness_dir,
        emulator_host=emulator_host,
        firestore_batch_fn=firestore_batch_fn,
    )
    return results


def run_app_compatibility_suite(
    flows: List[Any],
    harness_dir: str = _CACHE_BASE,
    emulator_host: Optional[str] = None,
    firestore_batch_fn: Optional[
        Callable[[str, List[Dict[str, Any]]], Tuple[Dict[str, Tuple[str, str]], Optional[str]]]
    ] = None,
) -> List[Any]:
    """Executes extracted app flows in a single batched Firestore/Postgres compatibility pass."""
    run_hybrid_emulator_pass(
        compat_flows=flows,
        run_replay=False,
        run_compat=True,
        harness_dir=harness_dir,
        emulator_host=emulator_host,
        firestore_batch_fn=firestore_batch_fn,
    )
    return flows
