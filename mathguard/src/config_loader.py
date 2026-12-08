"""Configuration and Lockfile Loader for MathGuard (.mathguard.yml).

Allows developers and security teams to review, lock, and customize synthesized
Universal Laws, AI-inferred invariants, and explicit policies in a version-controlled
YAML configuration file.
"""

from dataclasses import asdict
import glob
import hashlib
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import yaml

import sqlglot

from .universal_laws import InvariantSpec
from .repo_scanner import IGNORED_DIRS, normalize_entity_name

logger = logging.getLogger("mathguard.config")


DEFAULT_LOCKFILE_NAME = ".mathguard.yml"


def compute_policy_hash(rule_sql: Optional[str]) -> Optional[str]:
    """Computes deterministic 16-char SHA-256 hash prefix for a policy rule expression."""
    cleaned = (rule_sql or "").strip()
    if not cleaned:
        return None
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]


def _canonical_lockfile_op(op_text: Optional[str]) -> str:
    low = (op_text or "read").strip().lower()
    if low in ("read", "get", "list", "select") or "(read)" in low or "(get)" in low or "(list)" in low:
        return "read"
    if "(create)" in low or "create" == low:
        return "create"
    if "(update)" in low or "update" == low:
        return "update"
    if "(delete)" in low or "delete" == low:
        return "delete"
    if "(write)" in low or "write" == low:
        return "write"
    return low


def _lockfile_rule_sort_key(rec: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
    return (
        str(rec.get("file", "") or "").replace("\\", "/").lower(),
        str(rec.get("target", "") or ""),
        str(rec.get("operation", "") or "").lower(),
        str(rec.get("access_pattern", "") or ""),
        str(rec.get("invariant", "") or ""),
    )


def load_lockfile(lockfile_path: str = DEFAULT_LOCKFILE_NAME) -> Dict[str, Any]:
    """Loads the .mathguard.yml lockfile if present; returns empty config dict if missing."""
    if not os.path.exists(lockfile_path):
        return {"version": "1.0", "rules": []}

    try:
        with open(lockfile_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"version": "1.0", "rules": []}


def save_lockfile(
    lockfile_path: str,
    rules_data: List[Dict[str, Any]],
    app_mode: Optional[str] = None,
) -> None:
    """Saves formatted rules data deterministically into `.mathguard.yml`, preserving extra config keys."""
    existing = load_lockfile(lockfile_path) if os.path.exists(lockfile_path) else {}
    mode_to_save = app_mode or existing.get("app_mode")

    content: Dict[str, Any] = {
        "version": str(existing.get("version", "1.0")),
        "description": existing.get("description", "MathGuard Formal Verification Rule Lockfile"),
    }
    if mode_to_save:
        content["app_mode"] = mode_to_save
    if existing.get("app_flows"):
        content["app_flows"] = existing["app_flows"]
    if existing.get("backend_public_endpoints"):
        eps = existing["backend_public_endpoints"]
        content["backend_public_endpoints"] = sorted(eps) if isinstance(eps, list) and all(isinstance(x, str) for x in eps) else eps

    for k, v in sorted(existing.items()):
        if k not in ("version", "description", "app_mode", "app_flows", "backend_public_endpoints", "rules"):
            content[k] = v

    sorted_rules = sorted(list(rules_data or []), key=_lockfile_rule_sort_key)
    content["rules"] = sorted_rules
    parent_dir = os.path.dirname(os.path.abspath(lockfile_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    with open(lockfile_path, "w", encoding="utf-8") as f:
        yaml.dump(content, f, default_flow_style=False, sort_keys=False, allow_unicode=True)


def get_approved_patterns(lockfile_path: str = DEFAULT_LOCKFILE_NAME) -> Dict[str, Dict[str, Any]]:
    """Retrieves all approved access patterns (e.g. public_read_owner_write) from .mathguard.yml."""
    config = load_lockfile(lockfile_path)
    rules = config.get("rules", [])
    approved: Dict[str, Dict[str, Any]] = {}

    for r in rules:
        if not r.get("enabled", True):
            continue
        if r.get("approved") or r.get("access_pattern"):
            target = r.get("target", "")
            if target:
                approved[target] = r

    return approved


def approve_pattern_in_lockfile(
    lockfile_path: str,
    file_path: str,
    target: str,
    operation: str = "read",
    pattern_type: str = "public_read_owner_write",
    app_mode: Optional[str] = None,
    rule_sql: Optional[str] = None,
) -> None:
    """Records an approved access pattern in .mathguard.yml without manual YAML editing, with rule text hashing."""
    config = load_lockfile(lockfile_path)
    rules = list(config.get("rules", []))
    base_dir = os.path.dirname(os.path.abspath(lockfile_path)) if lockfile_path else os.getcwd()
    try:
        rel_file = os.path.relpath(file_path, base_dir).replace("\\", "/") if os.path.exists(file_path) else file_path.replace("\\", "/")
    except ValueError:
        rel_file = file_path.replace("\\", "/")
    rule_hash = compute_policy_hash(rule_sql)
    canon_op = _canonical_lockfile_op(operation)

    updated = False
    for r in rules:
        if r.get("target") == target and _canonical_lockfile_op(r.get("operation")) == canon_op:
            r["file"] = rel_file
            r["access_pattern"] = pattern_type
            r["approved"] = True
            r["enabled"] = True
            r["source"] = "REVIEW"
            r["description"] = f"Approved {pattern_type} via MathGuard Review"
            if rule_hash:
                r["rule_hash"] = rule_hash
            updated = True
            break

    if not updated:
        record: Dict[str, Any] = {
            "file": rel_file,
            "target": target,
            "operation": canon_op,
            "access_pattern": pattern_type,
            "approved": True,
            "enabled": True,
            "source": "REVIEW",
            "description": f"Approved {pattern_type} via MathGuard Review",
        }
        if rule_hash:
            record["rule_hash"] = rule_hash
        rules.append(record)

    mode_to_use = app_mode or config.get("app_mode")
    save_lockfile(lockfile_path, rules, app_mode=mode_to_use)


def update_lockfile_non_destructive(
    lockfile_path: str,
    results: List[Any],
    app_mode: Optional[str] = None,
    accept_needs_confirmation: bool = False,
) -> int:
    """Non-destructively updates `.mathguard.yml` with confirmed public-read patterns & rule hashes.

    Preserves existing `app_flows`, `backend_public_endpoints`, custom invariants, and
    unrelated rules in deterministic sorted order for minimal git diffs.
    """
    from .policy_classifier import (
        SEVERITY_APPROVED_PUBLIC_READ,
        SEVERITY_CRITICAL,
        SEVERITY_NEEDS_CONFIRMATION,
        is_read_operation,
        is_write_operation,
    )

    config = load_lockfile(lockfile_path) if os.path.exists(lockfile_path) else {"version": "1.0", "rules": []}
    existing_rules: List[Dict[str, Any]] = [dict(r) for r in (config.get("rules", []) or []) if isinstance(r, dict)]
    base_dir = os.path.dirname(os.path.abspath(lockfile_path)) if lockfile_path else os.getcwd()

    # Never approve reads for entities that still have unsafe companion writes
    unsafe_write_entities: Set[str] = set()
    for r in results:
        if (
            not getattr(r, "is_safe", False)
            and getattr(r, "replay_status", None) != "BLOCKED_BY_ENGINE"
            and getattr(r, "severity", None) == SEVERITY_CRITICAL
            and is_write_operation(r)
        ):
            unsafe_write_entities.add(normalize_entity_name(getattr(r, "table_name", "")))

    updated_count = 0
    seen_targets: Set[Tuple[str, str]] = set()

    for r in results:
        sev = getattr(r, "severity", "")
        leaked = getattr(r, "sensitive_fields_leaked", None)
        is_candidate = False
        if sev == SEVERITY_APPROVED_PUBLIC_READ:
            is_candidate = True
        elif (
            accept_needs_confirmation
            and sev == SEVERITY_NEEDS_CONFIRMATION
            and is_read_operation(r)
            and not is_write_operation(r)
            and not leaked
        ):
            is_candidate = True

        if not is_candidate:
            continue

        entity = normalize_entity_name(getattr(r, "table_name", ""))
        if entity in unsafe_write_entities:
            continue

        target = getattr(r, "table_name", "")
        canon_op = _canonical_lockfile_op(getattr(r, "operation", None) or "read")
        if (target, canon_op) in seen_targets:
            continue
        seen_targets.add((target, canon_op))

        raw_file = getattr(r, "file_path", "") or ""
        try:
            rel_file = os.path.relpath(raw_file, base_dir).replace("\\", "/") if raw_file and os.path.exists(raw_file) else raw_file.replace("\\", "/")
        except ValueError:
            rel_file = raw_file.replace("\\", "/")

        rule_hash = compute_policy_hash(getattr(r, "policy_sql", None))
        sup_info = getattr(r, "suppression", None)
        desc = "Approved public_read_owner_write via MathGuard"
        if isinstance(sup_info, dict) and sup_info.get("status") == "applied":
            desc = f"Approved via mathguard-allow ({sup_info.get('category', 'public-read')}): {sup_info.get('reason', '')}"

        matched_rec = None
        for rec in existing_rules:
            if rec.get("target") == target and _canonical_lockfile_op(rec.get("operation")) == canon_op:
                matched_rec = rec
                break

        if matched_rec is not None:
            changed = (
                not matched_rec.get("approved", False)
                or matched_rec.get("access_pattern") != "public_read_owner_write"
                or (rule_hash is not None and matched_rec.get("rule_hash") != rule_hash)
            )
            matched_rec["file"] = rel_file or matched_rec.get("file", "")
            matched_rec["access_pattern"] = "public_read_owner_write"
            matched_rec["approved"] = True
            matched_rec["enabled"] = True
            if not matched_rec.get("invariant"):
                matched_rec["source"] = matched_rec.get("source") or "REVIEW"
                matched_rec["description"] = desc
            if rule_hash:
                matched_rec["rule_hash"] = rule_hash
            if changed:
                updated_count += 1
        else:
            rec: Dict[str, Any] = {
                "file": rel_file,
                "target": target,
                "operation": canon_op,
                "access_pattern": "public_read_owner_write",
                "approved": True,
                "enabled": True,
                "source": "REVIEW",
                "description": desc,
            }
            if rule_hash:
                rec["rule_hash"] = rule_hash
            existing_rules.append(rec)
            updated_count += 1

    mode_to_use = app_mode or config.get("app_mode")
    save_lockfile(lockfile_path, existing_rules, app_mode=mode_to_use)
    return updated_count


def get_locked_invariants_for_file(
    file_path: str,
    lockfile_path: str = DEFAULT_LOCKFILE_NAME,
    skip_auto_laws: bool = False,
) -> List[InvariantSpec]:
    """Retrieves and parses enabled locked invariants for a specific file from .mathguard.yml."""
    config = load_lockfile(lockfile_path)
    rules = config.get("rules", [])
    if not rules:
        return []

    norm_target_file = os.path.normpath(file_path).lower()
    base_target_file = os.path.basename(file_path).lower()

    matched_specs: List[InvariantSpec] = []
    is_rules_file = file_path.endswith(".rules")
    rules_helper_functions: Dict[str, Any] = {}
    if is_rules_file and os.path.exists(file_path):
        try:
            from .firebase_loader import parse_firestore_functions

            with open(file_path, "r", encoding="utf-8", errors="ignore") as rf:
                rules_helper_functions = parse_firestore_functions(rf.read())
        except Exception:
            rules_helper_functions = {}

    for r in rules:
        if not r.get("enabled", True):
            continue

        rule_file = r.get("file", "")
        norm_rf = os.path.normpath(rule_file).lower()
        base_rf = os.path.basename(rule_file).lower()

        # Match by exact path, relative path, or basename only if rule_file has no directory prefix
        matched = False
        if norm_rf == norm_target_file:
            matched = True
        elif os.path.isabs(rule_file) and os.path.abspath(rule_file).lower() == os.path.abspath(file_path).lower():
            matched = True
        elif os.path.dirname(rule_file) == "" and base_rf == base_target_file:
            matched = True
        elif norm_target_file.endswith(os.sep + norm_rf) or norm_rf.endswith(os.sep + norm_target_file):
            matched = True

        if not matched:
            continue

        inv_str = r.get("invariant")
        if not inv_str:
            continue

        target = r.get("target", "")
        op = r.get("operation")
        source = r.get("source", "LOCKFILE")
        if skip_auto_laws and str(source or "").strip().upper().startswith("AUTO-LAW:"):
            continue
        desc = r.get("description", "Locked safety invariant from .mathguard.yml")

        plain_en = r.get("plain_english")
        evidence = r.get("evidence")

        if is_rules_file:
            from .firebase_loader import ExprParser, tokenize_expr, inline_functions, check_inlined_helper_errors

            try:
                ast_node = ExprParser(tokenize_expr(inv_str)).parse()
                if rules_helper_functions:
                    if check_inlined_helper_errors(ast_node, rules_helper_functions):
                        continue
                    ast_node = inline_functions(ast_node, rules_helper_functions)
                matched_specs.append(
                    InvariantSpec(
                        target=target,
                        operation=op,
                        expression_str=inv_str,
                        expression_ast=ast_node,
                        source=source,
                        description=desc,
                        plain_english=plain_en,
                        evidence=evidence,
                    )
                )
            except Exception:
                continue
        else:
            try:
                ast_node = sqlglot.parse_one(inv_str, read="postgres")
                matched_specs.append(
                    InvariantSpec(
                        target=target,
                        operation=op or "RLS Policy",
                        expression_str=inv_str,
                        expression_ast=ast_node,
                        source=source,
                        description=desc,
                        plain_english=plain_en,
                        evidence=evidence,
                    )
                )
            except Exception:
                continue

    return matched_specs


def init_lockfile(
    targets: List[str],
    lockfile_path: str = DEFAULT_LOCKFILE_NAME,
    use_ai: bool = True,
    app_mode: Optional[str] = None,
) -> int:
    """Discovers all rules in targets, synthesizes universal/AI laws, and writes .mathguard.yml.

    Returns the number of locked rules generated.
    """
    from .schema_loader import extract_invariant, extract_schemas, parse_sql_file
    from .firebase_loader import parse_firestore_rules
    from .universal_laws import generate_firestore_universal_laws, generate_sql_universal_laws
    from .ai_invariants import generate_ai_invariants

    files_to_process: List[str] = []
    for t in targets:
        if os.path.isdir(t):
            abs_dir = os.path.abspath(t)
            for root, dirs, files in os.walk(abs_dir):
                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
                for fname in files:
                    ext = os.path.splitext(fname)[1].lower()
                    if ext in (".sql", ".rules"):
                        files_to_process.append(os.path.join(root, fname))
        elif os.path.isfile(t):
            files_to_process.append(t)

    all_rule_records: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, Optional[str], str]] = set()

    for fpath in files_to_process:
        rel_path = os.path.relpath(fpath) if os.path.exists(fpath) else fpath
        with open(fpath, "r", encoding="utf-8") as f:
            content = f.read()

        if fpath.endswith(".rules"):
            from .firebase_loader import build_firebase_targets

            fb_targets, _ = build_firebase_targets(
                file_path=fpath,
                content=content,
                auto_laws=True,
                use_ai=use_ai,
                lockfile_path=None,
                allow_live_ai_repair=bool(use_ai),
            )
            for fbt in fb_targets:
                if fbt.status_override == "UNVERIFIED":
                    continue
                key = (rel_path, fbt.path, fbt.operation, fbt.invariant_sql)
                if key not in seen_keys:
                    seen_keys.add(key)
                    all_rule_records.append(
                        {
                            "file": rel_path,
                            "target": fbt.path,
                            "operation": fbt.operation,
                            "invariant": fbt.invariant_sql,
                            "source": fbt.source,
                            "description": fbt.description,
                            "enabled": True,
                        }
                    )

        else:
            # SQL File
            # 1. Explicit comments
            exp_ast, exp_sql = extract_invariant(content)
            schemas = extract_schemas(content)
            table_name = list(schemas.keys())[0] if schemas else "target_table"
            schema = schemas.get(table_name, {})

            if exp_ast and exp_sql:
                key = (rel_path, table_name, "RLS Policy", exp_sql)
                if key not in seen_keys:
                    seen_keys.add(key)
                    all_rule_records.append(
                        {
                            "file": rel_path,
                            "target": table_name,
                            "operation": "RLS Policy",
                            "invariant": exp_sql,
                            "source": "EXPLICIT",
                            "description": "Explicit -- INVARIANT comment from SQL header",
                            "enabled": True,
                        }
                    )

            # 2. Universal Laws
            sql_laws = generate_sql_universal_laws(
                table_name=table_name,
                schema=schema,
                policy_ast=None,
                policy_sql=content,
            )
            for law in sql_laws:
                key = (rel_path, law.target, law.operation, law.expression_str)
                if key not in seen_keys:
                    seen_keys.add(key)
                    all_rule_records.append(
                        {
                            "file": rel_path,
                            "target": law.target,
                            "operation": law.operation,
                            "invariant": law.expression_str,
                            "source": law.source,
                            "description": law.description,
                            "enabled": True,
                        }
                    )

            # 3. AI Inferred (if enabled, reconciled against Universal Laws)
            if use_ai:
                from .ai_invariants import query_llm

                ai_invs = generate_ai_invariants(content, file_type="sql")
                try:
                    sql_targets_for_reconcile = parse_sql_file(fpath, auto_laws=True, use_ai=False, lockfile_path=None)
                    repair_fn = query_llm if (os.environ.get("GEMINI_API_KEY") or os.environ.get("OPENROUTER_API_KEY")) else None
                    ai_invs = _reconcile_sql_ai_specs(ai_invs, sql_targets_for_reconcile, llm_fn=repair_fn)
                except Exception:
                    pass
                for ai_inv in ai_invs:
                    key = (rel_path, ai_inv.target, ai_inv.operation, ai_inv.expression_str)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        all_rule_records.append(
                            {
                                "file": rel_path,
                                "target": ai_inv.target,
                                "operation": ai_inv.operation,
                                "invariant": ai_inv.expression_str,
                                "source": ai_inv.source,
                                "description": ai_inv.description,
                                "enabled": True,
                            }
                        )

    if not app_mode and files_to_process:
        from .app_profiler import profile_application
        from .repo_scanner import extract_entities_from_targets
        scan_dir = os.path.dirname(files_to_process[0])
        ents = extract_entities_from_targets(files_to_process)
        prof = profile_application(scan_dir, target_entities=ents, lockfile_path=lockfile_path)
        app_mode = prof.mode

    save_lockfile(lockfile_path, all_rule_records, app_mode=app_mode)
    return len(all_rule_records)


def _match_sql_base_target(inv: InvariantSpec, sql_targets: List[Any]) -> Optional[Any]:
    """Selects the matching SQL PolicyTarget for an AI invariant."""
    if not sql_targets:
        return None
    table_matches = [st for st in sql_targets if st.table_name.lower() == inv.target.lower()]
    if not table_matches:
        table_matches = [sql_targets[0]]
    inv_op_upper = (inv.operation or "").upper()
    exact_op_matches = [
        st for st in table_matches
        if inv_op_upper and (
            inv_op_upper in (st.target_type or "").upper()
            or (st.operation and st.operation.upper() in inv_op_upper)
        )
    ]
    return exact_op_matches[0] if exact_op_matches else table_matches[0]


def _reconcile_sql_ai_specs(
    matched_ai: List[InvariantSpec],
    sql_targets: List[Any],
    llm_fn: Optional[Any] = None,
) -> List[InvariantSpec]:
    """Repairs or drops SQL AI-INFERRED specs that falsely contradict passing RBAC Universal Laws."""
    if not matched_ai or not sql_targets:
        return list(matched_ai)

    from .ai_invariants import attempt_semantic_invariant_repair, check_ai_sql_contradiction
    from .schema_loader import PolicyTarget
    from .verifier import verify_target

    law_cache: Dict[int, bool] = {}
    accepted: List[InvariantSpec] = []

    for inv in matched_ai:
        base_target = _match_sql_base_target(inv, sql_targets)
        if base_target is None:
            continue

        st = PolicyTarget(
            file_path=base_target.file_path,
            table_name=base_target.table_name,
            schema=base_target.schema,
            policy_expr=base_target.policy_expr,
            policy_sql=base_target.policy_sql,
            invariant_expr=inv.expression_ast,
            invariant_sql=inv.expression_str,
            target_type=base_target.target_type,
            policy_name=base_target.policy_name,
            source=inv.source,
            description=inv.description,
            plain_english=inv.plain_english,
            evidence=inv.evidence,
            operation=base_target.operation,
            clause=base_target.clause,
            roles=base_target.roles,
        )
        res = verify_target(st)
        if res.is_safe:
            accepted.append(inv)
            continue

        if res.status != "BUG FOUND (SAT)":
            accepted.append(inv)
            continue

        matching_laws = [
            lt for lt in sql_targets
            if lt.table_name.lower() == base_target.table_name.lower()
            and lt.clause == base_target.clause
            and (
                lt.operation == base_target.operation
                or base_target.operation == "ALL"
                or lt.operation == "ALL"
            )
            and str(lt.source or "").startswith("AUTO-LAW:")
        ]
        if not matching_laws:
            accepted.append(inv)
            continue

        laws_safe = True
        for lt in matching_laws:
            lid = id(lt)
            if lid not in law_cache:
                law_cache[lid] = verify_target(lt).is_safe
            if not law_cache[lid]:
                laws_safe = False
                break

        if not laws_safe:
            accepted.append(inv)
            continue

        is_contradiction, reason = check_ai_sql_contradiction(
            base_target.policy_expr,
            inv.expression_ast,
            schema=base_target.schema,
        )
        if not is_contradiction:
            accepted.append(inv)
            continue

        accepted_repaired: Optional[InvariantSpec] = None
        if llm_fn is not None:
            rep_inv = attempt_semantic_invariant_repair(
                broken_spec=inv,
                policy_sql=base_target.policy_sql,
                counterexample=res.counterexample,
                file_type="sql",
                llm_fn=llm_fn,
                sql_schema=base_target.schema,
                contradiction_reason=reason,
            )
            if rep_inv is not None:
                rep_st = PolicyTarget(
                    file_path=base_target.file_path,
                    table_name=base_target.table_name,
                    schema=base_target.schema,
                    policy_expr=base_target.policy_expr,
                    policy_sql=base_target.policy_sql,
                    invariant_expr=rep_inv.expression_ast,
                    invariant_sql=rep_inv.expression_str,
                    target_type=base_target.target_type,
                    policy_name=base_target.policy_name,
                    source=rep_inv.source,
                    description=rep_inv.description,
                    plain_english=rep_inv.plain_english,
                    evidence=rep_inv.evidence,
                    operation=base_target.operation,
                    clause=base_target.clause,
                    roles=base_target.roles,
                )
                rep_res = verify_target(rep_st)
                if rep_res.is_safe:
                    accepted_repaired = rep_inv
                else:
                    still_contra, _ = check_ai_sql_contradiction(
                        base_target.policy_expr,
                        rep_inv.expression_ast,
                        schema=base_target.schema,
                    )
                    if not still_contra:
                        accepted_repaired = rep_inv

        if accepted_repaired is not None:
            accepted.append(accepted_repaired)
        else:
            logger.info(
                "Dropping partial SQL AI-INFERRED invariant on %s (%s) — %s",
                base_target.table_name,
                base_target.target_type,
                reason,
            )

    return accepted


def discover_and_verify_repository(
    repo_dir: str,
    lockfile_path: Optional[str] = None,
    use_ai: bool = True,
    custom_llm_fn: Optional[Any] = None,
    replay: bool = False,
) -> Tuple[List[Any], int, Any]:
    """Scans the repository, discovers AI invariants and universal laws, runs Z3 verification,
    and saves all discovered rules to .mathguard.yml.
    Returns (results, num_rules_locked, bundle).
    """
    import hashlib
    from .repo_scanner import scan_repository
    from .ai_invariants import generate_codebase_invariants
    from .verifier import verify_target, VerificationResult
    from .schema_loader import (
        PolicyTarget,
        collect_sql_helper_functions,
        collect_sql_policy_tables,
        collect_sql_repo_state,
        extract_schemas,
        parse_sql_file,
    )
    from .firebase_loader import (
        build_firebase_targets,
        match_rule_path_to_target,
        parse_firestore_rules_full,
        verify_firebase_target,
    )

    bundle = scan_repository(repo_dir)
    target_lockfile = lockfile_path or os.path.join(bundle.repo_dir, DEFAULT_LOCKFILE_NAME)

    if not bundle.target_files:
        return [], 0, bundle

    existing_cfg = load_lockfile(target_lockfile) if os.path.exists(target_lockfile) else {}
    existing_approved: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for r in existing_cfg.get("rules", []):
        if r.get("enabled", True) and (r.get("approved") or r.get("access_pattern")) and r.get("target"):
            raw_op = (r.get("operation") or "read").lower()
            canon_op = "read" if raw_op in ("read", "get", "list") else raw_op
            existing_approved[(r.get("target", ""), canon_op)] = r

    # 1. Infer AI invariants using whole-codebase context
    ai_invariants: List[InvariantSpec] = []
    has_api_keys = bool(
        os.environ.get("GEMINI_API_KEY")
        or os.environ.get("OPENROUTER_API_KEY")
        or custom_llm_fn
    )

    if use_ai and has_api_keys:
        ai_invariants = generate_codebase_invariants(
            bundle_context=bundle.formatted_context,
            target_files=bundle.target_files,
            custom_llm_fn=custom_llm_fn,
        )

    # 2. Formally verify every target file
    all_results: List[VerificationResult] = []
    locked_records: List[Dict[str, Any]] = []
    seen_locked: Set[Tuple[str, str, str, str]] = set()
    repo_ctx = {
        "entity_classifications": getattr(bundle, "entity_classifications", {}),
        "sensitive_fields": getattr(bundle, "sensitive_fields_by_entity", {}),
    }

    sql_context_files = [tf for tf in bundle.target_files if tf.lower().endswith(".sql")]
    repo_policy_tables = collect_sql_policy_tables(sql_context_files) if sql_context_files else set()
    repo_helper_functions = collect_sql_helper_functions(sql_context_files) if sql_context_files else {}
    repo_sql_state = collect_sql_repo_state(sql_context_files) if sql_context_files else None

    for tf in bundle.target_files:
        rel_path = os.path.relpath(tf, bundle.repo_dir)
        with open(tf, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        if tf.endswith(".rules"):
            _, _, allow_rules = parse_firestore_rules_full(content, file_path=tf)
            matched_ai = [
                inv for inv in ai_invariants
                if (inv.file_path and os.path.basename(inv.file_path) == os.path.basename(tf))
                or any(
                    r.path == inv.target or match_rule_path_to_target(r.path, inv.target) is not None
                    for r in allow_rules
                )
            ]

            fb_targets, _ = build_firebase_targets(
                file_path=tf,
                content=content,
                auto_laws=True,
                use_ai=False,
                lockfile_path=None,
                extra_specs=matched_ai,
                prefer_ai_on_dedup=True,
                repo_context=repo_ctx,
                custom_llm_fn=custom_llm_fn,
                allow_live_ai_repair=bool(use_ai and has_api_keys and custom_llm_fn is None),
            )

            for fbt in fb_targets:
                res = verify_firebase_target(fbt)
                all_results.append(res)
                if fbt.status_override == "UNVERIFIED":
                    continue
                key = (rel_path, fbt.path, fbt.operation, fbt.invariant_sql)
                if key not in seen_locked:
                    seen_locked.add(key)
                    locked_records.append({
                        "file": rel_path,
                        "target": fbt.path,
                        "operation": fbt.operation,
                        "invariant": fbt.invariant_sql,
                        "source": fbt.source,
                        "description": fbt.description or "",
                        "plain_english": fbt.plain_english or "",
                        "evidence": fbt.evidence or "",
                        "enabled": True,
                    })

        else:
            # SQL File
            try:
                schemas = extract_schemas(content)
                sql_targets = parse_sql_file(
                    tf,
                    auto_laws=True,
                    use_ai=False,
                    lockfile_path=None,
                    repo_policy_tables=repo_policy_tables,
                    extra_helper_functions=repo_helper_functions,
                    repo_sql_state=repo_sql_state,
                )
                known_tables = {t.lower() for t in schemas.keys()} | {st.table_name.lower() for st in sql_targets}
                matched_ai = [
                    inv for inv in ai_invariants
                    if (inv.file_path and os.path.basename(inv.file_path) == os.path.basename(tf))
                    or (inv.target.lower() in known_tables)
                ]

                verified_sql_keys: Set[Tuple[str, str, str]] = set()
                if matched_ai and sql_targets:
                    from .ai_invariants import query_llm
                    sql_repair_fn = custom_llm_fn or (query_llm if (use_ai and has_api_keys and custom_llm_fn is None) else None)
                    matched_ai = _reconcile_sql_ai_specs(matched_ai, sql_targets, llm_fn=sql_repair_fn)
                if matched_ai and sql_targets:
                    for inv in matched_ai:
                        base_target = _match_sql_base_target(inv, sql_targets)
                        if base_target is None:
                            continue
                        st = PolicyTarget(
                            file_path=tf,
                            table_name=base_target.table_name,
                            schema=base_target.schema,
                            policy_expr=base_target.policy_expr,
                            policy_sql=base_target.policy_sql,
                            invariant_expr=inv.expression_ast,
                            invariant_sql=inv.expression_str,
                            target_type=base_target.target_type,
                            policy_name=base_target.policy_name,
                            source=inv.source,
                            description=inv.description,
                            plain_english=inv.plain_english,
                            evidence=inv.evidence,
                            operation=base_target.operation,
                            clause=base_target.clause,
                            roles=base_target.roles,
                        )
                        res = verify_target(st)
                        all_results.append(res)
                        vkey = (st.table_name.lower(), (st.target_type or "").lower(), st.invariant_sql.strip().lower())
                        verified_sql_keys.add(vkey)
                        verified_sql_keys.add((st.table_name.lower(), "*", st.invariant_sql.strip().lower()))
                        key = (rel_path, st.table_name, st.target_type, inv.expression_str)
                        if key not in seen_locked:
                            seen_locked.add(key)
                            locked_records.append({
                                "file": rel_path,
                                "target": st.table_name,
                                "operation": base_target.target_type,
                                "invariant": inv.expression_str,
                                "source": inv.source,
                                "description": inv.description or "",
                                "plain_english": inv.plain_english or "",
                                "evidence": inv.evidence or "",
                                "enabled": True,
                            })

                for st in sql_targets:
                    vkey_specific = (st.table_name.lower(), (st.target_type or "").lower(), st.invariant_sql.strip().lower())
                    vkey_any = (st.table_name.lower(), "*", st.invariant_sql.strip().lower())
                    if vkey_specific in verified_sql_keys or vkey_any in verified_sql_keys:
                        continue
                    verified_sql_keys.add(vkey_specific)
                    res = verify_target(st)
                    all_results.append(res)
                    key = (rel_path, st.table_name, st.target_type, st.invariant_sql)
                    if key not in seen_locked:
                        seen_locked.add(key)
                        locked_records.append({
                            "file": rel_path,
                            "target": st.table_name,
                            "operation": st.target_type,
                            "invariant": st.invariant_sql,
                            "source": st.source,
                            "description": st.description or "",
                            "plain_english": st.plain_english or "",
                            "evidence": st.evidence or "",
                            "enabled": True,
                        })
            except Exception:
                continue

    # Preserve valid approved review patterns from any existing lockfile if rule hash hasn't changed
    if existing_approved:
        for (pat_target, pat_op), pat_meta in existing_approved.items():
            locked_hash = pat_meta.get("rule_hash")
            op_results = [
                r for r in all_results
                if r.table_name == pat_target and (
                    (pat_op == "read" and (r.operation or "").lower() in ("read", "get", "list"))
                    or (r.operation or "").lower() == pat_op
                    or pat_op in (r.target_type or "").lower()
                )
            ]
            matching_results = op_results or [r for r in all_results if r.table_name == pat_target]
            if locked_hash and matching_results:
                hash_still_valid = any(
                    compute_policy_hash(r.policy_sql) == locked_hash
                    for r in matching_results
                )
                if not hash_still_valid:
                    continue
            merged = False
            for rec in locked_records:
                rec_op = (rec.get("operation") or "").lower()
                if rec.get("target") == pat_target and (
                    rec_op == pat_op
                    or (pat_op == "read" and rec_op in ("read", "get", "list"))
                ):
                    rec["approved"] = bool(pat_meta.get("approved", True))
                    rec["access_pattern"] = pat_meta.get("access_pattern", "public_read_owner_write")
                    if locked_hash:
                        rec["rule_hash"] = locked_hash
                    if pat_meta.get("source") == "REVIEW":
                        rec["source"] = "REVIEW"
                        if pat_meta.get("description"):
                            rec["description"] = pat_meta["description"]
                    merged = True
                    break
            if not merged and not pat_meta.get("invariant"):
                locked_records.append(pat_meta)

    from .app_profiler import profile_application
    prof = profile_application(
        bundle.repo_dir,
        target_entities=bundle.discovered_entities,
        lockfile_path=target_lockfile,
        query_patterns_by_entity=bundle.query_patterns_by_entity,
    )
    save_lockfile(target_lockfile, locked_records, app_mode=prof.mode)
    if replay and all_results:
        from .emulator_runner import replay_verification_results
        replay_verification_results(all_results)
    return all_results, len(locked_records), bundle
