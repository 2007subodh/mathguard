"""Access-Pattern Classification & Severity Engine for MathGuard.

Categorizes detected Z3 verification violations into strict severity tiers:
- CRITICAL: Hard block (cross-user write/delete, financial tampering, admin escalation,
  unauthenticated private access, sensitive tables, or Mixed Public/Private Field Leaks).
- NEEDS_CONFIRMATION: Interactive review required (cross-user read on social/content
  tables/collections where NO sensitive fields exist, or unverified syntax).
- APPROVED_PUBLIC_READ: Verified safe public/social read pattern with mathematical
  safety lock verifying write/update/delete remain owner-locked.
- SAFE: Mathematically proven safe by Z3 (UNSAT).
"""

from dataclasses import dataclass
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .repo_scanner import normalize_entity_name
from .verifier import VerificationResult


SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_NEEDS_CONFIRMATION = "NEEDS_CONFIRMATION"
SEVERITY_APPROVED_PUBLIC_READ = "APPROVED_PUBLIC_READ"
SEVERITY_SAFE = "SAFE"
SEVERITY_UNVERIFIED = "UNVERIFIED"
SEVERITY_ERROR = "ERROR"


# Explicitly sensitive database entities (cross-user read is ALWAYS CRITICAL)
SENSITIVE_ENTITIES = {
    "wallets",
    "wallet",
    "payments",
    "payment",
    "orders",
    "order",
    "invoices",
    "invoice",
    "messages",
    "message",
    "chats",
    "chat",
    "dms",
    "dm",
    "private",
    "secrets",
    "secret",
    "admin",
    "admins",
    "billing",
    "cards",
    "card",
    "accounts",
    "account",
    "auth",
    "credentials",
    "transactions",
    "transaction",
}

# Known social and user-generated content entities
SOCIAL_ENTITIES = {
    "flashes",
    "flash",
    "stories",
    "story",
    "posts",
    "post",
    "reels",
    "reel",
    "feed",
    "feeds",
    "comments",
    "comment",
    "likes",
    "like",
    "profiles",
    "profile",
    "users",
    "user",
    "articles",
    "article",
    "blogs",
    "blog",
    "items",
    "item",
    "products",
    "product",
    "photos",
    "photo",
    "videos",
    "video",
    "content",
    "events",
    "event",
}


def is_write_operation(result: VerificationResult) -> bool:
    """Checks whether the verification result target represents a mutation (write, update, create, delete, insert)."""
    target_type = (result.target_type or "").lower()
    policy_name = (result.policy_name or "").lower()
    op = (result.operation or "").upper()

    # Explicit read operations are never write operations
    if op in ("READ", "GET", "LIST", "SELECT"):
        return False
    if any(f"({r})" in target_type for r in ("read", "get", "list", "select")) or any(f"allow {r}" in policy_name for r in ("read", "get", "list")):
        if not any(f"({w})" in target_type for w in ("write", "create", "update", "delete", "insert")) and not any(f"allow {w}" in policy_name for w in ("write", "create", "update", "delete", "insert")):
            return False

    if op in ("WRITE", "CREATE", "UPDATE", "DELETE", "INSERT"):
        return True

    if op == "ALL":
        # In SQL, FOR ALL covers mutations
        return True

    clause = (result.clause or "").upper()
    if clause in ("WITH CHECK", "UPDATE_MISSING_WITH_CHECK"):
        return True

    for w in ("write", "create", "update", "delete", "insert"):
        if f"({w})" in target_type or f"allow {w}" in target_type:
            return True
    if "with check" in target_type or "update missing with check" in target_type:
        return True

    for w in ("write", "create", "update", "delete", "insert"):
        if f"allow {w}" in policy_name or f"for {w}" in policy_name:
            return True

    policy_sql = (result.policy_sql or "").lower()
    for w in ("for all", "for insert", "for update", "for delete"):
        if w in policy_sql:
            return True

    return False


def is_read_operation(result: VerificationResult) -> bool:
    """Checks whether the verification result target represents a read operation (read, get, list, select)."""
    op = (result.operation or "").upper()
    if op in ("READ", "GET", "LIST", "SELECT"):
        return True

    target_type = (result.target_type or "").lower()
    policy_name = (result.policy_name or "").lower()
    policy_sql = (result.policy_sql or "").lower()

    for r in ("read", "get", "list"):
        if f"({r})" in target_type or f"allow {r}" in policy_name:
            return True

    if "for select" in policy_sql or "select" in target_type:
        return True

    return False


def is_financial_or_admin_tampering(result: VerificationResult) -> bool:
    """Checks whether a counterexample or target touches balances, finances, or privilege roles."""
    # Read-only policies checking isAdmin()/permissions guards are access controls, not tampering.
    if is_read_operation(result) and not is_write_operation(result):
        return False

    source_lower = (result.source or "").lower()
    if any(s in source_lower for s in ("balance_integrity", "no_privilege_escalation", "indirect_privilege_escalation")):
        return True

    keywords = (
        "balance",
        "withdraw_amount",
        "amount",
        "credit",
        "credits",
        "coins",
        "points",
        "is_admin",
        "isadmin",
        "role",
        "roles",
        "permission",
        "permissions",
        "superadmin",
        "issuperadmin",
    )
    kw_re = re.compile(r"\b(?:" + "|".join(keywords) + r")\b", re.IGNORECASE)
    inv_and_desc = f"{result.invariant_sql} {result.description or ''}"
    if kw_re.search(inv_and_desc):
        return True

    if result.counterexample:
        var_kw_re = re.compile(r"(?:^|_)(?:" + "|".join(keywords) + r")(?:$|_)", re.IGNORECASE)
        for k in result.counterexample:
            kl = k.lower()
            # Ignore external cross-resource admin/guard lookup variables (e.g. ref_users_..._isAdmin)
            if kl.startswith(("ref_", "has_ref_", "exists_", "in_auth_uid_in_ref_", "list_ref_")):
                continue
            if var_kw_re.search(kl):
                return True

    return False


def _is_gated_public_room_read(policy_sql: str) -> bool:
    """Checks if a read policy explicitly requires auth + membership unless a public/global room flag is true."""
    if not policy_sql:
        return False
    pl = policy_sql.lower()
    has_auth = "request.auth != null" in pl or "issignedin()" in pl
    has_membership = "request.auth.uid in " in pl or ".hasany([request.auth.uid])" in pl or "request.auth.uid ==" in pl
    has_public_flag = bool(
        re.search(r"==\s*['\"](?:global|public|open|community)['\"]", pl)
        or re.search(r"\b(?:ispublic|is_public|isglobal|is_global)\b[\s\S]{0,30}==\s*true", pl)
    )
    return has_auth and has_membership and has_public_flag


def classify_result(
    result: VerificationResult,
    sensitive_fields_by_entity: Optional[Dict[str, Set[str]]] = None,
    approved_patterns: Optional[Dict[str, Any]] = None,
    companion_write_safe: bool = True,
    app_mode: str = "general",
    query_patterns_by_entity: Optional[Dict[str, Set[str]]] = None,
    inline_suppression: Optional[Any] = None,
) -> Tuple[str, str, Optional[List[str]]]:
    """Classifies a VerificationResult into strict severity tiers."""
    if result.is_safe:
        if "DEFAULT DENY" in (result.status or "") and result.classification_reason:
            return (SEVERITY_SAFE, result.classification_reason, None)
        return (
            SEVERITY_SAFE,
            "Mathematically proven safe by Z3 SMT solver.",
            None,
        )

    if result.replay_status == "BLOCKED_BY_ENGINE":
        detail_suffix = f" ({result.replay_details})" if result.replay_details else ""
        return (
            SEVERITY_SAFE,
            f"Blocked by real engine during replay; Z3 static approximation overridden{detail_suffix}",
            None,
        )

    if result.status == "UNVERIFIED (UNSUPPORTED_SYNTAX)":
        return (
            SEVERITY_UNVERIFIED,
            f"Unverified syntax: {result.error or result.unsupported_clause or 'Complex AST expression requires manual review'}",
            None,
        )

    if result.status in ("ERROR", "UNKNOWN (UNDECIDABLE)"):
        return (
            SEVERITY_ERROR,
            f"Verification error: {result.error or 'Internal solver failure'}",
            None,
        )

    entity = normalize_entity_name(result.table_name)
    leaked_fields: List[str] = []
    if sensitive_fields_by_entity and entity in sensitive_fields_by_entity:
        leaked_fields = sorted(list(sensitive_fields_by_entity[entity]))

    is_write = is_write_operation(result)
    is_read = is_read_operation(result)

    entity_queries = query_patterns_by_entity.get(entity, set()) if query_patterns_by_entity else set()
    has_feed_query = "FEED_QUERY" in entity_queries
    has_owner_only_query = "OWNER_ONLY_QUERY" in entity_queries and not has_feed_query

    def _reject_inline(reason_msg: str) -> None:
        if inline_suppression is not None:
            result.suppression = {
                "status": "rejected",
                "category": getattr(inline_suppression, "category", ""),
                "reason": getattr(inline_suppression, "reason", ""),
                "file_path": getattr(inline_suppression, "file_path", result.file_path),
                "line_no": getattr(inline_suppression, "line_no", 1),
                "target_line_no": getattr(result, "line_no", None) or getattr(inline_suppression, "line_no", 1),
                "target": result.table_name,
                "operation": result.operation or result.policy_name,
                "rejection_reason": reason_msg,
            }

    # -----------------------------------------------------------------------
    # Tier 1: CRITICAL Hard Blocks (NEVER suppressible via mathguard-allow)
    # -----------------------------------------------------------------------

    # 0. SECURITY DEFINER function vulnerabilities (never suppressible)
    if result.policy_name == "security_definer_vulnerability" or result.clause == "SECURITY_DEFINER":
        _reject_inline("Inline mathguard-allow cannot suppress SECURITY DEFINER function vulnerabilities.")
        return (
            SEVERITY_CRITICAL,
            result.classification_reason or result.description or f"Insecure SECURITY DEFINER function '{entity}'.",
            None,
        )

    # 1. Any cross-user WRITE, CREATE, UPDATE, or DELETE violation
    if is_write:
        _reject_inline("Inline mathguard-allow cannot suppress unauthenticated or cross-user write/create/update/delete vulnerabilities.")
        return (
            SEVERITY_CRITICAL,
            f"Cross-user modification vulnerability on '{entity}'. User A can create, modify, or delete data belonging to User B.",
            leaked_fields if leaked_fields else None,
        )

    # 2. Financial or Admin privilege escalation
    if is_financial_or_admin_tampering(result):
        _reject_inline("Inline mathguard-allow cannot suppress financial tampering or admin privilege escalation vulnerabilities.")
        return (
            SEVERITY_CRITICAL,
            f"Financial balance tampering or privilege escalation vulnerability detected on '{entity}'.",
            leaked_fields if leaked_fields else None,
        )

    # Inline Read Suppression (`public-read` / `mixed-public-private`) with Mandatory Safety Lock
    if inline_suppression is not None and is_read:
        if not companion_write_safe:
            _reject_inline(
                f"Safety Lock Tripped: companion write/update/delete rules on '{entity}' are not owner-locked."
            )
            return (
                SEVERITY_CRITICAL,
                f"Safety Lock Tripped: Public read suppression on '{entity}' refused because write/update/delete permissions are NOT locked to the author!",
                None,
            )
        cat = getattr(inline_suppression, "category", "public-read")
        sup_reason = getattr(inline_suppression, "reason", "")
        result.suppression = {
            "status": "applied",
            "category": cat,
            "reason": sup_reason,
            "file_path": getattr(inline_suppression, "file_path", result.file_path),
            "line_no": getattr(inline_suppression, "line_no", 1),
            "target_line_no": getattr(result, "line_no", None) or getattr(inline_suppression, "line_no", 1),
            "target": result.table_name,
            "operation": result.operation or result.policy_name,
        }
        return (
            SEVERITY_APPROVED_PUBLIC_READ,
            f"Approved via inline mathguard-allow ({cat}): {sup_reason}",
            None,
        )

    # 3. Explicitly sensitive collections/tables (allow gated public/global room reads to be proven/reviewed)
    if entity in SENSITIVE_ENTITIES and not (
        is_read and not is_write and not leaked_fields and _is_gated_public_room_read(result.policy_sql)
    ):
        return (
            SEVERITY_CRITICAL,
            f"Cross-user or unauthenticated access on sensitive collection/table '{entity}'. Private user data cannot be exposed.",
            leaked_fields if leaked_fields else None,
        )

    # 4. Mixed Public/Private Field Leak (Always CRITICAL unless explicitly suppressed by inline mixed-public-private/public-read above)
    if leaked_fields:
        return (
            SEVERITY_CRITICAL,
            f"Mixed Public/Private Field Leak: Collection '{entity}' allows cross-user read, BUT code scan detected sensitive fields: {', '.join(leaked_fields)}.",
            leaked_fields,
        )

    # -----------------------------------------------------------------------
    # Tier 2: Explicit Lockfile Review Approvals (with strict rule_hash drift detection)
    # -----------------------------------------------------------------------
    from .config_loader import compute_policy_hash

    is_approved = False
    stale_approval = False
    stale_reason = ""
    if approved_patterns:
        norm_tbl = entity
        current_hash = compute_policy_hash(result.policy_sql)
        for pat_target, pat_meta in approved_patterns.items():
            if normalize_entity_name(pat_target) == norm_tbl or pat_target == result.table_name:
                if pat_meta.get("approved", True) and pat_meta.get("enabled", True):
                    pat_op = (pat_meta.get("operation") or "").strip().lower()
                    if pat_op and is_read and pat_op not in ("read", "get", "list", "select") and not any(x in pat_op for x in ("read", "get", "list")):
                        continue
                    locked_hash = pat_meta.get("rule_hash")
                    if locked_hash and current_hash and locked_hash != current_hash:
                        stale_approval = True
                        stale_reason = (
                            f"Cross-user READ allowed on '{entity}' (Stale lockfile approval: policy text changed since "
                            f"rule_hash '{locked_hash}' was approved, now '{current_hash}'). Re-confirm with 'mathguard review' or 'mathguard check --update-lockfile'."
                        )
                        continue
                    is_approved = True
                    break

    result.stale_approval = stale_approval

    if is_approved:
        # Mandatory Safety Lock: Companion write MUST be safe!
        if not companion_write_safe:
            return (
                SEVERITY_CRITICAL,
                f"Safety Lock Tripped: Public read was approved for '{entity}', BUT write/update/delete permissions are NOT locked to the author!",
                None,
            )
        return (
            SEVERITY_APPROVED_PUBLIC_READ,
            f"Approved public/social read pattern (public_read_owner_write) on '{entity}'. Write/delete verified owner-locked; no sensitive fields.",
            None,
        )

    # 5. Unused Cross-User Read Hole (CRITICAL in fintech mode or when companion writes are unsafe;
    #    route non-sensitive write-safe reads in social/general mode to NEEDS_CONFIRMATION so `review` can approve)
    if is_read and (not companion_write_safe or app_mode == "fintech") and (
        has_owner_only_query or (app_mode == "fintech" and entity not in {"public_rates", "currencies", "public_products"} and not has_feed_query)
    ):
        return (
            SEVERITY_CRITICAL,
            f"Unused Cross-User Read Hole: App code only queries '{entity}' via OWNER_ONLY_QUERY (or fintech mode), but the rule allows cross-user access. Likely an unintended privacy leak.",
            None,
        )

    # 6. Unauthenticated access to private data (non-sensitive write-safe catalog/public reads go to NEEDS_CONFIRMATION)
    if result.counterexample:
        auth_is_auth = result.counterexample.get("auth_is_authenticated")
        auth_uid = result.counterexample.get("auth_uid")
        session_user = result.counterexample.get("session_current_setting_app_current_user_id") or result.counterexample.get("session_auth_uid")
        is_unauth = (auth_is_auth is False) or (
            auth_is_auth is None and (auth_uid == "" or auth_uid is None) and (session_user == "" or session_user is None)
        )
        if (
            is_unauth
            and (not companion_write_safe or app_mode == "fintech")
            and entity not in SOCIAL_ENTITIES
            and not has_feed_query
        ):
            return (
                SEVERITY_CRITICAL,
                f"Unauthenticated request.auth == null allowed access to private collection/table '{entity}'.",
                None,
            )

    # -----------------------------------------------------------------------
    # Tier 3: Intentional Social Feed Auto-Approval & Review Confirmation
    # -----------------------------------------------------------------------
    if not stale_approval and is_read and not is_write and not leaked_fields:
        if has_feed_query or (app_mode == "social" and entity in SOCIAL_ENTITIES and not has_owner_only_query):
            if not companion_write_safe:
                return (
                    SEVERITY_CRITICAL,
                    f"Safety Lock Tripped: Shared feed query pattern detected on '{entity}', BUT write/update/delete permissions are NOT locked to the author!",
                    None,
                )
            return (
                SEVERITY_APPROVED_PUBLIC_READ,
                f"APPROVED_PUBLIC_READ (Verified Feed Pattern): Code query pattern confirms shared feed access on '{entity}'; no sensitive fields; mutations remain owner-locked.",
                None,
            )

    # If unapproved or stale hash drift occurred, route write-safe reads to review confirmation
    if entity in SOCIAL_ENTITIES or is_read:
        if not companion_write_safe:
            return (
                SEVERITY_CRITICAL,
                f"Safety Lock Tripped: Cross-user read allowed on '{entity}', BUT companion write/update/delete permissions are NOT locked!",
                None,
            )
        return (
            SEVERITY_NEEDS_CONFIRMATION,
            stale_reason
            or f"Cross-user READ allowed on '{entity}'. If this is intentional public social data (stories, flashes, posts, public profiles), approve via 'mathguard review'. Code scan confirmed NO sensitive fields.",
            None,
        )

    # Default fallback
    return (
        SEVERITY_CRITICAL,
        f"Security invariant violated on '{entity}'.",
        None,
    )


def classify_results(
    results: List[VerificationResult],
    sensitive_fields_by_entity: Optional[Dict[str, Set[str]]] = None,
    approved_patterns: Optional[Dict[str, Any]] = None,
    app_mode: str = "general",
    query_patterns_by_entity: Optional[Dict[str, Set[str]]] = None,
) -> List[VerificationResult]:
    """Classifies a list of VerificationResults and annotates them with severity, suppressions, and fix advice."""
    from .ci_formatter import infer_result_line_no
    from .fix_advisor import generate_fix_advice
    from .suppressions import find_suppression_for_lines, get_suppression_index

    # 1. Identify which entities have verified failing write rules (for mandatory safety lock)
    entities_with_write_bugs: Set[str] = set()
    for r in results:
        if (
            not r.is_safe
            and r.replay_status != "BLOCKED_BY_ENGINE"
            and r.status not in ("ERROR", "UNVERIFIED (UNSUPPORTED_SYNTAX)", "UNKNOWN (UNDECIDABLE)")
            and is_write_operation(r)
        ):
            entities_with_write_bugs.add(normalize_entity_name(r.table_name))

    line_cache: Dict[str, Any] = {}
    sup_cache: Dict[str, Any] = {}

    # 2. Classify each result
    classified: List[VerificationResult] = []
    for r in results:
        entity = normalize_entity_name(r.table_name)
        companion_safe = entity not in entities_with_write_bugs

        inline_sup = None
        if not r.is_safe and r.replay_status != "BLOCKED_BY_ENGINE" and r.file_path:
            sup_idx = get_suppression_index(r.file_path, cache=sup_cache)
            if sup_idx.by_line:
                ln = getattr(r, "line_no", None)
                if not isinstance(ln, int) or ln < 1:
                    ln = infer_result_line_no(r, line_cache=line_cache)
                    r.line_no = ln
                inline_sup = find_suppression_for_lines(
                    sup_idx, [ln], ("public-read", "mixed-public-private")
                )

        severity, reason, leaked = classify_result(
            r,
            sensitive_fields_by_entity=sensitive_fields_by_entity,
            approved_patterns=approved_patterns,
            companion_write_safe=companion_safe,
            app_mode=app_mode,
            query_patterns_by_entity=query_patterns_by_entity,
            inline_suppression=inline_sup,
        )
        r.severity = severity
        r.classification_reason = reason
        r.sensitive_fields_leaked = leaked

        if severity in (SEVERITY_CRITICAL, SEVERITY_NEEDS_CONFIRMATION):
            r.fix_advice = generate_fix_advice(r, leaked)

        classified.append(r)

    return classified
