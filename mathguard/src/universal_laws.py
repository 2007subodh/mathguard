"""Universal Security Laws for MathGuard.

Provides offline heuristic safety invariant synthesis for both Firestore Security Rules
and PostgreSQL RLS schemas/policies when zero INVARIANT comments are provided.
Supports multi-operation isolation, collaborative array/map membership, Cross-Resource Trust Graphs,
and both JWT claims and verified database-backed RBAC.
"""

from dataclasses import dataclass
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import sqlglot


@dataclass
class InvariantSpec:
    """Represents a standardized safety invariant specification."""

    target: str  # Document path (Firestore) or Table name (SQL)
    operation: Optional[str]  # e.g., "read", "update", "write", "USING"
    expression_str: str  # The raw invariant expression
    expression_ast: Any  # Parsed AST (ExprNode for Firestore, exp.Expression for SQL)
    source: str  # "AUTO-LAW: <Law Name>", "AI-INFERRED", "EXPLICIT", "LOCKFILE"
    description: str  # Plain-English explanation for reporting
    id: Optional[str] = None
    plain_english: Optional[str] = None
    evidence: Optional[str] = None
    file_path: Optional[str] = None
    clause: str = "USING"


# Owner/tenant document fields (NEVER include bare 'uid' in naive substring checks!)
OWNER_WILDCARD_NAMES = {
    "userid",
    "uid",
    "ownerid",
    "authorid",
    "creatorid",
    "senderid",
    "followerid",
    "memberid",
    "recipientid",
    "accountid",
}

TENANT_WILDCARD_NAMES = {
    "orgid",
    "tenantid",
    "workspaceid",
    "teamid",
    "companyid",
}

OWNER_DOC_FIELD_CANDIDATES = [
    "org_id",
    "orgId",
    "tenant_id",
    "tenantId",
    "workspace_id",
    "workspaceId",
    "team_id",
    "teamId",
    "company_id",
    "companyId",
    "account_id",
    "accountId",
    "author_id",
    "authorId",
    "creator_id",
    "creatorId",
    "owner_id",
    "ownerId",
    "sender_id",
    "senderId",
    "recipient_id",
    "recipientId",
    "follower_id",
    "followerId",
    "member_id",
    "memberId",
    "reporter_id",
    "reporterId",
    "user_id",
    "userId",
]

# Sensitive balance and credit fields
WALLET_KEYWORDS = ["balance", "wallet", "credit", "credits", "coins", "points", "funds"]

# Privilege and administrative fields
PRIVILEGE_FIELD_NAMES = {
    "is_admin",
    "isadmin",
    "role",
    "roles",
    "superadmin",
    "is_super_admin",
    "issuperadmin",
    "permissions",
    "admin",
}

ACCOUNT_ROLE_ENTITIES = {
    "user",
    "users",
    "account",
    "accounts",
    "member",
    "members",
    "membership",
    "memberships",
    "admin",
    "admins",
    "role",
    "roles",
    "permission",
    "permissions",
    "app_config",
    "config",
    "settings",
}

COUNTER_REACTION_KEYS = {
    "views",
    "viewcount",
    "view_count",
    "viewscount",
    "viewerids",
    "viewer_ids",
    "view_ids",
    "likes",
    "likecount",
    "like_count",
    "likes_count",
    "reactions",
    "reactioncount",
    "reaction_count",
    "reactions_count",
    "totalreactions",
    "total_reactions",
    "userreactions",
    "user_reactions",
    "vibereactions",
    "vibe_reactions",
    "reposts",
    "repostcount",
    "repost_count",
    "reposts_count",
    "shares",
    "sharecount",
    "share_count",
    "shares_count",
    "commentscount",
    "commentcount",
    "comment_count",
    "comments_count",
    "replycount",
    "reply_count",
    "replies_count",
    "votes",
    "upvotes",
    "downvotes",
    "pollvotestotal",
    "poll_votes_total",
    "rankingscore",
    "ranking_score",
    "stats",
    "top_comment_text",
}

_UNSAFE_COUNTER_SUBSTRINGS = (
    "balance",
    "wallet",
    "credit",
    "coin",
    "funds",
    "price",
    "cost",
    "amount",
    "withdraw",
    "deposit",
    "payout",
    "salary",
    "payment",
    "admin",
    "role",
    "perm",
    "banned",
    "owner",
    "author",
    "userid",
    "user_id",
    "uid",
)


def _is_safe_counter_reaction_key(key: str) -> bool:
    """Checks whether a field key in diff().affectedKeys().hasOnly(...) is a safe counter/reaction/stat field."""
    kl = key.lower().strip()
    if not kl:
        return False
    if kl in COUNTER_REACTION_KEYS:
        return True
    if any(u in kl for u in _UNSAFE_COUNTER_SUBSTRINGS):
        return False
    if kl.endswith(("count", "total", "score", "stats", "reactions")):
        return True
    return False


# ---------------------------------------------------------------------------
# AST Inspection Helpers for Firestore Rules
# ---------------------------------------------------------------------------

def _inspect_firestore_rule_ast(
    node: Any,
    wildcards: List[str],
) -> Dict[str, Any]:
    """Extracts structural ownership, membership, doc-field, and diff/hasOnly signals from an inlined ExprNode."""
    from .firebase_loader import (
        BinaryOpNode,
        CallNode,
        ExprNode,
        IndexNode,
        ListNode,
        LiteralNode,
        MemberNode,
        MethodCallNode,
        TernaryNode,
        TypeCheckNode,
        UnaryOpNode,
        VarNode,
        _extract_bounded_self_join_field,
        _extract_or_branches_ast,
        _is_caller_hash_expr,
        _split_and_conjuncts,
        expr_to_firestore_str,
    )

    info: Dict[str, Any] = {
        "auth_bound_wildcards": [],  # e.g. ["followerId", "userId"]
        "auth_bound_doc_fields": [],  # e.g. [("resource.data", "authorId"), ...]
        "auth_bound_hash_exprs": [],  # e.g. [("resource.data", "senderId", "hashing.sha256(...)...")]
        "auth_bound_external_exprs": [],  # e.g. ["request.auth.uid == get(...).data.ownerId"]
        "membership_exprs": [],  # e.g. ["request.auth.uid in resource.data.participants"]
        "own_doc_fields": set(),  # e.g. {"isPublic", "authorId", "role"} (EXCLUDING external get() fields!)
        "has_only_keys": set(),  # if rule uses diff().affectedKeys().hasOnly([...])
        "safe_counter_has_only_clauses": [],  # per-branch hasOnly(...) clauses where all keys are safe counters
        "bounded_self_join_branches": [],  # per-branch bounded self-join membership updates
        "gated_public_room_exprs": [],  # explicit public/global room flag clauses paired with auth & membership
        "all_branches_counter_only": False,  # True iff EVERY || branch enforces a safe counter hasOnly(...)
        "uses_resource_data": False,
        "uses_request_resource_data": False,
        "uses_jwt_admin": False,
        "requires_auth_guard": False,
    }

    if node is None:
        return info

    wildcard_set = set(wildcards)

    def _is_auth_uid(n: ExprNode) -> bool:
        return isinstance(n, MemberNode) and n.full_name() == "request.auth.uid"

    def _uses_external_get(n: ExprNode) -> bool:
        if isinstance(n, CallNode) and n.func_name in ("get", "exists"):
            return True
        for attr in ("obj", "expr", "left", "right", "cond", "true_expr", "false_expr", "key"):
            c = getattr(n, attr, None)
            if isinstance(c, ExprNode) and _uses_external_get(c):
                return True
        return False

    def _extract_doc_field_ref(n: ExprNode) -> Optional[Tuple[str, str]]:
        if isinstance(n, MemberNode):
            fn = n.full_name()
            if fn.startswith("resource.data."):
                return "resource.data", fn[len("resource.data.") :].split(".")[0]
            if fn.startswith("doc."):
                return "resource.data", fn[len("doc.") :].split(".")[0]
            if fn.startswith("request.resource.data."):
                return "request.resource.data", fn[len("request.resource.data.") :].split(".")[0]
            if fn.startswith("new."):
                return "request.resource.data", fn[len("new.") :].split(".")[0]
        elif isinstance(n, MethodCallNode) and n.method_name == "get" and n.args:
            if isinstance(n.obj, MemberNode):
                fn = n.obj.full_name()
                if fn in ("resource.data", "request.resource.data"):
                    f_arg = n.args[0]
                    if isinstance(f_arg, LiteralNode) and isinstance(f_arg.val, str):
                        return fn, f_arg.val
        return None

    def walk(n: ExprNode, inside_external_get: bool = False) -> None:
        if isinstance(n, CallNode) and n.func_name in ("get", "exists"):
            if n.func_name == "exists" and n.args:
                arg_s = expr_to_firestore_str(n.args[0])
                if "request.auth.uid" in arg_s:
                    info["membership_exprs"].append(expr_to_firestore_str(n))
            for a in n.args:
                walk(a, inside_external_get=True)
            return

        if isinstance(n, MemberNode):
            fn = n.full_name()
            if fn.startswith("request.auth.token."):
                cl = fn[len("request.auth.token.") :].lower()
                if any(k in cl for k in ("admin", "moderator", "super", "role", "staff")):
                    info["uses_jwt_admin"] = True
            if not inside_external_get:
                if fn.startswith("resource.data.") or fn == "resource.data" or fn.startswith("doc."):
                    info["uses_resource_data"] = True
                    if fn.startswith("resource.data."):
                        info["own_doc_fields"].add(fn[len("resource.data.") :].split(".")[0])
                    elif fn.startswith("doc."):
                        info["own_doc_fields"].add(fn[len("doc.") :].split(".")[0])
                if fn.startswith("request.resource.data.") or fn == "request.resource.data" or fn.startswith("new."):
                    info["uses_request_resource_data"] = True
                    if fn.startswith("request.resource.data."):
                        info["own_doc_fields"].add(fn[len("request.resource.data.") :].split(".")[0])
                    elif fn.startswith("new."):
                        info["own_doc_fields"].add(fn[len("new.") :].split(".")[0])

        if isinstance(n, BinaryOpNode) and n.op == "==" and not inside_external_get:
            other = None
            if _is_auth_uid(n.left):
                other = n.right
            elif _is_auth_uid(n.right):
                other = n.left

            if other is not None:
                if isinstance(other, VarNode) and other.name in wildcard_set:
                    if other.name not in info["auth_bound_wildcards"]:
                        info["auth_bound_wildcards"].append(other.name)
                else:
                    fref = _extract_doc_field_ref(other)
                    if fref and fref not in info["auth_bound_doc_fields"]:
                        info["auth_bound_doc_fields"].append(fref)
                    elif _uses_external_get(other):
                        info["auth_bound_external_exprs"].append(expr_to_firestore_str(n))
            else:
                # Hash-bound caller ownership: doc.senderId == hashing.sha256(... request.auth.uid ...)
                for field_side, hash_side in ((n.left, n.right), (n.right, n.left)):
                    fref = _extract_doc_field_ref(field_side)
                    if fref and _is_caller_hash_expr(hash_side):
                        entry = (fref[0], fref[1], expr_to_firestore_str(hash_side))
                        if entry not in info["auth_bound_hash_exprs"]:
                            info["auth_bound_hash_exprs"].append(entry)
                        break

        if isinstance(n, BinaryOpNode) and n.op == "in" and _is_auth_uid(n.left) and not inside_external_get:
            if not isinstance(n.right, ListNode):
                info["membership_exprs"].append(expr_to_firestore_str(n))

        if isinstance(n, MethodCallNode) and not inside_external_get:
            if n.method_name in ("hasAny", "hasAll") and n.args and isinstance(n.args[0], ListNode):
                if any(_is_auth_uid(el) for el in n.args[0].elements):
                    info["membership_exprs"].append(expr_to_firestore_str(n))
            elif n.method_name == "hasOnly" and n.args and isinstance(n.args[0], ListNode):
                if isinstance(n.obj, MethodCallNode) and n.obj.method_name in ("affectedKeys", "changedKeys"):
                    for el in n.args[0].elements:
                        if isinstance(el, LiteralNode) and isinstance(el.val, str):
                            info["has_only_keys"].add(el.val)
            elif n.method_name == "hasAny" and n.args and isinstance(n.args[0], ListNode):
                # Record keys checked in own diff().affectedKeys().hasAny([...]) vs doc keys
                pass

        if isinstance(n, IndexNode) and _is_auth_uid(n.key) and not inside_external_get:
            if _uses_external_get(n.obj) or (
                isinstance(n.obj, MemberNode) and (
                    n.obj.full_name().startswith("resource.data")
                    or n.obj.full_name().startswith("request.resource.data")
                )
            ):
                info["membership_exprs"].append(f"{expr_to_firestore_str(n)} != null")

        for attr in ("obj", "expr", "left", "right", "cond", "true_expr", "false_expr", "key"):
            c = getattr(n, attr, None)
            if isinstance(c, ExprNode):
                walk(c, inside_external_get)
        for child_list_attr in ("args", "elements"):
            clist = getattr(n, child_list_attr, None)
            if clist:
                for c in clist:
                    if isinstance(c, ExprNode):
                        walk(c, inside_external_get)

    walk(node)

    # Check if top-level expression enforces request.auth != null
    for top_c in _split_and_conjuncts(node):
        if (
            isinstance(top_c, BinaryOpNode)
            and top_c.op == "!="
            and (
                (isinstance(top_c.left, MemberNode) and top_c.left.full_name() == "request.auth" and isinstance(top_c.right, LiteralNode) and top_c.right.sort == "Null")
                or (isinstance(top_c.right, MemberNode) and top_c.right.full_name() == "request.auth" and isinstance(top_c.left, LiteralNode) and top_c.left.sort == "Null")
            )
        ):
            info["requires_auth_guard"] = True
            break

    # Evaluate diff().affectedKeys().hasOnly(...), bounded self-join, and gated public-room flags per || branch
    seen_clauses: Set[str] = set()
    seen_self_join: Set[str] = set()
    seen_room_flags: Set[str] = set()
    branch_counter_flags: List[bool] = []
    for branch in _extract_or_branches_ast(node):
        branch_has_safe_counter = False
        if _extract_bounded_self_join_field(branch) is not None:
            br_str = expr_to_firestore_str(branch)
            if br_str not in seen_self_join:
                seen_self_join.add(br_str)
                info["bounded_self_join_branches"].append(br_str)

        for conj in _split_and_conjuncts(branch):
            # Explicit public/global room flag equality (e.g. type == 'global' / 'public' or isPublic == true)
            if isinstance(conj, BinaryOpNode) and conj.op == "==":
                for side, lit in ((conj.left, conj.right), (conj.right, conj.left)):
                    if isinstance(lit, LiteralNode) and (
                        (lit.sort == "String" and str(lit.val).lower() in ("global", "public", "open", "community"))
                        or (lit.sort == "Bool" and lit.val is True and any(k in expr_to_firestore_str(side).lower() for k in ("ispublic", "is_public", "isglobal", "is_global")))
                    ):
                        rf_str = expr_to_firestore_str(conj)
                        if rf_str not in seen_room_flags:
                            seen_room_flags.add(rf_str)
                            info["gated_public_room_exprs"].append(rf_str)
                        break

            # Only accept unnegated conjunctive hasOnly(...) calls directly on diff/affectedKeys
            if isinstance(conj, UnaryOpNode):
                continue
            if (
                isinstance(conj, MethodCallNode)
                and conj.method_name == "hasOnly"
                and conj.args
                and isinstance(conj.args[0], ListNode)
                and isinstance(conj.obj, MethodCallNode)
                and conj.obj.method_name in ("affectedKeys", "changedKeys")
            ):
                keys_in_clause: List[str] = []
                all_str_literals = True
                for el in conj.args[0].elements:
                    if isinstance(el, LiteralNode) and isinstance(el.val, str):
                        keys_in_clause.append(el.val)
                    else:
                        all_str_literals = False
                        break
                if all_str_literals and keys_in_clause and all(_is_safe_counter_reaction_key(k) for k in keys_in_clause):
                    branch_has_safe_counter = True
                    clause_str = expr_to_firestore_str(conj)
                    if clause_str not in seen_clauses:
                        seen_clauses.add(clause_str)
                        info["safe_counter_has_only_clauses"].append(clause_str)
        branch_counter_flags.append(branch_has_safe_counter)

    info["all_branches_counter_only"] = bool(branch_counter_flags) and all(branch_counter_flags)
    return info


# ---------------------------------------------------------------------------
# Firestore Universal Laws Generator
# ---------------------------------------------------------------------------

def generate_firestore_universal_laws(
    path: str,
    wildcards: List[str],
    operations: List[str],
    condition_raw: str,
    condition_ast: Any = None,
    trusted_admin_paths: Optional[Set[str]] = None,
    trusted_admin_branches: Optional[List[Any]] = None,
    trusted_mod_branches: Optional[List[Any]] = None,
    repo_context: Optional[Dict[str, Any]] = None,
    is_write_only_intake: bool = False,
    is_read_only_path: bool = False,
    is_append_only_catalog: bool = False,
) -> List[InvariantSpec]:
    """Generates universal security invariants for a Firestore match path and rule."""
    from .firebase_loader import ExprParser, expr_to_firestore_str, tokenize_expr
    from .repo_scanner import normalize_entity_name

    invariants: List[InvariantSpec] = []
    cond_lower = condition_raw.lower() if condition_raw else ""
    path_lower = path.lower()
    entity_norm = normalize_entity_name(path)

    ast_info = _inspect_firestore_rule_ast(condition_ast, wildcards)
    own_doc_fields_lower = {f.lower(): f for f in ast_info["own_doc_fields"]}

    # Distinguish read vs write operations cleanly
    is_write_op = any(op in ("write", "create", "update", "delete") for op in operations)
    is_read_op = any(op in ("read", "get", "list") for op in operations)
    is_create_op = any(op == "create" for op in operations)
    is_update_op = any(op == "update" for op in operations)
    is_delete_op = any(op == "delete" for op in operations)
    is_combined_write = any(op == "write" for op in operations)
    is_update_or_create = is_create_op or is_update_op or is_combined_write

    is_public = (
        "/public/" in path_lower
        or "/public_" in path_lower
        or path_lower.startswith("/public")
        or "is_public" in own_doc_fields_lower
        or "ispublic" in own_doc_fields_lower
        or bool(re.search(r"\b(?:is_public|ispublic)\b", cond_lower))
    )

    # Admin / Moderator bypass branch (verified JWT or verified TRUSTED Firestore RBAC only!)
    admin_branch_strs: List[str] = []
    if trusted_admin_branches:
        for br in trusted_admin_branches:
            admin_branch_strs.append(expr_to_firestore_str(br))
    elif ast_info["uses_jwt_admin"] or re.search(
        r"request\.auth\.token\.(?:admin|isAdmin|is_admin|superadmin|moderator|role)\b",
        condition_raw or "",
        re.IGNORECASE,
    ):
        admin_branch_strs.append("request.auth.token.admin == true")

    admin_prefix = f"({' || '.join(admin_branch_strs)}) || " if admin_branch_strs else ""

    # --- Law 1: Authentication Gate (auth_gate) ---
    if not is_public or is_write_op:
        inv_str = "request.auth != null"
        try:
            inv_ast = ExprParser(tokenize_expr(inv_str)).parse()
            invariants.append(
                InvariantSpec(
                    target=path,
                    operation=operations[0] if operations else "read",
                    expression_str=inv_str,
                    expression_ast=inv_ast,
                    source="AUTO-LAW: auth_gate",
                    description=(
                        "Law 1 (Authentication Gate): Requires active authentication context. "
                        "Guarantees that unauthenticated external callers cannot slip through via loose conditions or operator precedence bugs."
                    ),
                )
            )
        except Exception:
            pass

    # --- Law 2: Cross-User / Cross-Tenant Isolation (tenant_isolation) ---
    from .policy_classifier import SENSITIVE_ENTITIES

    is_counter_only_mutation = is_update_op and bool(ast_info["all_branches_counter_only"])
    sens_fields_for_ent = (repo_context or {}).get("sensitive_fields", {}).get(entity_norm, set())
    has_pii_or_sens_fields = bool(sens_fields_for_ent) or any(
        s in own_doc_fields_lower
        for s in ("email", "phone", "password", "ssn", "secret", "apikey", "privatekey", "balance", "wallet")
    )

    entity_cls = ""
    if repo_context and "entity_classifications" in repo_context:
        entity_cls = repo_context["entity_classifications"].get(entity_norm, "")
    if not entity_cls:
        if (
            any(tok in entity_norm for tok in ("shard", "shards", "counter", "counters"))
            and entity_norm not in ACCOUNT_ROLE_ENTITIES
            and not any(kw in entity_norm for kw in WALLET_KEYWORDS)
            and not any(kw in own_doc_fields_lower for kw in WALLET_KEYWORDS)
        ):
            entity_cls = "COUNTER_APPEND"
        elif (
            entity_norm in ("app_config", "permissions", "system", "roles", "audit_log")
            or "/app_config/" in path_lower
        ) and not any(sk in entity_norm for sk in ("secret", "key", "token", "password")):
            entity_cls = "ADMIN_CONFIG"

    is_admin_config_read = (
        is_read_op
        and not is_write_op
        and entity_cls == "ADMIN_CONFIG"
        and (is_read_only_path or bool(trusted_admin_paths and path in trusted_admin_paths))
        and entity_norm not in SENSITIVE_ENTITIES
        and not has_pii_or_sens_fields
    )

    should_skip_single_owner_law2 = (
        (is_public and is_read_op and not any(w.lower() in ("userid", "uid") for w in wildcards))
        or (is_counter_only_mutation and entity_norm not in ACCOUNT_ROLE_ENTITIES)
        or (entity_cls == "COUNTER_APPEND" and is_write_op and not ast_info["auth_bound_wildcards"])
        or (is_write_only_intake and is_create_op and not is_update_op and not is_delete_op and not is_combined_write)
        or is_admin_config_read
        or (is_append_only_catalog and is_create_op and not is_update_op and not is_delete_op and not is_combined_write)
    )

    if not should_skip_single_owner_law2:
        owner_expr: Optional[str] = None
        owner_desc: str = ""

        # Check explicit relational array/map/parent membership or auth-bound fields in AST first
        relational_clauses: List[str] = []
        relational_clauses.extend(ast_info["membership_exprs"])
        relational_clauses.extend(ast_info["auth_bound_external_exprs"])

        # Add auth-bound wildcards from AST first, then conventional owner/tenant wildcards
        chosen_wildcard: Optional[str] = None
        for aw in ast_info["auth_bound_wildcards"]:
            chosen_wildcard = aw
            break
        if not chosen_wildcard:
            for w in wildcards:
                wl = w.lower()
                if wl in OWNER_WILDCARD_NAMES or wl in TENANT_WILDCARD_NAMES:
                    chosen_wildcard = w
                    break

        # Collect doc/new equality fields and hash-bound caller fields from AST (scoped to create vs update/delete)
        ast_field_clauses: List[str] = []
        seen_fc: Set[str] = set()
        if ast_info["auth_bound_doc_fields"]:
            for container, f_name in ast_info["auth_bound_doc_fields"]:
                if is_create_op:
                    actual_container = "request.resource.data"
                elif is_update_op or is_delete_op:
                    actual_container = "resource.data"
                elif is_combined_write:
                    actual_container = (
                        "request.resource.data"
                        if (ast_info["uses_request_resource_data"] and not ast_info["uses_resource_data"])
                        else "resource.data"
                    )
                else:
                    actual_container = "resource.data"

                clause_str = f"request.auth.uid == {actual_container}.{f_name}"
                if clause_str not in seen_fc:
                    seen_fc.add(clause_str)
                    ast_field_clauses.append(clause_str)
        if ast_info["auth_bound_hash_exprs"]:
            for container, f_name, hash_expr_str in ast_info["auth_bound_hash_exprs"]:
                if is_create_op:
                    actual_container = "request.resource.data"
                elif is_update_op or is_delete_op:
                    actual_container = "resource.data"
                elif is_combined_write:
                    actual_container = (
                        "request.resource.data"
                        if (ast_info["uses_request_resource_data"] and not ast_info["uses_resource_data"])
                        else "resource.data"
                    )
                else:
                    actual_container = "resource.data"

                clause_str = f"{actual_container}.{f_name} == {hash_expr_str}"
                if clause_str not in seen_fc:
                    seen_fc.add(clause_str)
                    ast_field_clauses.append(clause_str)

        # Priority 1: Relational array/map/parent-doc membership + auth-bound doc fields
        if relational_clauses or ast_field_clauses:
            combined_parts: List[str] = []
            if chosen_wildcard:
                wl = chosen_wildcard.lower()
                if wl in TENANT_WILDCARD_NAMES:
                    combined_parts.append(f"request.auth.token.{chosen_wildcard} == {chosen_wildcard}")
                else:
                    combined_parts.append(f"request.auth.uid == {chosen_wildcard}")
            combined_parts.extend(ast_field_clauses)
            combined_parts.extend(relational_clauses)
            # Deduplicate preserving order
            uniq_parts = list(dict.fromkeys(combined_parts))
            owner_expr = " || ".join(uniq_parts)
            owner_desc = "AST ownership / membership boundary"

        # Priority 2: Path wildcard ownership
        elif chosen_wildcard:
            wl = chosen_wildcard.lower()
            if wl in TENANT_WILDCARD_NAMES:
                owner_expr = f"request.auth.token.{chosen_wildcard} == {chosen_wildcard}"
                owner_desc = f"tenant wildcard {{{chosen_wildcard}}}"
            else:
                owner_expr = f"request.auth.uid == {chosen_wildcard}"
                owner_desc = f"wildcard {{{chosen_wildcard}}}"

        # Priority 3: Exact doc field or path segment candidate (NO naive 'uid' substring collision!)
        else:
            matched_cand: Optional[str] = None
            for cand in OWNER_DOC_FIELD_CANDIDATES:
                cl = cand.lower()
                if cl in own_doc_fields_lower:
                    matched_cand = own_doc_fields_lower[cl]
                    break
                if re.search(rf"\b{re.escape(cl)}\b", path_lower):
                    matched_cand = cand
                    break

            if matched_cand:
                mc_lower = matched_cand.lower()
                if mc_lower in ("org_id", "tenant_id", "workspace_id", "team_id", "company_id"):
                    c_pref = "request.resource.data" if is_create_op else "resource.data"
                    owner_expr = f"request.auth.token.{matched_cand} == {c_pref}.{matched_cand}"
                    owner_desc = f"tenant field {c_pref}.{matched_cand}"
                else:
                    if is_create_op:
                        c_pref = "request.resource.data"
                    elif is_update_op or is_delete_op:
                        c_pref = "resource.data"
                    elif is_combined_write:
                        c_pref = (
                            "request.resource.data"
                            if (ast_info["uses_request_resource_data"] and not ast_info["uses_resource_data"])
                            else "resource.data"
                        )
                    else:
                        c_pref = "resource.data"
                    owner_expr = f"request.auth.uid == {c_pref}.{matched_cand}"
                    owner_desc = matched_cand

        # Priority 4: Fallback inferred owner field when no explicit owner indicator was found
        if not owner_expr:
            if is_create_op:
                owner_expr = "request.auth.uid == request.resource.data.authorId || request.auth.uid == request.resource.data.userId"
                owner_desc = "request.resource.data authorId/userId (inferred)"
            elif is_write_op:
                if is_combined_write and ast_info["uses_request_resource_data"] and not ast_info["uses_resource_data"]:
                    owner_expr = "request.auth.uid == request.resource.data.authorId || request.auth.uid == request.resource.data.userId"
                else:
                    owner_expr = "request.auth.uid == resource.data.authorId || request.auth.uid == resource.data.userId"
                owner_desc = "authorId/userId (inferred)"
            else:
                owner_expr = "request.auth.uid == resource.data.userId"
                owner_desc = "userId (inferred)"

        if owner_expr:
            law2_prefix_strs = list(admin_branch_strs)
            for mbr in (trusted_mod_branches or []):
                m_str = expr_to_firestore_str(mbr)
                if m_str not in law2_prefix_strs:
                    law2_prefix_strs.append(m_str)

            law2_suffix_clauses: List[str] = []
            if is_update_op and entity_norm not in ACCOUNT_ROLE_ENTITIES:
                law2_suffix_clauses.extend(ast_info["safe_counter_has_only_clauses"])
                if entity_norm not in SENSITIVE_ENTITIES:
                    law2_suffix_clauses.extend(ast_info["bounded_self_join_branches"])

            if (
                is_read_op
                and not is_write_op
                and ast_info["requires_auth_guard"]
                and ast_info["gated_public_room_exprs"]
                and (ast_info["membership_exprs"] or ast_info["auth_bound_doc_fields"] or ast_info["auth_bound_external_exprs"])
                and not has_pii_or_sens_fields
            ):
                law2_suffix_clauses.extend(ast_info["gated_public_room_exprs"])

            law2_prefix = f"({' || '.join(law2_prefix_strs)}) || " if law2_prefix_strs else ""
            law2_suffix = (
                " || " + " || ".join(f"({c})" for c in dict.fromkeys(law2_suffix_clauses))
                if law2_suffix_clauses
                else ""
            )

            if law2_prefix or law2_suffix:
                final_inv_str = f"{law2_prefix}({owner_expr}){law2_suffix}"
            else:
                final_inv_str = owner_expr
            try:
                inv_ast = ExprParser(tokenize_expr(final_inv_str)).parse()
                invariants.append(
                    InvariantSpec(
                        target=path,
                        operation=operations[0] if operations else "read",
                        expression_str=final_inv_str,
                        expression_ast=inv_ast,
                        source="AUTO-LAW: tenant_isolation",
                        description=(
                            f"Law 2 (Cross-User Isolation): Binds resource access strictly to the authenticated caller matching {owner_desc}. "
                            "Prevents tenant data leaks and unauthorized cross-account reads/writes."
                        ),
                    )
                )
            except Exception:
                pass

    # --- Law 3: Wallet & Balance Tampering Protection (balance_integrity) ---
    # Strictly for CREATE and UPDATE (WRITE) mutations only! NEVER run on read, get, list, or delete!
    if is_update_or_create and not is_delete_op:
        matched_wallet = None
        for kw in WALLET_KEYWORDS:
            if kw in own_doc_fields_lower or re.search(rf"\b{re.escape(kw)}s?\b", path_lower):
                matched_wallet = kw
                break

        if matched_wallet:
            field_name = own_doc_fields_lower.get("balance") or own_doc_fields_lower.get(matched_wallet) or matched_wallet

            # Invariant 3a: Non-negative balance
            inv_nonneg = f"request.resource.data.{field_name} >= 0"
            try:
                inv_ast = ExprParser(tokenize_expr(inv_nonneg)).parse()
                invariants.append(
                    InvariantSpec(
                        target=path,
                        operation="update" if "update" in operations else operations[0],
                        expression_str=inv_nonneg,
                        expression_ast=inv_ast,
                        source="AUTO-LAW: balance_integrity (non_negative)",
                        description=(
                            f"Law 3 (Balance Integrity - Non-Negative): Ensures incoming {field_name} >= 0, preventing debt underflow."
                        ),
                    )
                )
            except Exception:
                pass

            # Invariant 3b: Non-increasing on update (prevent client arbitrary credit self-enrichment)
            if is_update_op or is_combined_write:
                inv_no_credit = f"{admin_prefix}request.resource.data.{field_name} <= resource.data.{field_name}"
                try:
                    inv_ast = ExprParser(tokenize_expr(inv_no_credit)).parse()
                    invariants.append(
                        InvariantSpec(
                            target=path,
                            operation="update" if "update" in operations else operations[0],
                            expression_str=inv_no_credit,
                            expression_ast=inv_ast,
                            source="AUTO-LAW: balance_integrity (no_arbitrary_credit)",
                            description=(
                                f"Law 3 (Balance Integrity - No Self-Enrichment): Prevents non-admin updates from unilaterally minting {field_name} beyond existing balance."
                            ),
                        )
                    )
                except Exception:
                    pass

    # --- Law 4: Privilege Escalation Protection (no_privilege_escalation) ---
    # Strictly for CREATE and UPDATE mutations ONLY when target resource is an account/role/config
    # entity OR rule condition directly reads/writes a privilege field on the CURRENT document!
    if is_update_or_create and not is_delete_op:
        is_account_or_role_entity = entity_norm in ACCOUNT_ROLE_ENTITIES
        own_priv_fields = [
            orig for fl, orig in own_doc_fields_lower.items()
            if fl in PRIVILEGE_FIELD_NAMES
            or (
                "admin" in fl
                and not fl.endswith(("uid", "_uid", "id", "_id", "email"))
            )
        ]
        # Avoid triggering Law 4 just because `!diff().affectedKeys().hasAny(['isAdmin'])` appeared
        # unless it's an account/role entity or the rule explicitly mutates/assigns a privilege field.
        if is_account_or_role_entity or own_priv_fields:
            priv_fields_to_check: List[str] = []
            if own_priv_fields:
                priv_fields_to_check = own_priv_fields[:1]
            elif is_account_or_role_entity:
                priv_fields_to_check = ["isAdmin"]

            for field_label in priv_fields_to_check:
                fl = field_label.lower()
                eff_admin_prefix = admin_prefix or "request.auth.token.admin == true || "
                if "role" in fl:
                    def _ast_has_int_role(node: Any) -> bool:
                        if node is None:
                            return False
                        cname = type(node).__name__
                        if cname == "IsTypeNode":
                            tn = getattr(node, "type_name", "")
                            lf = getattr(node, "left", None)
                            lf_name = lf.full_name().lower() if hasattr(lf, "full_name") else ""
                            if tn in ("int", "number", "float") and lf_name.endswith(f".{fl}"):
                                return True
                        if cname == "BinaryOpNode" and getattr(node, "op", "") == "in":
                            lf = getattr(node, "left", None)
                            rt = getattr(node, "right", None)
                            lf_name = lf.full_name().lower() if hasattr(lf, "full_name") else ""
                            if lf_name.endswith(f".{fl}") and type(rt).__name__ == "ListNode":
                                elems = getattr(rt, "elements", [])
                                if elems and all(getattr(el, "sort", "") in ("Int", "Real") for el in elems):
                                    return True
                        for attr in ("left", "right", "operand", "arg", "obj", "target"):
                            if _ast_has_int_role(getattr(node, attr, None)):
                                return True
                        for lst_attr in ("args", "elements"):
                            for item in getattr(node, lst_attr, []) or []:
                                if _ast_has_int_role(item):
                                    return True
                        return False

                    is_int_role = bool(
                        re.search(
                            rf"\b{re.escape(field_label)}\s+is\s+int\b|\b{re.escape(field_label)}\s+in\s+\[\s*\d",
                            condition_raw,
                        )
                    ) or _ast_has_int_role(condition_ast)
                    if is_int_role:
                        continue
                    if is_create_op:
                        inv_str = f"{eff_admin_prefix}!(request.resource.data.{field_label} in ['admin', 'superadmin'])"
                    else:
                        inv_str = (
                            f"{eff_admin_prefix}"
                            f"(!(request.resource.data.{field_label} in ['admin', 'superadmin']) "
                            f"|| request.resource.data.{field_label} == resource.data.{field_label})"
                        )
                else:
                    if is_create_op:
                        inv_str = f"{eff_admin_prefix}request.resource.data.{field_label} != true"
                    else:
                        inv_str = (
                            f"{eff_admin_prefix}"
                            f"(request.resource.data.{field_label} != true "
                            f"|| request.resource.data.{field_label} == resource.data.{field_label})"
                        )

                try:
                    inv_ast = ExprParser(tokenize_expr(inv_str)).parse()
                    invariants.append(
                        InvariantSpec(
                            target=path,
                            operation=operations[0] if operations else "update",
                            expression_str=inv_str,
                            expression_ast=inv_ast,
                            source="AUTO-LAW: no_privilege_escalation",
                            description=(
                                f"Law 4 (Privilege Escalation Protection): Non-admin users cannot escalate {field_label} privileges."
                            ),
                        )
                    )
                except Exception:
                    pass

    return invariants


# ---------------------------------------------------------------------------
# SQL Universal Laws Generator
# ---------------------------------------------------------------------------

def _detect_sql_admin_prefix(policy_str: str, policy_lower: str) -> str:
    """Extracts verified SQL admin/service role predicate prefix if present in policy."""
    if re.search(r"auth\.role\(\)\s*=\s*'service_role'", policy_lower):
        return "auth.role() = 'service_role' OR "
    if re.search(r"auth\.role\(\)\s*=\s*'admin'", policy_lower):
        return "auth.role() = 'admin' OR "
    jwt_m = re.search(r"auth\.jwt\(\)\s*->>\s*'role'\s*=\s*'([^']+)'", policy_str, re.IGNORECASE)
    if jwt_m:
        return f"auth.jwt() ->> 'role' = '{jwt_m.group(1)}' OR "
    role_set_m = re.search(
        r"current_setting\s*\(\s*'([^']*role[^']*)'(?:\s*,\s*(?:true|false))?\s*\)\s*=\s*'(admin|superadmin|moderator|staff|service_role)'",
        policy_str,
        re.IGNORECASE,
    )
    if role_set_m:
        return f"current_setting('{role_set_m.group(1)}') = '{role_set_m.group(2)}' OR "
    set_m = re.search(r"current_setting\s*\(\s*'([^']*admin[^']*)'(?:\s*,\s*(?:true|false))?\s*\)\s*=\s*'true'", policy_str, re.IGNORECASE)
    if set_m:
        return f"current_setting('{set_m.group(1)}') = 'true' OR "
    helper_admin_m = re.search(
        r"\b((?:is_(?:account_|org_|team_|workspace_)?(?:admin|owner|member)|has_role|is_role)\s*\([^)]*'(?:admin|owner|superadmin)'[^)]*\))",
        policy_str,
        re.IGNORECASE,
    )
    if helper_admin_m:
        return f"{helper_admin_m.group(1)} OR "
    return ""


def generate_sql_universal_laws(
    table_name: str,
    schema: Dict[str, str],
    policy_ast: Optional[Any],
    policy_sql: Optional[str],
    target_type: str = "RLS Policy",
    operation: str = "ALL",
    clause: str = "USING",
) -> List[InvariantSpec]:
    """Generates universal security invariants for a SQL table schema and RLS policy."""
    invariants: List[InvariantSpec] = []
    policy_str = policy_sql or ""
    policy_lower = policy_str.lower()
    cols = {k.lower(): v for k, v in schema.items()}
    table_lower = table_name.lower()

    is_write = operation.upper() in ("INSERT", "UPDATE", "ALL") or clause == "WITH CHECK"
    is_public = table_lower.startswith("public_") or "is_public" in policy_lower

    # --- Law 1: Authentication Gate (auth_gate) ---
    has_auth_uid = "auth.uid()" in policy_lower
    has_auth_role = "auth.role()" in policy_lower
    has_auth_jwt = "auth.jwt()" in policy_lower
    setting_keys = list(
        dict.fromkeys(
            re.findall(r"current_setting\s*\(\s*'([^']+)'(?:,\s*(?:true|false))?\s*\)", policy_str, re.IGNORECASE)
        )
    )
    identity_setting_keys = [
        s for s in setting_keys
        if not ("role" in s.lower() or "admin" in s.lower())
    ]

    sql_admin_prefix = _detect_sql_admin_prefix(policy_str, policy_lower)

    # Identify canonical caller expression actually used by policy
    if has_auth_uid:
        auth_ident = "auth.uid()"
    else:
        user_setting = next(
            (s for s in identity_setting_keys if any(k in s.lower() for k in ("sub", "user", "uid", "member", "actor"))),
            identity_setting_keys[0] if identity_setting_keys else None,
        )
        if user_setting:
            auth_ident = f"current_setting('{user_setting}')"
        elif has_auth_role:
            auth_ident = "auth.role()"
        else:
            auth_ident = "auth.uid()"

    if has_auth_uid:
        inv_str = f"{sql_admin_prefix}auth.uid() <> ''"
        try:
            inv_ast = sqlglot.parse_one(inv_str, read="postgres")
            invariants.append(
                InvariantSpec(
                    target=table_name,
                    operation=target_type,
                    expression_str=inv_str,
                    expression_ast=inv_ast,
                    source="AUTO-LAW: auth_gate",
                    description="Law 1 (Authentication Gate): Requires active non-empty auth.uid() session context.",
                    clause=clause,
                )
            )
        except Exception:
            pass

    if has_auth_role and not has_auth_uid and not identity_setting_keys:
        inv_str = f"{sql_admin_prefix}auth.role() <> ''"
        try:
            inv_ast = sqlglot.parse_one(inv_str, read="postgres")
            invariants.append(
                InvariantSpec(
                    target=table_name,
                    operation=target_type,
                    expression_str=inv_str,
                    expression_ast=inv_ast,
                    source="AUTO-LAW: auth_gate",
                    description="Law 1 (Authentication Gate): Requires authenticated SQL role context.",
                    clause=clause,
                )
            )
        except Exception:
            pass

    for skey in identity_setting_keys:
        inv_str = f"{sql_admin_prefix}current_setting('{skey}') <> ''"
        try:
            inv_ast = sqlglot.parse_one(inv_str, read="postgres")
            invariants.append(
                InvariantSpec(
                    target=table_name,
                    operation=target_type,
                    expression_str=inv_str,
                    expression_ast=inv_ast,
                    source="AUTO-LAW: auth_gate",
                    description=f"Law 1 (Authentication Gate): Requires active non-empty current_setting('{skey}') context.",
                    clause=clause,
                )
            )
        except Exception:
            pass

    # If policy completely omits auth and setting checks on a private table (e.g. USING (true))
    if not has_auth_uid and not has_auth_role and not has_auth_jwt and not identity_setting_keys and not is_public:
        inv_str = f"{sql_admin_prefix}auth.uid() <> ''"
        try:
            inv_ast = sqlglot.parse_one(inv_str, read="postgres")
            invariants.append(
                InvariantSpec(
                    target=table_name,
                    operation=target_type,
                    expression_str=inv_str,
                    expression_ast=inv_ast,
                    source="AUTO-LAW: auth_gate",
                    description="Law 1 (Authentication Gate): Requires active non-empty authentication session. Missing auth check exposes rows to unauthenticated callers.",
                    clause=clause,
                )
            )
        except Exception:
            pass

    # Detect relational membership pattern: EXISTS (SELECT ... FROM memberships ... WHERE ... caller_auth)
    uses_relational_membership = bool(
        re.search(
            r"\bEXISTS\s*\(\s*SELECT\b[\s\S]*\bFROM\b[\s\S]*?(?:auth\.uid\(\)|current_setting\s*\()",
            policy_str,
            re.IGNORECASE,
        )
    )

    # --- Law 2: Cross-User / Cross-Tenant Isolation (tenant_isolation) ---
    if not is_public:
        if uses_relational_membership:
            # Verify caller is bound to EXISTS (...) AND active caller identity
            inv_str = f"{sql_admin_prefix}{auth_ident} <> ''"
            try:
                inv_ast = sqlglot.parse_one(inv_str, read="postgres")
                invariants.append(
                    InvariantSpec(
                        target=table_name,
                        operation=target_type,
                        expression_str=inv_str,
                        expression_ast=inv_ast,
                        source="AUTO-LAW: tenant_isolation",
                        description="Law 2 (Relational Membership Isolation): Verifies authenticated session membership via relational EXISTS check.",
                        clause=clause,
                    )
                )
            except Exception:
                pass
        else:
            tenant_cols_cfg = [
                ("org_id", "app.current_org_id"),
                ("tenant_id", "app.current_tenant_id"),
                ("workspace_id", "app.current_workspace_id"),
                ("team_id", "app.current_team_id"),
                ("company_id", "app.current_company_id"),
                ("account_id", "app.current_account_id"),
            ]
            user_cols = ["user_id", "author_id", "creator_id", "owner_id", "sender_id"]

            def _is_bound_in_policy(cname: str) -> bool:
                return bool(re.search(rf"\b{cname}\b", policy_lower))

            chosen_kind: Optional[str] = None
            chosen_col: Optional[str] = None
            chosen_default_setting: Optional[str] = None

            # 1. Prefer columns actively bound in the policy expression itself
            for t_col, def_set in tenant_cols_cfg:
                if t_col in cols and _is_bound_in_policy(t_col):
                    chosen_kind, chosen_col, chosen_default_setting = "tenant", t_col, def_set
                    break
            if chosen_col is None:
                for u_col in user_cols:
                    if u_col in cols and _is_bound_in_policy(u_col):
                        chosen_kind, chosen_col = "user", u_col
                        break
            # 2. Fallback to schema columns if policy omits them (e.g. USING (true))
            if chosen_col is None:
                for t_col, def_set in tenant_cols_cfg:
                    if t_col in cols:
                        chosen_kind, chosen_col, chosen_default_setting = "tenant", t_col, def_set
                        break
            if chosen_col is None:
                for u_col in user_cols:
                    if u_col in cols:
                        chosen_kind, chosen_col = "user", u_col
                        break

            if chosen_kind == "tenant" and chosen_col:
                matched_key = chosen_default_setting or f"app.current_{chosen_col}"
                prefix_hint = chosen_col.split("_")[0]
                for skey in identity_setting_keys:
                    if prefix_hint in skey.lower():
                        matched_key = skey
                        break
                if re.search(rf"\b{chosen_col}\s*=\s*auth\.uid\(\)|auth\.uid\(\)\s*=\s*{chosen_col}", policy_lower):
                    base_iso = f"{chosen_col} = auth.uid()"
                else:
                    base_iso = f"{chosen_col} = current_setting('{matched_key}')"
                inv_str = f"{sql_admin_prefix}{base_iso}"
                try:
                    inv_ast = sqlglot.parse_one(inv_str, read="postgres")
                    invariants.append(
                        InvariantSpec(
                            target=table_name,
                            operation=target_type,
                            expression_str=inv_str,
                            expression_ast=inv_ast,
                            source="AUTO-LAW: tenant_isolation",
                            description=f"Law 2 (Cross-Tenant Isolation): Enforces {base_iso}.",
                            clause=clause,
                        )
                    )
                except Exception:
                    pass
            elif chosen_kind == "user" and chosen_col:
                # Match exact identity comparator used in the policy (auth.uid() or caller current_setting)
                base_iso = f"{chosen_col} = {auth_ident}"
                inv_str = f"{sql_admin_prefix}{base_iso}"
                try:
                    inv_ast = sqlglot.parse_one(inv_str, read="postgres")
                    invariants.append(
                        InvariantSpec(
                            target=table_name,
                            operation=target_type,
                            expression_str=inv_str,
                            expression_ast=inv_ast,
                            source="AUTO-LAW: tenant_isolation",
                            description=f"Law 2 (Cross-User Isolation): Enforces {base_iso}, preventing cross-user data access.",
                            clause=clause,
                        )
                    )
                except Exception:
                    pass

    # --- Law 3: Wallet & Balance Tampering Protection (balance_integrity) ---
    if is_write:
        if "balance" in cols:
            inv_str = "balance >= 0"
            try:
                inv_ast = sqlglot.parse_one(inv_str, read="postgres")
                invariants.append(
                    InvariantSpec(
                        target=table_name,
                        operation=target_type,
                        expression_str=inv_str,
                        expression_ast=inv_ast,
                        source="AUTO-LAW: balance_integrity",
                        description="Law 3 (Balance Integrity): Enforces non-negative balance (balance >= 0) to prevent debt or financial underflow.",
                        clause=clause,
                    )
                )
            except Exception:
                pass

            if "withdraw_amount" in cols:
                inv_str = "withdraw_amount <= balance"
                try:
                    inv_ast = sqlglot.parse_one(inv_str, read="postgres")
                    invariants.append(
                        InvariantSpec(
                            target=table_name,
                            operation=target_type,
                            expression_str=inv_str,
                            expression_ast=inv_ast,
                            source="AUTO-LAW: balance_integrity",
                            description="Law 3 (Balance Integrity): Enforces withdraw_amount <= balance to prevent overdrawing accounts.",
                            clause=clause,
                        )
                    )
                except Exception:
                    pass

    # --- Law 4: Privilege Escalation Protection (no_privilege_escalation) ---
    if is_write:
        has_inlined_admin_role_gate = bool(
            re.search(
                r"\bCASE\s+'(?:admin|owner|superadmin)'\s+WHEN\b|account_role\s+IN\s*\(\s*'(?:owner|admin)'",
                policy_str,
                re.IGNORECASE,
            )
            and not re.search(r"(?<!\.)\b(?:user_id|id)\s*=\s*auth\.uid\(\)|auth\.uid\(\)\s*=\s*(?:user_id|id)\b", policy_lower)
        )
        eff_sql_admin = sql_admin_prefix or "current_setting('app.is_admin') = 'true' OR "
        admin_col = None
        for ac in ("is_admin", "isadmin"):
            if ac in cols:
                admin_col = ac
                break

        if admin_col and not has_inlined_admin_role_gate:
            inv_str = f"{eff_sql_admin}{admin_col} = false"
            try:
                inv_ast = sqlglot.parse_one(inv_str, read="postgres")
                invariants.append(
                    InvariantSpec(
                        target=table_name,
                        operation=target_type,
                        expression_str=inv_str,
                        expression_ast=inv_ast,
                        source="AUTO-LAW: no_privilege_escalation",
                        description=f"Law 4 (Privilege Escalation Protection): Requires admin session to set {admin_col}.",
                        clause=clause,
                    )
                )
            except Exception:
                pass

        if "role" in cols and not has_inlined_admin_role_gate:
            inv_str = f"{eff_sql_admin}role <> 'admin'"
            try:
                inv_ast = sqlglot.parse_one(inv_str, read="postgres")
                invariants.append(
                    InvariantSpec(
                        target=table_name,
                        operation=target_type,
                        expression_str=inv_str,
                        expression_ast=inv_ast,
                        source="AUTO-LAW: no_privilege_escalation",
                        description="Law 4 (Privilege Escalation Protection): Restricts role = 'admin' exclusively to verified admin sessions.",
                        clause=clause,
                    )
                )
            except Exception:
                pass

    return invariants
