"""Generic Application Flow Extractor for MathGuard Compatibility Verification.

Extracts real client database read, query, create, update, and delete flows across
Dart/Flutter, TypeScript/JavaScript (both compat and modular v9+), and Python
without hardcoding app-specific collections or paths. Preserves full chained
subcollections, FieldValue mutations, SetOptions(merge: true) dual create/update flows,
query constraints (.where/.orderBy/.limit), and skips backend Admin SDK files.
"""

from dataclasses import dataclass, field
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .ast_utils import (
    RepoASTIndex,
    build_repo_ast_index,
    collect_file_constants,
    collect_scoped_files_content,
    is_test_or_seed_file,
    node_text,
    parse_ast,
    walk_tree,
)
from .repo_scanner import CODE_EXTENSIONS, IGNORED_DIRS, normalize_entity_name, strip_comments

COMPAT_PASS = "COMPAT_PASS"
COMPAT_BROKEN = "COMPAT_BROKEN"
COMPAT_SKIPPED = "COMPAT_SKIPPED"
COMPAT_ERROR = "COMPAT_ERROR"

_SELF_UID_PATTERNS = re.compile(
    r"(?:"
    r"FirebaseAuth\.instance\.currentUser[?!]*\.uid"
    r"|_?auth\.currentUser[?!]*\.uid"
    r"|[a-zA-Z_][a-zA-Z0-9_]*\.user[?!]*\.uid"
    r"|(?:this\.)?firebaseUser[?!]*\.uid"
    r"|currentUser[?!]*\.uid"
    r"|getAuth\([^)]*\)\.currentUser[?!]*\.uid"
    r"|\buser[?!]*\.uid\b"
    r"|\b(?:(?:data|session)\??\.)?user[?!]*\.id\b"
    r"|\bcurrentUser[?!]*\.id\b"
    r"|\bauth\.uid\b"
    r"|\bcurrentUserId\b"
    r"|\bcurrentUid\b"
    r"|\bmyUid\b"
    r"|\bmyUserId\b"
    r"|\bselfUid\b"
    r"|\bcallerUid\b"
    r"|\bauthUid\b"
    r"|\bsignedInUid\b"
    r")",
    re.IGNORECASE,
)

_OTHER_UID_PATTERNS = re.compile(
    r"\b(?:targetUserId|otherUserId|otherUid|recipientId|receiverId|targetUid|peerUid|friendId)\b",
    re.IGNORECASE,
)

_OWNER_FIELD_KEYS = {
    "userid",
    "user_id",
    "authorid",
    "author_id",
    "creatorid",
    "creator_id",
    "created_by",
    "ownerid",
    "owner_id",
    "senderid",
    "sender_id",
}

_ADMIN_PRIVILEGE_FIELD_HINTS = {
    "isadmin",
    "is_admin",
    "issuperadmin",
    "is_super_admin",
    "adminuids",
    "admin_uids",
    "role",
    "roles",
    "permissions",
    "cancreatepolls",
    "can_create_polls",
}

_MODERATOR_FIELD_HINTS = {
    "canreviewreports",
    "can_review_reports",
    "ismoderator",
    "is_moderator",
    "canmoderate",
    "isbanned",
    "is_banned",
    "banned",
    "issuspended",
    "is_suspended",
    "unacknowledged_warnings",
    "resolvedby",
    "resolved_by",
}

_SENSITIVE_PRIVILEGE_HINTS = tuple(sorted(_ADMIN_PRIVILEGE_FIELD_HINTS | _MODERATOR_FIELD_HINTS))

_UNAMBIGUOUS_SELF_UID_NAMES = {
    "uid",
    "newuid",
    "signedinuid",
    "authuid",
    "selfuid",
    "calleruid",
    "myuid",
    "currentuid",
    "currentuserid",
}

_USER_SCOPED_COLLECTIONS = {
    "users",
    "profiles",
    "accounts",
    "members",
    "user_profiles",
    "user_settings",
}

_NON_SELF_CONTEXT_TOKENS = (
    "target",
    "other",
    "recipient",
    "receiver",
    "victim",
    "friend",
    "peer",
    "author",
    "creator",
    "ban",
    "unban",
    "warn",
    "mute",
    "block",
    "grant",
    "revoke",
    "follow",
    "unfollow",
    "kick",
    "promote",
    "demote",
)

_PARTIAL_MERGE_FIELD_HINTS = (
    "reaction",
    "count",
    "unread",
    "typing",
    "last_read",
    "lastread",
    "fcm_token",
    "token",
    "stats",
    "score",
    "views",
    "likes",
    "votes",
    "pinned",
)

_CREATION_IDENTITY_FIELDS = _OWNER_FIELD_KEYS | {
    "createdat",
    "created_at",
    "displayname",
    "display_name",
    "username",
    "email",
    "user_gender",
    "is_new_user",
    "isnewuser",
    "title",
    "caption",
    "text",
    "bio",
}


@dataclass
class AppFlowSpec:
    """Represents a deduplicated client database operation extracted from app code or .mathguard.yml."""

    flow_id: str
    file_path: str
    line_no: int
    snippet: str
    collection_path: str
    doc_path_template: str
    matched_rule_path: Optional[str]
    operation: str  # "get" | "list" | "create" | "update" | "delete"
    actor_scope: str  # "self" | "other" | "unauth" | "admin"
    written_fields: Dict[str, Any] = field(default_factory=dict)
    payload_keys: List[str] = field(default_factory=list)
    query_filters: List[Dict[str, Any]] = field(default_factory=list)
    is_collection_group: bool = False
    collection_group_name: Optional[str] = None
    is_merge_set: bool = False
    merge_group: Optional[str] = None
    is_opaque_payload: bool = False
    expect: str = "allow"  # "allow" | "deny" | "ignore"
    custom_seed_docs: List[Dict[str, Any]] = field(default_factory=list)
    custom_actor_uid: Optional[str] = None
    examples: List[str] = field(default_factory=list)
    rules_file: Optional[str] = None
    replay_status: Optional[str] = None  # None | COMPAT_PASS | COMPAT_BROKEN | COMPAT_SKIPPED | COMPAT_ERROR | COMPAT_SUPPRESSED
    replay_details: Optional[str] = None
    suppression_candidate: Optional[Dict[str, Any]] = None
    suppression: Optional[Dict[str, Any]] = None


def _find_matching_delim(text: str, start_idx: int, open_ch: str, close_ch: str) -> Optional[int]:
    """Finds closing delimiter matching open_ch at start_idx, respecting strings."""
    if start_idx < 0 or start_idx >= len(text) or text[start_idx] != open_ch:
        return None
    depth = 0
    i = start_idx
    n = len(text)
    in_quote: Optional[str] = None
    while i < n:
        c = text[i]
        if in_quote:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == in_quote:
                in_quote = None
            i += 1
            continue
        if c in ("'", '"', "`"):
            in_quote = c
        elif c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _split_top_level_commas(text: str) -> List[str]:
    """Splits argument/object strings at top-level commas outside quotes, parens, brackets, and braces."""
    parts: List[str] = []
    buf: List[str] = []
    depth_paren = 0
    depth_brace = 0
    depth_bracket = 0
    in_quote: Optional[str] = None
    i = 0
    n = len(text)

    while i < n:
        c = text[i]
        if in_quote:
            buf.append(c)
            if c == "\\" and i + 1 < n:
                i += 1
                buf.append(text[i])
            elif c == in_quote:
                in_quote = None
            i += 1
            continue

        if c in ("'", '"', "`"):
            in_quote = c
            buf.append(c)
        elif c == "(":
            depth_paren += 1
            buf.append(c)
        elif c == ")":
            depth_paren = max(0, depth_paren - 1)
            buf.append(c)
        elif c == "{":
            depth_brace += 1
            buf.append(c)
        elif c == "}":
            depth_brace = max(0, depth_brace - 1)
            buf.append(c)
        elif c == "[":
            depth_bracket += 1
            buf.append(c)
        elif c == "]":
            depth_bracket = max(0, depth_bracket - 1)
            buf.append(c)
        elif c == "," and depth_paren == 0 and depth_brace == 0 and depth_bracket == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(c)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_key_value_entry(entry: str) -> Optional[Tuple[str, str]]:
    """Splits a map/object literal entry `'key': valExpr` or `key: valExpr` cleanly."""
    in_quote: Optional[str] = None
    depth_paren = 0
    depth_brace = 0
    depth_bracket = 0
    i = 0
    n = len(entry)

    while i < n:
        c = entry[i]
        if in_quote:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == in_quote:
                in_quote = None
            i += 1
            continue
        if c in ("'", '"', "`"):
            in_quote = c
        elif c == "(":
            depth_paren += 1
        elif c == ")":
            depth_paren = max(0, depth_paren - 1)
        elif c == "{":
            depth_brace += 1
        elif c == "}":
            depth_brace = max(0, depth_brace - 1)
        elif c == "[":
            depth_bracket += 1
        elif c == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif c == ":" and depth_paren == 0 and depth_brace == 0 and depth_bracket == 0:
            raw_k = entry[:i].strip()
            raw_v = entry[i + 1:].strip()
            # Handle JS shorthand or quote-wrapped keys, rejecting spread ...obj
            if raw_k.startswith("..."):
                return None
            # Unwrap JS computed property keys `[`reactions.${emoji}`]` -> `reactions.other_emoji`
            if raw_k.startswith("[") and raw_k.endswith("]") and len(raw_k) >= 2:
                raw_k = raw_k[1:-1].strip()
            if raw_k.startswith(("'", '"', "`")) and raw_k.endswith(("'", '"', "`")) and len(raw_k) >= 2:
                raw_k = raw_k[1:-1]
            # Normalize interpolated map keys like `'unread_counts.$receiverId'` -> `'unread_counts.other_user'`
            if "$" in raw_k:
                raw_k = re.sub(r"\$\{?([a-zA-Z0-9_.]+)\}?", r"other_\1", raw_k)
            raw_k = re.sub(r"[\[\]`]", "", raw_k).strip()
            if raw_k and not re.search(r"\s", raw_k):
                return raw_k, raw_v
            return None
        i += 1
    return None


def _is_self_uid_expr(expr: str, self_uid_vars: Set[str]) -> bool:
    """Checks whether an expression refers to the authenticated caller's own UID."""
    s = expr.strip()
    if _SELF_UID_PATTERNS.search(s):
        return True
    cleaned = s.strip("?! ")
    return cleaned in self_uid_vars


def _parse_value_expr(
    raw_val: str,
    field_name: str,
    self_uid_vars: Set[str],
    allow_array: bool = True,
) -> Any:
    """Translates a Dart/TS/Python RHS expression into a concrete JSON/emulator payload value."""
    v = raw_val.strip()
    vl = v.lower()

    # FieldValue sentinels (Dart / JS / Python)
    if re.search(r"(?:FieldValue\.)?delete(?:Field)?\s*\(\s*\)", v) or "DELETE_FIELD" in v:
        return {"__mathguard_field_value__": "delete"}
    inc_m = re.search(r"(?:FieldValue\.)?increment\s*\(\s*(-?\d+(?:\.\d+)?)\s*\)", v)
    if inc_m:
        num = float(inc_m.group(1)) if "." in inc_m.group(1) else int(inc_m.group(1))
        return {"__mathguard_field_value__": "increment", "delta": num}
    if re.search(r"(?:FieldValue\.)?serverTimestamp\s*\(\s*\)", v) or "SERVER_TIMESTAMP" in v:
        return {"__mathguard_field_value__": "serverTimestamp"}
    if re.search(r"Timestamp\.(?:now|fromDate)\s*\(", v):
        return {"__mathguard_type__": "timestamp", "millis": 1700000000000}

    au_m = re.search(r"\b(?:FieldValue\.|firestore\.)?arrayUnion\s*\(", v, re.IGNORECASE)
    if au_m:
        paren_idx = au_m.end() - 1
        end_p = _find_matching_delim(v, paren_idx, "(", ")")
        inner = v[paren_idx + 1 : end_p].strip() if end_p is not None else v[paren_idx + 1 :].strip()
        if inner.startswith("[") and inner.endswith("]"):
            inner = inner[1:-1].strip()
        elems = [
            _parse_value_expr(el, field_name, self_uid_vars, allow_array=False)
            for el in _split_top_level_commas(inner)
            if el.strip()
        ]
        return {"__mathguard_field_value__": "arrayUnion", "elements": elems or [{"__mathguard_ref__": "actor_uid"}]}

    ar_m = re.search(r"\b(?:FieldValue\.|firestore\.)?arrayRemove\s*\(", v, re.IGNORECASE)
    if ar_m:
        paren_idx = ar_m.end() - 1
        end_p = _find_matching_delim(v, paren_idx, "(", ")")
        inner = v[paren_idx + 1 : end_p].strip() if end_p is not None else v[paren_idx + 1 :].strip()
        if inner.startswith("[") and inner.endswith("]"):
            inner = inner[1:-1].strip()
        elems = [
            _parse_value_expr(el, field_name, self_uid_vars, allow_array=False)
            for el in _split_top_level_commas(inner)
            if el.strip()
        ]
        return {"__mathguard_field_value__": "arrayRemove", "elements": elems or [{"__mathguard_ref__": "actor_uid"}]}

    # Literals
    if vl in ("true", "false"):
        return vl == "true"
    if vl in ("null", "none", "nil"):
        return None
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    if re.fullmatch(r"-?\d+\.\d+", v):
        return float(v)
    if (
        (v.startswith("'") and v.endswith("'") and v.count("'") == 2)
        or (v.startswith('"') and v.endswith('"') and v.count('"') == 2)
    ):
        inner = v[1:-1]
        if "$" in inner:
            inner = re.sub(r"\$\{?[^}]+\}?", "sample_id", inner)
        return inner

    # Typed or untyped Dart/JS list literal (e.g. `<String>[]` or `[a, b]`)
    typed_list_m = re.match(r"^(?:const\s+)?(?:<[^>]+>\s*)?\[", v)
    if typed_list_m and v.endswith("]"):
        inner = v[typed_list_m.end() : -1].strip()
        if not allow_array:
            return "sample_id"
        if not inner:
            return []
        return [_parse_value_expr(el, field_name, self_uid_vars, allow_array=False) for el in _split_top_level_commas(inner)]

    # Nested map literal
    typed_map_m = re.match(r"^(?:const\s+)?(?:<[^>]+>\s*)?\{", v)
    if typed_map_m and v.endswith("}"):
        return parse_payload_object(v[typed_map_m.end() : -1], self_uid_vars)

    # Caller UID binding
    if _is_self_uid_expr(v, self_uid_vars):
        return {"__mathguard_ref__": "actor_uid"}

    # Generic fallback heuristic by field name when RHS is a runtime variable
    fl = field_name.lower()
    if fl in _OWNER_FIELD_KEYS:
        if _OTHER_UID_PATTERNS.search(v):
            return "other_user_uid"
        return {"__mathguard_ref__": "actor_uid"}
    if not allow_array:
        return "other_user_uid" if _OTHER_UID_PATTERNS.search(v) else "sample_id"
    if fl.startswith(("is_", "has_")) or (fl.startswith("is") and len(fl) > 2 and field_name[2:3].isupper()):
        return False
    if any(k in fl for k in ("count", "total", "limit", "score", "amount", "votes", "views", "likes", "index")):
        return 1
    if any(k in fl for k in ("participants", "members", "tags", "uids", "ids", "items", "list", "reactions")):
        return [{"__mathguard_ref__": "actor_uid"}]
    if any(k in fl for k in ("at", "time", "timestamp", "date")) and not fl.endswith("text"):
        return {"__mathguard_type__": "timestamp", "millis": 1700000000000}
    return "sample_value"


def parse_payload_object(
    body: str,
    self_uid_vars: Optional[Set[str]] = None,
    content: Optional[str] = None,
    pos: Optional[int] = None,
    class_to_map_fields: Optional[Dict[str, Dict[str, str]]] = None,
    _depth: int = 0,
) -> Dict[str, Any]:
    """Parses top-level key: value pairs inside a JS/Dart/Python map literal, including spreads."""
    uid_vars = self_uid_vars or set()
    payload: Dict[str, Any] = {}
    for entry in _split_top_level_commas(body):
        stripped_e = entry.strip()
        if stripped_e.startswith("...") and _depth < 3 and content is not None and pos is not None:
            spread_expr = stripped_e[3:].strip()
            if re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", spread_expr):
                spread_dict, is_op = _resolve_payload_with_flag(
                    content,
                    spread_expr,
                    pos,
                    uid_vars,
                    class_to_map_fields=class_to_map_fields,
                    _depth=_depth + 1,
                )
                if not is_op and spread_dict:
                    payload.update(spread_dict)
            continue
        kv = _split_key_value_entry(entry)
        if kv is None:
            # Handle ES6/TypeScript object literal shorthand property: `{ userId, date }` -> `userId: userId`
            if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", stripped_e):
                k = stripped_e
                raw_v = stripped_e
            else:
                continue
        else:
            k, raw_v = kv
        payload[k] = _parse_value_expr(raw_v, k, uid_vars)
    return payload


def is_admin_sdk_file(rel_path: str, content: str, ext: str) -> bool:
    """Returns True for backend Admin SDK / Cloud Functions / test-harness files that bypass client security rules."""
    if not content:
        return False
    lower = content.lower()
    if re.search(r"['\"]firebase-admin(?:/[^'\"]*)?['\"]", content) or "admin.initializeapp" in lower or "admin.firestore(" in lower:
        return True
    if "import firebase_admin" in lower or "from firebase_admin" in lower:
        return True
    if ext == ".py" and "google.cloud.firestore" in lower and "firebaseauth" not in lower:
        return True
    if "db.getall(" in lower and ("firebase-functions" in lower or rel_path.replace("\\", "/").startswith("functions/")):
        return True
    norm_rel = rel_path.replace("\\", "/").lower()
    if (norm_rel.startswith("functions/") or "/functions/src/" in norm_rel) and not re.search(
        r"['\"]firebase/|firebase_app|package:cloud_firestore",
        lower,
    ):
        if any(tok in lower for tok in ("getdb(", "fieldvalue.", "firebase-functions", "getfirestore(")):
            return True
    if "initializetestenvironment" in lower or "withsecurityrulesdisabled" in lower:
        return True
    return False


def _collect_self_uid_vars(content: str) -> Set[str]:
    """Collects local variable names assigned from currentUser.uid / auth.uid within the file."""
    self_vars: Set[str] = set()
    assign_re = re.compile(
        r"(?:final|const|let|var|String\??)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([^\n;]+)",
        re.MULTILINE,
    )
    for m in assign_re.finditer(content):
        vname, rhs = m.group(1), m.group(2)
        if _SELF_UID_PATTERNS.search(rhs):
            self_vars.add(vname)
    # Python assignments: uid = auth.current_user.uid
    for m in re.finditer(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([^\n]+)", content, re.MULTILINE):
        vname, rhs = m.group(1), m.group(2)
        if _SELF_UID_PATTERNS.search(rhs):
            self_vars.add(vname)
    if re.search(r"\bcurrentUser\b|\bFirebaseAuth\.instance\.currentUser\b|\b_auth\.currentUser\b", content):
        # Standard Dart/TS local alias `uid` only if bound above; keep explicit here
        if re.search(r"\buid\s*=\s*[^\n]*(?:currentUser|auth)", content, re.IGNORECASE):
            self_vars.add("uid")
    return self_vars


def _extract_param_names(raw_params: str) -> List[str]:
    """Extracts positional parameter identifier names from Dart, TS/JS, or Python signatures."""
    names: List[str] = []
    if not raw_params or not raw_params.strip():
        return names
    # Strip Dart optional/named wrappers `{...}` / `[...]` only at top level
    cleaned = raw_params.strip()
    if cleaned.startswith("{") and cleaned.endswith("}"):
        cleaned = cleaned[1:-1]
    elif cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    for piece in _split_top_level_commas(cleaned):
        p = piece.strip()
        if not p or p in ("self", "cls"):
            continue
        p = p.split("=")[0].strip()
        if ":" in p and not p.startswith("required "):
            # TS `uid: string`, Python `uid: str` (or Dart named default already stripped)
            p = p.split(":")[0].strip()
        toks = re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", p)
        if toks:
            names.append(toks[-1])
    return names


_SKIP_FN_SPAN_NAMES = {
    "if", "for", "while", "switch", "catch", "try", "else", "class", "struct",
    "match", "return", "await", "setState", "build", "createState", "initState",
    "dispose", "didChangeDependencies", "didUpdateWidget", "toString", "toMap",
    "fromMap", "toJson", "fromJson", "copyWith", "add", "set", "get", "update",
    "delete", "clear", "remove", "contains", "map", "where", "then", "catchError",
    "debugPrint", "print", "showDialog",
}


def _extract_function_spans(content: str) -> List[Tuple[int, int, str, List[str], int]]:
    """Extracts `(body_start, body_end, fn_name, param_names, header_start)` in strictly linear O(N) time."""
    spans: List[Tuple[int, int, str, List[str], int]] = []
    # Match single-line or compact declaration ending with `)` + optional async/return type + `{` without cross-statement backtracking
    lines = content.splitlines(keepends=True)
    offsets: List[int] = []
    acc = 0
    for ln in lines:
        offsets.append(acc)
        acc += len(ln)

    line_sig_re = re.compile(
        r"^[ \t]*(?:export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+)?(?:function[ \t]+)?"
        r"(?:(?:Future|Stream|Widget|State|bool|void|int|double|num|dynamic|String|Object|Map|List)\b[^\n(=;]{0,60}[ \t]+)?"
        r"([a-zA-Z_][a-zA-Z0-9_]*)[ \t]*\(([^;\n{}]*)(\)?)[ \t]*(?::[^\n={;]{0,50})?(?:[ \t]*async)?[ \t]*(?:=>[ \t]*)?(\{?)[ \t]*$"
    )
    multiline_opener_re = re.compile(
        r"^[ \t]*(?:export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+)?(?:function[ \t]+)?"
        r"(?:(?:Future|Stream|Widget|State|bool|void|int|double|num|dynamic|String|Object|Map|List)\b[^\n(=;]{0,60}[ \t]+)?"
        r"([a-zA-Z_][a-zA-Z0-9_]*)[ \t]*\([^)\n;{}]*$"
    )
    i = 0
    num_lines = len(lines)
    while i < num_lines:
        ln = lines[i]
        if "(" not in ln:
            i += 1
            continue
        stripped = ln.lstrip()
        if stripped.startswith(("if", "for", "while", "switch", "catch", "return", "await", ".", "//")):
            i += 1
            continue
        raw_ln = ln.rstrip("\r\n")
        m = line_sig_re.match(raw_ln) or (multiline_opener_re.match(raw_ln) if ")" not in raw_ln else None)
        if not m:
            i += 1
            continue
        fname = m.group(1)
        if fname in _SKIP_FN_SPAN_NAMES or fname.startswith("_Function"):
            i += 1
            continue

        open_p = offsets[i] + ln.find("(")
        close_p = _find_matching_delim(content, open_p, "(", ")")
        if close_p is None or close_p - open_p > 800:
            i += 1
            continue
        # Ensure `{` immediately follows closing `)` within 120 chars
        tail_chunk = content[close_p + 1 : min(len(content), close_p + 140)]
        brace_m = re.match(r"^[ \t]*(?::[^={;]{0,120})?(?:async[ \t*]*)?(?:=>[ \t]*)?\{", tail_chunk)
        if not brace_m:
            i += 1
            continue
        brace_pos = close_p + 1 + brace_m.end() - 1
        end_b = _find_matching_delim(content, brace_pos, "{", "}")
        if end_b is None:
            i += 1
            continue
        params = _extract_param_names(content[open_p + 1 : close_p])
        spans.append((brace_pos, end_b, fname, params, offsets[i]))
        i += 1

    # Python `def fn_name(params):` spans
    if any(re.match(r"^\s*(?:async\s+)?def\s+", ln) for ln in lines):
        for idx, ln in enumerate(lines):
            dm = re.match(r"^(\s*)(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)", ln)
            if not dm:
                continue
            base_indent = len(dm.group(1))
            fname = dm.group(2)
            if fname in _SKIP_FN_SPAN_NAMES:
                continue
            params = _extract_param_names(dm.group(3))
            end_idx = idx + 1
            while end_idx < num_lines:
                nxt = lines[end_idx]
                if not nxt.strip():
                    end_idx += 1
                    continue
                if len(nxt) - len(nxt.lstrip(" \t")) <= base_indent:
                    break
                end_idx += 1
            end_pos = offsets[end_idx] if end_idx < len(offsets) else len(content)
            spans.append((offsets[idx], end_pos, fname, params, offsets[idx]))

    return spans


def _enclosing_fn_at_pos(
    spans: List[Tuple[int, int, str, List[str], int]],
    pos: int,
) -> Optional[Tuple[int, int, str, List[str], int]]:
    """Returns the innermost function span containing character offset `pos`."""
    best: Optional[Tuple[int, int, str, List[str], int]] = None
    for sp in spans:
        if sp[0] <= pos <= sp[1]:
            if best is None or (sp[1] - sp[0]) < (best[1] - best[0]):
                best = sp
    return best


def _collect_caller_self_uid_params(
    clean_files: Dict[str, str],
    spans_by_file: Optional[Dict[str, List[Tuple[int, int, str, List[str], int]]]] = None,
) -> Dict[str, Set[str]]:
    """Tracks function/method parameter names across repo files whose callers pass auth self-UIDs."""
    fn_sigs: Dict[str, List[str]] = {}
    file_self_vars: Dict[str, Set[str]] = {}
    cached_spans = spans_by_file if spans_by_file is not None else {}

    for rel, content in clean_files.items():
        file_self_vars[rel] = _collect_self_uid_vars(content)
        if rel not in cached_spans:
            cached_spans[rel] = _extract_function_spans(content)
        for _, _, fname, params, _ in cached_spans[rel]:
            if params and fname not in fn_sigs and any(
                not _OTHER_UID_PATTERNS.search(p) for p in params
            ):
                fn_sigs[fname] = params

    bound_params: Dict[str, Set[str]] = {}
    if not fn_sigs:
        return bound_params

    # Pre-scan call sites via a single linear identifier regex + O(1) dict membership (avoids huge regex alternations)
    any_call_re = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(")
    candidate_calls: Dict[str, List[Tuple[str, List[str], Optional[str]]]] = {}
    for rel, content in clean_files.items():
        spans = cached_spans[rel]
        file_list: List[Tuple[str, List[str], Optional[str]]] = []
        for m in any_call_re.finditer(content):
            cname = m.group(1)
            if cname not in fn_sigs:
                continue
            prefix_line = content[content.rfind("\n", 0, m.start()) + 1 : m.start()]
            if re.search(r"\b(?:Future|void|async|function|def|class)\b", prefix_line):
                continue
            open_p = m.end() - 1
            close_p = _find_matching_delim(content, open_p, "(", ")")
            if close_p is None:
                continue
            args = _split_top_level_commas(content[open_p + 1 : close_p])
            encl = _enclosing_fn_at_pos(spans, m.start())
            file_list.append((cname, args, encl[2] if encl is not None else None))
        if file_list:
            candidate_calls[rel] = file_list

    # Propagate 2 hops so `caller -> helper(uid) -> innerHelper(newUid)` binds cleanly
    for _ in range(2):
        changed = False
        for rel, file_calls in candidate_calls.items():
            f_self = file_self_vars.get(rel, set())
            for cname, args, encl_name in file_calls:
                encl_self = set(f_self)
                if encl_name:
                    encl_self |= bound_params.get(encl_name, set())
                params = fn_sigs[cname]
                for idx, arg in enumerate(args):
                    if idx >= len(params):
                        break
                    pname = params[idx]
                    if _OTHER_UID_PATTERNS.search(pname):
                        continue
                    if _is_self_uid_expr(arg.strip(), encl_self):
                        pset = bound_params.setdefault(cname, set())
                        if pname not in pset:
                            pset.add(pname)
                            changed = True
        if not changed:
            break

    return bound_params


def _infer_fn_self_uid_params(
    fn_name: str,
    params: List[str],
    bound_params: Optional[Dict[str, Set[str]]],
) -> Set[str]:
    """Resolves self-account UID parameter names inside a function without false-binding target IDs."""
    result: Set[str] = set()
    if not fn_name or not params:
        return result
    if bound_params and fn_name in bound_params:
        for p in params:
            if p in bound_params[fn_name] and not _OTHER_UID_PATTERNS.search(p):
                result.add(p)

    fn_low = fn_name.lower()
    fn_has_non_self = any(tok in fn_low for tok in _NON_SELF_CONTEXT_TOKENS)
    for p in params:
        pl = p.lower()
        if _OTHER_UID_PATTERNS.search(p):
            continue
        if any(tok in pl for tok in ("target", "other", "recipient", "victim", "peer", "friend")):
            continue
        if pl in _UNAMBIGUOUS_SELF_UID_NAMES and not fn_has_non_self:
            result.add(p)
        elif pl in ("userid", "user_id") and not fn_has_non_self and not any(
            w in fn_low for w in ("other", "profile", "author", "creator", "userbyid", "getuser")
        ):
            result.add(p)
    return result


def _resolve_constant_text(
    raw_expr: str,
    scalar_consts: Optional[Dict[str, str]] = None,
    map_consts: Optional[Dict[str, Dict[str, str]]] = None,
) -> Optional[str]:
    """Resolves a string literal, constant identifier, `OBJ.PROP` map, or template string."""
    s = raw_expr.strip()
    if not s:
        return None
    if (s.startswith("'") and s.endswith("'") and s.count("'") == 2) or (
        s.startswith('"') and s.endswith('"') and s.count('"') == 2
    ):
        return s[1:-1]
    if s.startswith("`") and s.endswith("`") and s.count("`") == 2 and "${" not in s:
        return s[1:-1]
    if scalar_consts and s in scalar_consts:
        return scalar_consts[s]
    if map_consts and "." in s:
        parts = s.split(".")
        if len(parts) == 2 and parts[0] in map_consts and parts[1] in map_consts[parts[0]]:
            return map_consts[parts[0]][parts[1]]
    return None


def _expand_template_segments(
    raw_arg: str,
    scalar_consts: Optional[Dict[str, str]] = None,
    map_consts: Optional[Dict[str, Dict[str, str]]] = None,
) -> Optional[List[str]]:
    """Splits slash-delimited string/template paths, resolving `${CONST}` segments."""
    s = raw_arg.strip()
    if not ((s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')) or (s.startswith("`") and s.endswith("`"))):
        resolved = _resolve_constant_text(s, scalar_consts, map_consts)
        if resolved and "/" in resolved:
            return [p for p in resolved.split("/") if p]
        return None
    inner = s[1:-1]
    if "/" not in inner:
        return None
    segs: List[str] = []
    for part in inner.split("/"):
        if not part:
            continue
        m_interp = re.match(r"^\$\{([a-zA-Z_][a-zA-Z0-9_.]*)\}$", part)
        if m_interp:
            const_val = _resolve_constant_text(m_interp.group(1), scalar_consts, map_consts)
            if const_val:
                segs.extend([p for p in const_val.split("/") if p])
                continue
        segs.append(part)
    return segs


def _normalize_doc_arg(
    raw_arg: str,
    self_uid_vars: Set[str],
    doc_idx: int,
    parent_col: str,
    scalar_consts: Optional[Dict[str, str]] = None,
    map_consts: Optional[Dict[str, Dict[str, str]]] = None,
) -> Tuple[str, str]:
    """Turns a .doc(arg) argument into `(segment_placeholder, inferred_actor_hint)`."""
    arg = raw_arg.strip()
    if not arg:
        return f"{{autoId_{doc_idx}}}", ""

    # Literal document ID (e.g. .doc('permissions'))
    if (
        (arg.startswith("'") and arg.endswith("'") and arg.count("'") == 2)
        or (arg.startswith('"') and arg.endswith('"') and arg.count('"') == 2)
        or (arg.startswith("`") and arg.endswith("`") and arg.count("`") == 2)
    ):
        lit = arg[1:-1]
        if "$" not in lit and "/" not in lit:
            return lit, ""
    else:
        lit = arg

    # Composite interpolated ID like '${cat.documentId}:${this.firebaseUser.uid}' or `${a}_${b}`
    if "$" in lit and "/" not in lit:
        hint = ""

        def _repl_interp(m_in: re.Match) -> str:
            nonlocal hint
            expr = (m_in.group(1) or m_in.group(2) or "").strip()
            const_v = _resolve_constant_text(expr, scalar_consts, map_consts)
            if const_v:
                return const_v
            if _is_self_uid_expr(expr, self_uid_vars):
                if not hint:
                    hint = "self"
                return "{actor_uid}"
            if _OTHER_UID_PATTERNS.search(expr):
                if not hint:
                    hint = "other"
                return "{other_uid}"
            clean_part = re.sub(r"[^a-zA-Z0-9_]+", "_", expr).strip("_") or f"id_{doc_idx}"
            return f"{{{clean_part}}}"

        tpl = re.sub(r"\$\{([^}]+)\}|\$([a-zA-Z_][a-zA-Z0-9_.]*)", _repl_interp, lit)
        if tpl:
            return tpl, hint

    # Composite string containing caller UID (e.g. uid, currentUser.uid)
    if _is_self_uid_expr(arg, self_uid_vars):
        return "{actor_uid}", "self"
    if _OTHER_UID_PATTERNS.search(arg):
        return "{other_uid}", "other"

    clean_id = re.sub(r"[^a-zA-Z0-9_]+", "_", arg).strip("_") or f"id_{doc_idx}"
    if clean_id in self_uid_vars and parent_col.lower() in _USER_SCOPED_COLLECTIONS:
        return "{actor_uid}", "self"
    return f"{{{clean_id}}}", ""


def _build_paths_from_segments(
    segments: List[Tuple[str, str]],
    self_uid_vars: Set[str],
    is_collection_group: bool = False,
    scalar_consts: Optional[Dict[str, str]] = None,
    map_consts: Optional[Dict[str, Dict[str, str]]] = None,
) -> Tuple[str, str, str]:
    """Builds `(collection_path, doc_path_template, actor_hint)` from `(kind, arg_str)` chain."""
    path_parts: List[str] = []
    actor_hint = ""
    last_col = ""
    doc_idx = 0

    for kind, arg in segments:
        if kind in ("collection", "collectionGroup"):
            col_lit = _resolve_constant_text(arg, scalar_consts, map_consts) or arg.strip(" '\"`")
            if "/" in col_lit:
                parts = [p for p in col_lit.split("/") if p]
                for idx_p, part in enumerate(parts):
                    if idx_p % 2 == 0:
                        path_parts.append(part)
                        last_col = part
                    else:
                        seg_ph, hint = _normalize_doc_arg(part, self_uid_vars, doc_idx, last_col, scalar_consts, map_consts)
                        if hint and not actor_hint:
                            actor_hint = hint
                        path_parts.append(seg_ph)
                        doc_idx += 1
            else:
                path_parts.append(col_lit)
                last_col = col_lit
        elif kind in ("doc", "document"):
            slash_segs = _expand_template_segments(arg, scalar_consts, map_consts)
            if slash_segs:
                for sub_s in slash_segs:
                    if len(path_parts) % 2 == 0:
                        col_val = _resolve_constant_text(sub_s, scalar_consts, map_consts) or sub_s.strip(" '\"`")
                        path_parts.append(col_val)
                        last_col = col_val
                    else:
                        if sub_s.startswith("${") and sub_s.endswith("}") and sub_s.count("${") == 1:
                            sub_s = sub_s[2:-1]
                        seg_ph, hint = _normalize_doc_arg(sub_s, self_uid_vars, doc_idx, last_col, scalar_consts, map_consts)
                        if hint and not actor_hint:
                            actor_hint = hint
                        path_parts.append(seg_ph)
                        doc_idx += 1
            else:
                seg_ph, hint = _normalize_doc_arg(arg, self_uid_vars, doc_idx, last_col, scalar_consts, map_consts)
                if hint and not actor_hint:
                    actor_hint = hint
                path_parts.append(seg_ph)
                doc_idx += 1

    if is_collection_group and len(path_parts) == 1:
        col_path = path_parts[0]
        doc_path = f"{col_path}/{{docId}}"
        return col_path, doc_path, actor_hint

    if len(path_parts) % 2 == 1:
        # Ends on collection
        col_path = "/".join(path_parts)
        doc_path = f"{col_path}/{{autoId}}"
    else:
        col_path = "/".join(path_parts[:-1])
        doc_path = "/".join(path_parts)

    return col_path, doc_path, actor_hint


def _parse_where_call(raw_args: str, self_uid_vars: Set[str]) -> Tuple[Optional[Dict[str, Any]], str]:
    """Parses Dart/JS/Python `.where(...)` or `where(...)` arguments into a query filter dict and actor hint."""
    args = _split_top_level_commas(raw_args)
    if not args:
        return None, ""
    raw_field = args[0].strip()
    if not (raw_field.startswith(("'", '"')) and raw_field.endswith(("'", '"'))):
        return None, ""
    field_name = raw_field[1:-1]
    actor_hint = ""

    # Dart named args: .where('userId', isEqualTo: uid)
    for a in args[1:]:
        dart_op_map = {
            "isEqualTo": "==",
            "isNotEqualTo": "!=",
            "isLessThan": "<",
            "isLessThanOrEqualTo": "<=",
            "isGreaterThan": ">",
            "isGreaterThanOrEqualTo": ">=",
            "arrayContains": "array-contains",
            "whereIn": "in",
        }
        m = re.match(r"^\s*([a-zA-Z0-9_]+)\s*:\s*([\s\S]+)$", a)
        if m and m.group(1) in dart_op_map:
            op_sym = dart_op_map[m.group(1)]
            val_expr = m.group(2).strip()
            if _is_self_uid_expr(val_expr, self_uid_vars) or (
                field_name.lower() in _OWNER_FIELD_KEYS and val_expr.strip() == "uid" and "uid" in self_uid_vars
            ):
                actor_hint = "self"
            parsed_v = _parse_value_expr(val_expr, field_name, self_uid_vars)
            return {"kind": "where", "field": field_name, "op": op_sym, "value": parsed_v}, actor_hint

    # JS / Python positional args: .where('userId', '==', uid)
    if len(args) >= 3:
        op_raw = args[1].strip().strip("'\"")
        val_expr = args[2].strip()
        if op_raw in ("==", "!=", "<", "<=", ">", ">=", "array-contains", "in", "array-contains-any"):
            if _is_self_uid_expr(val_expr, self_uid_vars):
                actor_hint = "self"
            parsed_v = _parse_value_expr(val_expr, field_name, self_uid_vars)
            return {"kind": "where", "field": field_name, "op": op_raw, "value": parsed_v}, actor_hint

    return None, ""


def _resolve_payload_with_flag(
    content: str,
    arg_text: str,
    pos: int,
    self_uid_vars: Set[str],
    class_to_map_fields: Optional[Dict[str, Dict[str, str]]] = None,
    _depth: int = 0,
) -> Tuple[Dict[str, Any], bool]:
    """Resolves write payload (inline map, spreads, local var + mutations, or class `.toMap()`)."""
    stripped = arg_text.strip()
    if not stripped:
        return {}, False

    inline_map_m = re.match(r"^(?:const\s+)?(?:<[^>]+>\s*)?\{", stripped)
    if inline_map_m:
        brace_idx = inline_map_m.end() - 1
        end_b = _find_matching_delim(stripped, brace_idx, "{", "}")
        if end_b is not None:
            return (
                parse_payload_object(
                    stripped[brace_idx + 1 : end_b],
                    self_uid_vars,
                    content=content,
                    pos=pos,
                    class_to_map_fields=class_to_map_fields,
                    _depth=_depth,
                ),
                False,
            )
        return {}, True

    # Model `.toMap()` / `.toJson()` resolution when receiver class type is statically known
    m_tomap = re.match(r"^([a-zA-Z_][a-zA-Z0-9_]*)\.(?:toMap|toJson)\s*\(\s*\)$", stripped)
    if m_tomap and class_to_map_fields:
        recv = m_tomap.group(1)
        window = content[max(0, pos - 4000) : pos]
        cls_m = re.search(
            rf"(?:\b([A-Z][a-zA-Z0-9_]*)\s+{re.escape(recv)}\b|\b{re.escape(recv)}\s*=\s*(?:new\s+)?([A-Z][a-zA-Z0-9_]*)\s*\()",
            window,
        )
        cls_name = (cls_m.group(1) or cls_m.group(2)) if cls_m else None
        if cls_name and cls_name in class_to_map_fields:
            resolved_cls = {
                k: _parse_value_expr(v, k, self_uid_vars)
                for k, v in class_to_map_fields[cls_name].items()
            }
            if resolved_cls:
                return resolved_cls, False
        return {}, True

    m_var = re.match(r"^([a-zA-Z_][a-zA-Z0-9_]*)$", stripped)
    if not m_var or _depth > 3:
        return {}, True
    vname = m_var.group(1)
    window_start = max(0, pos - 4000)
    window = content[window_start:pos]
    assign_matches = list(
        re.finditer(
            rf"(?:^|\n)\s*(?:(?:final|const|let|var)\s+)?(?:Map\s*<[^>]+>\s+|dynamic\s+|Record\s*<[^>]+>\s+)?{re.escape(vname)}(?:\s*:\s*[^=\n]+)?\s*=\s*(?:const\s+)?(?:<[^>]+>\s*)?\{{",
            window,
        )
    )
    if not assign_matches:
        return {}, True
    last_m = assign_matches[-1]
    brace_pos = last_m.end() - 1
    end_b = _find_matching_delim(window, brace_pos, "{", "}")
    if end_b is None:
        return {}, True
    payload = parse_payload_object(
        window[brace_pos + 1 : end_b],
        self_uid_vars,
        content=content,
        pos=window_start + brace_pos,
        class_to_map_fields=class_to_map_fields,
        _depth=_depth + 1,
    )
    # Collect imperative mutations like `userData['k'] = v;` or `updateData.k = v;` before `pos`
    after_init = window[end_b + 1 :]
    for mut_m in re.finditer(
        rf"\b{re.escape(vname)}\s*(?:\[\s*['\"]([^'\"]+)['\"]\s*\]|\.([a-zA-Z_][a-zA-Z0-9_]*))\s*=\s*([^;\n]+)",
        after_init,
    ):
        mk = (mut_m.group(1) or mut_m.group(2) or "").strip()
        mv = mut_m.group(3).strip()
        if mk:
            payload[mk] = _parse_value_expr(mv, mk, self_uid_vars)
    return payload, False


def _resolve_payload_from_var(
    content: str,
    arg_text: str,
    pos: int,
    self_uid_vars: Set[str],
) -> Optional[Dict[str, Any]]:
    """Resolves either inline `{...}` literal or local variable assignment payload before `pos`."""
    payload, is_opaque = _resolve_payload_with_flag(content, arg_text, pos, self_uid_vars)
    if is_opaque and not payload:
        return {}
    return payload


def _match_path_to_rules(
    doc_path_template: str,
    col_path: str,
    is_collection_group: bool,
    rule_paths: List[str],
) -> Optional[str]:
    """Matches an extracted client path against concrete .rules `match` templates."""
    if is_collection_group:
        leaf = col_path.strip("/").split("/")[-1]
        for rp in rule_paths:
            segs = [s for s in rp.strip("/").split("/") if s]
            # Find collection segment followed by wildcard matching collectionGroup(leaf)
            for idx in range(0, len(segs) - 1, 2):
                if segs[idx] == leaf:
                    return rp
        return None

    target_segs = [s for s in doc_path_template.strip("/").split("/") if s]
    exact_candidates: List[Tuple[int, str]] = []

    for rp in rule_paths:
        rp_segs = [s for s in rp.strip("/").split("/") if s]
        if rp_segs and rp_segs[-1].endswith("=**}"):
            prefix = rp_segs[:-1]
            if len(target_segs) < len(prefix):
                continue
            matched = True
            literal_score = 0
            for t_s, r_s in zip(target_segs[: len(prefix)], prefix):
                if r_s.startswith("{") and r_s.endswith("}"):
                    continue
                if t_s != r_s:
                    matched = False
                    break
                literal_score += 2
            if matched:
                exact_candidates.append((literal_score + 1, rp))
            continue

        if len(rp_segs) != len(target_segs):
            continue
        matched = True
        literal_score = 0
        for t_s, r_s in zip(target_segs, rp_segs):
            if r_s.startswith("{") and r_s.endswith("}"):
                if not (t_s.startswith("{") and t_s.endswith("}")):
                    literal_score += 1
                continue
            if t_s == r_s:
                literal_score += 3
            else:
                matched = False
                break
        if matched:
            exact_candidates.append((literal_score, rp))

    if not exact_candidates:
        return None
    exact_candidates.sort(key=lambda x: x[0], reverse=True)
    return exact_candidates[0][1]


def _is_partial_merge_patch(written_fields: Dict[str, Any]) -> bool:
    """True when a merge-set payload performs an incremental/partial field patch on an existing doc."""
    if not written_fields:
        return False
    for k, v in written_fields.items():
        if isinstance(v, dict) and v.get("__mathguard_field_value__") in (
            "arrayUnion",
            "arrayRemove",
            "increment",
            "delete",
        ):
            return True
        if "." in k:
            return True

    lower_keys = {k.split(".")[0].lower() for k in written_fields}
    if lower_keys & _CREATION_IDENTITY_FIELDS:
        return False
    return all(any(h in lk for h in _PARTIAL_MERGE_FIELD_HINTS) for lk in lower_keys)


_UNPRIVILEGED_ROLE_VALUES = {
    "user",
    "member",
    "student",
    "patient",
    "customer",
    "client",
    "employee",
    "company",
    "participant",
    "athlete",
    "viewer",
    "guest",
}


def _infer_actor_scope(
    path_actor_hint: str,
    filter_actor_hint: str,
    written_fields: Dict[str, Any],
    doc_path_template: str,
    operation: str = "get",
    matched_rule_path: Optional[str] = None,
    file_path: str = "",
    enclosing_fn_name: str = "",
    context_window: str = "",
) -> str:
    """Determines whether flow executes as admin, moderator, self-owner, or another user."""
    all_keys = {k.lower() for k in written_fields} | {k.split(".")[-1].lower() for k in written_fields}
    priv_check_keys = set(all_keys)
    role_val = written_fields.get("role")
    if isinstance(role_val, str) and role_val.strip().lower() in _UNPRIVILEGED_ROLE_VALUES:
        priv_check_keys.discard("role")

    # 1. Explicit privilege / moderation field mutations always require privileged caller
    if priv_check_keys & _ADMIN_PRIVILEGE_FIELD_HINTS:
        return "admin"
    if priv_check_keys & _MODERATOR_FIELD_HINTS:
        return "moderator"

    # 2. Enclosing function/guard/file role signals (strictly bounded to local context & role checks)
    fn_low = (enclosing_fn_name or "").lower()
    rel_low = file_path.replace("\\", "/").lower()
    ctx = context_window or ""
    path_low = f"{matched_rule_path or ''} {doc_path_template}".lower()

    is_mod_method = bool(
        re.search(
            r"\b(?:ban|unban|warn|suspend|moderate|resolveReport|reviewReport|streamPendingReports|fetchPendingReports)\w*",
            fn_low,
            re.IGNORECASE,
        )
    )
    has_admin_guard = bool(
        re.search(
            r"\b(?:isAdmin|isSuperAdmin|_isAdmin|_isSuperAdmin|adminUids\.contains|canCreatePolls|"
            r"hasRole\s*\(\s*['\"]admin['\"]|role\s*==\s*['\"](?:admin|superadmin)['\"])\b",
            ctx,
        )
    )
    has_mod_guard = bool(
        re.search(
            r"\b(?:isModerator|isReportModerator|canReviewReports|_canReviewReports|"
            r"hasRole\s*\(\s*['\"]moderator['\"]|role\s*==\s*['\"]moderator['\"])\b",
            ctx,
        )
    )
    is_admin_file = any(tok in rel_low for tok in ("admin_panel", "admin_screen", "admin_dashboard", "admin_service", "/admin/")) or bool(
        re.search(r"(?:^|/)(?:admin|superadmin)[-_]", rel_low)
    )
    is_mod_file = any(tok in rel_low for tok in ("moderator_", "moderation_", "report_service", "reports_screen"))

    if operation in ("create", "update", "delete", "get", "list"):
        if re.search(r"/(?:app_config|admin_config|admin|admins|permissions|roles|system_config)(?:/|$)", path_low):
            if operation != "get" or "permissions" in path_low or has_admin_guard or is_admin_file:
                return "admin"
        if re.search(r"/(?:reports|moderation|appeals)(?:/|$)", path_low) and operation in ("get", "list", "update", "delete"):
            return "moderator"

    if has_admin_guard or re.search(r"(?:^|_)(?:admin|grant|revoke|promote|demote)", fn_low) or (
        is_admin_file and (priv_check_keys & set(_SENSITIVE_PRIVILEGE_HINTS) or operation in ("update", "delete") or (operation in ("get", "list") and path_actor_hint != "self" and filter_actor_hint != "self"))
    ):
        return "admin"

    if has_mod_guard or is_mod_method or (is_mod_file and operation in ("get", "list", "update", "delete")):
        return "moderator"

    # 3. Normal user self vs other scope
    if path_actor_hint in ("self", "other"):
        return path_actor_hint
    if filter_actor_hint == "self":
        return "self"
    for k, v in written_fields.items():
        if k.lower() in _OWNER_FIELD_KEYS and isinstance(v, dict) and v.get("__mathguard_ref__") == "actor_uid":
            return "self"
    if "{other_uid}" in doc_path_template:
        return "other"
    return "self"


_AUTH_BRANCH_CALL_RE = re.compile(
    r"(?P<create>\b(?:createUserWithEmailAndPassword|createUserWithPhoneNumber|createUser|"
    r"signUpWithPassword|signUpWithEmailAndPassword|auth\.signUp|createAccount)\s*\(|"
    r"\badditionalUserInfo\??\.isNewUser\b)|"
    r"(?P<login>\b(?:signInWithEmailAndPassword|signInWithCredential|signInWithPopup|"
    r"signInWithRedirect|signInWithPhoneNumber|signInWithPassword|signInWithOtp|"
    r"signInAnonymously|signInWithCustomToken)\s*\()",
    re.IGNORECASE,
)


def _is_signup_create_merge(
    col_path: str,
    doc_path_template: str,
    written_fields: Dict[str, Any],
    context_window: str,
    content: str,
    pos: int,
) -> bool:
    """True when a merge-set to a user/profile doc executes inside a new-account creation branch with creation fields."""
    segs = [s for s in doc_path_template.strip("/").split("/") if s]
    first_seg = (segs[0].lower() if segs else "") or col_path.strip("/").split("/")[0].lower()
    if first_seg not in _USER_SCOPED_COLLECTIONS or len(segs) != 2:
        return False

    lower_map = {k.split(".")[0].lower(): v for k, v in written_fields.items()}
    has_creation_field = (
        any(k in lower_map for k in ("created_at", "createdat", "registered_at", "joined_at"))
        or (lower_map.get("is_new_user") is True)
        or (lower_map.get("isnewuser") is True)
    )
    if not has_creation_field:
        return False

    win = context_window if context_window else content[max(0, pos - 1800) : pos]
    auth_matches = list(_AUTH_BRANCH_CALL_RE.finditer(win))
    if not auth_matches:
        return False
    last_auth = auth_matches[-1]
    if last_auth.lastgroup != "create":
        return False
    if re.search(r"\}\s*else\b", win[last_auth.end() :]):
        return False
    return True


def _emit_flows_for_operation(
    flows: List[AppFlowSpec],
    file_path: str,
    line_no: int,
    snippet: str,
    col_path: str,
    doc_path_template: str,
    op_method: str,
    args_str: str,
    content: str,
    pos: int,
    is_collection_group: bool,
    group_name: Optional[str],
    path_actor_hint: str,
    query_filters: List[Dict[str, Any]],
    filter_actor_hint: str,
    self_uid_vars: Set[str],
    rule_paths: List[str],
    enclosing_fn_name: str = "",
    context_window: str = "",
    class_to_map_fields: Optional[Dict[str, Dict[str, str]]] = None,
) -> None:
    """Creates normalized AppFlowSpec(s) from a terminal Firestore SDK call."""
    matched_rule = _match_path_to_rules(doc_path_template, col_path, is_collection_group, rule_paths)
    ends_on_doc = len([s for s in doc_path_template.strip("/").split("/") if s]) % 2 == 0 and (
        "{autoId}" not in doc_path_template
    )

    op_args = _split_top_level_commas(args_str)
    first_arg = op_args[0] if op_args else ""
    rest_args = ",".join(op_args[1:]) if len(op_args) > 1 else ""

    is_opaque = False
    if op_method in ("get", "snapshots", "getDoc", "onSnapshot"):
        final_op = "list" if (query_filters or is_collection_group or not ends_on_doc or op_method == "getDocs") else "get"
        written = {}
        is_merge = False
    elif op_method == "getDocs":
        final_op = "list"
        written = {}
        is_merge = False
    elif op_method in ("add", "addDoc"):
        final_op = "create"
        written, is_opaque = _resolve_payload_with_flag(content, first_arg, pos, self_uid_vars, class_to_map_fields=class_to_map_fields)
        if "{autoId}" not in doc_path_template:
            doc_path_template = f"{col_path}/{{autoId}}"
        is_merge = False
    elif op_method in ("set", "setDoc"):
        written, is_opaque = _resolve_payload_with_flag(content, first_arg, pos, self_uid_vars, class_to_map_fields=class_to_map_fields)
        is_merge = bool(re.search(r"merge\s*:\s*true|merge\s*=\s*True", rest_args, re.IGNORECASE))
        final_op = "create"
    elif op_method in ("update", "updateDoc"):
        written, is_opaque = _resolve_payload_with_flag(content, first_arg, pos, self_uid_vars, class_to_map_fields=class_to_map_fields)
        final_op = "update"
        is_merge = False
    elif op_method in ("delete", "deleteDoc"):
        written = {}
        final_op = "delete"
        is_merge = False
    else:
        return

    actor_scope = _infer_actor_scope(
        path_actor_hint,
        filter_actor_hint,
        written,
        doc_path_template,
        operation="update" if (is_merge and _is_partial_merge_patch(written)) else final_op,
        matched_rule_path=matched_rule,
        file_path=file_path,
        enclosing_fn_name=enclosing_fn_name,
        context_window=context_window,
    )
    merge_group_id = f"{file_path}:{line_no}:{doc_path_template}" if is_merge else None
    base_kwargs = dict(
        file_path=file_path,
        line_no=line_no,
        snippet=snippet[:200],
        collection_path=col_path,
        doc_path_template=doc_path_template,
        matched_rule_path=matched_rule,
        actor_scope=actor_scope,
        written_fields=written,
        payload_keys=sorted(written.keys()),
        query_filters=list(query_filters),
        is_collection_group=is_collection_group,
        collection_group_name=group_name,
        is_merge_set=is_merge,
        merge_group=merge_group_id,
        is_opaque_payload=is_opaque,
        examples=[f"{file_path}:{line_no}"],
    )

    if is_merge:
        if _is_partial_merge_patch(written):
            # Partial FieldValue / counter / reaction patch updates existing doc rather than missing-doc create
            flows.append(AppFlowSpec(flow_id="", operation="update", **base_kwargs))
        elif _is_signup_create_merge(
            col_path=col_path,
            doc_path_template=doc_path_template,
            written_fields=written,
            context_window=context_window,
            content=content,
            pos=pos,
        ):
            # Initial user/profile setup inside auth sign-up branch writes creation-only fields
            flows.append(AppFlowSpec(flow_id="", operation="create", **base_kwargs))
        else:
            flows.append(AppFlowSpec(flow_id="", operation="create", **base_kwargs))
            flows.append(AppFlowSpec(flow_id="", operation="update", **base_kwargs))
    else:
        flows.append(AppFlowSpec(flow_id="", operation=final_op, **base_kwargs))


def _fn_context_at(
    content: str,
    fn_spans: List[Tuple[int, int, str, List[str], int]],
    bound_fn_params: Optional[Dict[str, Set[str]]],
    base_self_vars: Set[str],
    pos: int,
) -> Tuple[Set[str], str, str]:
    """Computes effective self-UID vars, enclosing function name, and bounded guard context at `pos`."""
    encl = _enclosing_fn_at_pos(fn_spans, pos)
    eff_vars = set(base_self_vars)
    if encl is None:
        win_start = max(0, pos - 900)
        return eff_vars, "", content[win_start:pos]
    b_start, _b_end, fn_name, params, hdr_start = encl
    eff_vars |= _infer_fn_self_uid_params(fn_name, params, bound_fn_params)
    ctx_start = max(hdr_start, pos - 1400)
    return eff_vars, fn_name, content[ctx_start:pos]


def _parse_v9_ref_expr(
    raw_expr: str,
    local_uids: Set[str],
    scalar_consts: Optional[Dict[str, str]],
    map_consts: Optional[Dict[str, Dict[str, str]]],
    v9_ref_vars: Dict[str, Tuple[List[Tuple[str, str]], List[Dict[str, Any]], str, bool, Optional[str]]],
) -> Tuple[List[Tuple[str, str]], List[Dict[str, Any]], str, bool, Optional[str]]:
    """Resolves modular SDK v9+ `doc(...)`, `collection(...)`, `query(...)`, or a tracked ref variable."""
    expr = raw_expr.strip()
    if expr in v9_ref_vars:
        segs, qf, fh, is_cg, cg_name = v9_ref_vars[expr]
        return list(segs), list(qf), fh, is_cg, cg_name

    query_filters: List[Dict[str, Any]] = []
    filter_hint = ""
    q_inner_expr = expr
    if expr.startswith("query("):
        q_end = _find_matching_delim(expr, 5, "(", ")")
        if q_end is not None:
            q_parts = _split_top_level_commas(expr[6:q_end])
            if q_parts:
                q_inner_expr = q_parts[0].strip()
                for qp in q_parts[1:]:
                    qp_s = qp.strip()
                    if qp_s.startswith("where("):
                        w_end = _find_matching_delim(qp_s, 5, "(", ")")
                        if w_end is not None:
                            wf, ah = _parse_where_call(qp_s[6:w_end], local_uids)
                            if wf:
                                query_filters.append(wf)
                            if ah:
                                filter_hint = ah
                    elif qp_s.startswith("limit("):
                        lm = re.match(r"limit\(\s*(\d+)\s*\)", qp_s)
                        if lm:
                            query_filters.append({"kind": "limit", "value": int(lm.group(1))})

    if q_inner_expr in v9_ref_vars:
        segs, base_qf, base_fh, is_cg, cg_name = v9_ref_vars[q_inner_expr]
        return list(segs), list(base_qf) + query_filters, filter_hint or base_fh, is_cg, cg_name

    ref_m = re.match(r"^(doc|collection|collectionGroup)\s*\(([\s\S]+)\)$", q_inner_expr)
    if not ref_m:
        return [], query_filters, filter_hint, False, None

    rkind, rargs_s = ref_m.group(1), ref_m.group(2)
    rargs = _split_top_level_commas(rargs_s)
    # First arg may be `db` identifier or tracked ref variable (e.g. `doc(colRef, id)`)
    base_segs: List[Tuple[str, str]] = []
    if rargs:
        first_a = rargs[0].strip()
        if first_a in v9_ref_vars:
            base_segs, base_qf, base_fh, base_cg, base_cg_name = v9_ref_vars[first_a]
            rargs = rargs[1:]
        elif len(rargs) >= 2 and _resolve_constant_text(first_a, scalar_consts, map_consts) is None and not first_a.startswith(("'", '"', "`")):
            rargs = rargs[1:]

    if rkind == "collectionGroup" and rargs:
        cg_resolved = _resolve_constant_text(rargs[0], scalar_consts, map_consts) or rargs[0].strip(" '\"`")
        return [("collectionGroup", rargs[0])], query_filters, filter_hint, True, cg_resolved

    segs: List[Tuple[str, str]] = list(base_segs)
    for seg in rargs:
        seg_s = seg.strip()
        # Check if this single arg contains slash-delimited segments (e.g. `doc(db, 'users/admin1')` or `` `${COLS.USERS}/${uid}` ``)
        slash_parts = _expand_template_segments(seg_s, scalar_consts, map_consts)
        if slash_parts:
            for sp in slash_parts:
                next_kind = "collection" if len(segs) % 2 == 0 else "doc"
                if next_kind == "collection":
                    if sp.startswith("${") and sp.endswith("}"):
                        segs = []
                        break
                    segs.append(("collection", sp))
                else:
                    if sp.startswith("${") and sp.endswith("}") and sp.count("${") == 1:
                        sp = sp[2:-1]
                    segs.append(("doc", sp))
            if not segs:
                break
            continue

        seg_kind = "collection" if len(segs) % 2 == 0 else "doc"
        if seg_kind == "collection":
            col_resolved = _resolve_constant_text(seg_s, scalar_consts, map_consts)
            if not col_resolved:
                segs = []
                break
            segs.append(("collection", col_resolved))
        else:
            segs.append(("doc", seg_s))

    return segs, query_filters, filter_hint, False, None


def _extract_chained_flows_from_file(
    rel_path: str,
    content: str,
    rule_paths: List[str],
    bound_fn_params: Optional[Dict[str, Set[str]]] = None,
    fn_spans: Optional[List[Tuple[int, int, str, List[str], int]]] = None,
    scalar_consts: Optional[Dict[str, str]] = None,
    map_consts: Optional[Dict[str, Dict[str, str]]] = None,
    class_to_map_fields: Optional[Dict[str, Dict[str, str]]] = None,
) -> List[AppFlowSpec]:
    """Extracts full chained .collection(...).doc(...).collection(...) and modular SDK v9+ flows."""
    flows: List[AppFlowSpec] = []
    self_uid_vars = _collect_self_uid_vars(content)
    if fn_spans is None:
        fn_spans = _extract_function_spans(content)
    n = len(content)

    # Track variable assignments storing DocumentReference / CollectionReference chains (chained + modular v9)
    ref_vars: Dict[str, Tuple[List[Tuple[str, str]], List[Dict[str, Any]], str, bool]] = {}
    v9_ref_vars: Dict[str, Tuple[List[Tuple[str, str]], List[Dict[str, Any]], str, bool, Optional[str]]] = {}
    ref_assign_re = re.compile(
        r"(?:final|const|let|var|DocumentReference(?:<[^>]+>)?|CollectionReference(?:<[^>]+>)?|Query(?:<[^>]+>)?)\s+"
        r"([a-zA-Z_][a-zA-Z0-9_]*)(?:\s*:\s*[^=\n;]+)?\s*=\s*(?:await\s+)?([^;]{1,600});",
        re.MULTILINE,
    )
    for am in ref_assign_re.finditer(content):
        vname, rhs = am.group(1), am.group(2).strip()
        local_uids, _, _ = _fn_context_at(content, fn_spans, bound_fn_params, self_uid_vars, am.start())
        if ".collection(" in rhs or ".collectionGroup(" in rhs:
            segs = []
            q_filters: List[Dict[str, Any]] = []
            f_hint = ""
            is_cg = False
            for seg_m in re.finditer(r"\.(collection|collectionGroup|doc|document)\s*\(\s*([^)]+)\s*\)", rhs):
                k = seg_m.group(1)
                a = seg_m.group(2).strip()
                if k == "collectionGroup":
                    is_cg = True
                if k in ("collection", "collectionGroup") and _resolve_constant_text(a, scalar_consts, map_consts) is None:
                    segs = []
                    break
                segs.append((k, a))
            for wm in re.finditer(r"\.where\s*\(([^)]+)\)", rhs):
                wf, ah = _parse_where_call(wm.group(1), local_uids)
                if wf:
                    q_filters.append(wf)
                if ah:
                    f_hint = ah
            if segs:
                ref_vars[vname] = (segs, q_filters, f_hint, is_cg)
        elif re.match(r"^(?:doc|collection|collectionGroup|query)\s*\(", rhs):
            v_segs, v_qf, v_fh, v_cg, v_cg_name = _parse_v9_ref_expr(
                rhs, local_uids, scalar_consts, map_consts, v9_ref_vars
            )
            if v_segs:
                v9_ref_vars[vname] = (v_segs, v_qf, v_fh, v_cg, v_cg_name)

    # 1. Full chained SDK calls starting at root .collection(...) or .collectionGroup(...)
    root_re = re.compile(r"\.(collection|collectionGroup)\s*\(\s*([^()\n]{1,120})\s*\)")
    terminal_ops = ("get", "snapshots", "set", "update", "add", "delete")

    for cm in root_re.finditer(content):
        root_kind = cm.group(1)
        raw_root_arg = cm.group(2).strip()
        root_name = _resolve_constant_text(raw_root_arg, scalar_consts, map_consts)
        if not root_name:
            continue
        # Skip inner chained `.collection(...)` when preceded immediately by `.doc(...)` / `.document(...)` / `.withConverter(...)`
        stripped_prefix = content[:cm.start()].rstrip()
        if stripped_prefix.endswith(")"):
            # Walk left from matching ')' to locate preceding method name
            depth_p = 0
            idx_l = len(stripped_prefix) - 1
            in_q: Optional[str] = None
            while idx_l >= 0:
                ch = stripped_prefix[idx_l]
                if ch == ")" and not in_q:
                    depth_p += 1
                elif ch == "(" and not in_q:
                    depth_p -= 1
                    if depth_p == 0:
                        break
                idx_l -= 1
            before_call = stripped_prefix[:idx_l].rstrip() if idx_l > 0 else ""
            if re.search(r"\.(?:doc|document|withConverter)$", before_call):
                continue

        local_uids, encl_fn, ctx_win = _fn_context_at(content, fn_spans, bound_fn_params, self_uid_vars, cm.start())
        segments: List[Tuple[str, str]] = [(root_kind, root_name)]
        is_cg = root_kind == "collectionGroup"
        query_filters: List[Dict[str, Any]] = []
        filter_actor_hint = ""
        p = cm.end()

        while p < n:
            while p < n and (content[p].isspace() or content[p] in ("?", "!")):
                p += 1
            if p >= n or content[p] != ".":
                break
            p += 1
            while p < n and content[p].isspace():
                p += 1
            m_id = re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*", content[p:])
            if not m_id:
                break
            mname = m_id.group(0)
            p += len(mname)
            while p < n and content[p].isspace():
                p += 1
            if p >= n or content[p] != "(":
                break
            close_p = _find_matching_delim(content, p, "(", ")")
            if close_p is None:
                break
            args_str = content[p + 1 : close_p].strip()

            if mname in ("collection", "collectionGroup"):
                col_res = _resolve_constant_text(args_str, scalar_consts, map_consts)
                if not col_res:
                    break
                segments.append((mname, col_res))
                p = close_p + 1
                continue
            if mname in ("doc", "document"):
                segments.append((mname, args_str))
                p = close_p + 1
                continue
            if mname == "where":
                wf, ah = _parse_where_call(args_str, local_uids)
                if wf:
                    query_filters.append(wf)
                if ah:
                    filter_actor_hint = ah
                p = close_p + 1
                continue
            if mname == "orderBy":
                ob_args = _split_top_level_commas(args_str)
                if ob_args and ob_args[0].strip().startswith(("'", '"')):
                    fname = ob_args[0].strip().strip("'\"")
                    desc = bool(len(ob_args) > 1 and ("desc" in ob_args[1].lower() or "true" in ob_args[1].lower()))
                    query_filters.append({"kind": "orderBy", "field": fname, "direction": "desc" if desc else "asc"})
                p = close_p + 1
                continue
            if mname == "limit":
                lim_m = re.match(r"^\s*(\d+)\s*$", args_str)
                if lim_m:
                    query_filters.append({"kind": "limit", "value": int(lim_m.group(1))})
                p = close_p + 1
                continue
            if mname == "withConverter":
                p = close_p + 1
                continue
            if mname in terminal_ops:
                col_path, doc_path_tpl, path_hint = _build_paths_from_segments(
                    segments, local_uids, is_collection_group=is_cg, scalar_consts=scalar_consts, map_consts=map_consts
                )
                line_no = content[:cm.start()].count("\n") + 1
                snippet = content[cm.start() : close_p + 1].replace("\n", " ")
                _emit_flows_for_operation(
                    flows=flows,
                    file_path=rel_path,
                    line_no=line_no,
                    snippet=snippet,
                    col_path=col_path,
                    doc_path_template=doc_path_tpl,
                    op_method=mname,
                    args_str=args_str,
                    content=content,
                    pos=cm.start(),
                    is_collection_group=is_cg,
                    group_name=root_name if is_cg else None,
                    path_actor_hint=path_hint,
                    query_filters=query_filters,
                    filter_actor_hint=filter_actor_hint,
                    self_uid_vars=local_uids,
                    rule_paths=rule_paths,
                    enclosing_fn_name=encl_fn,
                    context_window=ctx_win,
                    class_to_map_fields=class_to_map_fields,
                )
                break
            break

    # 2. Variable-chained calls like `postRef.collection('likes').doc(uid).set(...)` or `postRef.update(...)`
    if ref_vars:
        var_call_re = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\.")
        for vm in var_call_re.finditer(content):
            vname = vm.group(1)
            if vname not in ref_vars:
                continue
            local_uids, encl_fn, ctx_win = _fn_context_at(content, fn_spans, bound_fn_params, self_uid_vars, vm.start())
            base_segs, base_filters, base_hint, base_cg = ref_vars[vname]
            segments = list(base_segs)
            query_filters = list(base_filters)
            filter_actor_hint = base_hint
            is_cg = base_cg
            p = vm.end() - 1
            while p < n and content[p] == ".":
                p += 1
                m_id = re.match(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)", content[p:])
                if not m_id:
                    break
                mname = m_id.group(1)
                p = content.find(mname, p) + len(mname)
                while p < n and content[p].isspace():
                    p += 1
                if p >= n or content[p] != "(":
                    break
                close_p = _find_matching_delim(content, p, "(", ")")
                if close_p is None:
                    break
                args_str = content[p + 1 : close_p].strip()
                if mname in ("collection", "doc", "document"):
                    if mname == "collection":
                        col_res = _resolve_constant_text(args_str, scalar_consts, map_consts)
                        if not col_res:
                            break
                        segments.append((mname, col_res))
                    else:
                        segments.append((mname, args_str))
                    p = close_p + 1
                    continue
                if mname == "where":
                    wf, ah = _parse_where_call(args_str, local_uids)
                    if wf:
                        query_filters.append(wf)
                    if ah:
                        filter_actor_hint = ah
                    p = close_p + 1
                    continue
                if mname in terminal_ops:
                    col_path, doc_path_tpl, path_hint = _build_paths_from_segments(
                        segments, local_uids, is_collection_group=is_cg, scalar_consts=scalar_consts, map_consts=map_consts
                    )
                    line_no = content[:vm.start()].count("\n") + 1
                    snippet = content[vm.start() : close_p + 1].replace("\n", " ")
                    _emit_flows_for_operation(
                        flows=flows,
                        file_path=rel_path,
                        line_no=line_no,
                        snippet=snippet,
                        col_path=col_path,
                        doc_path_template=doc_path_tpl,
                        op_method=mname,
                        args_str=args_str,
                        content=content,
                        pos=vm.start(),
                        is_collection_group=is_cg,
                        group_name=None,
                        path_actor_hint=path_hint,
                        query_filters=query_filters,
                        filter_actor_hint=filter_actor_hint,
                        self_uid_vars=local_uids,
                        rule_paths=rule_paths,
                        enclosing_fn_name=encl_fn,
                        context_window=ctx_win,
                        class_to_map_fields=class_to_map_fields,
                    )
                    break
                break

    # 3. Modular Firebase JS/TS SDK v9+ (`getDoc`, `getDocs`, `onSnapshot`, `setDoc`, `addDoc`, `updateDoc`, `deleteDoc`)
    v9_re = re.compile(r"\b(getDoc|getDocs|onSnapshot|setDoc|addDoc|updateDoc|deleteDoc)\s*\(")
    for gm in v9_re.finditer(content):
        op_fn = gm.group(1)
        open_p = gm.end() - 1
        close_p = _find_matching_delim(content, open_p, "(", ")")
        if close_p is None:
            continue
        inner = content[open_p + 1 : close_p]
        top_args = _split_top_level_commas(inner)
        if not top_args:
            continue

        local_uids, encl_fn, ctx_win = _fn_context_at(content, fn_spans, bound_fn_params, self_uid_vars, gm.start())
        ref_expr = top_args[0].strip()
        rest_payload_and_opts = ", ".join(top_args[1:]) if len(top_args) > 1 else ""
        segs, query_filters, filter_hint, is_cg, cg_name = _parse_v9_ref_expr(
            ref_expr, local_uids, scalar_consts, map_consts, v9_ref_vars
        )

        if segs:
            col_path, doc_path_tpl, path_hint = _build_paths_from_segments(
                segs, local_uids, is_collection_group=is_cg, scalar_consts=scalar_consts, map_consts=map_consts
            )
            line_no = content[:gm.start()].count("\n") + 1
            snippet = content[gm.start() : close_p + 1].replace("\n", " ")
            _emit_flows_for_operation(
                flows=flows,
                file_path=rel_path,
                line_no=line_no,
                snippet=snippet,
                col_path=col_path,
                doc_path_template=doc_path_tpl,
                op_method=op_fn,
                args_str=rest_payload_and_opts,
                content=content,
                pos=gm.start(),
                is_collection_group=is_cg,
                group_name=cg_name,
                path_actor_hint=path_hint,
                query_filters=query_filters,
                filter_actor_hint=filter_hint,
                self_uid_vars=local_uids,
                rule_paths=rule_paths,
                enclosing_fn_name=encl_fn,
                context_window=ctx_win,
                class_to_map_fields=class_to_map_fields,
            )

    return flows


def _load_lockfile_flow_overrides(
    lockfile_path: Optional[str],
    rule_paths: List[str],
) -> Tuple[List[AppFlowSpec], Set[Tuple[str, str]]]:
    """Loads optional `app_flows:` entries from `.mathguard.yml` (golden flows and ignore rules)."""
    if not lockfile_path or not os.path.exists(lockfile_path):
        return [], set()
    from .config_loader import load_lockfile

    cfg = load_lockfile(lockfile_path)
    raw_flows = cfg.get("app_flows", [])
    if not isinstance(raw_flows, list):
        return [], set()

    custom_flows: List[AppFlowSpec] = []
    ignored_targets: Set[Tuple[str, str]] = set()

    for idx, rf in enumerate(raw_flows):
        if not isinstance(rf, dict):
            continue
        raw_path = str(rf.get("path", "")).strip()
        if not raw_path:
            continue
        op = str(rf.get("operation", "*")).lower().strip()
        expect = str(rf.get("expect", "allow")).lower().strip()
        if rf.get("ignore") is True or expect == "ignore":
            ignored_targets.add((raw_path, op))
            continue

        if op in ("", "*"):
            op = "get"
        clean_p = raw_path.strip("/")
        segs = [s for s in clean_p.split("/") if s]
        col_path = clean_p if len(segs) % 2 == 1 else "/".join(segs[:-1])
        doc_tpl = raw_path if raw_path.startswith("/") else f"/{clean_p}"
        matched = _match_path_to_rules(doc_tpl, col_path, False, rule_paths)
        payload = rf.get("payload") if isinstance(rf.get("payload"), dict) else {}
        custom_flows.append(
            AppFlowSpec(
                flow_id=f"custom_{idx}",
                file_path=os.path.basename(lockfile_path),
                line_no=idx + 1,
                snippet=f"lockfile app_flows[{idx}]: {op} {raw_path}",
                collection_path=col_path,
                doc_path_template=clean_p if len(segs) % 2 == 0 else f"{clean_p}/{{autoId}}",
                matched_rule_path=matched or doc_tpl,
                operation=op,
                actor_scope=str(rf.get("actor_scope", "self")),
                written_fields=dict(payload),
                payload_keys=sorted(payload.keys()),
                query_filters=list(rf.get("query_filters", []) or []),
                expect=expect if expect in ("allow", "deny") else "allow",
                custom_seed_docs=list(rf.get("seed_docs", []) or []),
                custom_actor_uid=rf.get("actor_uid"),
                examples=[f"{os.path.basename(lockfile_path)}#app_flows[{idx}]"],
            )
        )

    return custom_flows, ignored_targets


_SUPABASE_SERVER_SIGNAL_RE = re.compile(
    r"['\"]server-only['\"]|SUPABASE_SERVICE_ROLE_KEY|createServiceRoleClient|"
    r"createAdminClient|getSupabaseAdmin|\bservice_role\b|\bDeno\.serve\s*\(|\bserve\s*\(",
    re.IGNORECASE,
)

_SUPABASE_SERVER_CONSTRUCTOR_RE = re.compile(
    r"\bcreateServerClient\b|\bcreateServerComponentClient\b|\bcreateRouteHandlerClient\b",
)


def _build_supabase_server_tainted_files(
    ast_index: Optional[RepoASTIndex],
    raw_files_by_rel: Dict[str, str],
) -> Set[str]:
    """Identifies server-only / service_role Supabase modules and transitive callers/service_role-exclusive helpers."""
    tainted: Set[str] = set()
    service_role_tainted: Set[str] = set()
    for rel, raw in raw_files_by_rel.items():
        norm = rel.replace("\\", "/")
        low = norm.lower()
        is_use_client = bool(re.match(r"^\s*['\"]use client['\"]", raw))
        if (
            any(seg in low for seg in ("/app/api/", "/pages/api/", "supabase/functions/", "functions/src/"))
            or low.startswith(("app/api/", "pages/api/", "supabase/functions/", "functions/"))
            or ".server." in low
            or "+server." in low
        ):
            tainted.add(norm)
            if "supabase/functions/" in low or (not is_use_client and (_SUPABASE_SERVER_SIGNAL_RE.search(raw) or _SUPABASE_SERVER_CONSTRUCTOR_RE.search(raw))):
                service_role_tainted.add(norm)
            continue
        if _SUPABASE_SERVER_SIGNAL_RE.search(raw) and not is_use_client:
            tainted.add(norm)
            service_role_tainted.add(norm)
            continue
        if _SUPABASE_SERVER_CONSTRUCTOR_RE.search(raw) and not is_use_client:
            tainted.add(norm)
            service_role_tainted.add(norm)
            continue

    if ast_index is not None:
        # 1. Upward: propagate server taint to callers importing server/service_role modules
        changed = True
        while changed:
            changed = False
            for rel, raw in raw_files_by_rel.items():
                norm = rel.replace("\\", "/")
                if norm in tainted:
                    continue
                if re.match(r"^\s*['\"]use client['\"]", raw):
                    continue
                deps = ast_index.resolved_file_deps.get(norm, [])
                if any(d in tainted for d in deps):
                    if "createBrowserClient" not in raw and "NEXT_PUBLIC_SUPABASE_ANON_KEY" not in raw:
                        tainted.add(norm)
                        if any(d in service_role_tainted for d in deps):
                            service_role_tainted.add(norm)
                        changed = True

        # 2. Downward: parameter-injected helper libraries imported EXCLUSIVELY by service_role files
        importers_by_file: Dict[str, Set[str]] = {}
        for src_f, deps in ast_index.resolved_file_deps.items():
            for dep in deps:
                importers_by_file.setdefault(dep, set()).add(src_f)

        changed_down = True
        while changed_down:
            changed_down = False
            for rel, raw in raw_files_by_rel.items():
                norm = rel.replace("\\", "/")
                if norm in tainted:
                    continue
                if re.match(r"^\s*['\"]use client['\"]", raw):
                    continue
                if "createBrowserClient" in raw or "NEXT_PUBLIC_SUPABASE_ANON_KEY" in raw:
                    continue
                # Only treat library helpers that accept a Supabase client (do not instantiate one themselves)
                if re.search(r"\bcreateClient\s*\(", raw) or ".auth.getUser" in raw:
                    continue
                importers = importers_by_file.get(norm)
                if importers and all(imp in service_role_tainted for imp in importers):
                    tainted.add(norm)
                    service_role_tainted.add(norm)
                    changed_down = True
    return tainted


def _extract_supabase_client_flows_from_file(
    rel_path: str,
    raw: str,
    clean: str,
    sql_table_to_file: Dict[str, str],
    self_uid_vars: Set[str],
    scalar_consts: Optional[Dict[str, str]] = None,
    map_consts: Optional[Dict[str, Dict[str, str]]] = None,
    server_tainted_files: Optional[Set[str]] = None,
) -> List[AppFlowSpec]:
    """Extracts client `@supabase/supabase-js` `.from(table)` queries/mutations using Tree-sitter AST."""
    if not sql_table_to_file or ".from(" not in clean:
        return []
    norm = rel_path.replace("\\", "/")
    if server_tainted_files and norm in server_tainted_files:
        return []
    ext = os.path.splitext(rel_path)[1].lower()
    if ext not in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"):
        return []

    root_node, src_bytes = parse_ast(raw, ext)
    if root_node is None:
        return []

    raw_lines = raw.splitlines()
    flows: List[AppFlowSpec] = []
    seen_call_spans: Set[Tuple[int, str, str]] = set()

    has_client_auth_ctx = bool(
        self_uid_vars
        or re.search(r"auth\.getUser|auth\.getSession|useSession|useUser|session\??\.user|\buser\.id\b", clean)
    )

    def _split_arg_nodes(args_node: Any) -> List[Any]:
        if args_node is None:
            return []
        return [
            ch
            for ch in args_node.children
            if ch.type not in ("(", ")", ",", "comment")
        ]

    # Walk `.from(...)` calls via Tree-sitter AST
    for node in walk_tree(root_node):
        if ext == ".py":
            if node.type != "call":
                continue
            fn_node = node.child_by_field_name("function")
            if fn_node is None or fn_node.type != "attribute":
                continue
            attr_node = fn_node.child_by_field_name("attribute")
            if node_text(attr_node, src_bytes).strip() != "from":
                continue
            recv_text = node_text(fn_node.child_by_field_name("object"), src_bytes)
            args_node = node.child_by_field_name("arguments")
            arg_nodes = [ch for ch in (args_node.children if args_node else []) if ch.type not in ("(", ")", ",", "comment")]
        else:
            if node.type != "call_expression":
                continue
            fn_node = node.child_by_field_name("function")
            if fn_node is None or fn_node.type != "member_expression":
                continue
            prop_node = fn_node.child_by_field_name("property")
            if node_text(prop_node, src_bytes).strip() != "from":
                continue
            recv_text = node_text(fn_node.child_by_field_name("object"), src_bytes)
            arg_nodes = _split_arg_nodes(node.child_by_field_name("arguments"))

        if not arg_nodes:
            continue
        if re.search(r"admin|service_?role|serviceClient", recv_text, re.IGNORECASE):
            continue

        raw_tbl_arg = node_text(arg_nodes[0], src_bytes).strip()
        tbl_resolved = _resolve_constant_text(raw_tbl_arg, scalar_consts, map_consts)
        if not tbl_resolved:
            if (raw_tbl_arg.startswith("'") and raw_tbl_arg.endswith("'")) or (raw_tbl_arg.startswith('"') and raw_tbl_arg.endswith('"')):
                tbl_resolved = raw_tbl_arg[1:-1]
        if not tbl_resolved:
            continue
        tbl_norm = tbl_resolved.split(".")[-1].lower().strip()
        if tbl_norm not in sql_table_to_file:
            continue

        # Collect chained method calls attached to `.from(...)`: .select/.insert/.update/.upsert/.delete/.eq/.in
        chain_calls: List[Tuple[str, Any, List[Any]]] = []
        cur = node
        while cur.parent is not None:
            p = cur.parent
            if ext == ".py" and p.type == "attribute" and p.parent is not None and p.parent.type == "call":
                m_name = node_text(p.child_by_field_name("attribute"), src_bytes).strip()
                c_node = p.parent
                c_args = _split_arg_nodes(c_node.child_by_field_name("arguments"))
                chain_calls.append((m_name, c_node, c_args))
                cur = c_node
            elif ext != ".py" and p.type == "member_expression" and p.parent is not None and p.parent.type == "call_expression":
                m_name = node_text(p.child_by_field_name("property"), src_bytes).strip()
                c_node = p.parent
                c_args = _split_arg_nodes(c_node.child_by_field_name("arguments"))
                chain_calls.append((m_name, c_node, c_args))
                cur = c_node
            else:
                break

        if not chain_calls:
            continue

        primary_op: Optional[str] = None
        payload_expr = ""
        payload_node: Any = None
        query_filters: List[Dict[str, Any]] = []
        line_no = node.start_point[0] + 1

        # Pick mutation priority over chained `.select()`
        op_priority = {"insert": 4, "update": 4, "upsert": 4, "delete": 4, "select": 1}
        best_prio = 0
        for m_name, c_node, c_args in chain_calls:
            ml = m_name.lower()
            prio = op_priority.get(ml, 0)
            if prio > best_prio:
                best_prio = prio
                primary_op = ml
                line_no = c_node.start_point[0] + 1
                if ml in ("insert", "update", "upsert") and c_args:
                    payload_node = c_args[0]
                    payload_expr = node_text(c_args[0], src_bytes).strip()
            if ml == "eq" and len(c_args) >= 2:
                f_raw = node_text(c_args[0], src_bytes).strip(" '\"")
                v_raw = node_text(c_args[1], src_bytes).strip()
                if f_raw:
                    v_parsed = _parse_value_expr(v_raw, f_raw, self_uid_vars)
                    query_filters.append({"kind": "where", "op": "==", "field": f_raw, "value": v_parsed})
            elif ml == "in" and len(c_args) >= 2:
                f_raw = node_text(c_args[0], src_bytes).strip(" '\"")
                v_raw = node_text(c_args[1], src_bytes).strip()
                if f_raw:
                    v_parsed = _parse_value_expr(v_raw, f_raw, self_uid_vars)
                    query_filters.append({"kind": "where", "op": "in", "field": f_raw, "value": v_parsed})

        if not primary_op:
            continue

        dedup_local = (line_no, tbl_norm, primary_op)
        if dedup_local in seen_call_spans:
            continue
        seen_call_spans.add(dedup_local)

        written_fields: Dict[str, Any] = {}
        is_opaque = False
        if primary_op in ("insert", "update", "upsert") and payload_expr:
            p_txt = payload_expr.strip()
            if p_txt.startswith("[") and p_txt.endswith("]"):
                elems = _split_top_level_commas(p_txt[1:-1].strip())
                if elems:
                    p_txt = elems[0].strip()
            written_fields, is_opaque = _resolve_payload_with_flag(
                clean,
                p_txt,
                payload_node.start_byte if payload_node is not None else 0,
                self_uid_vars,
            )

        actor_scope = "self" if has_client_auth_ctx else "self"
        snippet = raw_lines[min(len(raw_lines) - 1, max(0, line_no - 1))].strip()[:140]
        matched_sql = sql_table_to_file[tbl_norm]
        flows.append(
            AppFlowSpec(
                flow_id="",
                file_path=rel_path,
                line_no=line_no,
                snippet=snippet,
                collection_path=tbl_norm,
                doc_path_template=f"sql:{tbl_norm}",
                matched_rule_path=f"sql:{tbl_norm}",
                operation=primary_op,
                actor_scope=actor_scope,
                written_fields=written_fields,
                payload_keys=sorted(written_fields.keys()),
                query_filters=query_filters,
                is_opaque_payload=is_opaque,
                examples=[f"{rel_path}:{line_no}"],
                rules_file=matched_sql,
            )
        )

    return flows


def extract_app_flows(
    repo_dir: str,
    rules_files: Optional[List[str]] = None,
    lockfile_path: Optional[str] = None,
    sql_files: Optional[List[str]] = None,
    client_files: Optional[List[str]] = None,
    target_entities: Optional[Set[str]] = None,
) -> List[AppFlowSpec]:
    """Scans repository client code and extracts deduplicated AppFlowSpec objects matched against `.rules` and `.sql`."""
    abs_repo = os.path.abspath(repo_dir)
    actual_lock = lockfile_path or os.path.join(abs_repo, ".mathguard.yml")

    from .suppressions import find_suppression_for_lines, parse_file_suppressions

    sup_index_by_rel: Dict[str, Any] = {}
    raw_files_by_rel: Dict[str, str] = {}
    clean_all_files: Dict[str, str] = {}
    scoped_client_norm: Optional[Set[str]] = None

    if client_files is not None:
        scoped_client_norm = set()
        for cf in client_files:
            cf_str = str(cf or "")
            if cf_str and os.path.isabs(cf_str):
                try:
                    cf_str = os.path.relpath(cf_str, abs_repo)
                except ValueError:
                    continue
            norm_cf = cf_str.replace("\\", "/").lstrip("./")
            if norm_cf:
                scoped_client_norm.add(norm_cf)

        scoped_raw = collect_scoped_files_content(
            abs_repo,
            sorted(scoped_client_norm),
            max_depth=4,
            max_file_bytes=300 * 1024,
        )
        for norm_rel, raw in sorted(scoped_raw.items()):
            ext = os.path.splitext(norm_rel)[1].lower()
            if ext not in CODE_EXTENSIONS:
                continue
            rel_path = norm_rel.replace("/", os.sep)
            fpath = os.path.join(abs_repo, rel_path)
            raw_files_by_rel[rel_path] = raw
            clean_all_files[rel_path] = strip_comments(raw, ext)
            if "mathguard-allow" in raw.lower():
                sup_index_by_rel[rel_path] = parse_file_suppressions(fpath, lines=raw.splitlines())

        scoped_only_clean = [
            clean_all_files[rp]
            for rp in clean_all_files
            if rp.replace("\\", "/") in scoped_client_norm
        ]
        need_sql = any(".from(" in c for c in scoped_only_clean)
        need_rules = any(
            tok in c
            for c in scoped_only_clean
            for tok in (
                "collection(",
                "collectionGroup(",
                "doc(",
                "setDoc(",
                "updateDoc(",
                "deleteDoc(",
                "addDoc(",
                "getDoc(",
                "getDocs(",
            )
        )
        if not need_sql and not need_rules:
            return []
    else:
        need_sql = True
        need_rules = True

    # Collect known `.rules` match paths
    rule_paths_by_file: Dict[str, List[str]] = {}
    all_rule_paths: List[str] = []
    target_rules_files = list(rules_files or []) if need_rules else []
    target_sql_files = list(sql_files or []) if need_sql else []
    discover_rules = (rules_files is None) and need_rules
    discover_sql = (sql_files is None) and need_sql
    if discover_rules or discover_sql:
        for root, dirs, files in os.walk(abs_repo):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
            for fn in files:
                fp = os.path.join(root, fn)
                if fn.endswith(".rules") and discover_rules:
                    target_rules_files.append(fp)
                elif fn.endswith(".sql") and discover_sql:
                    target_sql_files.append(fp)

    sql_table_to_file: Dict[str, str] = {}
    if target_sql_files:
        from .schema_loader import extract_schemas, normalize_sql_identifier, parse_all_policies
        for sf in sorted(target_sql_files):
            if not sf or not os.path.exists(sf):
                continue
            try:
                with open(sf, "r", encoding="utf-8", errors="ignore") as f:
                    sql_txt = f.read()
                for tbl in extract_schemas(sql_txt).keys():
                    stbl = normalize_sql_identifier(tbl).split(".")[-1].lower()
                    if stbl:
                        sql_table_to_file.setdefault(stbl, sf)
                for pol in parse_all_policies(sql_txt):
                    stbl = normalize_sql_identifier(pol.table).split(".")[-1].lower()
                    if stbl:
                        sql_table_to_file[stbl] = sf
                for em in re.finditer(r"ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_\".]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", sql_txt, re.IGNORECASE):
                    stbl = normalize_sql_identifier(em.group(1)).split(".")[-1].lower()
                    if stbl:
                        sql_table_to_file.setdefault(stbl, sf)
            except Exception:
                continue

    if target_rules_files:
        from .firebase_loader import parse_firestore_rules_full
        for rf in target_rules_files:
            if not rf or not os.path.exists(rf) or not rf.endswith(".rules"):
                continue
            try:
                with open(rf, "r", encoding="utf-8", errors="ignore") as f:
                    _, _, allow_rules = parse_firestore_rules_full(f.read(), file_path=rf, include_trust=False)
                rpaths = list(dict.fromkeys(r.path for r in allow_rules))
                rule_paths_by_file[rf] = rpaths
                for rp in rpaths:
                    if rp not in all_rule_paths:
                        all_rule_paths.append(rp)
            except Exception:
                continue

    primary_rules_file = next(iter(rule_paths_by_file.keys()), None)
    custom_flows, ignored_targets = _load_lockfile_flow_overrides(actual_lock, all_rule_paths)

    if client_files is None:
        for root, dirs, files in os.walk(abs_repo):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
            for fname in sorted(files):
                fpath = os.path.join(root, fname)
                ext = os.path.splitext(fname)[1].lower()
                if ext not in CODE_EXTENSIONS:
                    continue
                try:
                    if os.path.getsize(fpath) > 300 * 1024:
                        continue
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        raw = f.read()
                except Exception:
                    continue

                rel_path = os.path.relpath(fpath, abs_repo)
                raw_files_by_rel[rel_path] = raw
                clean_all_files[rel_path] = strip_comments(raw, ext)
                if "mathguard-allow" in raw.lower():
                    sup_index_by_rel[rel_path] = parse_file_suppressions(fpath, lines=raw.splitlines())

    ast_index = build_repo_ast_index(abs_repo, raw_files_by_rel) if raw_files_by_rel else None
    supa_server_tainted = _build_supabase_server_tainted_files(ast_index, raw_files_by_rel) if (sql_table_to_file and ast_index is not None) else set()
    clean_files: Dict[str, str] = {}
    for rel_path, clean in clean_all_files.items():
        if scoped_client_norm is not None and rel_path.replace("\\", "/") not in scoped_client_norm:
            continue
        ext = os.path.splitext(rel_path)[1].lower()
        raw = raw_files_by_rel[rel_path]
        if is_test_or_seed_file(rel_path, raw):
            continue
        if (ast_index is not None and ast_index.is_admin_file(rel_path)) or is_admin_sdk_file(rel_path, clean, ext):
            continue
        clean_files[rel_path] = clean

    spans_by_file: Dict[str, List[Tuple[int, int, str, List[str], int]]] = {}
    bound_fn_params = _collect_caller_self_uid_params(clean_files, spans_by_file=spans_by_file)
    raw_flows: List[AppFlowSpec] = []
    for rel_path, clean in clean_files.items():
        s_consts, m_consts, cls_maps = collect_file_constants(ast_index, rel_path)
        extracted = _extract_chained_flows_from_file(
            rel_path,
            clean,
            all_rule_paths,
            bound_fn_params=bound_fn_params,
            fn_spans=spans_by_file.get(rel_path),
            scalar_consts=s_consts,
            map_consts=m_consts,
            class_to_map_fields=cls_maps,
        )
        if sql_table_to_file:
            file_self_vars = _collect_self_uid_vars(clean)
            extracted.extend(
                _extract_supabase_client_flows_from_file(
                    rel_path,
                    raw_files_by_rel[rel_path],
                    clean,
                    sql_table_to_file,
                    self_uid_vars=file_self_vars,
                    scalar_consts=s_consts,
                    map_consts=m_consts,
                    server_tainted_files=supa_server_tainted,
                )
            )
        sup_idx = sup_index_by_rel.get(rel_path)
        if sup_idx is not None:
            for fl in extracted:
                compat_sup = find_suppression_for_lines(sup_idx, [fl.line_no], ["compat"])
                if compat_sup is not None:
                    fl.suppression_candidate = {
                        "category": compat_sup.category,
                        "reason": compat_sup.reason,
                        "file_path": fl.file_path.replace("\\", "/"),
                        "line_no": compat_sup.line_no,
                        "target_line_no": fl.line_no,
                        "target": fl.doc_path_template,
                        "operation": fl.operation,
                    }
        raw_flows.extend(extracted)

    # Deduplicate by (normalized_rule_path, operation, actor_scope, sorted_field_keys, is_merge_set, has_compat_suppression)
    deduped: Dict[Tuple[str, str, str, Tuple[str, ...], bool, bool], AppFlowSpec] = {}
    for fl in raw_flows:
        target_key = fl.matched_rule_path or fl.doc_path_template
        if (target_key, "*") in ignored_targets or (target_key, fl.operation) in ignored_targets:
            continue
        if (fl.doc_path_template, "*") in ignored_targets or (fl.doc_path_template, fl.operation) in ignored_targets:
            continue

        fl.rules_file = fl.rules_file or primary_rules_file
        dedup_key = (
            target_key,
            fl.operation,
            fl.actor_scope,
            tuple(fl.payload_keys),
            bool(fl.is_merge_set),
            bool(fl.suppression_candidate),
        )
        if dedup_key not in deduped:
            fl.flow_id = f"flow_{len(deduped)}"
            deduped[dedup_key] = fl
        else:
            existing = deduped[dedup_key]
            loc = f"{fl.file_path}:{fl.line_no}"
            if loc not in existing.examples and len(existing.examples) < 5:
                existing.examples.append(loc)

    final_flows = list(deduped.values())
    if scoped_client_norm is None:
        for cf in custom_flows:
            cf.rules_file = cf.rules_file or primary_rules_file
            final_flows.append(cf)

    if target_entities:
        norm_ents = {normalize_entity_name(e) for e in target_entities if e}
        final_flows = [
            fl
            for fl in final_flows
            if (
                normalize_entity_name(fl.matched_rule_path or fl.doc_path_template or fl.collection_path) in norm_ents
                or normalize_entity_name(fl.collection_path) in norm_ents
            )
        ]

    return final_flows


def apply_compat_suppressions(
    flows: List[AppFlowSpec],
    repo_dir: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Applies `mathguard-allow: compat` suppressions to `COMPAT_BROKEN` flows and gathers client parse warnings."""
    from .suppressions import find_suppression_for_lines, get_suppression_index

    applied: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    seen_warnings: Set[Tuple[str, int, str]] = set()
    sup_cache: Dict[str, Any] = {}
    abs_repo = os.path.abspath(repo_dir) if repo_dir else ""

    for fl in flows:
        if fl.file_path:
            full_path = fl.file_path
            if abs_repo and not os.path.isabs(full_path):
                full_path = os.path.join(abs_repo, full_path)
            if os.path.isfile(full_path):
                s_idx = get_suppression_index(full_path, cache=sup_cache)
                for w in s_idx.warnings:
                    rel_w = os.path.relpath(w.file_path, abs_repo).replace("\\", "/") if abs_repo else w.file_path.replace("\\", "/")
                    wk = (rel_w, w.line_no, w.message)
                    if wk not in seen_warnings:
                        seen_warnings.add(wk)
                        warnings.append(
                            {
                                "file_path": rel_w,
                                "line_no": w.line_no,
                                "category": w.category,
                                "message": w.message,
                            }
                        )
                if fl.suppression_candidate is None:
                    compat_sup = find_suppression_for_lines(s_idx, [fl.line_no], ["compat"])
                    if compat_sup is not None:
                        fl.suppression_candidate = {
                            "category": compat_sup.category,
                            "reason": compat_sup.reason,
                            "file_path": fl.file_path.replace("\\", "/"),
                            "line_no": compat_sup.line_no,
                            "target_line_no": fl.line_no,
                            "target": fl.doc_path_template,
                            "operation": fl.operation,
                        }

        if fl.replay_status == COMPAT_BROKEN and fl.suppression_candidate is not None:
            sup_meta = dict(fl.suppression_candidate)
            sup_meta["status"] = "applied"
            sup_meta["finding_type"] = "COMPAT_BROKEN"
            fl.suppression = sup_meta
            fl.replay_status = "COMPAT_SUPPRESSED"
            applied.append(sup_meta)

    return applied, warnings
