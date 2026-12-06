"""Generic Full-Stack Backend Endpoint & Cross-Layer Security Scanner for MathGuard.

Scans backend Cloud Functions and API routes (Firebase Functions v1 & v2, Express/Fastify/Koa,
Next.js App Router & Pages API, Supabase Edge Functions, FastAPI/Flask) alongside database
rules/schemas (.rules, .sql) and frontend invocation sites without app-specific hardcoding.
Detects unauthenticated endpoints, missing privilege/admin checks, trusted client monetary
inputs / IDOR, unverified webhooks, callable exposure links, and cross-layer split-protection
leaks where backend guards a field/table that database policies still allow clients to mutate.
"""

from dataclasses import dataclass, field
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .ast_utils import (
    RepoASTIndex,
    build_repo_ast_index,
    collect_scoped_files_content,
    is_test_or_seed_file,
    resolve_call_graph_body,
)
from .repo_scanner import IGNORED_DIRS, normalize_entity_name, strip_comments
from .schema_loader import normalize_sql_identifier, parse_all_policies

BACKEND_UNAUTH_ENDPOINT = "BACKEND_UNAUTH_ENDPOINT"
BACKEND_ADMIN_NO_ROLE_CHECK = "BACKEND_ADMIN_NO_ROLE_CHECK"
BACKEND_TRUSTED_CLIENT_INPUT = "BACKEND_TRUSTED_CLIENT_INPUT"
BACKEND_UNVERIFIED_WEBHOOK = "BACKEND_UNVERIFIED_WEBHOOK"
CROSS_LAYER_SPLIT_PROTECTION = "CROSS_LAYER_SPLIT_PROTECTION"
BACKEND_CALLABLE_EXPOSED_TO_CLIENT = "BACKEND_CALLABLE_EXPOSED_TO_CLIENT"

_BACKEND_CODE_EXTS = {".js", ".ts", ".mjs", ".cjs", ".py"}
_FRONTEND_CODE_EXTS = {".dart", ".ts", ".tsx", ".js", ".jsx", ".py"}

_PRIVILEGED_ENDPOINT_NAME_RE = re.compile(
    r"(?:^|[_\-/])(?:admin|superadmin|super_admin|migrate|migration|backfill|ban|unban|suspend|"
    r"grant|refund|moderate|deleteall|delete_all|purge|wipe|promote|demote|setrole|set_role|"
    r"create_admin|impersonate)(?:$|[_\-/s]|(?=[A-Z]))",
    re.IGNORECASE,
)

# CamelCase aware privilege token match (e.g. migrateGPShardsOnCall, banUser, adminAction)
_PRIVILEGED_CAMEL_RE = re.compile(
    r"(?:superadmin|admin|migrate|backfill|ban|unban|suspend|grant|refund|moderate|deleteall|purge|wipe|promote|demote|setrole)",
    re.IGNORECASE,
)

_SENSITIVE_PRIVILEGE_FIELDS = {
    "isadmin",
    "is_admin",
    "issuperadmin",
    "is_super_admin",
    "isbanned",
    "is_banned",
    "banned",
    "issuspended",
    "is_suspended",
    "role",
    "roles",
    "permissions",
    "canreviewreports",
    "can_review_reports",
    "cancreatepolls",
    "can_create_polls",
    "adminuids",
    "admin_uids",
    "moderator",
    "ismoderator",
}

_SENSITIVE_FIELD_SUBSTRINGS = (
    "balance",
    "credit",
    "coin",
    "wallet",
    "vip",
    "tier",
    "plan",
    "subscription",
    "admin",
    "role",
    "perm",
    "banned",
    "suspend",
    "boost",
    "pinned",
    "superreact",
    "paid",
    "verified",
    "until",
    "expire",
    "quota",
    "sticker",
    "usernamecolor",
)

_BENIGN_MUTATION_FIELDS = {
    "updatedat",
    "updated_at",
    "createdat",
    "created_at",
    "timestamp",
    "description",
    "reason",
    "type",
    "message",
    "text",
    "caption",
    "username",
    "display_name",
    "profilepic",
    "photo_url",
    "templateid",
    "amount",
}

_ADMIN_BRANCH_HINTS = re.compile(
    r"\bisAdmin\b|\bisSuperAdmin\b|\bisPlatformSuperAdmin\b|\bisSysAdmin\b|\bisSystemAdmin\b"
    r"|\bisReportModerator\b|\bisModerator\b|\bisStaff\b|\bisAdminUser\b|\badminUids\b"
    r"|\bhasRole\s*\(|\bhasAnyRole\s*\("
    r"|\b(?:platformRole|userRole|role)\s*(?:==\s*['\"](?:admin|superadmin|super_admin|platform_super_admin|moderator|staff)['\"]|\bin\s*\[[^\]]*['\"](?:admin|superadmin|super_admin|platform_super_admin|moderator|staff)['\"])"
    r"|\b\.(?:isAdmin|isSuperAdmin|isPlatformSuperAdmin|isModerator)\s*==\s*true"
    r"|\.token\.(?:admin|role)\b",
    re.IGNORECASE,
)

_AUTH_CHECK_PATTERNS = re.compile(
    r"context\s*\??\.\s*auth\b"
    r"|request\s*\??\.\s*auth\b"
    r"|\bconst\s*\{\s*auth\b"
    r"|\bconst\s*\{\s*(?:userId|sessionClaims|session|user)\b[^}]*\}\s*=\s*(?:await\s+)?(?:auth|getSession|getServerSession|getCurrentUser|getCurrentAccount|currentUser)\s*\("
    r"|\breq\s*\.\s*(?:auth|user|session)\b"
    r"|\bctx\s*\.\s*state\s*\.\s*user\b"
    r"|\bverifyIdToken\s*\("
    r"|\bgetSession\s*\("
    r"|\bgetServerSession\s*\("
    r"|\bgetCurrentUser\s*\("
    r"|\bgetCurrentAccount\s*\("
    r"|\bgetAuthenticatedUser\s*\("
    r"|\bcurrentUser\s*\("
    r"|\bgetUser\s*\("
    r"|\bauth\s*\.\s*get_user\s*\("
    r"|\b\.auth\s*\.\s*getUser\s*\("
    r"|\b\.auth\s*\.\s*getSession\s*\("
    r"|\bcookies\s*\(\s*\)\s*\.\s*get\s*\("
    r"|\bauthorization\b"
    r"|\bx-api-key\b"
    r"|\bjwt\.verify\s*\("
    r"|\bverifyToken\s*\("
    r"|\bverifyAuth\s*\("
    r"|\bverifySession\s*\("
    r"|\bverifyAdminAccess\s*\("
    r"|\brequireAdminRequest\s*\("
    r"|\brequireAdminOrCronRequest\s*\("
    r"|\brequireCronSecret\s*\("
    r"|\bCRON_SECRET\b"
    r"|\bcheckAuth\s*\("
    r"|\bdecode_token\s*\("
    r"|\bget_current_user\b"
    r"|\bcurrent_user\b"
    r"|\bDepends\s*\([^)]*(?:auth|user|session|token|admin)"
    r"|@(?:login_required|jwt_required|auth_required|admin_required)\b"
    r"|\b(?:requireAuth|requireUser|requireSession|requireLogin|requireRole|authenticate|ensureAuthenticated|isAuthenticated)\b",
    re.IGNORECASE,
)

_ADMIN_CHECK_PATTERNS = re.compile(
    r"\bisAdmin\b|\bis_admin\b|\bisSuperAdmin\b|\bis_super_admin\b|\bisPlatformSuperAdmin\b"
    r"|\bisSysAdmin\b|\bisSystemAdmin\b|\bisAdminUser\b|\bisUserAdmin\b|\bis_superuser\b|\bis_staff\b"
    r"|\brequireAdmin\b|\brequireAdminRequest\b|\brequireAdminOrCronRequest\b|\brequireCronSecret\b|\bCRON_SECRET\b"
    r"|\brequireRole\b|\brequire_role\b|\bverifyAdminAccess\b|\bverifyAdmin\b"
    r"|\bcheckAdmin\b|\bassertAdmin\b|\bassertRole\b|\badmin_required\b|\brole_required\b"
    r"|\bhasRole\b|\bhasAnyRole\b|\bhasPermission\b|\badminUids\b|\bADMIN_EMAIL_DOMAIN\b|\bALLOWED_ADMIN_EMAILS\b"
    r"|\bclaims\s*\.\s*(?:admin|role|isAdmin|isSuperAdmin|platformRole)\b"
    r"|\btoken\s*\.\s*(?:admin|role|isAdmin|isSuperAdmin|platformRole)\b"
    r"|\bdecoded(?:Token|Claims)?\s*\.\s*(?:admin|role|isAdmin|isSuperAdmin|platformRole)\b"
    r"|\b(?:platformRole|userRole|role)\s*(?:===|==|!==|!=)\s*['\"](?:admin|superadmin|super_admin|platform_super_admin|moderator|staff)['\"]"
    r"|\brole\s+in\s*\("
    r"|\bcanReviewReports\b|\bcanCreatePolls\b"
    r"|\bDepends\s*\([^)]*(?:admin|superuser|staff|moderator|role)",
    re.IGNORECASE,
)

_WEBHOOK_HINT_RE = re.compile(
    r"(?:webhook|razorpay|clerk|shopify|paypal|svix|lemonsqueezy|lemon[_-]?squeezy|paddle|stripe[_-]?event|onstripe)",
    re.IGNORECASE,
)

_WEBHOOK_BODY_READ_RE = re.compile(
    r"\breq\.body\b|\brequest\.body\b|\breq\.text\s*\(|\brequest\.text\s*\(|\breq\.json\s*\(|\brequest\.json\s*\("
    r"|\brequest\.get_json\s*\(|\b(?:req|request)\.arrayBuffer\s*\(|\brawBody\b",
    re.IGNORECASE,
)

_WEBHOOK_SIG_CHECK_RE = re.compile(
    r"\bconstructEvent\b|\bconstructEventAsync\b|\bverifyWebhook\b|\bnew\s+Webhook\s*\(|\bcreateHmac\b|\btimingSafeEqual\b"
    r"|\bvalidateWebhookSignature\b|\bverifyPaymentSignature\b|\bwebhooks\.unmarshal\b|\bcrypto\.subtle\.(?:verify|sign)\b"
    r"|\bhmac\b|\bstripe-signature\b|\bsvix-signature\b|\bx-hub-signature\b|\bpaddle-signature\b"
    r"|\bx-razorpay-signature\b|\bx-shopify-hmac\b|\bwebhook[_-]?secret\b|\bverify_signature\b",
    re.IGNORECASE,
)

_DB_WRITE_RE = re.compile(
    r"\.(?:set|update|delete|add|insert|upsert|create|save|remove|destroy|batch)\s*\("
    r"|\brunTransaction\s*\("
    r"|\bFieldValue\.increment\s*\("
    r"|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b"
    r"|\bdb\.(?:add|delete|commit|execute)\s*\(",
    re.IGNORECASE,
)

_NON_DB_COLLECTION_RECEIVERS = {
    "headers",
    "cookies",
    "cookiestore",
    "searchparams",
    "urlsearchparams",
    "formdata",
    "map",
    "set",
    "seen",
    "visited",
    "cache",
    "cachemap",
    "ratelimit",
    "bucket",
    "counts",
    "totals",
    "scores",
    "groups",
    "lookup",
    "index",
    "registry",
}


def _has_real_db_write(text: str) -> bool:
    """Checks for genuine database/storage mutations while ignoring JS Map/Set/Headers/Cookies `.set()`/`.add()` calls."""
    if re.search(
        r"\brunTransaction\s*\(|\bFieldValue\.increment\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b"
        r"|\bdb\.(?:add|delete|commit|execute)\s*\(|\b(?:setDoc|addDoc|updateDoc|deleteDoc)\s*\(",
        text,
        re.IGNORECASE,
    ):
        return True
    if re.search(
        r"(?:\.(?:collection|collectionGroup|doc|document|from)\s*\([^)]*\)[^;\n]{0,160}|prisma\.[a-zA-Z0-9_]+\.)\s*"
        r"(?:set|update|delete|add|insert|upsert|create|save|remove|destroy|batch)\s*\(",
        text,
        re.IGNORECASE,
    ):
        return True
    mem_vars = {
        m.group(1).lower()
        for m in re.finditer(
            r"\b(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?::[^=;\n]+)?=\s*new\s+(?:Map|Set|WeakMap|WeakSet|Headers|URLSearchParams)\b",
            text,
        )
    }
    for m in re.finditer(
        r"(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?\b([a-zA-Z_][a-zA-Z0-9_]*)\.(set|update|delete|add|insert|upsert|create|save|remove|destroy|batch)\s*\(",
        text,
        re.IGNORECASE,
    ):
        parent_recv = (m.group(1) or "").lower()
        recv = m.group(2).lower()
        method = m.group(3).lower()
        if method in ("set", "add", "delete"):
            if (
                recv in mem_vars
                or recv in _NON_DB_COLLECTION_RECEIVERS
                or parent_recv in ("res", "response", "req", "request", "url", "nextresponse")
                or recv.endswith(("map", "set", "cache", "headers", "cookies", "params", "index", "lookup"))
            ):
                continue
            # Require a DB/ORM/store/cache-backed receiver for bare `.set()`/`.add()`/`.delete()` calls
            if not (
                recv in ("db", "firestore", "tx", "transaction", "batch", "redis", "kv", "prisma")
                or recv.endswith(("ref", "doc", "docs", "table", "model", "repo", "repository", "collection"))
                or parent_recv in ("db", "firestore", "prisma", "supabase", "admin")
            ):
                continue
        return True
    return False


_NON_HTTP_TRIGGER_RE = re.compile(
    r"(?:"
    r"\.firestore\s*(?:\(\s*\))?\s*\.\s*document\s*\([^)]*\)\s*\.\s*on(?:Create|Update|Delete|Write)\s*\("
    r"|\.document\s*\([^)]*\)\s*\.\s*on(?:Create|Update|Delete|Write)\s*\("
    r"|\bonDocument(?:Created|Updated|Deleted|Written)\s*\("
    r"|\.pubsub\s*\.\s*(?:schedule|topic)\s*\([^)]*\)\s*\.\s*on(?:Run|Publish)\s*\("
    r"|\bon(?:Schedule|MessagePublished)\s*\("
    r"|\.auth\s*\.\s*user\s*\(\s*\)\s*\.\s*on(?:Create|Delete)\s*\("
    r"|\bbeforeUser(?:Created|SignedIn)\s*\("
    r"|\.storage\s*\.\s*object\s*\(\s*\)\s*\.\s*on(?:Finalize|Delete|Archive)\s*\("
    r"|\.database\s*\.\s*ref\s*\([^)]*\)\s*\.\s*on(?:Create|Update|Delete|Write)\s*\("
    r")",
    re.IGNORECASE,
)

_MONETARY_KEYS = (
    "amount",
    "unit_amount",
    "unitAmount",
    "price",
    "priceId",
    "price_id",
    "cost",
    "reward",
    "credits",
    "credit",
    "coins",
    "coin",
    "points",
    "gp",
    "balance",
    "bid",
    "requiredBid",
    "fee",
    "tip",
    "bonus",
    "discount",
)

_CHECKOUT_TIER_KEYS = (
    "plan",
    "planId",
    "plan_id",
    "tier",
    "priceId",
    "price_id",
    "unit_amount",
    "unitAmount",
    "credits",
)

_TARGET_ID_KEYS = (
    "userId",
    "user_id",
    "targetUserId",
    "target_user_id",
    "targetUid",
    "accountId",
    "account_id",
    "orgId",
    "org_id",
    "memberId",
    "recipientId",
    "creatorId",
    "ownerId",
)


_BEHAVIORAL_AUTH_PRIMITIVE_RE = re.compile(
    r"\.auth\.getUser\s*\(|\bgetSession\s*\(|\bgetServerSession\s*\(|\bgetSessionToken\s*\("
    r"|\bverifyIdToken\s*\(|\bjwt\.verify\s*\(|\bdecode_token\s*\(|\bdecodeToken\s*\("
    r"|\bcookies\s*\(\s*\)|\bcreateServerClient\s*\(|\bcurrentUser\s*\("
    r"|\bgetAuthed\w*\s*\(|\bverifySession\w*\s*\(|\bverifyAdminSessionToken\s*\("
    r"|\bheaders\s*\(\s*\)\.get\s*\(\s*['\"](?:authorization|cookie)['\"]"
    r"|(?:req|request)\.headers\.get\s*\(\s*['\"](?:authorization|cookie)['\"]"
    r"|\b(?:await\s+)?auth\s*\(\s*\)",
    re.IGNORECASE,
)


def _has_behavioral_auth_guard(body: str, effective_body: str) -> bool:
    """True when an endpoint or its AST call-graph helpers perform session/JWT/cookie checks and enforce 401/403/null guards."""
    if not _BEHAVIORAL_AUTH_PRIMITIVE_RE.search(effective_body):
        return False
    # 1. Helper or handler throws / returns 401/403 or redirects upon auth check failure
    if re.search(
        r"\bstatus\s*[:\(][^;\n]{0,40}\b(?:401|403)\b|\bUnauthorized\b|\bredirect\s*\(\s*['\"][^'\"]*(?:login|signin|sign-in|auth)['\"]",
        effective_body,
        re.IGNORECASE,
    ):
        return True
    if effective_body != body and re.search(r"\bthrow\s+new\s+\w*Error\s*\([^)]*(?:unauth|auth|session|token|forbidden|login)", effective_body, re.IGNORECASE):
        return True
    # 2. Handler assigns caller/viewer/session/user from helper call and guards nullable result (`if (!viewer) return ...`)
    for bm in re.finditer(
        r"\b(?:const|let|var)\s+(?:\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}|([a-zA-Z_][a-zA-Z0-9_]*))\s*=\s*(?:await\s+)?([a-zA-Z_][a-zA-Z0-9_.]*)\s*\(",
        body,
    ):
        vname = bm.group(1) or bm.group(2)
        if not vname:
            continue
        if re.search(rf"if\s*\(\s*!\s*{re.escape(vname)}(?:\b|\?\.)", body) and re.search(r"\b(?:return|throw|redirect)\b", body):
            return True
    return False


def _parse_supabase_edge_jwt_config(abs_repo: str) -> Dict[str, bool]:
    """Parses `supabase/config.toml` `[functions.<name>] verify_jwt = ...` settings."""
    cfg_path = os.path.join(abs_repo, "supabase", "config.toml")
    if not os.path.isfile(cfg_path):
        return {}
    result: Dict[str, bool] = {}
    try:
        with open(cfg_path, "r", encoding="utf-8", errors="ignore") as f:
            txt = f.read()
    except OSError:
        return result
    cur_fn: Optional[str] = None
    for line in txt.splitlines():
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        sec_m = re.match(r"^\[functions\.([a-zA-Z0-9_-]+)\]$", s)
        if sec_m:
            cur_fn = sec_m.group(1).lower()
            continue
        if s.startswith("["):
            cur_fn = None
            continue
        if cur_fn:
            kv = re.match(r"^verify_jwt\s*=\s*(true|false)\b", s, re.IGNORECASE)
            if kv:
                result[cur_fn] = kv.group(1).lower() == "true"
    return result


@dataclass
class BackendEndpoint:
    """Represents a parsed HTTP/callable backend endpoint or Cloud Function handler."""

    endpoint_id: str
    name: str
    framework: str
    file_path: str
    line_no: int
    http_methods: List[str]
    route_path: Optional[str]
    body: str
    effective_body: str
    raw_header_and_body: str
    is_state_changing: bool
    has_auth_check: bool
    has_admin_check: bool
    is_webhook: bool
    has_webhook_sig_check: bool
    allowlisted_public: bool = False
    written_collections: Dict[str, Set[str]] = field(default_factory=dict)
    guarded_collections: Dict[str, Set[str]] = field(default_factory=dict)
    params_sig: str = ""
    verify_jwt_disabled: bool = False
    uses_service_role: bool = False


@dataclass
class BackendFinding:
    """Represents a security vulnerability or cross-layer leak discovered in backend/cross-layer audit."""

    issue_type: str
    severity: str  # "CRITICAL" | "HIGH"
    file_path: str
    line_no: int
    endpoint_name: str
    framework: str
    title: str
    description: str
    impact: str
    fix_advice: str
    target_entity: Optional[str] = None
    target_field: Optional[str] = None
    client_callsites: List[str] = field(default_factory=list)
    suppression: Optional[Dict[str, Any]] = None


@dataclass
class BackendScanReport:
    """Full backend + cross-layer security report bundle."""

    repo_dir: str
    endpoints: List[BackendEndpoint] = field(default_factory=list)
    backend_findings: List[BackendFinding] = field(default_factory=list)
    cross_layer_findings: List[BackendFinding] = field(default_factory=list)
    client_invocations: Dict[str, List[str]] = field(default_factory=dict)
    skipped_public_endpoints: List[str] = field(default_factory=list)
    suppressed_findings: List[BackendFinding] = field(default_factory=list)
    suppression_warnings: List[Dict[str, Any]] = field(default_factory=list)


def _find_matching_delim(text: str, start_idx: int, open_ch: str, close_ch: str) -> Optional[int]:
    """Finds closing delimiter matching open_ch at start_idx, skipping string literals."""
    if start_idx < 0 or start_idx >= len(text) or text[start_idx] != open_ch:
        return None
    depth = 0
    in_quote: Optional[str] = None
    i = start_idx
    n = len(text)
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


def _strip_comments_keep_lines(raw: str, ext: str) -> str:
    """Strips comments while preserving exact line count so line_no always maps to source."""
    no_block = re.sub(r"/\*[\s\S]*?\*/", lambda m: "\n" * m.group(0).count("\n"), raw)
    return strip_comments(no_block, ext)


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _is_sensitive_guarded_field(fld: str) -> bool:
    fl = fld.lower()
    tail = fl.split(".")[-1]
    if tail in _BENIGN_MUTATION_FIELDS or fl in _BENIGN_MUTATION_FIELDS:
        return False
    if fl in _SENSITIVE_PRIVILEGE_FIELDS or tail in _SENSITIVE_PRIVILEGE_FIELDS:
        return True
    return any(tok in fl for tok in _SENSITIVE_FIELD_SUBSTRINGS)


def _extract_js_helper_functions(clean_content: str) -> Dict[str, str]:
    """Collects top-level / local JS/TS helper function bodies so single-hop calls are inspected."""
    helpers: Dict[str, str] = {}
    fn_re = re.compile(
        r"(?:async\s+)?function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)\s*\{"
        r"|(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>\s*\{",
        re.MULTILINE,
    )
    for m in fn_re.finditer(clean_content):
        fname = m.group(1) or m.group(2)
        if not fname:
            continue
        brace_idx = m.end() - 1
        end_b = _find_matching_delim(clean_content, brace_idx, "{", "}")
        if end_b is not None:
            helpers[fname] = clean_content[brace_idx : end_b + 1]
    return helpers


def _extract_py_helper_functions(clean_content: str) -> Dict[str, str]:
    """Collects top-level Python `def helper(...)` blocks in the same module."""
    helpers: Dict[str, str] = {}
    lines = clean_content.splitlines()
    for idx, line in enumerate(lines):
        m = re.match(r"^(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", line)
        if not m:
            continue
        fname = m.group(1)
        body_lines = [line]
        for j in range(idx + 1, len(lines)):
            nxt = lines[j]
            if not nxt.strip():
                body_lines.append(nxt)
                continue
            if len(nxt) - len(nxt.lstrip(" \t")) == 0 and not nxt.lstrip().startswith(")"):
                break
            body_lines.append(nxt)
        helpers[fname] = "\n".join(body_lines)
    return helpers


def _expand_single_hop_helpers(body: str, helpers: Dict[str, str]) -> str:
    """Appends bodies of same-file helper functions invoked by `body`."""
    parts = [body]
    seen: Set[str] = set()
    for fname, hbody in helpers.items():
        if fname in seen:
            continue
        if re.search(rf"\b{re.escape(fname)}\s*\(", body):
            seen.add(fname)
            parts.append(hbody)
    return "\n".join(parts)


def _extract_js_handler_body_from_call(clean: str, call_open_paren: int) -> Tuple[str, str, int]:
    """Extracts `(middleware_prefix_text, handler_body, handler_end_pos)` from JS/TS call args."""
    end_paren = _find_matching_delim(clean, call_open_paren, "(", ")")
    if end_paren is None:
        return "", clean[call_open_paren : call_open_paren + 400], min(len(clean), call_open_paren + 400)
    call_region = clean[call_open_paren + 1 : end_paren]

    # Locate last function/arrow body `{ ... }` or trailing arrow expression before `end_paren`
    arrow_matches = list(re.finditer(r"=>\s*\{|\)\s*\{|function\s*(?:[a-zA-Z0-9_]*\s*)?\([^)]*\)\s*\{", call_region))
    for m in arrow_matches:
        brace_rel = call_region.find("{", m.start())
        if brace_rel < 0:
            continue
        brace_abs = call_open_paren + 1 + brace_rel
        end_b = _find_matching_delim(clean, brace_abs, "{", "}")
        # Prefer top-level callback brace near the end of call arguments (ignore options object `{ region: ... }`)
        if end_b is not None and end_b >= end_paren - 40:
            mw_prefix = call_region[: m.start()]
            return mw_prefix, clean[brace_abs : end_b + 1], end_b

    # Handle concise arrow expression `(req, context) => runThing()`
    if "=>" in call_region:
        idx = call_region.find("=>")
        return call_region[:idx], call_region[idx:], end_paren

    # Fallback: take largest function/arrow `{` inside call_region
    best: Optional[Tuple[str, str, int]] = None
    for m in arrow_matches:
        brace_rel = call_region.find("{", m.start())
        if brace_rel < 0:
            continue
        brace_abs = call_open_paren + 1 + brace_rel
        end_b = _find_matching_delim(clean, brace_abs, "{", "}")
        if end_b is not None:
            candidate = (call_region[: m.start()], clean[brace_abs : end_b + 1], end_b)
            if best is None or len(candidate[1]) > len(best[1]):
                best = candidate
    if best is not None:
        return best
    return call_region, call_region, end_paren


def _extract_db_mutations_from_text(text: str, assume_transactional: bool = False) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
    """Extracts `(written_collections, guarded_collections)` written by backend code."""
    written: Dict[str, Set[str]] = {}
    guarded: Dict[str, Set[str]] = {}

    has_guard_ctx = assume_transactional or bool(
        re.search(
            r"\brunTransaction\b|\bFOR\s+UPDATE\b|\btransaction\.|\bPaymentIntent\b|\bcharge\b|\bdeduct\b|"
            r"\bisAdmin\b|\bisSuperAdmin\b|\badmin\.firestore\b|\bFieldValue\.increment\s*\(\s*-",
            text,
            re.IGNORECASE,
        )
    )

    # Map local ref/doc variables: `const userRef = db.collection('users').doc(...)` and `const userDoc = await tx.get(userRef)`
    var_to_col: Dict[str, str] = {}
    for m in re.finditer(
        r"\b(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([^\n;]+)",
        text,
    ):
        vname, rhs = m.group(1), m.group(2)
        col_matches = list(re.finditer(r"\.collection\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\)", rhs))
        if col_matches:
            var_to_col[vname] = col_matches[-1].group(1).lower()
            continue
        doc_var_m = re.match(r"\s*(?:db\.)?([a-zA-Z_][a-zA-Z0-9_]*)\.(?:collection\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\))", rhs)
        if doc_var_m:
            var_to_col[vname] = doc_var_m.group(2).lower()
            continue
        snap_m = re.search(r"\.get\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)", rhs)
        if snap_m and snap_m.group(1) in var_to_col:
            var_to_col[vname] = var_to_col[snap_m.group(1)]

    tx_vars: Set[str] = {"transaction", "tx", "trx", "txn", "batch"}
    for tm in re.finditer(r"\brunTransaction\s*\(\s*(?:async\s*)?\(\s*([a-zA-Z_][a-zA-Z0-9_]*)", text):
        tx_vars.add(tm.group(1))
    for bm in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[^\n;]*\.batch\s*\(", text):
        tx_vars.add(bm.group(1))

    def _record_fields(col: str, payload_body: str, is_guarded_stmt: bool) -> None:
        if not col:
            return
        wset = written.setdefault(col, set())
        gset = guarded.setdefault(col, set()) if is_guarded_stmt else None
        # Detect top-level, dotted, nested map, and template keys [`vibeReactions.${emoji}`]
        for km in re.finditer(
            r"(?:['\"]([a-zA-Z0-9_.]+)['\"]|\[\s*`([a-zA-Z0-9_]+)\.[^`]+`\s*\]|\b([a-zA-Z_][a-zA-Z0-9_]*)\b)\s*:",
            payload_body,
        ):
            raw_k = km.group(1) or km.group(2) or km.group(3)
            if not raw_k or raw_k in ("http", "https", "true", "false"):
                continue
            wset.add(raw_k)
            if gset is not None:
                gset.add(raw_k)

    # 1. Direct chained writes: `db.collection('posts').doc(id).update({ ... })` or `set(...)`
    for m in re.finditer(
        r"\.collection\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\)(?:\s*\.doc\s*\([^)]*\))?\s*\.\s*(update|set|add)\s*\(",
        text,
    ):
        col = m.group(1).lower()
        open_p = m.end() - 1
        end_p = _find_matching_delim(text, open_p, "(", ")")
        if end_p is None:
            continue
        arg_str = text[open_p + 1 : end_p].strip()
        brace_idx = arg_str.find("{")
        if brace_idx >= 0:
            end_b = _find_matching_delim(arg_str, brace_idx, "{", "}")
            if end_b is not None:
                _record_fields(col, arg_str[brace_idx + 1 : end_b], has_guard_ctx)

    # 2. Variable-based Firestore writes: `tx.update(postRef, { ... })`, `transaction.update(userDoc.ref, { ... })`, `batch.set(...)`
    tx_pat = "|".join(sorted((re.escape(v) for v in tx_vars), key=len, reverse=True))
    for m in re.finditer(
        rf"\b(?:{tx_pat})\.\s*(update|set)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_.\(\)'\"]*)\s*,",
        text,
    ):
        target_expr = m.group(2).strip()
        col = ""
        col_ms = list(re.finditer(r"\.collection\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\)", target_expr))
        if col_ms:
            col = col_ms[-1].group(1).lower()
        else:
            root_var = re.split(r"[.(]", target_expr)[0]
            col = var_to_col.get(root_var, "")
        if not col:
            continue
        after_comma = m.end()
        stmt_tail = text[after_comma : min(len(text), after_comma + 1200)]
        brace_idx = stmt_tail.find("{")
        if brace_idx >= 0 and brace_idx < 120:
            end_b = _find_matching_delim(stmt_tail, brace_idx, "{", "}")
            if end_b is not None:
                _record_fields(col, stmt_tail[brace_idx + 1 : end_b], True)

    for m in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\.\s*(update|set)\s*\(", text):
        vname = m.group(1)
        if vname in tx_vars or vname in ("res", "req", "response", "request"):
            continue
        col = var_to_col.get(vname, "")
        if not col:
            continue
        open_p = m.end() - 1
        end_p = _find_matching_delim(text, open_p, "(", ")")
        if end_p is not None:
            arg_str = text[open_p + 1 : end_p]
            brace_idx = arg_str.find("{")
            if brace_idx >= 0:
                end_b = _find_matching_delim(arg_str, brace_idx, "{", "}")
                if end_b is not None:
                    _record_fields(col, arg_str[brace_idx + 1 : end_b], has_guard_ctx)

    # 3. Supabase JS / Python SQL writes: `.from('users').update({...})` or `UPDATE users SET balance = ...`
    for m in re.finditer(
        r"\.from\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\)[^;]{0,120}\.(update|insert|upsert)\s*\(\s*\{",
        text,
    ):
        tbl = m.group(1).lower()
        brace_abs = m.end() - 1
        end_b = _find_matching_delim(text, brace_abs, "{", "}")
        if end_b is not None:
            _record_fields(tbl, text[brace_abs + 1 : end_b], has_guard_ctx)

    for m in re.finditer(
        r"\bUPDATE\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s+SET\s+([^;\"']+)",
        text,
        re.IGNORECASE,
    ):
        tbl = m.group(1).split(".")[-1].lower()
        set_clause = m.group(2)
        wset = written.setdefault(tbl, set())
        gset = guarded.setdefault(tbl, set()) if has_guard_ctx else None
        for cm in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=", set_clause):
            fld = cm.group(1)
            wset.add(fld)
            if gset is not None:
                gset.add(fld)

    return written, guarded


def _parse_js_ts_endpoints(
    rel_path: str,
    raw: str,
    clean: str,
    lockfile_public: Set[str],
    ast_index: Optional[RepoASTIndex] = None,
    edge_jwt_config: Optional[Dict[str, bool]] = None,
) -> List[BackendEndpoint]:
    """Parses Firebase Functions, Express/Fastify/Koa, Next.js API, and Supabase Edge endpoints."""
    endpoints: List[BackendEndpoint] = []
    helpers = _extract_js_helper_functions(clean)
    lower_rel = rel_path.replace("\\", "/").lower()
    raw_lines = raw.splitlines()
    file_has_auth_mw = bool(
        re.search(r"(?:app|router)\.use\s*\([^)]*(?:auth|verify|jwt|protect|session|passport)", clean, re.IGNORECASE)
    )
    seen_spans: Set[Tuple[int, str]] = set()

    def _add_endpoint(
        name: str,
        framework: str,
        start_pos: int,
        mw_prefix: str,
        body: str,
        http_methods: List[str],
        route_path: Optional[str] = None,
        end_pos: Optional[int] = None,
        params_sig: str = "",
        force_state_from_write: bool = False,
    ) -> None:
        line_no = _line_number_at(clean, start_pos)
        key = (line_no, name)
        if key in seen_spans:
            return
        seen_spans.add(key)

        graph_body = resolve_call_graph_body(ast_index, rel_path, f"{mw_prefix}\n{body}", max_depth=6)
        single_hop = _expand_single_hop_helpers(body, helpers)
        effective_body = f"{graph_body}\n{single_hop}" if graph_body != f"{mw_prefix}\n{body}" else single_hop
        body_lines = max(1, body.count("\n") + 1)
        raw_ctx = "\n".join(raw_lines[max(0, line_no - 5) : min(len(raw_lines), line_no + body_lines + 1)])
        has_public_tag = "@mathguard-public" in raw_ctx.lower()

        is_webhook = bool(
            _WEBHOOK_HINT_RE.search(name)
            or (route_path and _WEBHOOK_HINT_RE.search(route_path))
            or _WEBHOOK_SIG_CHECK_RE.search(effective_body)
        )
        has_webhook_sig = bool(_WEBHOOK_SIG_CHECK_RE.search(effective_body))

        state_methods = {"POST", "PUT", "PATCH", "DELETE", "ALL", "CALL"}
        has_db_write = _has_real_db_write(effective_body)
        has_payment_call = bool(
            re.search(
                r"(?:checkout\.sessions|paymentIntents|razorpay\.orders|orders|charges)\.create\s*\(|\bcreateCheckout\s*\(",
                effective_body,
                re.IGNORECASE,
            )
        )
        if force_state_from_write:
            is_state_changing = has_db_write or has_payment_call
        elif any(m in state_methods for m in http_methods):
            is_state_changing = True
        elif "ANY" in http_methods:
            # Generic onRequest/Pages API: state-changing if it writes DB, initiates payments, or branches on mutating HTTP methods
            has_mutating_branch = bool(re.search(r"req\.method\s*(?:===|==|!==|!=)\s*['\"](?:POST|PUT|PATCH|DELETE|GET)['\"]", body))
            is_state_changing = has_db_write or has_payment_call or (
                not has_mutating_branch and not re.search(r"health|ping|status|version|ready", name, re.IGNORECASE)
            )
        else:
            is_state_changing = has_db_write

        uses_service_role = bool(
            re.search(r"SUPABASE_SERVICE_ROLE_KEY|service_role|createServiceRoleClient|getSupabaseAdmin", effective_body, re.IGNORECASE)
        )
        verify_jwt_disabled = bool(
            framework == "supabase_edge"
            and edge_jwt_config
            and edge_jwt_config.get(name.lower()) is False
        )

        mw_and_body = f"{mw_prefix}\n{effective_body}"
        if framework.startswith("firebase_onCall"):
            has_auth = bool(
                re.search(
                    r"\bcontext\s*\??\.\s*auth\b|\brequest\s*\??\.\s*auth\b|\{\s*auth\b[^}]*\}\s*=\s*(?:context|request)",
                    effective_body,
                )
                or _AUTH_CHECK_PATTERNS.search(effective_body)
                or _has_behavioral_auth_guard(body, effective_body)
            )
        elif framework == "supabase_edge":
            has_auth = bool(
                _AUTH_CHECK_PATTERNS.search(mw_and_body)
                or _has_behavioral_auth_guard(body, effective_body)
                or (is_webhook and has_webhook_sig)
            )
        else:
            has_auth = bool(
                file_has_auth_mw
                or _AUTH_CHECK_PATTERNS.search(mw_and_body)
                or _has_behavioral_auth_guard(body, effective_body)
                or re.search(r"\b(?:auth|verify|jwt|protect|session|admin)\b", mw_prefix, re.IGNORECASE)
                or (is_webhook and has_webhook_sig)
            )

        has_admin = bool(_ADMIN_CHECK_PATTERNS.search(mw_and_body))
        allowlisted_public = (
            has_public_tag
            or name.lower() in lockfile_public
            or (route_path or "").lower() in lockfile_public
        )

        assume_tx = bool(
            re.search(r"secure|payment|deduct|transaction|admin|vip|boost|pin|reward", name, re.IGNORECASE)
        )
        written_cols, guarded_cols = _extract_db_mutations_from_text(effective_body, assume_transactional=assume_tx)

        endpoints.append(
            BackendEndpoint(
                endpoint_id=f"{rel_path}:{line_no}:{name}",
                name=name,
                framework=framework,
                file_path=rel_path,
                line_no=line_no,
                http_methods=http_methods,
                route_path=route_path or name,
                body=body,
                effective_body=effective_body,
                raw_header_and_body=raw_ctx,
                is_state_changing=is_state_changing,
                has_auth_check=has_auth,
                has_admin_check=has_admin,
                is_webhook=is_webhook,
                has_webhook_sig_check=has_webhook_sig,
                allowlisted_public=allowlisted_public,
                written_collections=written_cols,
                guarded_collections=guarded_cols,
                params_sig=params_sig,
                verify_jwt_disabled=verify_jwt_disabled,
                uses_service_role=uses_service_role,
            )
        )

    # 1. Firebase Cloud Functions v1 & v2 (https.onCall / onCall / https.onRequest / onRequest)
    # Explicitly skip internal triggers (.firestore.document.onCreate, .pubsub.schedule, .auth.user, etc.)
    fb_decl_re = re.compile(
        r"(?:exports\.([a-zA-Z_][a-zA-Z0-9_]*)|export\s+const\s+([a-zA-Z_][a-zA-Z0-9_]*))\s*=\s*([^\n;={]*)",
        re.MULTILINE,
    )
    for m in fb_decl_re.finditer(clean):
        fn_name = m.group(1) or m.group(2)
        chain_hdr = m.group(3)
        peek_end = min(len(clean), m.start() + 300)
        next_exp = re.search(r"\n\s*(?:exports\.|export\s+(?:const|function|async)\s+)", clean[m.end() : peek_end])
        if next_exp:
            peek_end = m.end() + next_exp.start()
        peek = clean[m.start() : peek_end]
        if _NON_HTTP_TRIGGER_RE.search(peek):
            continue

        call_m = re.search(
            r"(?:(?:\.\s*https\s*\.\s*(onCall|onRequest))|(?:\b(?:https\.)?(onCall|onRequest)))\s*\(",
            peek,
        )
        if not call_m:
            continue
        kind = call_m.group(1) or call_m.group(2)
        is_v2 = (
            "firebase-functions/v2" in clean
            or (".https." not in peek[call_m.start() : call_m.end()] and "functions." not in chain_hdr)
        )
        open_paren = m.start() + call_m.end() - 1
        end_paren_call = _find_matching_delim(clean, open_paren, "(", ")")
        call_arg_slice = clean[open_paren + 1 : end_paren_call] if end_paren_call is not None else peek
        mw_prefix, body, end_pos = _extract_js_handler_body_from_call(clean, open_paren)
        if kind == "onCall":
            fw = "firebase_onCall_v2" if is_v2 else "firebase_onCall_v1"
            methods = ["CALL"]
        else:
            # Skip Cloud Function Express app mounts (`onRequest({ cors: true }, app)`) whose routes are scanned individually
            if "=>" not in call_arg_slice and not re.search(r"\bfunction\b", call_arg_slice):
                continue
            fw = "firebase_onRequest"
            methods = ["ANY"]
            if re.search(r"req\.method\s*(?:===|==)\s*['\"]POST['\"]", body):
                methods = ["POST"]
        _add_endpoint(fn_name, fw, m.start(), mw_prefix, body, methods, route_path=fn_name, end_pos=end_pos)

    # 2. Express / Fastify / Koa routes: app|router.(get|post|put|patch|delete|all)(...)
    express_re = re.compile(
        r"\b([a-zA-Z_][a-zA-Z0-9_]*)\.(get|post|put|patch|delete|all)\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,",
        re.IGNORECASE,
    )
    for m in express_re.finditer(clean):
        receiver = m.group(1).lower()
        method = m.group(2).upper()
        route = m.group(3).strip()
        if not route.startswith("/") and receiver not in ("app", "router", "fastify", "server", "api"):
            continue
        # Reject typed REST/OpenAPI client calls such as `managementApiV2Client.POST('/v2/...', { params, body })`
        if receiver.endswith(("client", "fetcher")) or (
            m.group(2).isupper() and clean[m.end() :].lstrip().startswith("{")
        ):
            continue
        # Avoid matching unrelated `.get('key')` map lookups or `.delete('x')` without handler callback
        open_paren = clean.find("(", m.start())
        if open_paren < 0:
            continue
        end_paren = _find_matching_delim(clean, open_paren, "(", ")")
        if end_paren is None:
            continue
        call_text = clean[open_paren : end_paren + 1]
        if "=>" not in call_text and "function" not in call_text:
            continue
        mw_prefix, body, end_pos = _extract_js_handler_body_from_call(clean, open_paren)
        name = f"{method} {route}"
        _add_endpoint(name, "express_router", m.start(), mw_prefix, body, [method], route_path=route, end_pos=end_pos)

    # 3. Next.js App Router (`**/api/**/route.*`) & Pages API (`**/pages/api/**`)
    is_next_route = bool(re.search(r"(?:^|/)api/.*route\.[jt]sx?$|(?:^|/)app/.*/route\.[jt]sx?$", lower_rel))
    is_next_pages = bool(re.search(r"(?:^|/)pages/api/", lower_rel))
    if is_next_route:
        next_fn_re = re.compile(
            r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\([^)]*\)\s*\{|"
            r"\bexport\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{",
        )
        for m in next_fn_re.finditer(clean):
            method = (m.group(1) or m.group(2)).upper()
            brace_abs = m.end() - 1
            end_b = _find_matching_delim(clean, brace_abs, "{", "}")
            body = clean[brace_abs : end_b + 1] if end_b is not None else clean[brace_abs : brace_abs + 400]
            route_sub = re.sub(r"^(?:.*/)?(?:src/)?(?:app/)?(api/.*)/route\.[jt]sx?$", r"\1", lower_rel)
            if not route_sub.startswith("api/"):
                route_sub = "api/" + route_sub.lstrip("/")
            route_hint = "/" + route_sub.lstrip("/")
            _add_endpoint(f"{method} {route_hint}", "nextjs_app_router", m.start(), "", body, [method], route_path=route_hint, end_pos=end_b)
    elif is_next_pages:
        pages_re = re.compile(
            r"\bexport\s+default\s+(?:async\s+)?function(?:\s+([a-zA-Z_][a-zA-Z0-9_]*))?\s*\([^)]*\)\s*\{|"
            r"\bmodule\.exports\s*=\s*(?:async\s+)?\([^)]*\)\s*=>\s*\{",
        )
        for m in pages_re.finditer(clean):
            brace_abs = m.end() - 1
            end_b = _find_matching_delim(clean, brace_abs, "{", "}")
            body = clean[brace_abs : end_b + 1] if end_b is not None else clean[brace_abs : brace_abs + 400]
            tail_sub = re.split(r"(?:^|/)pages/api/", lower_rel, maxsplit=1)[-1].rsplit(".", 1)[0]
            route_hint = "/api/" + tail_sub.lstrip("/")
            methods = ["ANY"]
            if re.search(r"req\.method\s*(?:===|==)\s*['\"](POST|PUT|PATCH|DELETE)['\"]", body):
                methods = ["POST"]
            _add_endpoint(route_hint, "nextjs_pages_api", m.start(), "", body, methods, route_path=route_hint, end_pos=end_b)

    # 4. Supabase Edge Functions: `Deno.serve(...)` / Edge `serve(...)` (skip `_shared/` helpers & CLI `function serve()` decls)
    is_edge_shared = "/functions/_shared/" in f"/{lower_rel}"
    has_deno_ctx = bool(re.search(r"\bDeno\.serve\s*\(|deno\.land|jsr:|supabase/functions/", clean, re.IGNORECASE) or "supabase/functions/" in lower_rel)
    if not is_edge_shared and has_deno_ctx and re.search(r"\b(?:Deno\.)?serve\s*\(", clean):
        for m in re.finditer(r"(?<!function\s)\b(?:Deno\.)?serve\s*\(", clean):
            # Reject matches inside string/template literals (e.g. code generators emitting Deno.serve samples)
            line_start = clean.rfind("\n", 0, m.start()) + 1
            line_prefix = clean[line_start : m.start()]
            if (clean[: m.start()].count("`") % 2 == 1) or (line_prefix.count("'") % 2 == 1) or (line_prefix.count('"') % 2 == 1):
                continue
            open_paren = m.end() - 1
            mw_prefix, body, end_pos = _extract_js_handler_body_from_call(clean, open_paren)
            call_head = clean[open_paren : min(len(clean), open_paren + len(mw_prefix) + 80)]
            if "=>" not in call_head and "function" not in call_head and "=>" not in body:
                continue
            fn_name = os.path.basename(os.path.dirname(rel_path)) or os.path.splitext(os.path.basename(rel_path))[0]
            if fn_name in ("functions", "api", "src"):
                fn_name = os.path.splitext(os.path.basename(rel_path))[0]
            methods = ["ANY"]
            if re.search(r"req\.method\s*(?:===|==)\s*['\"](POST|PUT|PATCH|DELETE)['\"]", body):
                methods = ["POST"]
            _add_endpoint(fn_name, "supabase_edge", m.start(), mw_prefix, body, methods, route_path=f"/{fn_name}", end_pos=end_pos)

    # 5. Next.js Server Actions (`"use server"` at file-level or inside function body)
    is_file_use_server = bool(re.match(r"^\s*['\"]use server['\"]\s*;?", clean))
    if is_file_use_server or "use server" in clean:
        sa_fn_re = re.compile(
            r"\bexport\s+(?:async\s+)?function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)(?:\s*:\s*[^={]+)?\s*\{"
            r"|\bexport\s+const\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:async\s*)?\(([^)]*)\)(?:\s*:\s*[^=]+)?\s*=>\s*\{"
            r"|\basync\s+function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)(?:\s*:\s*[^={]+)?\s*\{"
        )
        for m in sa_fn_re.finditer(clean):
            fn_name = m.group(1) or m.group(3) or m.group(5)
            p_sig = (m.group(2) or m.group(4) or m.group(6) or "").strip()
            brace_abs = m.end() - 1
            end_b = _find_matching_delim(clean, brace_abs, "{", "}")
            if end_b is None:
                continue
            body = clean[brace_abs : end_b + 1]
            has_inline_directive = bool(re.match(r"^\{\s*['\"]use server['\"]", body))
            if not (is_file_use_server and m.group(5) is None) and not has_inline_directive:
                continue
            action_route = f"action:{rel_path.replace(os.sep, '/')}#{fn_name}"
            _add_endpoint(
                fn_name,
                "nextjs_server_action",
                m.start(),
                "",
                body,
                ["POST"],
                route_path=action_route,
                end_pos=end_b,
                params_sig=p_sig,
                force_state_from_write=True,
            )

    return endpoints


def _parse_python_endpoints(
    rel_path: str,
    raw: str,
    clean: str,
    lockfile_public: Set[str],
    ast_index: Optional[RepoASTIndex] = None,
) -> List[BackendEndpoint]:
    """Parses FastAPI and Flask route handlers cleanly via decorators + indentation."""
    endpoints: List[BackendEndpoint] = []
    helpers = _extract_py_helper_functions(clean)
    lines = clean.splitlines()
    raw_lines = raw.splitlines()
    dec_re = re.compile(
        r"^\s*@([a-zA-Z_][a-zA-Z0-9_]*)\.(get|post|put|patch|delete|route)\s*\((.*)$",
        re.IGNORECASE,
    )

    i = 0
    while i < len(lines):
        m = dec_re.match(lines[i])
        if not m:
            i += 1
            continue
        dec_start_idx = i
        method = m.group(2).upper()
        dec_text = lines[i]
        # Collect multi-line decorator + sibling decorators down to `def ...`
        j = i + 1
        while j < len(lines) and not re.match(r"^\s*(?:async\s+)?def\s+", lines[j]):
            dec_text += "\n" + lines[j]
            j += 1
        if j >= len(lines):
            i += 1
            continue
        def_m = re.match(r"^(\s*)(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*)$", lines[j])
        if not def_m:
            i = j + 1
            continue
        base_indent = len(def_m.group(1))
        fn_name = def_m.group(2)

        # Gather indented function block
        sig_and_body = [lines[j]]
        k = j + 1
        in_sig = ":" not in lines[j].split("#")[0]
        while k < len(lines):
            ln = lines[k]
            if not ln.strip():
                sig_and_body.append(ln)
                k += 1
                continue
            indent = len(ln) - len(ln.lstrip(" \t"))
            if in_sig:
                sig_and_body.append(ln)
                if ":" in ln:
                    in_sig = False
                k += 1
                continue
            if indent <= base_indent:
                break
            sig_and_body.append(ln)
            k += 1

        body = "\n".join(sig_and_body)
        graph_body = resolve_call_graph_body(ast_index, rel_path, f"{dec_text}\n{body}", max_depth=6)
        single_hop = _expand_single_hop_helpers(body, helpers)
        effective_body = f"{graph_body}\n{single_hop}" if graph_body != f"{dec_text}\n{body}" else single_hop

        route_m = re.search(r"['\"](/[^'\"]*)['\"]", dec_text)
        route_path = route_m.group(1) if route_m else f"/{fn_name}"

        methods = [method] if method != "ROUTE" else ["GET"]
        if method == "ROUTE":
            meth_m = re.search(r"methods\s*=\s*\[([^\]]+)\]", dec_text, re.IGNORECASE)
            if meth_m:
                found_m = [x.strip(" '\"\t").upper() for x in meth_m.group(1).split(",") if x.strip(" '\"")]
                if found_m:
                    methods = found_m

        raw_ctx = "\n".join(raw_lines[max(0, dec_start_idx - 3) : min(len(raw_lines), k)])
        allowlisted_public = (
            "@mathguard-public" in raw_ctx.lower()
            or fn_name.lower() in lockfile_public
            or route_path.lower() in lockfile_public
        )
        is_webhook = bool(
            _WEBHOOK_HINT_RE.search(fn_name)
            or _WEBHOOK_HINT_RE.search(route_path)
            or _WEBHOOK_SIG_CHECK_RE.search(effective_body)
        )
        has_webhook_sig = bool(_WEBHOOK_SIG_CHECK_RE.search(effective_body))
        has_db_write = _has_real_db_write(effective_body)
        is_state_changing = any(x in ("POST", "PUT", "PATCH", "DELETE") for x in methods) or has_db_write

        full_text = f"{dec_text}\n{effective_body}"
        has_auth = bool(_AUTH_CHECK_PATTERNS.search(full_text) or (is_webhook and has_webhook_sig))
        has_admin = bool(_ADMIN_CHECK_PATTERNS.search(full_text))
        written_cols, guarded_cols = _extract_db_mutations_from_text(effective_body)

        endpoints.append(
            BackendEndpoint(
                endpoint_id=f"{rel_path}:{dec_start_idx + 1}:{fn_name}",
                name=f"{methods[0]} {route_path}" if route_path else fn_name,
                framework="fastapi_flask",
                file_path=rel_path,
                line_no=dec_start_idx + 1,
                http_methods=methods,
                route_path=route_path,
                body=body,
                effective_body=effective_body,
                raw_header_and_body=raw_ctx,
                is_state_changing=is_state_changing,
                has_auth_check=has_auth,
                has_admin_check=has_admin,
                is_webhook=is_webhook,
                has_webhook_sig_check=has_webhook_sig,
                allowlisted_public=allowlisted_public,
                written_collections=written_cols,
                guarded_collections=guarded_cols,
            )
        )
        i = k
    return endpoints


def extract_backend_endpoints(
    repo_dir: str,
    lockfile_public_endpoints: Optional[Set[str]] = None,
    backend_files: Optional[List[str]] = None,
) -> List[BackendEndpoint]:
    """Scans backend JS/TS/Python files in `repo_dir` (or scoped `backend_files`) and extracts HTTP/callable endpoints."""
    abs_repo = os.path.abspath(repo_dir)
    pub_set = {p.lower().strip() for p in (lockfile_public_endpoints or set()) if p}
    endpoints: List[BackendEndpoint] = []

    raw_by_rel: Dict[str, Tuple[str, str]] = {}
    ast_raw_by_rel: Dict[str, str] = {}
    module_graph_exts = _BACKEND_CODE_EXTS | {".tsx", ".jsx"}

    if backend_files is not None:
        scoped_norm: Set[str] = set()
        for bf in backend_files:
            b_str = str(bf or "")
            if b_str and os.path.isabs(b_str):
                try:
                    b_str = os.path.relpath(b_str, abs_repo)
                except ValueError:
                    continue
            norm_b = b_str.replace("\\", "/").lstrip("./")
            if norm_b:
                scoped_norm.add(norm_b)

        scoped_raw = collect_scoped_files_content(
            abs_repo,
            sorted(scoped_norm),
            max_depth=6,
            max_file_bytes=450 * 1024,
        )
        for norm_rel, raw in sorted(scoped_raw.items()):
            ext = os.path.splitext(norm_rel)[1].lower()
            if ext not in module_graph_exts:
                continue
            if norm_rel.endswith(".min.js") or norm_rel.endswith(".d.ts"):
                continue
            if is_test_or_seed_file(norm_rel, raw):
                continue
            ast_raw_by_rel[norm_rel] = raw
            if norm_rel in scoped_norm and (ext in _BACKEND_CODE_EXTS or (ext in (".tsx", ".jsx") and "use server" in raw)):
                raw_by_rel[norm_rel.replace("/", os.sep)] = (ext, raw)
    else:
        for root, dirs, files in os.walk(abs_repo):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
            for fname in sorted(files):
                ext = os.path.splitext(fname)[1].lower()
                if ext not in module_graph_exts:
                    continue
                if fname.endswith(".min.js") or fname.endswith(".d.ts"):
                    continue
                fpath = os.path.join(root, fname)
                try:
                    if os.path.getsize(fpath) > 450 * 1024:
                        continue
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        raw = f.read()
                except Exception:
                    continue
                rel_path = os.path.relpath(fpath, abs_repo)
                norm_rel = rel_path.replace("\\", "/")
                if is_test_or_seed_file(norm_rel, raw):
                    continue
                ast_raw_by_rel[norm_rel] = raw
                if ext in _BACKEND_CODE_EXTS or (ext in (".tsx", ".jsx") and "use server" in raw):
                    raw_by_rel[rel_path] = (ext, raw)

    ast_index = build_repo_ast_index(abs_repo, ast_raw_by_rel) if ast_raw_by_rel else None
    edge_jwt_config = _parse_supabase_edge_jwt_config(abs_repo)

    for rel_path, (ext, raw) in raw_by_rel.items():
        clean = _strip_comments_keep_lines(raw, ext)
        if ext == ".py":
            endpoints.extend(_parse_python_endpoints(rel_path, raw, clean, pub_set, ast_index=ast_index))
        else:
            endpoints.extend(
                _parse_js_ts_endpoints(
                    rel_path,
                    raw,
                    clean,
                    pub_set,
                    ast_index=ast_index,
                    edge_jwt_config=edge_jwt_config,
                )
            )
    return endpoints


def is_backend_endpoint_file(repo_dir: str, file_path: str) -> bool:
    """Fast check returning True if a specific file contains extractable backend endpoints."""
    abs_repo = os.path.abspath(repo_dir)
    fpath = file_path if os.path.isabs(file_path) else os.path.join(abs_repo, file_path)
    if not os.path.isfile(fpath):
        return False
    fname = os.path.basename(fpath)
    ext = os.path.splitext(fname)[1].lower()
    if ext not in _BACKEND_CODE_EXTS and ext not in (".tsx", ".jsx"):
        return False
    if fname.endswith(".min.js") or fname.endswith(".d.ts"):
        return False
    try:
        if os.path.getsize(fpath) > 450 * 1024:
            return False
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read()
    except Exception:
        return False
    if ext in (".tsx", ".jsx") and "use server" not in raw:
        return False
    rel_path = os.path.relpath(fpath, abs_repo)
    norm_rel = rel_path.replace("\\", "/")
    if is_test_or_seed_file(norm_rel, raw):
        return False
    if ext == ".py":
        if "@" not in raw:
            return False
        clean = _strip_comments_keep_lines(raw, ext)
        return bool(_parse_python_endpoints(rel_path, raw, clean, set(), ast_index=None))
    low_raw = raw.lower()
    low_rel = norm_rel.lower()
    has_signal = (
        "oncall" in low_raw
        or "onrequest" in low_raw
        or "serve(" in low_raw
        or "use server" in low_raw
        or "route." in low_rel
        or "/pages/api/" in low_rel
        or any(tok in low_raw for tok in (".get(", ".post(", ".put(", ".patch(", ".delete(", ".all("))
    )
    if not has_signal:
        return False
    clean = _strip_comments_keep_lines(raw, ext)
    return bool(_parse_js_ts_endpoints(rel_path, raw, clean, set(), ast_index=None))


def has_backend_endpoint_files(repo_dir: str) -> bool:
    """Fast check returning True if the repository contains extractable backend endpoints."""
    abs_repo = os.path.abspath(repo_dir)
    for root, dirs, files in os.walk(abs_repo):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
        for fname in sorted(files):
            ext = os.path.splitext(fname)[1].lower()
            if ext not in _BACKEND_CODE_EXTS and ext not in (".tsx", ".jsx"):
                continue
            if fname.endswith(".min.js") or fname.endswith(".d.ts"):
                continue
            fpath = os.path.join(root, fname)
            try:
                if os.path.getsize(fpath) > 450 * 1024:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    raw = f.read()
            except Exception:
                continue
            if ext in (".tsx", ".jsx") and "use server" not in raw:
                continue
            rel_path = os.path.relpath(fpath, abs_repo)
            norm_rel = rel_path.replace("\\", "/")
            if is_test_or_seed_file(norm_rel, raw):
                continue
            # Cheap signal gate before invoking regex endpoint parsers
            if ext == ".py":
                if "@" not in raw:
                    continue
                clean = _strip_comments_keep_lines(raw, ext)
                if _parse_python_endpoints(rel_path, raw, clean, set(), ast_index=None):
                    return True
            else:
                low_raw = raw.lower()
                low_rel = norm_rel.lower()
                has_signal = (
                    "oncall" in low_raw
                    or "onrequest" in low_raw
                    or "serve(" in low_raw
                    or "use server" in low_raw
                    or "route." in low_rel
                    or "/pages/api/" in low_rel
                    or any(tok in low_raw for tok in (".get(", ".post(", ".put(", ".patch(", ".delete(", ".all("))
                )
                if not has_signal:
                    continue
                clean = _strip_comments_keep_lines(raw, ext)
                if _parse_js_ts_endpoints(rel_path, raw, clean, set(), ast_index=None):
                    return True
    return False


def _collect_client_invocations(repo_dir: str) -> Dict[str, List[str]]:
    """Finds frontend callsites invoking `httpsCallable`, `/api/...`, or Supabase edge functions."""
    abs_repo = os.path.abspath(repo_dir)
    calls: Dict[str, List[str]] = {}
    callable_re = re.compile(r"httpsCallable\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\)")
    api_url_re = re.compile(r"(?:\bfetch|\baxios\.(?:get|post|put|patch|delete))\s*\(\s*['\"`](/api/[^'\"`?\s]+)")
    supa_fn_re = re.compile(r"\.functions\.invoke\s*\(\s*['\"]([a-zA-Z0-9_-]+)['\"]")

    for root, dirs, files in os.walk(abs_repo):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
        for fname in sorted(files):
            ext = os.path.splitext(fname)[1].lower()
            if ext not in _FRONTEND_CODE_EXTS:
                continue
            fpath = os.path.join(root, fname)
            try:
                if os.path.getsize(fpath) > 350 * 1024:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    raw = f.read()
            except Exception:
                continue
            rel = os.path.relpath(fpath, abs_repo)
            if rel.replace("\\", "/").startswith("functions/") or rel.replace("\\", "/").startswith("supabase/functions/"):
                continue
            clean = strip_comments(raw, ext)
            for rx in (callable_re, api_url_re, supa_fn_re):
                for m in rx.finditer(clean):
                    target = m.group(1).strip()
                    loc = f"{rel}:{_line_number_at(clean, m.start())}"
                    lst = calls.setdefault(target, [])
                    if loc not in lst and len(lst) < 8:
                        lst.append(loc)
    return calls


def _check_trusted_client_inputs_and_idor(ep: BackendEndpoint) -> List[BackendFinding]:
    """Detects unvalidated client monetary/checkout inputs and unguarded target userId/orgId IDOR writes."""
    findings: List[BackendFinding] = []
    handler_body = ep.body
    body = ep.effective_body

    # 1. Monetary / numeric amount & checkout tier tampering
    all_money_keys = _MONETARY_KEYS + tuple(k for k in _CHECKOUT_TIER_KEYS if k not in _MONETARY_KEYS)
    keys_pat = "|".join(all_money_keys)
    tier_key_set = {k.lower() for k in _CHECKOUT_TIER_KEYS if k not in _MONETARY_KEYS}
    client_num_vars: Dict[str, str] = {}
    client_src_pat = r"(?:data|req\.body|body|payload|request\.data|params|input)"
    # `const amount = data.amount` / `parseInt(data.amount)` / `Number(req.body.cost)`
    for m in re.finditer(
        rf"\b(?:const|let|var)?\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:parse(?:Int|Float)|Number|int|float)?\s*\(?\s*{client_src_pat}\.({keys_pat})\b",
        handler_body,
    ):
        client_num_vars[m.group(1)] = m.group(2)
    # `const amount = formData.get('amount')`
    for m in re.finditer(
        rf"\b(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[^\n;]*formData\.get\s*\(\s*['\"]({keys_pat})['\"]\s*\)",
        handler_body,
    ):
        client_num_vars[m.group(1)] = m.group(2)
    # Destructuring: `const { amount, priceId } = data` or `await req.json()` / `await request.json()`
    for m in re.finditer(
        rf"\{{([^}}]+)\}}\s*=\s*(?:await\s+(?:req|request)\.json\s*\(\s*\)|{client_src_pat}\b)",
        handler_body,
    ):
        for piece in m.group(1).split(","):
            tok = piece.strip().split(":")[0].split("=")[0].strip()
            if tok.lower() in {k.lower() for k in all_money_keys}:
                client_num_vars[tok] = tok
    # Server Action typed parameters: `async function buyCredits(amount: number, priceId: string)`
    if ep.params_sig:
        for piece in ep.params_sig.strip("{} ").split(","):
            ptok = piece.strip().split(":")[0].split("=")[0].strip()
            if ptok.lower() in {k.lower() for k in all_money_keys}:
                client_num_vars.setdefault(ptok, ptok)

    # Also inspect direct inline expressions like `FieldValue.increment(data.amount)` or `cost = -data.cost`
    inline_hits = list(
        re.finditer(
            rf"{client_src_pat}\.({keys_pat})\b",
            handler_body,
        )
    )
    candidate_tokens: List[Tuple[str, str]] = list(client_num_vars.items())
    for ih in inline_hits:
        full_tok = ih.group(0)
        if not any(v == ih.group(1) for _, v in candidate_tokens):
            candidate_tokens.append((full_tok, ih.group(1)))

    has_checkout_api = bool(
        re.search(
            r"(?:checkout\.sessions|paymentIntents|razorpay\.orders|orders|charges)\.create\s*\(|\bcreateCheckout\s*\(|unit_amount\s*:",
            body,
            re.IGNORECASE,
        )
    )
    server_price_lookup = bool(
        re.search(
            r"PRICE|CATALOG|PLAN_PRICES|PLAN_CONFIG|TIERS|PRODUCTS|PACKS|packDoc\.data\(\)|productDoc\.data\(\)|"
            r"stripe\.prices|prices\.retrieve|products\.retrieve|"
            r"\.from\s*\(\s*['\"](?:plans|products|prices|packages|tiers)['\"]\s*\)|"
            r"db\.collection\s*\(\s*['\"](?:plans|products|packages)['\"]\s*\)|"
            r"\b(?:plan|product|tier|pack)\.(?:price|priceId|unitAmount|unit_amount)\b",
            body,
        )
    )

    flagged_amount = False
    for expr, src_key in candidate_tokens:
        if flagged_amount:
            break
        esc = re.escape(expr)
        is_tier_only = src_key.lower() in tier_key_set
        # Check if variable flows into monetary balance/wallet mutation or checkout/payment creation
        flows_into_increment = bool(
            re.search(rf"FieldValue\.increment\s*\(\s*-?\s*{esc}\b|\bincrement\s*\(\s*-?\s*{esc}\b", body)
            or re.search(rf"\b(?:balance|gp_balance|credits|coins|wallet)\s*(?:\+=|-=|=\s*(?:balance|gp_balance|credits|coins|wallet)\s*[+-])\s*{esc}\b", body)
            or re.search(
                rf"\b[a-zA-Z_][a-zA-Z0-9_]*(?:transaction|deduct|debit|charge|credit|transfer|pay|refund|mint|withdraw|deposit|balance|wallet|reward)[a-zA-Z0-9_]*\s*\([^)]*\b{esc}\b",
                body,
                re.IGNORECASE,
            )
            or re.search(rf"\.(?:update|insert|upsert)\s*\([^)]*\b(?:balance|credits|coins|wallet|plan|tier)\s*:\s*{esc}\b", body, re.IGNORECASE)
        )
        flows_into_checkout = bool(
            has_checkout_api
            and re.search(rf"\b(?:amount|unit_amount|unitAmount|price|priceId|price_id|planId|quantity|credits)\s*:\s*{esc}\b|orders\.create\s*\(\s*\{{[^}}]*\b{esc}\b", body)
        )
        if not flows_into_increment and not flows_into_checkout:
            continue
        if is_tier_only and not flows_into_checkout and not re.search(rf"\b(?:credits|plan|tier)\s*:\s*{esc}\b", body):
            continue

        # Safe only if strictly positive lower bound (`amount <= 0` / `amount < 1` throw/return, or `> 0` check)
        # AND (for credits/topups/checkout) backed by server catalog lookup
        has_positive_guard = bool(
            re.search(
                rf"\b{esc}\s*(?:<=|<)\s*(?:0|1)\b|!\s*\(\s*{esc}\s*>\s*0\s*\)|Math\.max\s*\(\s*1",
                body,
            )
        )
        mints_client_amount = bool(
            re.search(
                rf"(?:gp_balance|balance|wallet|credits|coins)[^;\n]*increment\s*\(\s*{esc}\b|"
                rf"\b(?:balance|gp_balance|credits|coins|wallet)\s*\+=\s*{esc}\b",
                body,
            )
        )
        if flows_into_checkout and not server_price_lookup:
            flagged_amount = True
            findings.append(
                BackendFinding(
                    issue_type=BACKEND_TRUSTED_CLIENT_INPUT,
                    severity="CRITICAL",
                    file_path=ep.file_path,
                    line_no=ep.line_no,
                    endpoint_name=ep.name,
                    framework=ep.framework,
                    title=f"Checkout/payment handler trusts client '{expr}' without server catalog lookup",
                    description=(
                        f"Endpoint `{ep.name}` feeds client-supplied `{src_key}` (`{expr}`) directly into a "
                        f"checkout/payment API or credit/plan mutation without resolving canonical pricing from a server catalog or database."
                    ),
                    impact="Attackers can tamper with checkout amount, priceId, or tier/credits parameters to pay pennies or bypass subscription pricing.",
                    fix_advice=(
                        f"Look up the canonical price/plan from a trusted server table or catalog (`SERVER_PLANS[planId].price`) "
                        f"instead of accepting client `{src_key}`."
                    ),
                )
            )
        elif (mints_client_amount and not server_price_lookup) or (not has_positive_guard and not server_price_lookup):
            flagged_amount = True
            findings.append(
                BackendFinding(
                    issue_type=BACKEND_TRUSTED_CLIENT_INPUT,
                    severity="CRITICAL",
                    file_path=ep.file_path,
                    line_no=ep.line_no,
                    endpoint_name=ep.name,
                    framework=ep.framework,
                    title=f"Trusted client monetary input '{expr}' modifies balance/transaction without server validation",
                    description=(
                        f"Endpoint `{ep.name}` accepts client-supplied `{src_key}` (`{expr}`) and feeds it directly into a "
                        f"balance mutation or paid transaction without server-side price lookup or positive-value bounds validation."
                    ),
                    impact="Attackers can pass negative numbers (crediting themselves GP/balance), 0 (free purchases), or arbitrary large amounts to mint unlimited balance.",
                    fix_advice=(
                        f"Look up the canonical price on the server (e.g. `const price = SERVER_CATALOG[itemId].price;`) and "
                        f"enforce `if (!Number.isFinite({src_key}) || {src_key} <= 0) throw new HttpsError('invalid-argument', 'Positive amount required');`."
                    ),
                )
            )

    # 2. IDOR detection: client-supplied targetUserId/orgId used for DB write/delete without caller UID equality or admin check
    target_keys_pat = "|".join(_TARGET_ID_KEYS)
    client_target_vars: Set[str] = set()
    for m in re.finditer(
        rf"\b(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*{client_src_pat}\.({target_keys_pat})\b",
        handler_body,
    ):
        client_target_vars.add(m.group(1))
    for m in re.finditer(
        rf"\b(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[^\n;]*formData\.get\s*\(\s*['\"]({target_keys_pat})['\"]\s*\)",
        handler_body,
    ):
        client_target_vars.add(m.group(1))
    for m in re.finditer(
        rf"\{{([^}}]+)\}}\s*=\s*(?:await\s+(?:req|request)\.json\s*\(\s*\)|{client_src_pat}\b)",
        handler_body,
    ):
        for piece in m.group(1).split(","):
            tok = piece.strip().split(":")[0].split("=")[0].strip()
            if tok.lower() in {k.lower() for k in _TARGET_ID_KEYS}:
                client_target_vars.add(tok)
    if ep.params_sig:
        for piece in ep.params_sig.strip("{} ").split(","):
            ptok = piece.strip().split(":")[0].split("=")[0].strip()
            if ptok.lower() in {k.lower() for k in _TARGET_ID_KEYS}:
                client_target_vars.add(ptok)

    # Direct inline client target expressions in the endpoint handler itself (exclude inlined helper parameter names like `input.userId`)
    for m in re.finditer(rf"\b{client_src_pat}\.(?:{target_keys_pat})\b", handler_body):
        client_target_vars.add(m.group(0))

    if client_target_vars and not ep.has_admin_check and _DB_WRITE_RE.search(body):
        # Collect caller UID aliases in body (e.g., `const callerId = context.auth.uid`, Supabase `user.id`)
        caller_uid_vars = {
            "context.auth.uid",
            "request.auth.uid",
            "req.user.id",
            "req.user.uid",
            "req.auth.uid",
            "current_user.id",
            "user.id",
            "session.user.id",
            "viewer.id",
            "authUser.id",
        }
        for am in re.finditer(
            r"\b(?:const|let|var)?\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:context\.auth\.uid|request\.auth\.uid|req\.user\.id|req\.user\.uid|req\.auth\.uid|current_user\.id|user\.id|session\.user\.id)\b",
            body,
        ):
            caller_uid_vars.add(am.group(1))

        for tvar in sorted(client_target_vars):
            t_esc = re.escape(tvar)
            used_in_write = bool(
                (
                    re.search(rf"\.doc\s*\(\s*{t_esc}\s*\)|WHERE[^;\n]*\b{t_esc}\b|users\s*/\s*{t_esc}", body)
                    or re.search(rf"\.from\s*\([^)]+\)[\s\S]{{0,220}}\.(?:update|insert|upsert|delete)\b[\s\S]{{0,220}}\.(?:eq|match)\s*\([^,]+,\s*{t_esc}\b", body)
                )
                and _DB_WRITE_RE.search(body)
            ) or bool(re.search(rf"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[^\n;]*\.doc\s*\(\s*{t_esc}\s*\)", body))
            if not used_in_write:
                continue

            # Check if handler enforces target == caller (via `target !== caller` guard or `target === caller` check)
            has_ownership_equality = any(
                re.search(
                    rf"(?:\b{t_esc}\b\s*(?:===|==|!==|!=)\s*\b{re.escape(cvar)}\b|\b{re.escape(cvar)}\b\s*(?:===|==|!==|!=)\s*\b{t_esc}\b)"
                    rf"|\.eq\s*\(\s*['\"](?:user_id|owner_id|uid)['\"]\s*,\s*{re.escape(cvar)}\b",
                    body,
                )
                for cvar in caller_uid_vars
            )
            only_blocks_self = any(
                re.search(
                    rf"if\s*\(\s*(?:{re.escape(cvar)}\s*===?\s*{t_esc}|{t_esc}\s*===?\s*{re.escape(cvar)})\s*\)\s*(?:return|throw)",
                    body,
                )
                for cvar in caller_uid_vars
            ) and not any(
                re.search(
                    rf"if\s*\(\s*(?:{re.escape(cvar)}\s*!==?\s*{t_esc}|{t_esc}\s*!==?\s*{re.escape(cvar)})\s*\)\s*(?:return|throw)",
                    body,
                )
                for cvar in caller_uid_vars
            )

            if not has_ownership_equality or only_blocks_self:
                findings.append(
                    BackendFinding(
                        issue_type=BACKEND_TRUSTED_CLIENT_INPUT,
                        severity="CRITICAL",
                        file_path=ep.file_path,
                        line_no=ep.line_no,
                        endpoint_name=ep.name,
                        framework=ep.framework,
                        title=f"Potential IDOR on client-supplied target ID '{tvar}' without ownership verification",
                        description=(
                            f"Endpoint `{ep.name}` writes/deletes records indexed by client-supplied `{tvar}` without verifying "
                            f"that `{tvar}` matches the authenticated caller UID (or checking admin privileges) or deriving ownership from a verified DB record."
                        ),
                        impact="Any authenticated attacker can supply another user's ID to trigger unauthorized mutations on victim documents.",
                        fix_advice=(
                            f"Derive the target user from a server-verified document (e.g. `templateDoc.data().creatorId`) or enforce "
                            f"`if ({tvar} !== context.auth.uid && !isAdmin) throw new HttpsError('permission-denied', 'Forbidden');`."
                        ),
                    )
                )
                break

    return findings


def _check_endpoint_vulnerabilities(ep: BackendEndpoint) -> List[BackendFinding]:
    """Runs generic security checks #1-#4 against a parsed BackendEndpoint."""
    findings: List[BackendFinding] = []

    # 1. BACKEND_UNVERIFIED_WEBHOOK
    if ep.is_webhook and _WEBHOOK_BODY_READ_RE.search(ep.effective_body) and not ep.has_webhook_sig_check:
        findings.append(
            BackendFinding(
                issue_type=BACKEND_UNVERIFIED_WEBHOOK,
                severity="CRITICAL",
                file_path=ep.file_path,
                line_no=ep.line_no,
                endpoint_name=ep.name,
                framework=ep.framework,
                title=f"Unverified webhook handler '{ep.name}' accepts forged payloads",
                description=(
                    f"Webhook endpoint `{ep.name}` reads request payload data without verifying a cryptographic "
                    f"webhook signature (`constructEvent`, `verifyWebhook`, HMAC, or `timingSafeEqual`)."
                ),
                impact="Attackers on the open internet can POST spoofed payment/event webhooks to grant subscriptions, refunds, or balance credits.",
                fix_advice="Verify the raw request body against the provider's cryptographic signature header using the webhook signing secret before processing.",
            )
        )

    route_lower = (ep.route_path or ep.name or "").lower()
    is_auth_lifecycle_route = bool(
        re.search(
            r"(?:^|/)(?:login|signin|sign-in|logout|signout|sign-out|oauth|callback)(?:$|[/?#])",
            route_lower,
        )
    )

    # 2. BACKEND_ADMIN_NO_ROLE_CHECK (NEVER suppressed by allowlist!)
    _ROLE_COL_HINTS = ("user", "profile", "account", "member", "admin", "role", "staff", "org", "team", "auth")
    writes_priv_field = any(
        (
            f.split(".")[-1].lower() in _SENSITIVE_PRIVILEGE_FIELDS
            and (
                f.split(".")[-1].lower() not in ("role", "roles")
                or any(h in col.lower() for h in _ROLE_COL_HINTS)
            )
        )
        for col, flist in ep.written_collections.items()
        for f in flist
    )
    priv_name = bool(_PRIVILEGED_CAMEL_RE.search(ep.name) or _PRIVILEGED_ENDPOINT_NAME_RE.search(ep.route_path or ""))
    if ((priv_name and not is_auth_lifecycle_route) or writes_priv_field) and not ep.has_admin_check:
        findings.append(
            BackendFinding(
                issue_type=BACKEND_ADMIN_NO_ROLE_CHECK,
                severity="CRITICAL",
                file_path=ep.file_path,
                line_no=ep.line_no,
                endpoint_name=ep.name,
                framework=ep.framework,
                title=f"Privileged endpoint '{ep.name}' lacks explicit admin/role authorization check",
                description=(
                    f"Endpoint `{ep.name}` performs privileged/administrative actions or modifies sensitive privilege fields "
                    f"without verifying admin claims or role membership."
                ),
                impact="Any ordinary user can invoke administrative migrations, role grants, bans, or privilege-changing actions.",
                fix_advice=(
                    "Require explicit server-side role verification (e.g., `context.auth.token.admin === true` or checking the verified admin role doc) and reject non-admins."
                ),
            )
        )

    # 3. BACKEND_UNAUTH_ENDPOINT
    skip_unauth_for_webhook = ep.is_webhook and ep.has_webhook_sig_check
    if not ep.allowlisted_public and not skip_unauth_for_webhook and not (is_auth_lifecycle_route and not ep.written_collections):
        requires_auth = (
            ep.framework.startswith("firebase_onCall")
            or ep.is_state_changing
            or ep.verify_jwt_disabled
            or (ep.framework == "supabase_edge" and ep.uses_service_role)
        )
        if requires_auth and not ep.has_auth_check:
            extra_note = ""
            if ep.verify_jwt_disabled:
                extra_note = " (`verify_jwt = false` in `supabase/config.toml`)"
            elif ep.framework == "supabase_edge" and ep.uses_service_role:
                extra_note = " (Edge Function uses `service_role` client without caller JWT/user verification)"
            findings.append(
                BackendFinding(
                    issue_type=BACKEND_UNAUTH_ENDPOINT,
                    severity="CRITICAL",
                    file_path=ep.file_path,
                    line_no=ep.line_no,
                    endpoint_name=ep.name,
                    framework=ep.framework,
                    title=f"Unauthenticated backend endpoint '{ep.name}' allows anonymous calls",
                    description=(
                        f"Callable or state-changing handler `{ep.name}` ({ep.framework}){extra_note} does not check caller authentication "
                        f"(`context.auth`, `request.auth`, session, or bearer token verification)."
                    ),
                    impact="Unauthenticated attackers can call this endpoint directly over HTTP and trigger database reads/mutations.",
                    fix_advice=(
                        "Add an explicit authentication guard at the top of the handler (e.g. `if (!context.auth) throw new HttpsError('unauthenticated', ...);` or `@mathguard-public` if intentionally anonymous)."
                    ),
                )
            )

    # 4. BACKEND_TRUSTED_CLIENT_INPUT
    findings.extend(_check_trusted_client_inputs_and_idor(ep))

    return findings


def _strip_outer_parens(expr: str) -> str:
    """Strips redundant balanced outer parentheses around `expr`."""
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        end_i = _find_matching_delim(s, 0, "(", ")")
        if end_i == len(s) - 1:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level_binop(expr: str, op_tok: str) -> List[str]:
    """Splits `expr` at top-level `||` or `&&` outside quotes and balanced delimiters."""
    parts: List[str] = []
    buf: List[str] = []
    depth_p = depth_b = depth_k = 0
    in_quote: Optional[str] = None
    i = 0
    n = len(expr)
    op_len = len(op_tok)
    while i < n:
        c = expr[i]
        if in_quote:
            buf.append(c)
            if c == "\\" and i + 1 < n:
                i += 1
                buf.append(expr[i])
            elif c == in_quote:
                in_quote = None
            i += 1
            continue
        if c in ("'", '"'):
            in_quote = c
            buf.append(c)
        elif c == "(":
            depth_p += 1
            buf.append(c)
        elif c == ")":
            depth_p = max(0, depth_p - 1)
            buf.append(c)
        elif c == "{":
            depth_b += 1
            buf.append(c)
        elif c == "}":
            depth_b = max(0, depth_b - 1)
            buf.append(c)
        elif c == "[":
            depth_k += 1
            buf.append(c)
        elif c == "]":
            depth_k = max(0, depth_k - 1)
            buf.append(c)
        elif depth_p == 0 and depth_b == 0 and depth_k == 0 and expr[i : i + op_len] == op_tok:
            seg = "".join(buf).strip()
            if seg:
                parts.append(seg)
            buf = []
            i += op_len
            continue
        else:
            buf.append(c)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts or [expr]


_SAFE_CREATE_PIN_LITERALS = {
    "false",
    "0",
    "0.0",
    "-0",
    "-0.0",
    "null",
    "''",
    '""',
    "[]",
    "{}",
    "'user'",
    '"user"',
    "'member'",
    '"member"',
    "'viewer'",
    '"viewer"',
    "'pending'",
    '"pending"',
    "'draft'",
    '"draft"',
    "'open'",
    '"open"',
    "'requested'",
    '"requested"',
    "'none'",
    '"none"',
    "'free'",
    '"free"',
}


def _is_safe_initial_literal(expr: str) -> bool:
    """True when an expression is strictly a safe unprivileged initial literal value."""
    s = _strip_outer_parens(expr).strip()
    if s in _SAFE_CREATE_PIN_LITERALS:
        return True
    if re.match(r"^\[\s*\]$", s) or re.match(r"^\{\s*\}$", s):
        return True
    if s in ("''", '""'):
        return True
    return False


def _split_strict_top_level_eq(expr: str) -> Optional[Tuple[str, str]]:
    """Splits a single top-level `==` comparison outside strings and brackets, rejecting !=, <=, >=."""
    in_quote: Optional[str] = None
    depth_p = 0
    depth_b = 0
    depth_k = 0
    eq_positions: List[int] = []
    n = len(expr)
    i = 0
    while i < n:
        c = expr[i]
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
        elif c == "(":
            depth_p += 1
        elif c == ")":
            depth_p = max(0, depth_p - 1)
        elif c == "{":
            depth_b += 1
        elif c == "}":
            depth_b = max(0, depth_b - 1)
        elif c == "[":
            depth_k += 1
        elif c == "]":
            depth_k = max(0, depth_k - 1)
        elif depth_p == 0 and depth_b == 0 and depth_k == 0 and expr[i : i + 2] == "==":
            prev_c = expr[i - 1] if i > 0 else ""
            next_c = expr[i + 2] if i + 2 < n else ""
            if prev_c not in ("!", "=", "<", ">") and next_c != "=":
                eq_positions.append(i)
                i += 2
                continue
        i += 1

    if len(eq_positions) != 1:
        return None
    idx = eq_positions[0]
    lhs = expr[:idx].strip()
    rhs = expr[idx + 2 :].strip()
    if not lhs or not rhs:
        return None
    return lhs, rhs


def _parse_firestore_data_ref(expr: str) -> Optional[Tuple[str, str]]:
    """Parses request.resource.data / resource.data field paths from member or .get() calls."""
    s = _strip_outer_parens(expr).strip()

    # 1. Direct dot-chain: request.resource.data.field or request.resource.data.stats.gp_balance
    m = re.match(
        r"^(request\.resource\.data|resource\.data)\s*\.\s*([a-zA-Z_][a-zA-Z0-9_]*(?:\s*\.\s*[a-zA-Z_][a-zA-Z0-9_]*)*)$",
        s,
    )
    if m:
        return m.group(1), re.sub(r"\s+", "", m.group(2))

    # 2. Subscript access: request.resource.data['field']
    m_idx = re.match(
        r"^(request\.resource\.data|resource\.data)\s*\[\s*['\"]([a-zA-Z_][a-zA-Z0-9_]*)['\"]\s*\]$",
        s,
    )
    if m_idx:
        return m_idx.group(1), m_idx.group(2)

    # 3. .get(...) on root or nested member: request.resource.data.get('isPinned', false) / .get(['stats', 'gp_balance'], 0)
    m_get = re.match(
        r"^(request\.resource\.data|resource\.data)((?:\s*\.\s*[a-zA-Z_][a-zA-Z0-9_]*)*)\s*\.\s*get\s*\(([\s\S]+)\)$",
        s,
    )
    if m_get:
        root_obj = m_get.group(1)
        prefix_raw = re.sub(r"\s+", "", m_get.group(2)).strip(".")
        prefix_segs = [p for p in prefix_raw.split(".") if p] if prefix_raw else []
        inner_args = _split_top_level_binop(m_get.group(3), ",")
        if not inner_args:
            return None
        key_arg = inner_args[0].strip()
        key_str_m = re.match(r"^['\"]([a-zA-Z_][a-zA-Z0-9_]*)['\"]$", key_arg)
        if key_str_m:
            return root_obj, ".".join([*prefix_segs, key_str_m.group(1)])
        key_list_m = re.match(r"^\[([\s\S]+)\]$", key_arg)
        if key_list_m:
            parts = re.findall(r"['\"]([a-zA-Z_][a-zA-Z0-9_]*)['\"]", key_list_m.group(1))
            if parts:
                return root_obj, ".".join([*prefix_segs, *parts])

    return None


def _is_field_protected_in_rules_condition(
    inlined_cond: str,
    op: str,
    full_field: str,
    condition_raw: str = "",
) -> Tuple[bool, str]:
    """Recursively checks whether all non-admin boolean branches block client writes to `full_field`."""
    root_field = full_field.split(".")[0]

    def _matches_target_ref(dot_path: str, *, allow_root_only_if_parent: bool = False) -> bool:
        if dot_path == full_field:
            return True
        if allow_root_only_if_parent and dot_path == root_field:
            return True
        return False

    def _blocks(expr: str) -> bool:
        s = _strip_outer_parens(expr)
        if not s or s == "false":
            return True
        if s == "true":
            return False

        or_parts = _split_top_level_binop(s, "||")
        if len(or_parts) > 1:
            non_admin_branches = [p for p in or_parts if not _ADMIN_BRANCH_HINTS.search(p)]
            return all(_blocks(br) for br in non_admin_branches) if non_admin_branches else True

        and_parts = _split_top_level_binop(s, "&&")
        if len(and_parts) > 1:
            return any(_blocks(part) for part in and_parts)

        # Atomic exclusion predicates
        for hm in re.finditer(r"affectedKeys\s*\(\s*\)\s*\.hasOnly\s*\(\s*\[([^\]]*)\]\s*\)", s):
            allowed = {x.strip(" '\"\t\n") for x in hm.group(1).split(",") if x.strip()}
            if full_field not in allowed and root_field not in allowed:
                return True

        for hm in re.finditer(r"!\s*\(?[^;\n]*affectedKeys\s*\(\s*\)\s*\.hasAny\s*\(\s*\[([^\]]*)\]\s*\)", s):
            banned = {x.strip(" '\"\t\n") for x in hm.group(1).split(",") if x.strip()}
            if full_field in banned or root_field in banned:
                return True

        for hm in re.finditer(r"affectedKeys\s*\(\s*\)\s*\.hasAny\s*\(\s*\[([^\]]*)\]\s*\)\s*==\s*false", s):
            banned = {x.strip(" '\"\t\n") for x in hm.group(1).split(",") if x.strip()}
            if full_field in banned or root_field in banned:
                return True

        for hm in re.finditer(r"!\s*\(?[^;\n]*\.keys\s*\(\s*\)\s*\.hasAny\s*\(\s*\[([^\]]*)\]\s*\)", s):
            banned = {x.strip(" '\"\t\n") for x in hm.group(1).split(",") if x.strip()}
            if full_field in banned or root_field in banned:
                return True

        for hm in re.finditer(r"\.keys\s*\(\s*\)\s*\.hasAny\s*\(\s*\[([^\]]*)\]\s*\)\s*==\s*false", s):
            banned = {x.strip(" '\"\t\n") for x in hm.group(1).split(",") if x.strip()}
            if full_field in banned or root_field in banned:
                return True

        # Negated membership check: !('field' in request.resource.data[.keys()])
        if s.startswith("!"):
            inner_neg = _strip_outer_parens(s[1:].strip())
            in_m = re.match(
                r"^['\"]([a-zA-Z_][a-zA-Z0-9_]*)['\"]\s+in\s+request\.resource\.data(?:\.keys\s*\(\s*\))?$",
                inner_neg,
            )
            if in_m and in_m.group(1) in (full_field, root_field):
                return True

        # Strict equality pins (`==`):
        # 1) Create / write / update value-pin to safe initial literal (false, 0, null, '', [], {}, 'pending', 'user')
        # 2) Update immutability (`request.resource.data.<field> == resource.data.<field>` or `.get(...)`)
        eq = _split_strict_top_level_eq(s)
        if eq is not None:
            lhs, rhs = eq
            l_ref = _parse_firestore_data_ref(lhs)
            r_ref = _parse_firestore_data_ref(rhs)

            if op in ("create", "write", "update"):
                if l_ref and l_ref[0] == "request.resource.data" and _is_safe_initial_literal(rhs):
                    lit_norm = _strip_outer_parens(rhs).strip()
                    allow_parent = bool(re.match(r"^(?:\{\s*\}|\[\s*\]|null)$", lit_norm))
                    if _matches_target_ref(l_ref[1], allow_root_only_if_parent=allow_parent):
                        return True
                if r_ref and r_ref[0] == "request.resource.data" and _is_safe_initial_literal(lhs):
                    lit_norm = _strip_outer_parens(lhs).strip()
                    allow_parent = bool(re.match(r"^(?:\{\s*\}|\[\s*\]|null)$", lit_norm))
                    if _matches_target_ref(r_ref[1], allow_root_only_if_parent=allow_parent):
                        return True

            if op == "update" and l_ref and r_ref and l_ref[0] != r_ref[0]:
                if l_ref[1] == r_ref[1] and _matches_target_ref(l_ref[1], allow_root_only_if_parent=True):
                    return True

        return False

    cond = (inlined_cond or "").strip()
    if _blocks(cond):
        return True, "All non-admin rule branches restrict or freeze this field"
    # If condition_raw separates an admin helper (e.g., `hasRole('super') || (...)`),
    # strip only those raw admin branches and verify the remaining raw condition branches.
    raw_s = _strip_outer_parens((condition_raw or "").strip())
    if raw_s and raw_s != cond:
        raw_or_parts = _split_top_level_binop(raw_s, "||")
        if len(raw_or_parts) > 1:
            non_admin_raw = [p for p in raw_or_parts if not _ADMIN_BRANCH_HINTS.search(p)]
            if not non_admin_raw:
                return True, "All rule branches require admin/moderator roles"
            if len(non_admin_raw) < len(raw_or_parts) and all(_blocks(br) for br in non_admin_raw):
                return True, "All non-admin rule branches restrict or freeze this field"
    return False, "Non-admin client write branch allows setting or modifying this field"


def _analyze_sql_split_protection(
    sql_files: List[str],
    guarded_by_entity: Dict[str, Dict[str, Set[str]]],
    abs_repo: str,
) -> List[BackendFinding]:
    """Checks PostgreSQL RLS policies for tables/columns guarded by backend transactions/routes."""
    findings: List[BackendFinding] = []
    seen: Set[Tuple[str, str, str]] = set()

    for sf in sql_files:
        if not os.path.exists(sf):
            continue
        try:
            with open(sf, "r", encoding="utf-8", errors="ignore") as f:
                sql_text = f.read()
        except Exception:
            continue
        rel_sql = os.path.relpath(sf, abs_repo)
        clean_sql = strip_comments(sql_text, ".sql")
        if not re.search(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", clean_sql, re.IGNORECASE):
            continue

        for pol in parse_all_policies(clean_sql):
            pol_name = pol.name
            pol_tbl = normalize_sql_identifier(pol.table).lower()
            tbl_short = pol_tbl.split(".")[-1]
            pol_op = (pol.operation or "ALL").upper()
            if pol_op not in ("ALL", "INSERT", "UPDATE"):
                continue
            roles = {r.lower() for r in (pol.roles or ["public"])}
            if roles and roles.issubset({"service_role"}):
                continue
            matched_tbl = pol_tbl if pol_tbl in guarded_by_entity else (tbl_short if tbl_short in guarded_by_entity else "")
            if not matched_tbl:
                continue
            pol_stmt = pol.raw_block or ""
            if _ADMIN_BRANCH_HINTS.search(pol_stmt):
                continue

            pos = clean_sql.find(pol_stmt) if pol_stmt else -1
            line_no = _line_number_at(clean_sql, pos) if pos >= 0 else 1

            for fld, ep_names in guarded_by_entity[matched_tbl].items():
                if not _is_sensitive_guarded_field(fld):
                    continue
                if re.search(rf"\b{re.escape(fld)}\b[^;]*(?:=|<|>|role\s*=|is_admin)", pol_stmt, re.IGNORECASE):
                    continue
                key = (rel_sql, matched_tbl, fld)
                if key in seen:
                    continue
                seen.add(key)
                eps_preview = ", ".join(sorted(ep_names)[:3])
                findings.append(
                    BackendFinding(
                        issue_type=CROSS_LAYER_SPLIT_PROTECTION,
                        severity="CRITICAL",
                        file_path=rel_sql,
                        line_no=line_no,
                        endpoint_name=eps_preview,
                        framework="cross_layer_sql",
                        target_entity=matched_tbl,
                        target_field=fld,
                        title=f"Cross-layer split-protection leak on PostgreSQL '{matched_tbl}.{fld}'",
                        description=(
                            f"Backend handler(s) (`{eps_preview}`) enforce server-side guards when modifying `{matched_tbl}.{fld}`, "
                            f"but RLS policy `{pol_name}` ({pol_op}) allows authenticated clients to write `{matched_tbl}` rows directly."
                        ),
                        impact="Clients can bypass backend validation/billing/privilege logic by issuing direct UPDATE/INSERT queries via PostgREST/Supabase.",
                        fix_advice=f"Revoke direct client INSERT/UPDATE privileges on `{matched_tbl}.{fld}` or enforce column immutability in RLS / BEFORE UPDATE trigger.",
                    )
                )
    return findings


_ADMIN_PRIV_ESCALATION_FIELDS = {
    "isadmin",
    "is_admin",
    "issuperadmin",
    "is_super_admin",
    "role",
    "roles",
    "permissions",
    "adminuids",
    "admin_uids",
}


def analyze_cross_layer_security(
    repo_dir: str,
    target_files: Optional[List[str]] = None,
    lockfile_path: Optional[str] = None,
    backend_files: Optional[List[str]] = None,
    target_entities: Optional[Set[str]] = None,
    cross_layer_only: bool = False,
) -> BackendScanReport:
    """Runs full backend endpoint audit + cross-layer split-protection & client link analysis."""
    from .ci_formatter import infer_result_line_no
    from .firebase_loader import expr_to_firestore_str, parse_firestore_rules_full
    from .suppressions import find_suppression_for_lines, get_suppression_index
    from .verifier import VerificationResult

    abs_repo = os.path.abspath(repo_dir)
    actual_lock = lockfile_path or os.path.join(abs_repo, ".mathguard.yml")

    lockfile_public: Set[str] = set()
    if os.path.exists(actual_lock):
        from .config_loader import load_lockfile
        cfg = load_lockfile(actual_lock)
        raw_pub = cfg.get("backend_public_endpoints", [])
        if isinstance(raw_pub, list):
            for entry in raw_pub:
                if isinstance(entry, str) and entry.strip():
                    lockfile_public.add(entry.strip().lower())
                elif isinstance(entry, dict) and entry.get("endpoint"):
                    lockfile_public.add(str(entry["endpoint"]).strip().lower())

    endpoints = extract_backend_endpoints(
        abs_repo,
        lockfile_public_endpoints=lockfile_public,
        backend_files=backend_files,
    )
    skipped_public = [ep.name for ep in endpoints if ep.allowlisted_public]

    sup_cache: Dict[str, Any] = {}
    suppression_warnings: List[Dict[str, Any]] = []
    seen_warnings: Set[Tuple[str, int, str]] = set()

    def _record_index_warnings(abs_f: str) -> Any:
        s_idx = get_suppression_index(abs_f, cache=sup_cache)
        for w in s_idx.warnings:
            wk = (w.file_path, w.line_no, w.message)
            if wk not in seen_warnings:
                seen_warnings.add(wk)
                rel_w = os.path.relpath(w.file_path, abs_repo).replace("\\", "/") if w.file_path and os.path.exists(w.file_path) else (w.file_path or "").replace("\\", "/")
                suppression_warnings.append(
                    {
                        "file_path": rel_w,
                        "line_no": w.line_no,
                        "category": w.category,
                        "message": w.message,
                    }
                )
        return s_idx

    def _add_rejection_warning(file_path: str, line_no: int, category: str, msg: str) -> None:
        wk = (file_path, line_no, msg)
        if wk not in seen_warnings:
            seen_warnings.add(wk)
            suppression_warnings.append(
                {
                    "file_path": file_path.replace("\\", "/"),
                    "line_no": line_no,
                    "category": category,
                    "message": msg,
                }
            )

    suppressed_findings: List[BackendFinding] = []
    backend_findings: List[BackendFinding] = []
    vuln_by_ep_name: Dict[str, List[BackendFinding]] = {}
    guarded_by_entity: Dict[str, Dict[str, Set[str]]] = {}

    norm_target_entities = {normalize_entity_name(e) for e in (target_entities or set()) if e}

    for ep in endpoints:
        if cross_layer_only:
            for col, fields in ep.guarded_collections.items():
                col_l = col.lower()
                if norm_target_entities and normalize_entity_name(col_l) not in norm_target_entities:
                    continue
                cdict = guarded_by_entity.setdefault(col_l, {})
                for fld in fields:
                    cdict.setdefault(fld, set()).add(ep.name)
            continue

        abs_ep_file = os.path.join(abs_repo, ep.file_path)
        ep_sup_idx = _record_index_warnings(abs_ep_file)
        cand_ep_lines = [ep.line_no, ep.line_no + 1] if ep.framework == "fastapi_flask" else [ep.line_no]
        pub_sup = find_suppression_for_lines(ep_sup_idx, cand_ep_lines, ["public-endpoint"])

        writes_priv_field = any(
            f.split(".")[-1].lower() in _SENSITIVE_PRIVILEGE_FIELDS
            for flist in ep.written_collections.values()
            for f in flist
        )

        ep_findings = _check_endpoint_vulnerabilities(ep)
        kept_findings: List[BackendFinding] = []
        for ef in ep_findings:
            if pub_sup is not None:
                if ef.issue_type == BACKEND_UNAUTH_ENDPOINT and not writes_priv_field:
                    ef.suppression = {
                        "status": "applied",
                        "category": pub_sup.category,
                        "reason": pub_sup.reason,
                        "file_path": ep.file_path.replace("\\", "/"),
                        "line_no": pub_sup.line_no,
                        "target_line_no": ef.line_no,
                        "target": ef.endpoint_name,
                        "operation": ef.framework,
                    }
                    suppressed_findings.append(ef)
                    continue
                if ef.issue_type == BACKEND_ADMIN_NO_ROLE_CHECK and not writes_priv_field and not ep.is_state_changing:
                    ef.suppression = {
                        "status": "applied",
                        "category": pub_sup.category,
                        "reason": pub_sup.reason,
                        "file_path": ep.file_path.replace("\\", "/"),
                        "line_no": pub_sup.line_no,
                        "target_line_no": ef.line_no,
                        "target": ef.endpoint_name,
                        "operation": ef.framework,
                    }
                    suppressed_findings.append(ef)
                    continue
                if ef.issue_type == BACKEND_ADMIN_NO_ROLE_CHECK or (ef.issue_type == BACKEND_UNAUTH_ENDPOINT and writes_priv_field):
                    _add_rejection_warning(
                        ep.file_path,
                        pub_sup.line_no,
                        pub_sup.category,
                        f"Refused `mathguard-allow: {pub_sup.category}` on '{ep.name}': cannot suppress admin privilege escalation or privileged state mutation.",
                    )
            kept_findings.append(ef)

        backend_findings.extend(kept_findings)
        for ef in kept_findings:
            if ef.issue_type in (BACKEND_UNAUTH_ENDPOINT, BACKEND_ADMIN_NO_ROLE_CHECK, BACKEND_TRUSTED_CLIENT_INPUT):
                vuln_by_ep_name.setdefault(ep.name, []).append(ef)
                if ep.route_path and ep.route_path != ep.name:
                    vuln_by_ep_name.setdefault(ep.route_path, []).append(ef)

        for col, fields in ep.guarded_collections.items():
            col_l = col.lower()
            if norm_target_entities and normalize_entity_name(col_l) not in norm_target_entities:
                continue
            cdict = guarded_by_entity.setdefault(col_l, {})
            for fld in fields:
                cdict.setdefault(fld, set()).add(ep.name)

    # Collect warnings from backend source files even if 0 endpoints extracted
    if backend_files is not None:
        for bf in backend_files:
            fpath = bf if os.path.isabs(bf) else os.path.join(abs_repo, bf)
            if os.path.isfile(fpath) and os.path.abspath(fpath) not in sup_cache:
                _record_index_warnings(fpath)
    elif not cross_layer_only:
        for root, dirs, files in os.walk(abs_repo):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
            for fn in sorted(files):
                if os.path.splitext(fn)[1].lower() in _BACKEND_CODE_EXTS:
                    fpath = os.path.join(root, fn)
                    if os.path.abspath(fpath) not in sup_cache:
                        _record_index_warnings(fpath)

    # Discover target .rules and .sql files only when guarded_by_entity needs cross-layer validation
    rules_files: List[str] = []
    sql_files: List[str] = []
    if guarded_by_entity:
        scan_targets = list(target_files or [])
        if not scan_targets:
            for root, dirs, files in os.walk(abs_repo):
                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
                for fn in sorted(files):
                    if fn.endswith(".rules") or fn.endswith(".sql"):
                        scan_targets.append(os.path.join(root, fn))

        rules_files = [f for f in scan_targets if f.endswith(".rules") and os.path.exists(f)]
        sql_files = [f for f in scan_targets if f.endswith(".sql") and os.path.exists(f)]

    cross_layer_findings: List[BackendFinding] = []
    seen_cross: Set[Tuple[str, str, str]] = set()
    line_cache: Dict[str, Any] = {}

    for rf in (rules_files if guarded_by_entity else []):
        if os.path.basename(rf).lower() == "storage.rules":
            continue
        try:
            with open(rf, "r", encoding="utf-8", errors="ignore") as f:
                rcontent = f.read()
            if re.search(r"\bservice\s+firebase\.storage\b", rcontent):
                continue
            _, _, allow_rules = parse_firestore_rules_full(rcontent, file_path=rf, include_trust=False)
        except Exception:
            continue
        rel_rf = os.path.relpath(rf, abs_repo)
        rf_sup_idx = _record_index_warnings(rf)

        for rule in allow_rules:
            if "/b/{bucket}/o" in rule.path:
                continue
            segs = [s for s in rule.path.strip("/").split("/") if s and not s.startswith("{")]
            if not segs:
                continue
            entity = segs[-1].lower()
            if entity not in guarded_by_entity:
                continue

            inlined_cond = (
                expr_to_firestore_str(rule.condition_ast)
                if rule.condition_ast is not None
                else (rule.condition_raw or "")
            )
            rule_line = 1
            search_start = 0
            last_seg_esc = re.escape(segs[-1])
            match_block_m = re.search(rf"\bmatch\s+/?{last_seg_esc}(?:/\{{[^}}]+\}})?\s*\{{", rcontent)
            if match_block_m:
                search_start = match_block_m.start()
                rule_line = _line_number_at(rcontent, search_start)
            if rule.condition_raw:
                needle = rule.condition_raw.strip()
                cond_pos = rcontent.find(needle, search_start)
                if cond_pos < 0:
                    cond_pos = rcontent.find(needle[: min(80, len(needle))], search_start)
                if cond_pos >= 0:
                    rule_line = _line_number_at(rcontent, cond_pos)

            for raw_op in rule.operations:
                op = raw_op.lower()
                if op not in ("create", "update", "write"):
                    continue
                allow_line = infer_result_line_no(
                    VerificationResult(
                        file_path=rf,
                        table_name=rule.path,
                        target_type="Firestore Rule",
                        policy_name=f"allow {op}",
                        policy_sql=rule.condition_raw or "",
                        invariant_sql="",
                        is_safe=False,
                        status="BUG FOUND (SAT)",
                        solve_time_ms=0.0,
                        operation=op,
                    ),
                    line_cache=line_cache,
                )
                eff_line = allow_line if allow_line > 1 else rule_line
                cand_lines = list(dict.fromkeys([eff_line, rule_line]))

                for fld, ep_names in guarded_by_entity[entity].items():
                    if not _is_sensitive_guarded_field(fld):
                        continue

                    is_protected, reason = _is_field_protected_in_rules_condition(
                        inlined_cond,
                        op,
                        fld,
                        condition_raw=rule.condition_raw or "",
                    )
                    if is_protected:
                        continue

                    key = (rule.path, op, fld)
                    if key in seen_cross:
                        continue
                    seen_cross.add(key)

                    eps_preview = ", ".join(sorted(ep_names)[:3])
                    fd = BackendFinding(
                        issue_type=CROSS_LAYER_SPLIT_PROTECTION,
                        severity="CRITICAL",
                        file_path=rel_rf,
                        line_no=eff_line,
                        endpoint_name=f"{rule.path} (allow {op}) <-> {', '.join(sorted(ep_names)[:2])}",
                        framework="cross_layer_firestore",
                        target_entity=rule.path,
                        target_field=fld,
                        title=f"Cross-layer split-protection bypass on '{rule.path}' field '{fld}'",
                        description=(
                            f"Backend endpoint(s) (`{eps_preview}`) enforce payment, transaction, or privilege checks on `{entity}.{fld}`, "
                            f"but `{rel_rf}:{eff_line}` (`{rule.path}` allow `{op}`) allows non-admin clients to write `{fld}` directly ({reason})."
                        ),
                        impact="Attackers can completely bypass Cloud Function pricing, balance deduction, or cooldown rules by writing directly to Firestore from client SDK/REST.",
                        fix_advice=(
                            f"Block `{fld.split('.')[0]}` in `{rule.path}` for `allow create` (`!request.resource.data.keys().hasAny(['{fld.split('.')[0]}'])`) "
                            f"and `allow update` (`!request.resource.data.diff(resource.data).affectedKeys().hasAny(['{fld.split('.')[0]}'])`)."
                        ),
                    )
                    xl_sup = find_suppression_for_lines(rf_sup_idx, cand_lines, ["cross-layer"])
                    if xl_sup is not None:
                        fld_low = fld.split(".")[-1].lower()
                        cond_clean = _strip_outer_parens(inlined_cond).strip().lower()
                        if cond_clean == "true" or fld_low in _ADMIN_PRIV_ESCALATION_FIELDS:
                            _add_rejection_warning(
                                rel_rf,
                                xl_sup.line_no,
                                xl_sup.category,
                                f"Refused `mathguard-allow: cross-layer` on '{rule.path}' ({fld}): cannot suppress blind `if true` writes or admin privilege escalation fields.",
                            )
                        else:
                            fd.suppression = {
                                "status": "applied",
                                "category": xl_sup.category,
                                "reason": xl_sup.reason,
                                "file_path": rel_rf.replace("\\", "/"),
                                "line_no": xl_sup.line_no,
                                "target_line_no": eff_line,
                                "target": f"{rule.path}.{fld}",
                                "operation": op,
                            }
                            suppressed_findings.append(fd)
                            continue
                    cross_layer_findings.append(fd)

    if sql_files and guarded_by_entity:
        for sf in sql_files:
            _record_index_warnings(sf)
        raw_sql_findings = _analyze_sql_split_protection(sql_files, guarded_by_entity, abs_repo)
        for sfd in raw_sql_findings:
            abs_sf = os.path.join(abs_repo, sfd.file_path)
            sf_sup_idx = _record_index_warnings(abs_sf)
            xl_sup = find_suppression_for_lines(sf_sup_idx, [sfd.line_no], ["cross-layer"])
            if xl_sup is not None:
                fld_low = (sfd.target_field or "").split(".")[-1].lower()
                if fld_low in _ADMIN_PRIV_ESCALATION_FIELDS:
                    _add_rejection_warning(
                        sfd.file_path,
                        xl_sup.line_no,
                        xl_sup.category,
                        f"Refused `mathguard-allow: cross-layer` on '{sfd.target_entity}.{sfd.target_field}': cannot suppress admin privilege escalation fields.",
                    )
                else:
                    sfd.suppression = {
                        "status": "applied",
                        "category": xl_sup.category,
                        "reason": xl_sup.reason,
                        "file_path": sfd.file_path.replace("\\", "/"),
                        "line_no": xl_sup.line_no,
                        "target_line_no": sfd.line_no,
                        "target": f"{sfd.target_entity}.{sfd.target_field}",
                        "operation": "sql_policy",
                    }
                    suppressed_findings.append(sfd)
                    continue
            cross_layer_findings.append(sfd)

    # Client callable/route exposure link analysis (`BACKEND_CALLABLE_EXPOSED_TO_CLIENT`)
    client_invocations: Dict[str, List[str]] = (
        _collect_client_invocations(abs_repo) if (vuln_by_ep_name and not cross_layer_only) else {}
    )
    seen_exposed: Set[str] = set()
    for target_name, callsites in client_invocations.items():
        if target_name in seen_exposed:
            continue
        matched_vulns = vuln_by_ep_name.get(target_name, [])
        if not matched_vulns:
            continue
        seen_exposed.add(target_name)
        first_v = matched_vulns[0]
        preview_calls = ", ".join(callsites[:3])
        cross_layer_findings.append(
            BackendFinding(
                issue_type=BACKEND_CALLABLE_EXPOSED_TO_CLIENT,
                severity="HIGH",
                file_path=first_v.file_path,
                line_no=first_v.line_no,
                endpoint_name=target_name,
                framework="client_to_backend",
                title=f"Client code invokes vulnerable backend endpoint '{target_name}'",
                description=(
                    f"Frontend callsites ({preview_calls}) invoke `{target_name}`, which has backend vulnerability "
                    f"`{first_v.issue_type}` ({first_v.title})."
                ),
                impact="Vulnerable server endpoint is actively wired into shipped client bundles, increasing attack discoverability and direct abuse risk.",
                fix_advice=first_v.fix_advice,
                client_callsites=callsites,
            )
        )

    return BackendScanReport(
        repo_dir=abs_repo,
        endpoints=endpoints,
        backend_findings=backend_findings,
        cross_layer_findings=cross_layer_findings,
        client_invocations=client_invocations,
        skipped_public_endpoints=skipped_public,
        suppressed_findings=suppressed_findings,
        suppression_warnings=suppression_warnings,
    )
