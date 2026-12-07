"""Whole-Codebase Context Scanner for MathGuard.

Scans an entire application repository to discover target schema/security rules files
(.sql, .rules) and surrounding application context (READMEs, specs, backend routes,
API handlers) to provide rich business logic grounding for AI invariant generation.
Features statement-scoped payload extraction, comment stripping, entity classification,
and client app write compatibility checks.
"""

from dataclasses import dataclass, field
import os
import re
from typing import Dict, List, Optional, Set, Tuple

from .ast_utils import is_test_or_seed_file


IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "dist",
    ".next",
    ".pytest_cache",
    ".idea",
    ".vscode",
    ".cache",
    "coverage",
    ".gemini",
    ".dart_tool",
    ".gradle",
    "Pods",
    "old_migrations",
}

CODE_EXTENSIONS = {
    ".py",
    ".ts",
    ".js",
    ".tsx",
    ".jsx",
    ".dart",
    ".java",
    ".go",
    ".rs",
    ".rb",
    ".php",
    ".cs",
}

DOC_EXTENSIONS = {
    ".md",
    ".txt",
    ".rst",
}

SECURITY_KEYWORDS = {
    "auth",
    "balance",
    "role",
    "admin",
    "is_admin",
    "isadmin",
    "org_id",
    "tenant",
    "tenant_id",
    "wallet",
    "credit",
    "coins",
    "points",
    "permission",
    "permissions",
    "user_id",
    "withdraw",
    "deposit",
    "transfer",
    "invoice",
    "invoices",
    "secret",
    "token",
    "superadmin",
}

# Real-world sensitive private fields (cross-user exposure is critical)
SENSITIVE_FIELD_PATTERNS = {
    "email",
    "phone",
    "mobile",
    "password",
    "balance",
    "wallet",
    "walletbalance",
    "wallet_balance",
    "credit",
    "credits",
    "coin",
    "coins",
    "point",
    "points",
    "token",
    "fcmtoken",
    "fcm_token",
    "fcm_tokens",
    "address",
    "ssn",
    "isadmin",
    "is_admin",
    "role",
    "roles",
    "secret",
    "secretkey",
    "secret_key",
    "apikey",
    "api_key",
    "privatekey",
    "private_key",
    "tax_id",
}

# Local storage identifiers that MUST be excluded from database leak scanning
LOCAL_STORAGE_IDENTIFIERS = {
    "fluttersecurestorage",
    "keychain",
    "sharedpreferences",
    "localstorage",
    "sessionstorage",
    "securestorage",
    "encryptedsharedpreferences",
}


def strip_comments(text: str, ext: str) -> str:
    """Strips comments (//, /* ... */, --, #) from code files to prevent keyword leakage."""
    # 1. Block comments /* ... */
    clean = re.sub(r"/\*[\s\S]*?\*/", "", text)
    # 2. Line comments based on extension
    if ext in (".py", ".rb", ".yaml", ".yml", ".sh"):
        clean = re.sub(r"#.*$", "", clean, flags=re.MULTILINE)
    elif ext in (".sql",):
        clean = re.sub(r"--.*$", "", clean, flags=re.MULTILINE)
    else:
        # C-style line comments //
        clean = re.sub(r"//.*$", "", clean, flags=re.MULTILINE)
    return clean


def normalize_entity_name(raw_name: str) -> str:
    """Normalizes a table name or Firestore document path to its base entity name."""
    if not raw_name:
        return ""
    name = raw_name.strip()
    if "/documents/" in name:
        name = name.split("/documents/", 1)[1]

    segments = [
        s for s in name.split("/")
        if s
        and not (s.startswith("{") and s.endswith("}"))
        and not (s.startswith("$(") and s.endswith(")"))
    ]
    if segments:
        base = segments[-1]
    else:
        base = name.strip("/{}")

    if "." in base:
        base = base.split(".")[-1]

    return base.lower().strip()


@dataclass
class AppCompatibilityWarning:
    """Represents a client write operation that database rules would deny."""

    entity: str
    field_name: str
    file_path: str
    line_no: int
    rule_path: str
    reason: str


@dataclass
class ContextFile:
    """Represents a discovered contextual file with its relevance score."""

    path: str
    rel_path: str
    content: str
    score: int
    category: str  # "target", "doc", "code"


@dataclass
class RepoContextBundle:
    """Packaged repository context ready for AI analysis."""

    repo_dir: str
    target_files: List[str]  # Absolute paths to .sql and .rules files
    context_files: List[ContextFile]
    discovered_entities: Set[str]  # Table names, collection names
    formatted_context: str
    char_count: int
    sensitive_fields_by_entity: Dict[str, Set[str]] = field(default_factory=dict)
    query_patterns_by_entity: Dict[str, Set[str]] = field(default_factory=dict)
    entity_classifications: Dict[str, str] = field(default_factory=dict)
    compatibility_warnings: List[AppCompatibilityWarning] = field(default_factory=list)


def extract_entities_from_targets(target_files: List[str]) -> Set[str]:
    """Extracts table and collection names from target schema and rules files."""
    entities: Set[str] = set()

    for tf in target_files:
        try:
            with open(tf, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception:
            continue

        if tf.endswith(".sql"):
            table_matches = re.findall(
                r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_\".]+)",
                content,
                re.IGNORECASE,
            )
            for tm in table_matches:
                entities.add(normalize_entity_name(tm))

            policy_matches = re.findall(
                r"ON\s+([a-zA-Z0-9_\".]+)", content, re.IGNORECASE
            )
            for pm in policy_matches:
                entities.add(normalize_entity_name(pm))

        elif tf.endswith(".rules"):
            match_paths = re.findall(r"match\s+/([a-zA-Z0-9_]+)/", content)
            entities.update(m.lower() for m in match_paths)
            full_matches = re.findall(r"match\s+(/[^\s{]+)", content)
            for fm in full_matches:
                if fm.rstrip("/").endswith("/documents") and "/databases/" in fm:
                    continue
                norm = normalize_entity_name(fm)
                if norm and not norm.startswith("{") and "=" not in norm:
                    entities.add(norm)

    return entities


def score_file(rel_path: str, content: str, entities: Set[str]) -> Tuple[int, str]:
    """Calculates relevance score of a file based on security keywords and entity references."""
    norm_path = rel_path.lower()
    base_name = os.path.basename(norm_path)
    score = 0
    category = "code"

    if any(base_name.startswith(doc) for doc in ("readme", "spec", "security", "architecture")) or "/docs/" in norm_path or norm_path.startswith("docs/"):
        score += 50
        category = "doc"

    content_lower = content.lower()
    for ent in entities:
        if ent in content_lower:
            score += 25

    for kw in SECURITY_KEYWORDS:
        if kw in content_lower:
            score += 5

    return score, category


def classify_entity_access_type(
    entity: str,
    query_patterns: Set[str],
    sensitive_fields: Set[str],
    has_admin_restriction: bool = False,
) -> str:
    """Classifies an individual database entity into an access pattern archetype:

    - PUBLIC_FEED: Open read, author write, no private fields.
    - STRICT_PRIVATE: Isolated owner-only access (DMs, wallets, settings).
    - SHARED_GROUP: Multi-user tenant or team shared records.
    - ADMIN_CONFIG: Administrative permissions, system flags, app config.
    - COUNTER_APPEND: Counter/reaction shards or aggregation entries.
    """
    ent_lower = entity.lower()
    if ent_lower in ("app_config", "permissions", "admin", "system", "roles", "audit_log"):
        return "ADMIN_CONFIG"

    if any(shard in ent_lower for shard in ("shard", "counter", "shards", "reactions", "votes")):
        return "COUNTER_APPEND"

    if sensitive_fields or ent_lower in ("wallets", "wallet", "messages", "chats", "dms", "private", "secrets", "settings"):
        return "STRICT_PRIVATE"

    if "FEED_QUERY" in query_patterns:
        return "PUBLIC_FEED"

    if any(grp in ent_lower for grp in ("memberships", "team", "teams", "tenant", "workspace", "org")):
        return "SHARED_GROUP"

    return "STRICT_PRIVATE" if "OWNER_ONLY_QUERY" in query_patterns else "PUBLIC_FEED"


def scan_query_patterns_per_collection(
    repo_dir: str,
    target_entities: Optional[Set[str]] = None,
) -> Dict[str, Set[str]]:
    """Scans frontend and backend code to determine how each collection/table is queried."""
    abs_repo = os.path.abspath(repo_dir)
    query_map: Dict[str, Set[str]] = {}

    target_ents_norm = {normalize_entity_name(e) for e in target_entities} if target_entities else set()

    owner_doc_patterns = re.compile(
        r"\.doc\s*\(\s*(?:uid|userId|user_id|currentUser|auth\.currentUser|account\.userId|user\.uid)\b",
        re.IGNORECASE,
    )
    owner_where_patterns = re.compile(
        r"\.where\s*\(\s*['\"](?:userId|user_id|ownerId|owner_id|authorId|author_id|creatorId|creator_id)['\"]",
        re.IGNORECASE,
    )
    sql_owner_patterns = re.compile(
        r"WHERE\s+.*?(?:user_id|owner_id|author_id)\s*=",
        re.IGNORECASE,
    )

    feed_patterns = re.compile(r"\.(?:orderBy|limit|snapshots)\s*\(", re.IGNORECASE)
    feed_where_patterns = re.compile(
        r"\.where\s*\(\s*['\"](?:status|is_public|published|isDraft|type|category|tag|tags|visibility)['\"]",
        re.IGNORECASE,
    )
    sql_feed_patterns = re.compile(
        r"(?:ORDER\s+BY|LIMIT\s+\d+|WHERE\s+.*?(?:status|is_public|published))",
        re.IGNORECASE,
    )

    for root, dirs, files in os.walk(abs_repo):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]

        for fname in files:
            fpath = os.path.join(root, fname)
            ext = os.path.splitext(fname)[1].lower()

            if ext not in CODE_EXTENSIONS and ext not in (".sql",):
                continue

            try:
                if os.path.getsize(fpath) > 300 * 1024:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    raw_content = f.read()
                # Strip comments before query analysis!
                content = strip_comments(raw_content, ext)
            except Exception:
                continue

            # 1. Firestore / NoSQL queries
            coll_matches = re.finditer(
                r"(?:collection|from|table)\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\)",
                content,
                re.IGNORECASE,
            )
            for cm in coll_matches:
                raw_ent = cm.group(1)
                norm_ent = normalize_entity_name(raw_ent)
                if target_ents_norm and norm_ent not in target_ents_norm:
                    continue
                if norm_ent not in query_map:
                    query_map[norm_ent] = set()

                start_pos = cm.end()
                raw_window = content[start_pos : min(len(content), start_pos + 400)]
                # Terminate window at statement boundary (; or \n\n or })
                stmt_end = len(raw_window)
                for term in [";", "\n\n", "}\n"]:
                    idx = raw_window.find(term)
                    if idx != -1 and idx < stmt_end:
                        stmt_end = idx
                window = raw_window[:stmt_end]

                if feed_patterns.search(window) or feed_where_patterns.search(window):
                    query_map[norm_ent].add("FEED_QUERY")
                elif owner_doc_patterns.search(window) or owner_where_patterns.search(window):
                    query_map[norm_ent].add("OWNER_ONLY_QUERY")
                elif ".get()" in window or ".snapshots()" in window:
                    if not window.strip().startswith(".doc("):
                        query_map[norm_ent].add("FEED_QUERY")

            # 2. SQL queries
            sql_queries = re.finditer(
                r"SELECT\s+[\s\S]*?\s+FROM\s+([a-zA-Z0-9_\".]+)([\s\S]*?)(?:;|\"|'|\n\n|\Z)",
                content,
                re.IGNORECASE,
            )
            for sq in sql_queries:
                tbl = normalize_entity_name(sq.group(1))
                clause = sq.group(2)
                if target_ents_norm and tbl not in target_ents_norm:
                    continue
                if tbl not in query_map:
                    query_map[tbl] = set()

                if sql_owner_patterns.search(clause) or "auth.uid()" in clause.lower() or "current_user_id" in clause.lower():
                    query_map[tbl].add("OWNER_ONLY_QUERY")
                elif sql_feed_patterns.search(clause) or "WHERE" not in clause.upper():
                    query_map[tbl].add("FEED_QUERY")

    return query_map


def _extract_balanced_delimiters(text: str, open_pos: int, open_ch: str, close_ch: str) -> Optional[int]:
    """Finds the matching closing delimiter index starting from open_pos, skipping quoted strings."""
    if open_pos < 0 or open_pos >= len(text) or text[open_pos] != open_ch:
        return None
    depth = 0
    i = open_pos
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


def _extract_collection_write_payloads(
    content: str,
    methods: Tuple[str, ...] = ("set", "update", "add"),
) -> List[Tuple[str, str, int]]:
    """Extracts (collection_name, object_literal_body, match_pos) strictly within chained Firestore write calls."""
    results: List[Tuple[str, str, int]] = []
    n = len(content)
    coll_pattern = re.compile(r"\.collection\s*\(\s*['\"]([a-zA-Z0-9_]+)['\"]\s*\)")

    for cm in coll_pattern.finditer(content):
        coll_name = cm.group(1)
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
            method_name = m_id.group(0)
            p += len(method_name)

            # Nested .collection('sub') belongs to the inner collection match, not the outer one.
            if method_name == "collection":
                break

            while p < n and content[p].isspace():
                p += 1
            if p < n and content[p] == "(":
                close_paren = _extract_balanced_delimiters(content, p, "(", ")")
                if close_paren is None:
                    break
                if method_name in methods:
                    arg_pos = p + 1
                    while arg_pos < close_paren and content[arg_pos].isspace():
                        arg_pos += 1
                    if arg_pos < close_paren and content[arg_pos] == "{":
                        close_brace = _extract_balanced_delimiters(content, arg_pos, "{", "}")
                        if close_brace is not None and close_brace < close_paren:
                            results.append((coll_name, content[arg_pos + 1 : close_brace], cm.start()))
                    break
                if method_name in ("doc", "document", "withConverter"):
                    p = close_paren + 1
                    continue
                break
            elif method_name == "parent":
                continue
            else:
                break

    return results


def scan_sensitive_fields_per_collection(
    repo_dir: str,
    target_entities: Optional[Set[str]] = None,
) -> Dict[str, Set[str]]:
    """Scans repository code and schemas for sensitive fields associated with entities.

    Enforces strict statement-scoped payload extraction, ignores comments, and excludes local storage.
    """
    abs_repo = os.path.abspath(repo_dir)
    sensitive_map: Dict[str, Set[str]] = {}

    target_ents_norm = {normalize_entity_name(e) for e in target_entities} if target_entities else set()
    map_key_re = re.compile(r"(?:^|[{,])\s*['\"]?([a-zA-Z0-9_]+)['\"]?\s*:", re.MULTILINE)
    model_candidates = [
        (ent[:-1] if ent.endswith("s") else ent, normalize_entity_name(ent))
        for ent in (target_ents_norm or {"user", "users", "profile", "profiles", "wallet", "wallets"})
    ]
    generic_model_class_re = re.compile(r"\bclass\s+([A-Za-z0-9_]+Model)\b[^{]*\{", re.IGNORECASE)
    field_decl_re = re.compile(r"(?:final\s+|String\s+|int\s+|double\s+|bool\s+)([a-zA-Z0-9_]+)\s*;")

    for root, dirs, files in os.walk(abs_repo):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]

        for fname in files:
            fpath = os.path.join(root, fname)
            ext = os.path.splitext(fname)[1].lower()

            if ext not in CODE_EXTENSIONS and ext not in (".sql", ".rules"):
                continue

            try:
                if os.path.getsize(fpath) > 300 * 1024:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    raw_content = f.read()

                # 1. Strip comments first to prevent false keyword matches
                content = strip_comments(raw_content, ext)
            except Exception:
                continue

            # 1. SQL Schema detection
            if ext == ".sql":
                for tbl, cols_block in re.findall(
                    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_\".]+)\s*\(([\s\S]+?)\);",
                    content,
                    re.IGNORECASE,
                ):
                    norm_tbl = normalize_entity_name(tbl)
                    if target_ents_norm and norm_tbl not in target_ents_norm:
                        continue
                    if norm_tbl not in sensitive_map:
                        sensitive_map[norm_tbl] = set()

                    for col_line in cols_block.split("\n"):
                        clean_line = col_line.strip()
                        if not clean_line or clean_line.startswith("--") or clean_line.upper().startswith(("CONSTRAINT", "PRIMARY", "FOREIGN", "UNIQUE", "CHECK")):
                            continue
                        tokens = clean_line.split()
                        if tokens:
                            col_name = tokens[0].strip('",`').lower()
                            for sens in SENSITIVE_FIELD_PATTERNS:
                                if sens == col_name or sens in col_name:
                                    sensitive_map[norm_tbl].add(col_name)

            # 2. Firestore Rules detection
            elif ext == ".rules":
                rule_matches = re.finditer(
                    r"match\s+(?:/databases/\{database\}/documents)?/([a-zA-Z0-9_]+)/[^{]*\{([\s\S]*?)(?=(?:match\s+/|\Z))",
                    content,
                )
                for rm in rule_matches:
                    coll = normalize_entity_name(rm.group(1))
                    if coll in ("databases", "{database}", "documents"):
                        continue
                    block = rm.group(2)
                    if target_ents_norm and coll not in target_ents_norm:
                        continue
                    if coll not in sensitive_map:
                        sensitive_map[coll] = set()

                    found_fields = re.findall(r"(?:resource\.data|request\.resource\.data)\.([a-zA-Z0-9_]+)", block)
                    for f in found_fields:
                        fl = f.lower()
                        for sens in SENSITIVE_FIELD_PATTERNS:
                            if sens == fl or sens in fl:
                                sensitive_map[coll].add(f)

            # 3. Application Code detection (.dart, .ts, .js, .py, etc.)
            else:
                rel_p = os.path.relpath(fpath, abs_repo)
                if is_test_or_seed_file(rel_p, raw_content):
                    continue
                # Check if this file is a local-only storage wrapper (e.g. FlutterSecureStorage helper)
                file_lower = content.lower()
                is_local_storage_file = any(ls in file_lower for ls in LOCAL_STORAGE_IDENTIFIERS)
                if is_local_storage_file and ".collection(" not in content:
                    continue

                # Statement-scoped DB write payload extraction (.set({ ... }), .update({ ... }), .add({ ... }))
                for raw_coll, payload_block, _ in _extract_collection_write_payloads(content):
                    norm_coll = normalize_entity_name(raw_coll)
                    if target_ents_norm and norm_coll not in target_ents_norm:
                        continue
                    if norm_coll not in sensitive_map:
                        sensitive_map[norm_coll] = set()

                    keys_found = map_key_re.findall(payload_block)
                    for k in keys_found:
                        kl = k.lower()
                        for sens in SENSITIVE_FIELD_PATTERNS:
                            if sens == kl or sens in kl:
                                sensitive_map[norm_coll].add(k)

                # Entity data models tied explicitly to collections (single pass per file)
                if "class " in content and "model" in file_lower:
                    for cm in generic_model_class_re.finditer(content):
                        cname_lower = cm.group(1).lower()
                        # Exclude local UI/auth controllers and screens
                        if any(ex in cname_lower for ex in ("controller", "state", "auth", "login", "screen", "widget")):
                            continue
                        matched_norms = [
                            norm_ent
                            for ent_singular, norm_ent in model_candidates
                            if ent_singular in cname_lower
                        ]
                        if not matched_norms:
                            continue
                        brace_pos = cm.end() - 1
                        close_brace = _extract_balanced_delimiters(content, brace_pos, "{", "}")
                        if close_brace is None:
                            continue
                        class_body = content[brace_pos + 1 : close_brace]
                        keys_found = map_key_re.findall(class_body)
                        field_decl = field_decl_re.findall(class_body)
                        matched_sens: Set[str] = set()
                        for k in keys_found + field_decl:
                            kl = k.lower()
                            for sens in SENSITIVE_FIELD_PATTERNS:
                                if sens == kl or sens in kl:
                                    matched_sens.add(k)
                        for norm_ent in matched_norms:
                            if norm_ent not in sensitive_map:
                                sensitive_map[norm_ent] = set()
                            sensitive_map[norm_ent].update(matched_sens)

    return sensitive_map


def check_app_write_compatibility(
    repo_dir: str,
    rules_content: str,
) -> List[AppCompatibilityWarning]:
    """Detects when client app code updates fields that Firestore rules or SQL RLS would deny."""
    warnings: List[AppCompatibilityWarning] = []
    abs_repo = os.path.abspath(repo_dir)

    # Extract affectedKeys().hasAny(...) or hasOnly(...) protected keys in rules
    protected_rules_map: Dict[str, Set[str]] = {}
    rule_blocks = re.finditer(
        r"match\s+(?:/databases/\{database\}/documents)?/([a-zA-Z0-9_]+)/[^{]*\{([\s\S]*?)(?=(?:match\s+/|\Z))",
        rules_content,
    )
    for rm in rule_blocks:
        coll = normalize_entity_name(rm.group(1))
        if coll in ("databases", "{database}", "documents"):
            continue
        body = rm.group(2)
        has_any_keys = re.findall(r"hasAny\s*\(\s*\[([a-zA-Z0-9_', ]+)\]", body)
        for h in has_any_keys:
            keys = [k.strip("'\" ") for k in h.split(",") if k.strip("'\" ")]
            protected_rules_map.setdefault(coll, set()).update(keys)

    if not protected_rules_map:
        return warnings

    map_key_re = re.compile(r"(?:^|[{,])\s*['\"]?([a-zA-Z0-9_]+)['\"]?\s*:", re.MULTILINE)
    for root, dirs, files in os.walk(abs_repo):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]

        for fname in files:
            fpath = os.path.join(root, fname)
            ext = os.path.splitext(fname)[1].lower()
            if ext not in CODE_EXTENSIONS:
                continue

            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception:
                continue

            rel_p = os.path.relpath(fpath, abs_repo)
            if is_test_or_seed_file(rel_p, content):
                continue

            for raw_coll, payload, match_pos in _extract_collection_write_payloads(content, methods=("update",)):
                coll = normalize_entity_name(raw_coll)
                prot_keys = protected_rules_map.get(coll)
                if not prot_keys:
                    continue
                written_keys = map_key_re.findall(payload)
                for wk in written_keys:
                    if wk in prot_keys:
                        line_no = content[:match_pos].count("\n") + 1
                        warnings.append(
                            AppCompatibilityWarning(
                                entity=coll,
                                field_name=wk,
                                file_path=os.path.relpath(fpath, abs_repo),
                                line_no=line_no,
                                rule_path=f"/{coll}",
                                reason=f"Client updates '{wk}', but firestore.rules explicitly protects it with hasAny/hasOnly. Client write will throw PERMISSION_DENIED at runtime!",
                            )
                        )

    return warnings


def scan_repository(
    repo_dir: str,
    max_context_chars: int = 40000,
) -> RepoContextBundle:
    """Scans a repository, discovers schema/rules targets, extracts context, and verifies compatibility."""
    abs_repo = os.path.abspath(repo_dir)
    target_files: List[str] = []
    candidate_context: List[Tuple[str, str, str]] = []

    for root, dirs, files in os.walk(abs_repo):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]

        for fname in files:
            fpath = os.path.join(root, fname)
            rel_path = os.path.relpath(fpath, abs_repo)
            ext = os.path.splitext(fname)[1].lower()

            if ext in (".sql", ".rules"):
                target_files.append(fpath)
            elif ext in CODE_EXTENSIONS or ext in DOC_EXTENSIONS:
                try:
                    if os.path.getsize(fpath) > 200 * 1024:
                        continue
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()
                    candidate_context.append((fpath, rel_path, text))
                except Exception:
                    continue

    target_files.sort()
    entities = extract_entities_from_targets(target_files)

    scored_context: List[ContextFile] = []
    for abs_path, rel_path, content in candidate_context:
        score, category = score_file(rel_path, content, entities)
        if score > 0:
            scored_context.append(
                ContextFile(
                    path=abs_path,
                    rel_path=rel_path,
                    content=content,
                    score=score,
                    category=category,
                )
            )

    scored_context.sort(key=lambda cf: cf.score, reverse=True)

    sections: List[str] = []
    sections.append(f"# CODEBASE CONTEXT BUNDLE: {os.path.basename(abs_repo)}")
    sections.append(f"Root Directory: {abs_repo}\n")
    sections.append("## TARGET SECURITY DEFINITIONS & SCHEMAS")
    current_char_count = 0

    all_rules_text = ""
    for tf in target_files:
        rel_tf = os.path.relpath(tf, abs_repo)
        try:
            with open(tf, "r", encoding="utf-8", errors="ignore") as f:
                target_code = f.read()
            if tf.endswith(".rules"):
                all_rules_text += target_code + "\n"
            section = f"\n### Target File: `{rel_tf}`\n```{os.path.splitext(tf)[1].lstrip('.')}\n{target_code}\n```"
            sections.append(section)
            current_char_count += len(section)
        except Exception:
            continue

    sections.append("\n## APPLICATION BUSINESS LOGIC & CONTEXT (README, ROUTES, APIS)")
    selected_context_files: List[ContextFile] = []

    for cf in scored_context:
        remaining_budget = max_context_chars - current_char_count
        if remaining_budget < 500:
            break

        file_text = cf.content
        if len(file_text) > remaining_budget:
            file_text = file_text[:remaining_budget] + "\n... [truncated for context limit] ..."

        section = f"\n### Context File: `{cf.rel_path}` (Category: {cf.category}, Relevance: {cf.score})\n```\n{file_text}\n```"
        sections.append(section)
        current_char_count += len(section)
        selected_context_files.append(cf)

    formatted_bundle = "\n".join(sections)
    sensitive_fields = scan_sensitive_fields_per_collection(abs_repo, target_entities=entities)
    query_patterns = scan_query_patterns_per_collection(abs_repo, target_entities=entities)

    # Classify each entity access type
    entity_classifications = {}
    for ent in entities:
        norm_ent = normalize_entity_name(ent)
        entity_classifications[norm_ent] = classify_entity_access_type(
            norm_ent,
            query_patterns.get(norm_ent, set()),
            sensitive_fields.get(norm_ent, set()),
        )

    # App write compatibility check
    compat_warnings = check_app_write_compatibility(abs_repo, all_rules_text) if all_rules_text else []

    return RepoContextBundle(
        repo_dir=abs_repo,
        target_files=target_files,
        context_files=selected_context_files,
        discovered_entities=entities,
        formatted_context=formatted_bundle,
        char_count=len(formatted_bundle),
        sensitive_fields_by_entity=sensitive_fields,
        query_patterns_by_entity=query_patterns,
        entity_classifications=entity_classifications,
        compatibility_warnings=compat_warnings,
    )
