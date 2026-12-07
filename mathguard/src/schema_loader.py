"""Schema and Policy Loader for MathGuard.

Extracts table schemas, Row-Level Security (RLS) policies, CHECK constraints,
views, SECURITY DEFINER functions, and safety invariant annotations from Postgres SQL files.
Supports multi-policy files, schema-qualified names (public.users), independent USING / WITH CHECK
verification, and offline heuristic Universal Laws for raw uncommented SQL files.
"""

from dataclasses import dataclass, field
import logging
import hashlib
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import sqlglot
import sqlglot.expressions as exp
from sqlglot.tokens import Token, TokenType

# Suppress sqlglot syntax fallback warnings
logging.getLogger("sqlglot").setLevel(logging.ERROR)


@dataclass
class PolicyTarget:
    """Represents an extracted verification target from a SQL file."""

    file_path: str
    table_name: str
    schema: Dict[str, str]  # col_name (lowercase) -> "Int" | "Bool" | "String"
    policy_expr: exp.Expression
    policy_sql: str
    invariant_expr: exp.Expression
    invariant_sql: str
    target_type: str  # "RLS Policy (USING)", "RLS Policy (WITH CHECK)", "CHECK Constraint", etc.
    policy_name: Optional[str] = None
    source: str = "EXPLICIT"
    description: Optional[str] = None
    plain_english: Optional[str] = None
    evidence: Optional[str] = None
    operation: str = "ALL"  # "SELECT", "INSERT", "UPDATE", "DELETE", "ALL", "CHECK"
    clause: str = "USING"  # "USING", "WITH CHECK", "CONSTRAINT", "SECURITY_GATE"
    roles: List[str] = field(default_factory=list)  # e.g., ["authenticated", "public", "anon"]
    status_override: Optional[str] = None  # Immediate CRITICAL or INFO findings
    override_reason: Optional[str] = None
    unverified_reason: Optional[str] = None


def extract_parens_content(text: str, keyword: str) -> Optional[str]:
    """Extracts balanced parentheses content directly following a SQL keyword.

    Handles arbitrarily nested parentheses and strings cleanly.
    """
    pattern = rf"\b{keyword}\s*\("
    match = re.search(pattern, text, re.IGNORECASE)
    if not match:
        return None

    start = match.end()
    depth = 1
    i = start
    in_single_quote = False

    while i < len(text) and depth > 0:
        c = text[i]
        if c == "'" and (i == 0 or text[i - 1] != "\\"):
            in_single_quote = not in_single_quote
        elif not in_single_quote:
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
        i += 1

    if depth == 0:
        return text[start : i - 1].strip()
    return None


def extract_invariant_headers(content: str) -> List[Tuple[Optional[str], Optional[str], str]]:
    """Extracts safety invariants defined in SQL comment headers.

    Supports formats:
    -- INVARIANT: <SQL boolean expression>
    -- INVARIANT [table.operation]: <SQL boolean expression>
    -- INVARIANT [operation]: <SQL boolean expression>
    Returns: [(table, operation, raw_sql), ...]
    """
    results: List[Tuple[Optional[str], Optional[str], str]] = []
    pattern = r"--\s*INVARIANT(?:\s*\[([a-zA-Z0-9_., ]+)\])?(?::|\s)\s*(.+)$"
    for match in re.finditer(pattern, content, re.MULTILINE | re.IGNORECASE):
        tag = match.group(1).strip() if match.group(1) else None
        raw_sql = match.group(2).strip()
        tbl: Optional[str] = None
        op: Optional[str] = None

        if tag:
            if "." in tag:
                parts = tag.split(".", 1)
                tbl = parts[0].strip().lower()
                op = parts[1].strip().upper()
            else:
                op = tag.strip().upper()

        results.append((tbl, op, raw_sql))

    return results


def extract_invariant(content: str) -> Tuple[Optional[exp.Expression], Optional[str]]:
    """Extracts single safety invariant defined in SQL comment header (backward compatibility)."""
    headers = extract_invariant_headers(content)
    if not headers:
        return None, None
    _, _, raw_sql = headers[0]
    try:
        parsed_ast = sqlglot.parse_one(raw_sql, read="postgres")
        return parsed_ast, raw_sql
    except Exception:
        return None, raw_sql


def map_sql_type_to_z3_sort(type_str: str) -> str:
    """Maps SQL data type strings to Z3 sort names (Int, Bool, String)."""
    type_upper = type_str.upper()
    int_types = [
        "INT",
        "INTEGER",
        "BIGINT",
        "SMALLINT",
        "SERIAL",
        "BIGSERIAL",
        "NUMERIC",
        "DECIMAL",
        "REAL",
        "FLOAT",
        "DOUBLE",
    ]
    bool_types = ["BOOL", "BOOLEAN"]

    if any(it in type_upper for it in int_types):
        return "Int"
    if any(bt in type_upper for bt in bool_types):
        return "Bool"
    return "String"


def normalize_sql_identifier(raw: str) -> str:
    """Strips quotes and schema qualifiers (e.g., 'public.users' -> 'users', '"users"' -> 'users')."""
    if not raw:
        return ""
    clean = raw.strip('",` \t\n')
    if "." in clean:
        clean = clean.split(".")[-1].strip('",` \t\n')
    return clean.lower()


_SCHEMA_CACHE: Dict[bytes, Dict[str, Dict[str, str]]] = {}


_PARSE_CACHE: Dict[bytes, List[Optional[exp.Expression]]] = {}


def _parse_postgres_statements(content: str) -> List[Optional[exp.Expression]]:
    """Parses PostgreSQL statements via sqlglot once per unique SQL content (cached)."""
    digest = hashlib.blake2b(content.encode("utf-8", errors="replace"), digest_size=16).digest()
    cached = _PARSE_CACHE.get(digest)
    if cached is not None:
        return cached
    try:
        stmts = sqlglot.parse(content, read="postgres", error_level=sqlglot.ErrorLevel.IGNORE)
    except Exception:
        stmts = []
    if len(_PARSE_CACHE) >= 512:
        _PARSE_CACHE.clear()
    _PARSE_CACHE[digest] = stmts
    return stmts


def extract_schemas(content: str) -> Dict[str, Dict[str, str]]:
    """Parses ALL CREATE TABLE statements to extract column names and sorts."""
    upper = content.upper()
    if "CREATE" not in upper or "TABLE" not in upper:
        return {}
    digest = hashlib.blake2b(content.encode("utf-8", errors="replace"), digest_size=16).digest()
    cached = _SCHEMA_CACHE.get(digest)
    if cached is not None:
        return {tbl: dict(cols) for tbl, cols in cached.items()}

    schemas: Dict[str, Dict[str, str]] = {}
    statements = _parse_postgres_statements(content)

    for stmt in statements:
        if isinstance(stmt, exp.Create) and isinstance(stmt.this, exp.Schema):
            props = stmt.args.get("properties")
            if props and any(isinstance(p, exp.TemporaryProperty) for p in (props.expressions or [])):
                continue
            raw_table_name = stmt.this.this.name if hasattr(stmt.this.this, "name") else str(stmt.this.this)
            table_name = normalize_sql_identifier(raw_table_name)
            table_cols: Dict[str, str] = {}
            for col in stmt.this.expressions:
                if isinstance(col, exp.ColumnDef):
                    col_name = col.this.name.lower()
                    col_type = map_sql_type_to_z3_sort(str(col.kind))
                    table_cols[col_name] = col_type
            schemas[table_name] = table_cols

    # Fallback regex extraction for robust coverage across non-standard SQL variants
    create_table_regex = re.finditer(
        r"CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_\".]+)\s*\(([\s\S]+?)\);",
        content,
        re.IGNORECASE,
    )
    for match in create_table_regex:
        tbl = normalize_sql_identifier(match.group(1))
        if tbl not in schemas:
            cols: Dict[str, str] = {}
            body = match.group(2)
            for line in body.split("\n"):
                clean = line.strip().rstrip(",")
                if not clean or clean.startswith("--") or clean.upper().startswith(("CONSTRAINT", "PRIMARY", "FOREIGN", "UNIQUE", "CHECK")):
                    continue
                tokens = clean.split()
                if len(tokens) >= 2:
                    col_name = normalize_sql_identifier(tokens[0])
                    col_type = map_sql_type_to_z3_sort(tokens[1])
                    cols[col_name] = col_type
            schemas[tbl] = cols

    if len(_SCHEMA_CACHE) >= 512:
        _SCHEMA_CACHE.clear()
    _SCHEMA_CACHE[digest] = {tbl: dict(cols) for tbl, cols in schemas.items()}
    return schemas


_TOKENIZE_CACHE: Dict[bytes, List[List[Token]]] = {}


def _tokenize_sql_statements(content: str) -> List[List[Token]]:
    """Splits SQL text into top-level token-bounded statements using sqlglot's PostgreSQL lexer (cached)."""
    digest = hashlib.blake2b(content.encode("utf-8", errors="replace"), digest_size=16).digest()
    cached = _TOKENIZE_CACHE.get(digest)
    if cached is not None:
        return cached
    try:
        tokens = sqlglot.tokenize(content, read="postgres")
    except Exception:
        return []
    statements: List[List[Token]] = []
    current: List[Token] = []
    depth = 0
    for tok in tokens:
        if tok.token_type == TokenType.L_PAREN:
            depth += 1
        elif tok.token_type == TokenType.R_PAREN:
            depth = max(0, depth - 1)
        elif tok.token_type == TokenType.SEMICOLON and depth == 0:
            if current:
                statements.append(current)
                current = []
            continue
        current.append(tok)
    if current:
        statements.append(current)
    if len(_TOKENIZE_CACHE) >= 512:
        _TOKENIZE_CACHE.clear()
    _TOKENIZE_CACHE[digest] = statements
    return statements


def _read_qualified_name(tokens: List[Token], idx: int) -> Tuple[str, int]:
    """Reads a possibly schema-qualified identifier (`a` or `a.b`) starting at idx."""
    if idx >= len(tokens):
        return "", idx
    parts = [tokens[idx].text]
    nxt = idx + 1
    while nxt + 1 < len(tokens) and tokens[nxt].token_type == TokenType.DOT:
        parts.append(tokens[nxt + 1].text)
        nxt += 2
    return ".".join(parts), nxt


def _extract_balanced_parens_slice(content: str, tokens: List[Token], lparen_idx: int) -> Tuple[Optional[str], int]:
    """Slices raw SQL inside balanced parentheses starting at `lparen_idx`."""
    if lparen_idx >= len(tokens) or tokens[lparen_idx].token_type != TokenType.L_PAREN:
        return None, lparen_idx
    depth = 0
    open_tok = tokens[lparen_idx]
    for j in range(lparen_idx, len(tokens)):
        tt = tokens[j].token_type
        if tt == TokenType.L_PAREN:
            depth += 1
        elif tt == TokenType.R_PAREN:
            depth -= 1
            if depth == 0:
                close_tok = tokens[j]
                return content[open_tok.end + 1 : close_tok.start].strip(), j + 1
    return None, len(tokens)


def _split_sql_top_level(text: str) -> List[str]:
    """Splits a SQL argument/parameter list by top-level commas."""
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    in_q: Optional[str] = None
    for ch in text:
        if in_q:
            cur.append(ch)
            if ch == in_q:
                in_q = None
            continue
        if ch in ("'", '"'):
            in_q = ch
            cur.append(ch)
            continue
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _unwrap_sql_func_body(raw_body: str) -> str:
    b = raw_body.strip()
    if b.startswith("$$") and b.endswith("$$") and len(b) >= 4:
        b = b[2:-2]
    elif b.startswith("$") and "$" in b[1:]:
        tag_end = b.find("$", 1) + 1
        tag = b[:tag_end]
        if b.endswith(tag) and len(b) >= 2 * len(tag):
            b = b[len(tag) : -len(tag)]
    elif len(b) >= 2 and b[0] == "'" and b[-1] == "'":
        b = b[1:-1].replace("''", "'")
    return re.sub(r"--[^\n]*", "", b).strip()


def extract_sql_helper_functions(content: str) -> Dict[str, Any]:
    """Extracts SQL boolean helper functions (PL/pgSQL RETURN or LANGUAGE sql SELECT) with parameters."""
    upper = content.upper()
    if "FUNCTION" not in upper or "BOOL" not in upper:
        return {}
    functions: Dict[str, Any] = {}
    for stmt_tokens in _tokenize_sql_statements(content):
        if len(stmt_tokens) < 4:
            continue
        idx = 0
        if stmt_tokens[idx].text.upper() != "CREATE":
            continue
        idx += 1
        if idx + 1 < len(stmt_tokens) and stmt_tokens[idx].text.upper() == "OR" and stmt_tokens[idx + 1].text.upper() == "REPLACE":
            idx += 2
        if idx >= len(stmt_tokens) or stmt_tokens[idx].text.upper() != "FUNCTION":
            continue
        raw_name, after_name = _read_qualified_name(stmt_tokens, idx + 1)
        fname = normalize_sql_identifier(raw_name)
        if not fname:
            continue

        params: List[Tuple[str, Optional[str]]] = []
        if after_name < len(stmt_tokens) and stmt_tokens[after_name].token_type == TokenType.L_PAREN:
            raw_params, _ = _extract_balanced_parens_slice(content, stmt_tokens, after_name)
            if raw_params:
                for pseg in _split_sql_top_level(raw_params):
                    pm = re.match(r'^\s*(?:IN|OUT|INOUT)?\s*"?([a-zA-Z_][a-zA-Z0-9_]*)"?\b', pseg, re.IGNORECASE)
                    if not pm:
                        continue
                    pname = pm.group(1)
                    def_m = re.search(r"\bDEFAULT\s+(.+)$", pseg, re.IGNORECASE)
                    if not def_m:
                        def_m = re.search(r"=\s*(.+)$", pseg)
                    def_val = def_m.group(1).strip() if def_m else None
                    params.append((pname, def_val))

        returns_bool = False
        body_text = ""
        for k, tok in enumerate(stmt_tokens):
            if tok.text.upper() == "RETURNS" and k + 1 < len(stmt_tokens):
                ret_tok = stmt_tokens[k + 1].text.lower()
                if ret_tok in ("boolean", "bool"):
                    returns_bool = True
            if tok.token_type in (TokenType.HEREDOC_STRING, TokenType.STRING) and k > 0 and stmt_tokens[k - 1].text.upper() == "AS":
                body_text = tok.text
        if not (returns_bool and body_text):
            continue

        clean_body = _unwrap_sql_func_body(body_text)
        extracted_expr: Optional[str] = None
        ret_m = re.search(r"\bRETURN\s+([\s\S]+?);", clean_body, re.IGNORECASE)
        if ret_m:
            extracted_expr = ret_m.group(1).strip()
        else:
            sel_m = re.match(r"^\s*SELECT\s+(EXISTS\s*\([\s\S]+\)|[\s\S]+?)\s*;?\s*$", clean_body, re.IGNORECASE)
            if sel_m and re.match(r"^(?:EXISTS|auth\.|NOT\s*\(|[(])", sel_m.group(1).strip(), re.IGNORECASE):
                extracted_expr = sel_m.group(1).strip()
        if extracted_expr:
            short_name = fname.split(".")[-1]
            entry = (params, extracted_expr) if params else extracted_expr
            functions[fname] = entry
            functions[short_name] = entry
    return functions


def collect_sql_helper_functions(sql_files: List[str]) -> Dict[str, Any]:
    """Collects SQL boolean helper functions across all SQL migration files in repo order."""
    merged: Dict[str, Any] = {}
    for sf in sorted(sql_files):
        if not sf or not os.path.exists(sf):
            continue
        try:
            with open(sf, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            if "FUNCTION" not in txt.upper() or "BOOL" not in txt.upper():
                continue
            merged.update(extract_sql_helper_functions(txt))
        except Exception:
            continue
    return merged


def inline_sql_functions(sql_expr: str, functions: Dict[str, Any], _depth: int = 0) -> str:
    """Inlines zero-arg and parameterized user-defined SQL boolean helper functions into RLS expressions."""
    if not functions or not sql_expr or _depth >= 2:
        return sql_expr
    res = sql_expr
    for fname, spec in functions.items():
        if isinstance(spec, tuple):
            params, fexpr = spec
        else:
            params, fexpr = [], spec
        call_re = re.compile(rf"(?:\b[a-zA-Z_][a-zA-Z0-9_]*\.)?\b{re.escape(fname)}\s*\(", re.IGNORECASE)
        out_parts: List[str] = []
        pos = 0
        changed = False
        while pos < len(res):
            m = call_re.search(res, pos)
            if not m:
                out_parts.append(res[pos:])
                break
            open_p = m.end() - 1
            depth_p = 0
            in_q: Optional[str] = None
            close_p: Optional[int] = None
            for idx_c in range(open_p, len(res)):
                ch = res[idx_c]
                if in_q:
                    if ch == in_q:
                        in_q = None
                    continue
                if ch in ("'", '"'):
                    in_q = ch
                elif ch == "(":
                    depth_p += 1
                elif ch == ")":
                    depth_p -= 1
                    if depth_p == 0:
                        close_p = idx_c
                        break
            if close_p is None:
                out_parts.append(res[pos:])
                break
            raw_args = res[open_p + 1 : close_p].strip()
            call_args = _split_sql_top_level(raw_args) if raw_args else []
            if not params and call_args:
                out_parts.append(res[pos : close_p + 1])
                pos = close_p + 1
                continue
            inlined_body = fexpr
            for p_idx, (pname, pdefault) in enumerate(params):
                arg_val = call_args[p_idx] if p_idx < len(call_args) else pdefault
                if arg_val is not None:
                    inlined_body = re.sub(
                        rf"(?<!\.)\b{re.escape(pname)}\b",
                        arg_val,
                        inlined_body,
                        flags=re.IGNORECASE,
                    )
            out_parts.append(res[pos : m.start()])
            out_parts.append(f"({inlined_body})")
            pos = close_p + 1
            changed = True
        if changed:
            res = "".join(out_parts)
    return res


def detect_non_rls_sql(content: str) -> bool:
    """Checks whether a SQL file uses a non-Postgres dialect without RLS (MySQL, SQLite, BigQuery)."""
    cleaned = re.sub(r"/\*[\s\S]*?\*/", "", content)
    cleaned = re.sub(r"--.*$", "", cleaned, flags=re.MULTILINE)
    return bool(
        re.search(
            r"\b(?:AUTO_INCREMENT|AUTOINCREMENT|CREATE\s+VIRTUAL\s+TABLE|WITHOUT\s+ROWID|INT64|FLOAT64)\b"
            r"|\bENGINE\s*=\s*(?:INNODB|MYISAM)\b"
            r"|^\s*PRAGMA\s+",
            cleaned,
            re.IGNORECASE | re.MULTILINE,
        )
    )


@dataclass
class ParsedPolicyDef:
    name: str
    table: str
    operation: str  # "ALL", "SELECT", "INSERT", "UPDATE", "DELETE"
    roles: List[str]
    using_sql: Optional[str]
    with_check_sql: Optional[str]
    raw_block: str


def _parse_policy_from_tokens(content: str, stmt_tokens: List[Token]) -> Optional[ParsedPolicyDef]:
    """Parses a single CREATE POLICY statement from PostgreSQL token stream."""
    if len(stmt_tokens) < 5:
        return None
    if stmt_tokens[0].text.upper() != "CREATE" or stmt_tokens[1].text.upper() != "POLICY":
        return None

    policy_name = stmt_tokens[2].text.strip('",`')
    on_idx = None
    for idx in range(3, len(stmt_tokens)):
        if stmt_tokens[idx].text.upper() == "ON":
            on_idx = idx
            break
    if on_idx is None or on_idx + 1 >= len(stmt_tokens):
        return None

    raw_table, cursor = _read_qualified_name(stmt_tokens, on_idx + 1)
    table_name = normalize_sql_identifier(raw_table)
    if not table_name:
        return None

    operation = "ALL"
    roles: List[str] = ["public"]
    using_sql: Optional[str] = None
    with_check_sql: Optional[str] = None

    n = len(stmt_tokens)
    while cursor < n:
        upper = stmt_tokens[cursor].text.upper()
        if upper == "FOR" and cursor + 1 < n:
            op_cand = stmt_tokens[cursor + 1].text.upper()
            if op_cand in ("ALL", "SELECT", "INSERT", "UPDATE", "DELETE"):
                operation = op_cand
                cursor += 2
                continue
        if upper == "TO":
            cursor += 1
            parsed_roles: List[str] = []
            while cursor < n:
                ru = stmt_tokens[cursor].text.upper()
                if ru in ("USING", "WITH"):
                    break
                if stmt_tokens[cursor].token_type != TokenType.COMMA:
                    role_txt = stmt_tokens[cursor].text.strip('",`')
                    if role_txt:
                        parsed_roles.append(role_txt)
                cursor += 1
            if parsed_roles:
                roles = parsed_roles
            continue
        if upper == "USING" and cursor + 1 < n and stmt_tokens[cursor + 1].token_type == TokenType.L_PAREN:
            using_sql, cursor = _extract_balanced_parens_slice(content, stmt_tokens, cursor + 1)
            continue
        if upper == "WITH" and cursor + 2 < n and stmt_tokens[cursor + 1].text.upper() == "CHECK" and stmt_tokens[cursor + 2].token_type == TokenType.L_PAREN:
            with_check_sql, cursor = _extract_balanced_parens_slice(content, stmt_tokens, cursor + 2)
            continue
        cursor += 1

    raw_block = content[stmt_tokens[0].start : stmt_tokens[-1].end + 1]
    return ParsedPolicyDef(
        name=policy_name,
        table=table_name,
        operation=operation,
        roles=roles,
        using_sql=using_sql,
        with_check_sql=with_check_sql,
        raw_block=raw_block,
    )


def parse_all_policies(content: str) -> List[ParsedPolicyDef]:
    """Extracts all CREATE POLICY statements structurally using PostgreSQL token stream parsing."""
    upper = content.upper()
    if "CREATE" not in upper or "POLICY" not in upper:
        return []
    policies: List[ParsedPolicyDef] = []
    for stmt_tokens in _tokenize_sql_statements(content):
        parsed = _parse_policy_from_tokens(content, stmt_tokens)
        if parsed is not None:
            policies.append(parsed)
    return policies


def _extract_table_from_node(node: Any) -> str:
    if node is None:
        return ""
    if hasattr(node, "name") and node.name:
        return normalize_sql_identifier(node.name)
    if hasattr(node, "this"):
        return _extract_table_from_node(node.this)
    return normalize_sql_identifier(str(node))


def extract_check_constraints_ast(
    content: str,
    schemas: Dict[str, Dict[str, str]],
) -> List[Tuple[str, Dict[str, str], str, exp.Expression, str]]:
    """Extracts CHECK constraints bound strictly to their owning CREATE/ALTER TABLE AST node."""
    constraints: List[Tuple[str, Dict[str, str], str, exp.Expression, str]] = []
    if not re.search(r"(?<!WITH\s)\bCHECK\s*\(", content, re.IGNORECASE):
        return constraints
    statements = _parse_postgres_statements(content)

    for stmt in statements:
        if isinstance(stmt, exp.Create) and isinstance(stmt.this, exp.Schema):
            tbl = _extract_table_from_node(stmt.this.this)
            if not tbl:
                continue
            tbl_schema = schemas.get(tbl, {})
            for expr in stmt.this.expressions:
                if isinstance(expr, exp.ColumnDef):
                    col_name = expr.this.name.lower() if hasattr(expr.this, "name") else str(expr.this).lower()
                    for c in expr.constraints:
                        if isinstance(c, exp.ColumnConstraint) and isinstance(c.kind, exp.CheckColumnConstraint) and c.kind.this is not None:
                            cname = (c.name or f"check_{col_name}").strip('",`')
                            constraints.append((tbl, tbl_schema, cname, c.kind.this, c.kind.this.sql(dialect="postgres")))
                elif isinstance(expr, exp.Constraint):
                    cname = (expr.name or "check_constraint").strip('",`')
                    for sub in expr.expressions:
                        if isinstance(sub, (exp.Check, exp.CheckColumnConstraint)) and sub.this is not None:
                            constraints.append((tbl, tbl_schema, cname, sub.this, sub.this.sql(dialect="postgres")))
                elif isinstance(expr, (exp.Check, exp.CheckColumnConstraint)) and expr.this is not None:
                    constraints.append((tbl, tbl_schema, "check_constraint", expr.this, expr.this.sql(dialect="postgres")))

        elif isinstance(stmt, exp.Alter) and str(stmt.args.get("kind") or "").upper() == "TABLE":
            tbl = _extract_table_from_node(stmt.this)
            if not tbl:
                continue
            tbl_schema = schemas.get(tbl, {})
            for act in stmt.args.get("actions") or []:
                if isinstance(act, exp.AddConstraint):
                    for sub in act.expressions:
                        if isinstance(sub, exp.Constraint):
                            cname = (sub.name or "check_constraint").strip('",`')
                            for inner in sub.expressions:
                                if isinstance(inner, (exp.Check, exp.CheckColumnConstraint)) and inner.this is not None:
                                    constraints.append((tbl, tbl_schema, cname, inner.this, inner.this.sql(dialect="postgres")))
                        elif isinstance(sub, (exp.Check, exp.CheckColumnConstraint)) and sub.this is not None:
                            constraints.append((tbl, tbl_schema, "check_constraint", sub.this, sub.this.sql(dialect="postgres")))
    return constraints


_PG_TYPE_ALIASES = {
    "int": "integer",
    "int4": "integer",
    "int8": "bigint",
    "int2": "smallint",
    "bool": "boolean",
    "timestamptz": "timestamp with time zone",
    "varchar": "character varying",
}


def _normalize_pg_param_type(seg: str) -> str:
    """Extracts and normalizes the PostgreSQL type from a function parameter or signature segment."""
    clean = re.sub(r"\b(?:DEFAULT\b[\s\S]*)$", "", seg, flags=re.IGNORECASE).strip()
    clean = re.sub(r"\s*=[\s\S]*$", "", clean).strip()
    clean = re.sub(r"^\s*(?:IN|OUT|INOUT|VARIADIC)\s+", "", clean, flags=re.IGNORECASE).strip()
    if not clean:
        return ""
    tokens = [t.strip('",').lower() for t in clean.split() if t.strip('",')]
    if not tokens:
        return ""
    # Handle multi-word trailing types like `timestamp with time zone`, `double precision`, `character varying`
    joined = " ".join(tokens)
    for multi in (
        "timestamp with time zone",
        "timestamp without time zone",
        "time with time zone",
        "time without time zone",
        "double precision",
        "character varying",
    ):
        if joined.endswith(multi):
            return multi
    # If >= 2 tokens and first token is parameter name (e.g. `product_id uuid`), drop parameter name
    last = tokens[-1]
    base = last.split("(")[0].rstrip("[]")
    norm_base = _PG_TYPE_ALIASES.get(base, base)
    if last.endswith("[]"):
        norm_base += "[]"
    return norm_base


def _extract_pg_param_signature(content: str, stmt_tokens: List[Token], paren_idx: int) -> Optional[Tuple[str, ...]]:
    """Parses `(arg_list)` at `paren_idx` into a normalized tuple of parameter types, or None if no parens."""
    if paren_idx >= len(stmt_tokens) or stmt_tokens[paren_idx].token_type != TokenType.L_PAREN:
        return None
    raw_params, _ = _extract_balanced_parens_slice(content, stmt_tokens, paren_idx)
    if raw_params is None:
        return None
    if not raw_params.strip():
        return ()
    return tuple(_normalize_pg_param_type(seg) for seg in _split_sql_top_level(raw_params))


def _signatures_match(sig_a: Optional[Tuple[str, ...]], sig_b: Optional[Tuple[str, ...]]) -> bool:
    if sig_a is None or sig_b is None:
        return True
    if len(sig_a) != len(sig_b):
        return False
    return all(a == b or not a or not b for a, b in zip(sig_a, sig_b))


def _split_function_tokens(
    content: str,
    stmt_tokens: List[Token],
    after_name: int,
) -> Tuple[Optional[Tuple[str, ...]], str, str, str]:
    """Extracts (param_sig, pre_body_text, attrs_text, body_text) for a CREATE FUNCTION statement."""
    param_sig = _extract_pg_param_signature(content, stmt_tokens, after_name)
    as_idx: Optional[int] = None
    body = ""
    for k in range(after_name, len(stmt_tokens)):
        if (
            stmt_tokens[k].text.upper() == "AS"
            and k + 1 < len(stmt_tokens)
            and stmt_tokens[k + 1].token_type in (TokenType.HEREDOC_STRING, TokenType.STRING)
        ):
            as_idx = k
            body = stmt_tokens[k + 1].text
            break
    pre_slice = stmt_tokens[after_name : as_idx if as_idx is not None else len(stmt_tokens)]
    pre_text = content[pre_slice[0].start : pre_slice[-1].end + 1] if pre_slice else ""
    post_slice = stmt_tokens[as_idx + 2 :] if (as_idx is not None and as_idx + 2 < len(stmt_tokens)) else []
    post_text = content[post_slice[0].start : post_slice[-1].end + 1] if post_slice else ""
    attrs_text = f"{pre_text}\n{post_text}".strip()
    return param_sig, pre_text, attrs_text, body


def _parse_table_ddl_event(stmt_tokens: List[Token]) -> Optional[Tuple[str, List[str], bool]]:
    """Identifies CREATE TABLE, DROP TABLE, and ALTER TABLE ENABLE/DISABLE RLS events in a statement."""
    if len(stmt_tokens) < 3:
        return None
    upper_texts = [t.text.upper() for t in stmt_tokens]
    head = upper_texts[0]

    if head == "CREATE":
        idx = 1
        if idx < len(upper_texts) and upper_texts[idx] in ("TEMP", "TEMPORARY"):
            return None
        if idx < len(upper_texts) and upper_texts[idx] == "UNLOGGED":
            idx += 1
        if idx >= len(upper_texts) or upper_texts[idx] != "TABLE":
            return None
        idx += 1
        if_not_exists = False
        if idx + 2 < len(upper_texts) and upper_texts[idx : idx + 3] == ["IF", "NOT", "EXISTS"]:
            if_not_exists = True
            idx += 3
        raw_tbl, _ = _read_qualified_name(stmt_tokens, idx)
        tbl = normalize_sql_identifier(raw_tbl)
        return ("CREATE_TABLE", [tbl], if_not_exists) if tbl else None

    if head == "ALTER" and upper_texts[1] == "TABLE":
        idx = 2
        if idx + 1 < len(upper_texts) and upper_texts[idx : idx + 2] == ["IF", "EXISTS"]:
            idx += 2
        if idx < len(upper_texts) and upper_texts[idx] == "ONLY":
            idx += 1
        raw_tbl, after_tbl = _read_qualified_name(stmt_tokens, idx)
        tbl = normalize_sql_identifier(raw_tbl)
        if not tbl:
            return None
        rest = upper_texts[after_tbl:]
        for j in range(len(rest) - 3):
            if rest[j + 1 : j + 4] == ["ROW", "LEVEL", "SECURITY"]:
                if rest[j] == "ENABLE":
                    return ("ENABLE_RLS", [tbl], False)
                if rest[j] == "DISABLE":
                    return ("DISABLE_RLS", [tbl], False)
        return None

    if head == "DROP" and upper_texts[1] == "TABLE":
        idx = 2
        if idx + 1 < len(upper_texts) and upper_texts[idx : idx + 2] == ["IF", "EXISTS"]:
            idx += 2
        dropped: List[str] = []
        while idx < len(stmt_tokens):
            if upper_texts[idx] in ("CASCADE", "RESTRICT"):
                break
            if stmt_tokens[idx].token_type == TokenType.COMMA:
                idx += 1
                continue
            raw_tbl, idx = _read_qualified_name(stmt_tokens, idx)
            tbl = normalize_sql_identifier(raw_tbl)
            if tbl:
                dropped.append(tbl)
            else:
                break
        return ("DROP_TABLE", dropped, False) if dropped else None

    return None


def collect_sql_repo_state_from_texts(file_entries: List[Tuple[str, str]]) -> Dict[str, Any]:
    """Computes chronological table RLS state and function hardening/ACL state across ordered (path, sql) pairs."""
    table_rls_state: Dict[str, bool] = {}
    table_last_created_file: Dict[str, str] = {}
    table_disabled_file: Dict[str, str] = {}
    func_entries: Dict[str, List[Dict[str, Any]]] = {}
    func_acl: Dict[str, List[Dict[str, Any]]] = {}
    client_roles = {"PUBLIC", "ANON", "AUTHENTICATED"}

    def _find_matching_funcs(fname: str, sig: Optional[Tuple[str, ...]]) -> List[Dict[str, Any]]:
        cands = func_entries.get(fname, [])
        if sig is None:
            return cands
        matched = [c for c in cands if _signatures_match(c["sig"], sig)]
        if not matched and len(cands) == 1:
            return cands
        return matched

    for abs_sf, txt in file_entries:
        upper_txt = txt.upper()
        has_pol_or_rls = ("ROW" in upper_txt and "SECURITY" in upper_txt) or ("POLICY" in upper_txt and "CREATE" in upper_txt)
        if detect_non_rls_sql(txt) and not has_pol_or_rls:
            continue

        needs_table = ("ROW" in upper_txt and "SECURITY" in upper_txt) or (
            "TABLE" in upper_txt and ("CREATE" in upper_txt or "DROP" in upper_txt)
        )
        needs_func = ("DEFINER" in upper_txt) or (bool(func_entries) and "FUNCTION" in upper_txt)
        if not needs_table and not needs_func:
            continue

        stmts = _tokenize_sql_statements(txt)
        seen_in_file: Set[str] = set()
        for stmt_idx, stmt in enumerate(stmts):
            if not stmt:
                continue
            tbl_ev = _parse_table_ddl_event(stmt)
            if tbl_ev is not None:
                ev_kind, tbls, if_not_exists = tbl_ev
                if ev_kind == "CREATE_TABLE":
                    for t in tbls:
                        seen_in_file.add(t)
                        if if_not_exists and t in table_rls_state:
                            pass
                        else:
                            table_rls_state[t] = False
                            table_last_created_file[t] = abs_sf
                            table_disabled_file.pop(t, None)
                elif ev_kind == "ENABLE_RLS":
                    for t in tbls:
                        table_rls_state[t] = True
                        table_disabled_file.pop(t, None)
                elif ev_kind == "DISABLE_RLS":
                    for t in tbls:
                        table_rls_state[t] = False
                        table_disabled_file[t] = abs_sf
                elif ev_kind == "DROP_TABLE":
                    for t in tbls:
                        table_rls_state.pop(t, None)
                        table_last_created_file.pop(t, None)
                        table_disabled_file.pop(t, None)
                continue

            head = stmt[0].text.upper()
            upper_texts = [t.text.upper() for t in stmt]

            if head == "CREATE":
                f_idx = 1
                if f_idx + 1 < len(upper_texts) and upper_texts[f_idx : f_idx + 2] == ["OR", "REPLACE"]:
                    f_idx += 2
                if f_idx >= len(stmt) or upper_texts[f_idx] != "FUNCTION":
                    continue
                raw_fn, after_name = _read_qualified_name(stmt, f_idx + 1)
                fn_name = normalize_sql_identifier(raw_fn)
                if not fn_name:
                    continue
                sig, pre_text, attrs_text, body = _split_function_tokens(txt, stmt, after_name)
                is_sec_def = bool(re.search(r"\bSECURITY\s+DEFINER\b", attrs_text, re.IGNORECASE))
                has_sp = bool(re.search(r"\bSET\s+search_path\s*(?:=|\bTO\b|\bFROM\s+CURRENT\b)", attrs_text + "\n" + body, re.IGNORECASE))
                is_trig = bool(re.search(r'\bRETURNS\s+(?:[a-zA-Z0-9_"]+\.)?"?(?:event_)?trigger"?(?=\s|$|\b)', pre_text, re.IGNORECASE))
                has_auth = bool(re.search(r"auth\.uid\s*\(|auth\.role\s*\(|auth\.jwt\s*\(|current_setting\s*\(", body, re.IGNORECASE))
                has_dyn = bool(re.search(r"EXECUTE\s+.*?(?:\|\||\+)|format\s*\([^)]*?%s", body, re.IGNORECASE))

                cands = func_entries.setdefault(fn_name, [])
                existing = next((c for c in cands if _signatures_match(c["sig"], sig)), None)
                if existing is not None:
                    existing.update(
                        {
                            "defined_file": abs_sf,
                            "stmt_idx": stmt_idx,
                            "sig": sig,
                            "is_sec_def": is_sec_def,
                            "has_search_path": has_sp,
                            "is_trigger": is_trig,
                            "has_auth_check": has_auth,
                            "has_dynamic_exec": has_dyn,
                        }
                    )
                else:
                    # Carry forward any prior ACL entry recorded before this function definition
                    prior_acl = next((a for a in func_acl.get(fn_name, []) if _signatures_match(a["sig"], sig)), None)
                    cands.append(
                        {
                            "defined_file": abs_sf,
                            "stmt_idx": stmt_idx,
                            "sig": sig,
                            "is_sec_def": is_sec_def,
                            "has_search_path": has_sp,
                            "is_trigger": is_trig,
                            "has_auth_check": has_auth,
                            "has_dynamic_exec": has_dyn,
                            "revoked_from_public": prior_acl["revoked_from_public"] if prior_acl else False,
                            "granted_client_roles": set(prior_acl["granted_client_roles"]) if prior_acl else set(),
                        }
                    )

            elif head == "ALTER" and len(stmt) >= 4 and upper_texts[1] == "FUNCTION":
                raw_fn, after_name = _read_qualified_name(stmt, 2)
                fn_name = normalize_sql_identifier(raw_fn)
                if not fn_name:
                    continue
                sig = _extract_pg_param_signature(txt, stmt, after_name)
                stmt_txt = txt[stmt[0].start : stmt[-1].end + 1]
                set_sp = bool(re.search(r"\bSET\s+search_path\s*(?:=|\bTO\b|\bFROM\s+CURRENT\b)", stmt_txt, re.IGNORECASE))
                reset_sp = bool(re.search(r"\bRESET\s+(?:search_path|ALL)\b", stmt_txt, re.IGNORECASE))
                if set_sp or reset_sp:
                    for entry in _find_matching_funcs(fn_name, sig):
                        entry["has_search_path"] = set_sp and not reset_sp

            elif head == "DROP" and len(stmt) >= 3 and upper_texts[1] == "FUNCTION":
                idx = 2
                if idx + 1 < len(upper_texts) and upper_texts[idx : idx + 2] == ["IF", "EXISTS"]:
                    idx += 2
                raw_fn, after_name = _read_qualified_name(stmt, idx)
                fn_name = normalize_sql_identifier(raw_fn)
                if not fn_name:
                    continue
                sig = _extract_pg_param_signature(txt, stmt, after_name)
                cands = func_entries.get(fn_name, [])
                if cands:
                    if sig is None:
                        func_entries[fn_name] = []
                    else:
                        func_entries[fn_name] = [c for c in cands if not _signatures_match(c["sig"], sig)]

            elif head in ("REVOKE", "GRANT") and "FUNCTION" in upper_texts and len(stmt) >= 6:
                fn_idx = upper_texts.index("FUNCTION")
                if fn_idx + 1 >= len(stmt):
                    continue
                raw_fn, after_name = _read_qualified_name(stmt, fn_idx + 1)
                fn_name = normalize_sql_identifier(raw_fn)
                if not fn_name:
                    continue
                sig = _extract_pg_param_signature(txt, stmt, after_name)
                prep = "FROM" if head == "REVOKE" else "TO"
                if prep not in upper_texts[after_name:]:
                    continue
                prep_idx = upper_texts.index(prep, after_name)
                role_tokens = {
                    t.text.strip('",`').upper()
                    for t in stmt[prep_idx + 1 :]
                    if t.token_type != TokenType.COMMA
                }
                for entry in _find_matching_funcs(fn_name, sig):
                    if head == "REVOKE":
                        entry["granted_client_roles"] -= (role_tokens & client_roles)
                        if "PUBLIC" in role_tokens or {"ANON", "AUTHENTICATED"}.issubset(role_tokens):
                            entry["revoked_from_public"] = True
                    else:
                        if role_tokens & client_roles:
                            entry["granted_client_roles"].update(role_tokens & client_roles)
                acl_list = func_acl.setdefault(fn_name, [])
                acl_entry = next((a for a in acl_list if _signatures_match(a["sig"], sig)), None)
                if acl_entry is None:
                    acl_entry = {"sig": sig, "revoked_from_public": False, "granted_client_roles": set()}
                    acl_list.append(acl_entry)
                if head == "REVOKE":
                    acl_entry["granted_client_roles"] -= (role_tokens & client_roles)
                    if "PUBLIC" in role_tokens or {"ANON", "AUTHENTICATED"}.issubset(role_tokens):
                        acl_entry["revoked_from_public"] = True
                else:
                    if role_tokens & client_roles:
                        acl_entry["granted_client_roles"].update(role_tokens & client_roles)

        # Fallback for any table found by extract_schemas when token DDL scan missed it
        if needs_table and "CREATE" in upper_txt and "TABLE" in upper_txt and not seen_in_file:
            for tbl in extract_schemas(txt):
                if tbl not in seen_in_file and tbl not in table_rls_state:
                    table_rls_state[tbl] = False
                    table_last_created_file[tbl] = abs_sf

    return {
        "table_rls_state": table_rls_state,
        "table_last_created_file": table_last_created_file,
        "table_disabled_file": table_disabled_file,
        "func_entries": func_entries,
    }


def collect_sql_repo_state(sql_files: List[str]) -> Dict[str, Any]:
    """Collects chronological table RLS and function hardening state across SQL files in filename order."""
    ordered = sorted(
        {os.path.abspath(sf) for sf in sql_files if sf and os.path.exists(sf)},
        key=lambda p: os.path.normpath(p).replace("\\", "/").lower(),
    )
    entries: List[Tuple[str, str]] = []
    for abs_sf in ordered:
        try:
            with open(abs_sf, "r", encoding="utf-8", errors="ignore") as f:
                entries.append((abs_sf, f.read()))
        except Exception:
            continue
    return collect_sql_repo_state_from_texts(entries)


def _extract_function_acl(statements: List[List[Token]]) -> Tuple[Set[str], Set[str]]:
    """Collects functions revoked from PUBLIC/client roles vs explicitly granted to client roles."""
    revoked_from_public: Set[str] = set()
    granted_to_public_clients: Set[str] = set()
    client_roles = {"PUBLIC", "ANON", "AUTHENTICATED"}

    for stmt in statements:
        if len(stmt) < 6:
            continue
        head = stmt[0].text.upper()
        if head not in ("REVOKE", "GRANT"):
            continue
        upper_texts = [t.text.upper() for t in stmt]
        if "FUNCTION" not in upper_texts:
            continue
        fn_idx = upper_texts.index("FUNCTION")
        if fn_idx + 1 >= len(stmt):
            continue
        raw_fn, after_name = _read_qualified_name(stmt, fn_idx + 1)
        fn_name = normalize_sql_identifier(raw_fn)
        if not fn_name:
            continue
        # Scan role list after FROM (for REVOKE) or TO (for GRANT)
        prep = "FROM" if head == "REVOKE" else "TO"
        if prep not in upper_texts[after_name:]:
            continue
        prep_idx = upper_texts.index(prep, after_name)
        role_tokens = {t.text.strip('",`').upper() for t in stmt[prep_idx + 1 :] if t.token_type != TokenType.COMMA}
        if head == "REVOKE" and ("PUBLIC" in role_tokens or {"ANON", "AUTHENTICATED"}.issubset(role_tokens)):
            revoked_from_public.add(fn_name)
        elif head == "GRANT" and (role_tokens & client_roles):
            granted_to_public_clients.add(fn_name)
    return revoked_from_public, granted_to_public_clients


def collect_sql_policy_tables(sql_files: List[str]) -> Set[str]:
    """Scans a list of SQL files and collects all normalized table names that define at least one CREATE POLICY."""
    tables: Set[str] = set()
    for sf in sql_files:
        if not sf or not os.path.exists(sf):
            continue
        try:
            with open(sf, "r", encoding="utf-8", errors="ignore") as f:
                sql_txt = f.read()
            for pol in parse_all_policies(sql_txt):
                norm_t = normalize_sql_identifier(pol.table).lower()
                if norm_t:
                    tables.add(norm_t)
                    tables.add(norm_t.split(".")[-1])
        except Exception:
            continue
    return tables


def parse_sql_file(
    file_path_or_content: str,
    is_content: bool = False,
    auto_laws: bool = True,
    use_ai: bool = False,
    lockfile_path: Optional[str] = None,
    repo_policy_tables: Optional[Set[str]] = None,
    extra_helper_functions: Optional[Dict[str, Any]] = None,
    repo_sql_state: Optional[Dict[str, Any]] = None,
) -> List[PolicyTarget]:
    """Parses a SQL file or string and extracts ALL PolicyTarget verification targets."""
    if is_content:
        content = file_path_or_content
        file_path = "<raw_sql>"
        abs_file_path = "<raw_sql>"
    else:
        file_path = file_path_or_content
        abs_file_path = os.path.abspath(file_path)
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

    schemas = extract_schemas(content)
    tables_in_file = set(schemas.keys())
    has_repo_rls_context = repo_sql_state is not None
    helper_functions: Dict[str, Any] = dict(extra_helper_functions or {})
    helper_functions.update(extract_sql_helper_functions(content))

    using_content = extract_parens_content(content, "USING")
    with_check_content = extract_parens_content(content, "WITH CHECK")
    check_content = extract_parens_content(content, "CHECK")
    explicit_invariants = extract_invariant_headers(content)
    has_policy_keyword = bool(re.search(r"CREATE\s+POLICY", content, re.IGNORECASE))
    has_rls_keyword = bool(re.search(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", content, re.IGNORECASE))
    has_func_keyword = bool(re.search(r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION", content, re.IGNORECASE))
    has_view_keyword = bool(re.search(r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:RECURSIVE\s+)?VIEW", content, re.IGNORECASE))
    has_table_keyword = bool(tables_in_file)

    # Check for empty / non-verifiable SQL file missing invariants
    if (
        not using_content
        and not with_check_content
        and not check_content
        and not has_policy_keyword
        and not has_rls_keyword
        and not explicit_invariants
        and not has_func_keyword
        and not has_view_keyword
        and not (has_repo_rls_context and has_table_keyword)
    ):
        if detect_non_rls_sql(content):
            first_table = list(tables_in_file)[0] if tables_in_file else "schema"
            return [
                PolicyTarget(
                    file_path=file_path,
                    table_name=first_table,
                    schema=schemas.get(first_table, {}),
                    policy_expr=sqlglot.parse_one("true", read="postgres"),
                    policy_sql="-- Non-RLS schema",
                    invariant_expr=sqlglot.parse_one("true", read="postgres"),
                    invariant_sql="true",
                    target_type="Schema Assessment (Non-RLS)",
                    policy_name="non_rls_schema_info",
                    source="INFO",
                    description="INFO: Non-RLS SQL schema detected (authorization likely lives in backend API code, not DB RLS).",
                    status_override="INFO_NON_RLS",
                    override_reason="Non-RLS SQL schema detected; zero RLS policies or enablement statements found.",
                )
            ]
        raise ValueError(
            f"Missing required '-- INVARIANT: <expression>' header in {os.path.basename(file_path)}"
        )

    # 1. Non-RLS SQL detection (MySQL / SQLite / BigQuery syntax with no policies)
    if detect_non_rls_sql(content) and not has_policy_keyword and not has_rls_keyword and not explicit_invariants:
        first_table = list(tables_in_file)[0] if tables_in_file else "schema"
        return [
            PolicyTarget(
                file_path=file_path,
                table_name=first_table,
                schema=schemas.get(first_table, {}),
                policy_expr=sqlglot.parse_one("true", read="postgres"),
                policy_sql="-- Non-RLS schema",
                invariant_expr=sqlglot.parse_one("true", read="postgres"),
                invariant_sql="true",
                target_type="Schema Assessment (Non-RLS)",
                policy_name="non_rls_schema_info",
                source="INFO",
                description="INFO: Non-RLS SQL schema detected (authorization likely lives in backend API code, not DB RLS).",
                status_override="INFO_NON_RLS",
                override_reason="Non-RLS SQL schema detected; zero RLS policies or enablement statements found.",
            )
        ]

    # 2. Extract RLS enablement statements: ALTER TABLE <table> ENABLE ROW LEVEL SECURITY
    rls_enabled_tables: Set[str] = set()
    enable_rls_matches = re.finditer(
        r"ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_\".]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
        content,
        re.IGNORECASE,
    )
    for em in enable_rls_matches:
        rls_enabled_tables.add(normalize_sql_identifier(em.group(1)))

    targets: List[PolicyTarget] = []

    # 3. Check for Tables lacking ENABLE ROW LEVEL SECURITY (across single file or chronological migrations)
    if (has_rls_keyword or has_policy_keyword or (has_repo_rls_context and has_table_keyword)) and not explicit_invariants:
        repo_table_rls = (repo_sql_state or {}).get("table_rls_state", {})
        repo_table_created_file = (repo_sql_state or {}).get("table_last_created_file", {})
        for tbl, cols in schemas.items():
            if tbl.startswith("public_") or tbl.endswith(("_lookup", "_ref", "_types")):
                continue
            if tbl in rls_enabled_tables:
                continue
            if has_repo_rls_context:
                # Resolved if a later migration enabled RLS or dropped/recreated this table
                if tbl not in repo_table_rls or repo_table_rls.get(tbl) is True:
                    continue
                created_f = repo_table_created_file.get(tbl)
                if created_f and created_f != abs_file_path:
                    continue
            targets.append(
                PolicyTarget(
                    file_path=file_path,
                    table_name=tbl,
                    schema=cols,
                    policy_expr=sqlglot.parse_one("true", read="postgres"),
                    policy_sql="NO ROW LEVEL SECURITY ENABLED",
                    invariant_expr=sqlglot.parse_one("false", read="postgres"),
                    invariant_sql="ENABLE ROW LEVEL SECURITY = true",
                    target_type="Table Security (RLS Missing)",
                    policy_name="missing_rls_enforcement",
                    source="AUTO-LAW: rls_enforcement",
                    description=f"CRITICAL: Table '{tbl}' exists without ENABLE ROW LEVEL SECURITY. All rows are completely exposed to unauthorized queries.",
                    status_override="CRITICAL_MISSING_RLS",
                    override_reason=f"Table '{tbl}' lacks ENABLE ROW LEVEL SECURITY statement.",
                )
            )
        if has_repo_rls_context:
            repo_table_disabled_file = (repo_sql_state or {}).get("table_disabled_file", {})
            for tbl, dis_file in repo_table_disabled_file.items():
                if dis_file == abs_file_path and repo_table_rls.get(tbl) is False and tbl not in schemas:
                    if tbl.startswith("public_") or tbl.endswith(("_lookup", "_ref", "_types")):
                        continue
                    targets.append(
                        PolicyTarget(
                            file_path=file_path,
                            table_name=tbl,
                            schema={},
                            policy_expr=sqlglot.parse_one("true", read="postgres"),
                            policy_sql="ROW LEVEL SECURITY DISABLED",
                            invariant_expr=sqlglot.parse_one("false", read="postgres"),
                            invariant_sql="ENABLE ROW LEVEL SECURITY = true",
                            target_type="Table Security (RLS Missing)",
                            policy_name="missing_rls_enforcement",
                            source="AUTO-LAW: rls_enforcement",
                            description=f"CRITICAL: Table '{tbl}' has DISABLE ROW LEVEL SECURITY without subsequent re-enablement.",
                            status_override="CRITICAL_MISSING_RLS",
                            override_reason=f"Table '{tbl}' disables ROW LEVEL SECURITY.",
                        )
                    )

    # 4. Check for CREATE VIEW statements lacking security_invoker = true
    if not explicit_invariants:
        view_matches = re.finditer(
            r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:RECURSIVE\s+)?VIEW\s+([a-zA-Z0-9_\".]+)([\s\S]*?)AS\s+",
            content,
            re.IGNORECASE,
        )
        for vm in view_matches:
            view_name = normalize_sql_identifier(vm.group(1))
            view_opts = vm.group(2)
            has_security_invoker = bool(
                re.search(r"security_invoker\s*=\s*(?:true|on)", view_opts, re.IGNORECASE)
            )
            if not has_security_invoker:
                targets.append(
                    PolicyTarget(
                        file_path=file_path,
                        table_name=view_name,
                        schema={},
                        policy_expr=sqlglot.parse_one("true", read="postgres"),
                        policy_sql=f"CREATE VIEW {view_name} (security_invoker missing)",
                        invariant_expr=sqlglot.parse_one("false", read="postgres"),
                        invariant_sql="WITH (security_invoker = true)",
                        target_type="View Security (Security Invoker Missing)",
                        policy_name="view_bypasses_rls",
                        source="AUTO-LAW: view_security",
                        description=f"CRITICAL: View '{view_name}' does not use 'security_invoker = true'. In PostgreSQL, views bypass underlying table RLS policies by default.",
                        status_override="CRITICAL_VIEW_SECURITY_INVOKER",
                        override_reason=f"View '{view_name}' executes with view owner privileges instead of caller permissions.",
                    )
                )

    # 5. Check for CREATE FUNCTION ... SECURITY DEFINER vulnerabilities (AST/token contextual)
    if not explicit_invariants and has_func_keyword and "DEFINER" in content.upper():
        stmt_tokens_list = _tokenize_sql_statements(content)
        effective_sql_state = repo_sql_state if repo_sql_state is not None else collect_sql_repo_state_from_texts([(abs_file_path, content)])
        func_entries_map = effective_sql_state.get("func_entries", {})
        for stmt_idx, stmt_tokens in enumerate(stmt_tokens_list):
            if len(stmt_tokens) < 5 or stmt_tokens[0].text.upper() != "CREATE":
                continue
            f_idx = 1
            if f_idx + 1 < len(stmt_tokens) and stmt_tokens[f_idx].text.upper() == "OR" and stmt_tokens[f_idx + 1].text.upper() == "REPLACE":
                f_idx += 2
            if f_idx >= len(stmt_tokens) or stmt_tokens[f_idx].text.upper() != "FUNCTION":
                continue

            raw_fn_name, after_name = _read_qualified_name(stmt_tokens, f_idx + 1)
            func_name = normalize_sql_identifier(raw_fn_name)
            if not func_name:
                continue

            sig, pre_text, attrs_text, body = _split_function_tokens(content, stmt_tokens, after_name)
            if not re.search(r"\bSECURITY\s+DEFINER\b", attrs_text, re.IGNORECASE):
                continue

            cands = func_entries_map.get(func_name, [])
            state_entry = next((c for c in cands if c.get("defined_file") == abs_file_path and c.get("stmt_idx") == stmt_idx), None)
            if cands and state_entry is None:
                # Superseded by a later CREATE OR REPLACE FUNCTION or DROP FUNCTION
                continue
            if not cands and repo_sql_state is not None:
                # Function was dropped in a later migration
                continue

            is_trigger = bool(
                state_entry["is_trigger"]
                if state_entry is not None
                else re.search(r'\bRETURNS\s+(?:[a-zA-Z0-9_"]+\.)?"?(?:event_)?trigger"?(?=\s|$|\b)', pre_text, re.IGNORECASE)
            )
            has_search_path = bool(
                state_entry["has_search_path"]
                if state_entry is not None
                else re.search(r"\bSET\s+search_path\s*(?:=|\bTO\b|\bFROM\s+CURRENT\b)", attrs_text + "\n" + body, re.IGNORECASE)
            )
            has_auth_check = bool(
                state_entry["has_auth_check"]
                if state_entry is not None
                else re.search(r"auth\.uid\s*\(|auth\.role\s*\(|auth\.jwt\s*\(|current_setting\s*\(", body, re.IGNORECASE)
            )
            has_dynamic_exec = bool(
                state_entry["has_dynamic_exec"]
                if state_entry is not None
                else re.search(r"EXECUTE\s+.*?(?:\|\||\+)|format\s*\([^)]*?%s", body, re.IGNORECASE)
            )
            revoked = bool(state_entry["revoked_from_public"]) if state_entry is not None else False
            granted_clients = bool(state_entry["granted_client_roles"]) if state_entry is not None else False
            is_exposed = False if is_trigger else ((not revoked) or granted_clients)

            if has_search_path and not has_dynamic_exec and (not is_exposed or has_auth_check):
                continue

            issues = []
            if has_dynamic_exec:
                issues.append("dynamic SQL execution with unquoted concatenation (SQL injection risk)")
            if not has_search_path:
                issues.append("missing 'SET search_path = public, pg_temp' (search_path hijacking risk)")
            if not has_auth_check and is_exposed and not has_search_path:
                issues.append("missing auth.uid() authorization check inside exposed function body")

            if issues:
                role_ctx = "trigger" if is_trigger else ("exposed to client roles" if is_exposed else "restricted to privileged roles")
                targets.append(
                    PolicyTarget(
                        file_path=file_path,
                        table_name=func_name,
                        schema={},
                        policy_expr=sqlglot.parse_one("true", read="postgres"),
                        policy_sql=f"SECURITY DEFINER FUNCTION {func_name}",
                        invariant_expr=sqlglot.parse_one("false", read="postgres"),
                        invariant_sql="secure_function_definition",
                        target_type="Function Security (SECURITY DEFINER)",
                        policy_name="security_definer_vulnerability",
                        source="AUTO-LAW: security_definer",
                        description=f"CRITICAL: Function '{func_name}' is SECURITY DEFINER ({role_ctx}) with vulnerabilities: {'; '.join(issues)}.",
                        operation="FUNCTION",
                        clause="SECURITY_DEFINER",
                        status_override="CRITICAL_SECURITY_DEFINER",
                        override_reason=f"SECURITY DEFINER function '{func_name}' vulnerabilities: {'; '.join(issues)}.",
                    )
                )

    # 6. Parse all CREATE POLICY statements
    parsed_policies = parse_all_policies(content)

    # Emit SAFE Default-Deny RLS targets for tables that enable RLS with zero CREATE POLICY anywhere in repo
    if rls_enabled_tables and not explicit_invariants:
        local_policy_tbls: Set[str] = set()
        for pol in parsed_policies:
            nt = normalize_sql_identifier(pol.table).lower()
            if nt:
                local_policy_tbls.add(nt)
                local_policy_tbls.add(nt.split(".")[-1])
        all_policy_tbls = local_policy_tbls | {t.lower() for t in (repo_policy_tables or set())}
        for tbl in sorted(rls_enabled_tables):
            tl = tbl.lower()
            if has_repo_rls_context and (repo_sql_state or {}).get("table_rls_state", {}).get(tl) is False:
                continue
            if tl not in all_policy_tbls and tl.split(".")[-1] not in all_policy_tbls:
                targets.append(
                    PolicyTarget(
                        file_path=file_path,
                        table_name=tbl,
                        schema=schemas.get(tbl, {}),
                        policy_expr=sqlglot.parse_one("false", read="postgres"),
                        policy_sql=f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY (0 policies -> default-deny)",
                        invariant_expr=sqlglot.parse_one("false", read="postgres"),
                        invariant_sql="ENABLE ROW LEVEL SECURITY (default-deny)",
                        target_type="Table Security (Default-Deny RLS)",
                        policy_name="default_deny_rls",
                        source="AUTO-LAW: rls_enforcement",
                        description=f"SAFE (Postgres Default-Deny RLS): Table '{tbl}' enables ROW LEVEL SECURITY with zero CREATE POLICY statements.",
                        status_override="SAFE_DEFAULT_DENY",
                        override_reason="RLS enabled with zero policies (default-deny)",
                    )
                )

    IMMUTABLE_COLS = {
        "user_id",
        "owner_id",
        "author_id",
        "creator_id",
        "tenant_id",
        "org_id",
        "workspace_id",
        "role",
        "is_admin",
        "isadmin",
        "balance",
    }

    from .config_loader import get_locked_invariants_for_file
    from .universal_laws import InvariantSpec, generate_sql_universal_laws

    locked_specs: List[InvariantSpec] = []
    if lockfile_path and os.path.exists(lockfile_path):
        locked_specs = get_locked_invariants_for_file(
            file_path,
            lockfile_path,
            skip_auto_laws=bool(auto_laws),
        )

    _PRIVILEGED_PG_ROLES = {"service_role", "postgres", "supabase_admin"}

    for p in parsed_policies:
        table_name = p.table
        schema = schemas.get(table_name, {})
        has_immutable_col = any(c in schema for c in IMMUTABLE_COLS)
        clean_roles = [r.strip().strip('"').lower() for r in (p.roles or []) if r and r.strip()]
        is_privileged_role_only = bool(clean_roles) and all(r in _PRIVILEGED_PG_ROLES for r in clean_roles)
        priv_role_guard = f"auth.role() = '{clean_roles[0]}'" if is_privileged_role_only else ""

        # 6a. Check for UPDATE missing WITH CHECK (only when no explicit invariants)
        if not explicit_invariants and not is_privileged_role_only and p.operation in ("UPDATE", "ALL") and p.using_sql and not p.with_check_sql and has_immutable_col:
            targets.append(
                PolicyTarget(
                    file_path=file_path,
                    table_name=table_name,
                    schema=schema,
                    policy_expr=sqlglot.parse_one(p.using_sql, read="postgres"),
                    policy_sql=p.raw_block.strip(),
                    invariant_expr=sqlglot.parse_one("false", read="postgres"),
                    invariant_sql="WITH CHECK (user_id = auth.uid())",
                    target_type="RLS Policy (UPDATE Missing WITH CHECK)",
                    policy_name=p.name,
                    source="AUTO-LAW: update_with_check",
                    description=(
                        f"CRITICAL: Policy '{p.name}' on '{table_name}' permits UPDATE using a USING clause but omits WITH CHECK. "
                        f"Attackers can reassign immutable columns ({', '.join(sorted(c for c in schema if c in IMMUTABLE_COLS))}) to hijack rows."
                    ),
                    operation=p.operation,
                    clause="UPDATE_MISSING_WITH_CHECK",
                    roles=p.roles,
                    status_override="CRITICAL_UPDATE_MISSING_WITH_CHECK",
                    override_reason=f"Policy '{p.name}' allows UPDATE via USING but omits WITH CHECK validation.",
                )
            )

        # 6b. Verify USING clause
        if p.using_sql:
            inlined_using = inline_sql_functions(p.using_sql, helper_functions)
            if priv_role_guard:
                inlined_using = f"({priv_role_guard}) AND ({inlined_using})"
            try:
                using_ast = sqlglot.parse_one(inlined_using, read="postgres")
            except Exception:
                using_ast = None

            if using_ast:
                invariants_for_target: List[InvariantSpec] = []

                # Match explicit invariants
                for exp_tbl, exp_op, exp_raw in explicit_invariants:
                    if (not exp_tbl or exp_tbl == table_name) and (not exp_op or exp_op in (p.operation, "USING", "SELECT", "UPDATE")):
                        try:
                            inv_ast = sqlglot.parse_one(exp_raw, read="postgres")
                            invariants_for_target.append(
                                InvariantSpec(
                                    target=table_name,
                                    operation=f"RLS Policy ({p.operation})",
                                    expression_str=exp_raw,
                                    expression_ast=inv_ast,
                                    source="EXPLICIT",
                                    description="Explicit -- INVARIANT comment from SQL header",
                                )
                            )
                        except Exception:
                            pass

                # Match lockfile invariants
                for ls in locked_specs:
                    if ls.target == table_name:
                        invariants_for_target.append(ls)

                # Synthesize Universal Laws if auto_laws and no explicit invariant for this table
                if auto_laws and not invariants_for_target:
                    auto_invariants = generate_sql_universal_laws(
                        table_name=table_name,
                        schema=schema,
                        policy_ast=using_ast,
                        policy_sql=inlined_using,
                        target_type=f"RLS Policy ({p.operation}) (USING)",
                        operation=p.operation,
                        clause="USING",
                    )
                    invariants_for_target.extend(auto_invariants)

                # Deduplicate by expression
                seen_exprs: Set[str] = set()
                for inv in invariants_for_target:
                    clean_expr = inv.expression_str.strip().lower()
                    if clean_expr not in seen_exprs:
                        seen_exprs.add(clean_expr)
                        targets.append(
                            PolicyTarget(
                                file_path=file_path,
                                table_name=table_name,
                                schema=schema,
                                policy_expr=using_ast,
                                policy_sql=inlined_using,
                                invariant_expr=inv.expression_ast,
                                invariant_sql=inv.expression_str,
                                target_type=f"RLS Policy ({p.operation}) (USING)",
                                policy_name=p.name,
                                source=inv.source,
                                description=inv.description,
                                plain_english=inv.plain_english,
                                evidence=inv.evidence,
                                operation=p.operation,
                                clause="USING",
                                roles=p.roles,
                            )
                        )

        # 6c. Verify WITH CHECK clause
        if p.with_check_sql:
            inlined_check = inline_sql_functions(p.with_check_sql, helper_functions)
            if priv_role_guard:
                inlined_check = f"({priv_role_guard}) AND ({inlined_check})"
            try:
                check_ast = sqlglot.parse_one(inlined_check, read="postgres")
            except Exception:
                check_ast = None

            if check_ast:
                invariants_for_target = []
                for exp_tbl, exp_op, exp_raw in explicit_invariants:
                    if (not exp_tbl or exp_tbl == table_name) and (not exp_op or exp_op in (p.operation, "WITH CHECK", "INSERT", "UPDATE")):
                        try:
                            inv_ast = sqlglot.parse_one(exp_raw, read="postgres")
                            invariants_for_target.append(
                                InvariantSpec(
                                    target=table_name,
                                    operation=f"RLS Policy ({p.operation}) (WITH CHECK)",
                                    expression_str=exp_raw,
                                    expression_ast=inv_ast,
                                    source="EXPLICIT",
                                    description="Explicit -- INVARIANT comment from SQL header",
                                )
                            )
                        except Exception:
                            pass

                for ls in locked_specs:
                    if ls.target == table_name:
                        invariants_for_target.append(ls)

                if auto_laws and not invariants_for_target:
                    auto_invariants = generate_sql_universal_laws(
                        table_name=table_name,
                        schema=schema,
                        policy_ast=check_ast,
                        policy_sql=inlined_check,
                        target_type=f"RLS Policy ({p.operation}) (WITH CHECK)",
                        operation=p.operation,
                        clause="WITH CHECK",
                    )
                    invariants_for_target.extend(auto_invariants)

                seen_exprs = set()
                for inv in invariants_for_target:
                    clean_expr = inv.expression_str.strip().lower()
                    if clean_expr not in seen_exprs:
                        seen_exprs.add(clean_expr)
                        targets.append(
                            PolicyTarget(
                                file_path=file_path,
                                table_name=table_name,
                                schema=schema,
                                policy_expr=check_ast,
                                policy_sql=inlined_check,
                                invariant_expr=inv.expression_ast,
                                invariant_sql=inv.expression_str,
                                target_type=f"RLS Policy ({p.operation}) (WITH CHECK)",
                                policy_name=p.name,
                                source=inv.source,
                                description=inv.description,
                                plain_english=inv.plain_english,
                                evidence=inv.evidence,
                                operation=p.operation,
                                clause="WITH CHECK",
                                roles=p.roles,
                            )
                        )

    # 7. Structural CHECK Constraints bound strictly to owning CREATE TABLE / ALTER TABLE AST node
    for tbl, schema, cname, cast, raw_check in extract_check_constraints_ast(content, schemas):
        try:
            inv_ast = cast
            inv_sql = raw_check
            if explicit_invariants:
                _, _, inv_sql = explicit_invariants[0]
                inv_ast = sqlglot.parse_one(inv_sql, read="postgres")

            targets.append(
                PolicyTarget(
                    file_path=file_path,
                    table_name=tbl,
                    schema=schema,
                    policy_expr=cast,
                    policy_sql=raw_check,
                    invariant_expr=inv_ast,
                    invariant_sql=inv_sql,
                    target_type="CHECK Constraint",
                    policy_name=cname,
                    source="EXPLICIT",
                    description=f"CHECK constraint {cname} on {tbl}",
                    operation="CHECK",
                    clause="CONSTRAINT",
                )
            )
        except Exception:
            pass

    if not targets:
        if (has_func_keyword or has_view_keyword or has_rls_keyword or (has_repo_rls_context and has_table_keyword)) and not (has_policy_keyword and not parsed_policies):
            return []
        raise ValueError(
            f"Missing required '-- INVARIANT: <expression>' header in {os.path.basename(file_path)}"
        )

    return targets
