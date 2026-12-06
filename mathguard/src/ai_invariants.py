"""AI-Powered Safety Invariant Generator for MathGuard.

Uses Google GenAI SDK (Gemini) or OpenRouter API to infer domain-specific,
custom application safety invariants from an entire codebase (docs, code, schemas, rules).
Applies a Self-Healing AST Validation Gate with 1 automatic LLM repair attempt
to eliminate hallucinated syntax before SMT solving.
"""

import json
import logging
import os
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.request

import sqlglot

from .universal_laws import InvariantSpec

logger = logging.getLogger("mathguard.ai")


def _load_env_fallback() -> None:
    """Loads .env file into os.environ if present, ensuring API keys are available."""
    search_paths = [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".env"),
    ]
    for env_path in search_paths:
        if os.path.exists(env_path):
            try:
                with open(env_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            k, v = line.split("=", 1)
                            k, v = k.strip(), v.strip().strip("'\"")
                            if k and k not in os.environ:
                                os.environ[k] = v
            except Exception:
                pass


_load_env_fallback()


def clean_llm_json_response(raw_text: str) -> List[Dict[str, Any]]:
    """Extracts and parses a JSON list from markdown fenced or raw LLM output."""
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
        text = text.strip()

    # Find [ ... ] array
    match = re.search(r"\[\s*\{.*\}\s*\]", text, re.DOTALL)
    if match:
        text = match.group(0)

    try:
        data = json.loads(text)
        if isinstance(data, list):
            return data
    except Exception:
        pass

    # If LLM returned a single object instead of a list: { ... }
    match_single = re.search(r"\{\s*\".*\"\s*:.*\}", text, re.DOTALL)
    if match_single:
        try:
            data = json.loads(match_single.group(0))
            if isinstance(data, dict):
                return [data]
        except Exception:
            pass

    return []


def query_llm(prompt: str) -> Optional[str]:
    """Queries either Google Gemini (if GEMINI_API_KEY) or OpenRouter (if OPENROUTER_API_KEY)."""
    custom_model = os.environ.get("MATHGUARD_MODEL")

    gemini_key = os.environ.get("GEMINI_API_KEY")
    if gemini_key:
        try:
            from google import genai
            client = genai.Client(api_key=gemini_key)
            models_to_try = (
                [custom_model]
                if custom_model
                else [
                    "gemini-3.5-flash-lite",
                    "gemini-3.8-flash",
                    "gemini-3.5-flash",
                    "gemini-3.1-flash-lite",
                    "gemini-2.5-flash",
                ]
            )
            for model_name in models_to_try:
                if not model_name:
                    continue
                try:
                    response = client.models.generate_content(
                        model=model_name,
                        contents=prompt,
                    )
                    if response and response.text:
                        return response.text
                except Exception as me:
                    logger.debug(f"Gemini model {model_name} error: {me}")
                    continue
        except Exception as e:
            logger.warning(f"Error querying Google GenAI: {e}")

    openrouter_key = os.environ.get("OPENROUTER_API_KEY")
    if openrouter_key:
        try:
            model_to_use = custom_model or "qwen/qwen3-coder:free"
            models_to_try = [model_to_use, "qwen/qwen-2.5-coder-32b-instruct"]

            for m in models_to_try:
                try:
                    req_data = json.dumps(
                        {
                            "model": m,
                            "messages": [
                                {
                                    "role": "system",
                                    "content": (
                                        "You are a formal verification security engineer. "
                                        "Return strictly valid JSON with no markdown prose."
                                    ),
                                },
                                {"role": "user", "content": prompt},
                            ],
                            "temperature": 0.1,
                        }
                    ).encode("utf-8")

                    req = urllib.request.Request(
                        "https://openrouter.ai/api/v1/chat/completions",
                        data=req_data,
                        headers={
                            "Authorization": f"Bearer {openrouter_key}",
                            "Content-Type": "application/json",
                            "HTTP-Referer": "https://github.com/2007subodh/mathguard",
                            "X-Title": "MathGuard Formal Verifier",
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        resp_json = json.loads(resp.read().decode("utf-8"))
                        if "choices" in resp_json and resp_json["choices"]:
                            return resp_json["choices"][0]["message"]["content"]
                except Exception as me:
                    logger.debug(f"OpenRouter model {m} error: {me}")
                    continue
        except Exception as e:
            logger.warning(f"Error querying OpenRouter: {e}")

    return None


def format_counterexample_summary(
    counterexample: Optional[Dict[str, Any]],
    max_items: int = 16,
) -> str:
    """Formats a compact human-readable counterexample summary for semantic repair prompts."""
    if not counterexample:
        return "No counterexample details available."

    priority_keys: List[str] = []
    secondary_keys: List[str] = []
    for k, v in sorted(counterexample.items()):
        kl = k.lower()
        is_interesting = (
            kl.startswith(("auth_", "session_", "doc_ref_", "path_"))
            or (kl.startswith("changed_") and v is True)
            or (v is True)
            or (isinstance(v, str) and v != "")
            or (isinstance(v, int) and not isinstance(v, bool) and v != 0)
        )
        if is_interesting:
            priority_keys.append(k)
        else:
            secondary_keys.append(k)

    selected = (priority_keys + secondary_keys)[:max_items]
    return ", ".join(f"{k}={counterexample[k]!r}" for k in selected)


def attempt_ast_repair(
    broken_expression: str,
    error_msg: str,
    file_type: str,
    target: str,
    plain_english: str,
    llm_fn: Callable[[str], Optional[str]],
    policy_sql: Optional[str] = None,
    counterexample_summary: Optional[str] = None,
) -> Optional[str]:
    """Requests 1 automatic repair attempt from the LLM when an invariant fails AST compilation."""
    extra_ctx = ""
    if policy_sql:
        extra_ctx += f"Actual Security Policy Condition: {policy_sql}\n"
    if counterexample_summary:
        extra_ctx += f"Observed Counterexample: {counterexample_summary}\n"

    repair_prompt = (
        f"You are a formal verification compiler. The formal boolean expression you generated for {target} failed AST compilation.\n\n"
        f"Target Language: {'PostgreSQL SQL' if file_type == 'sql' else 'Firebase Firestore Security Rules'}\n"
        f"Target: {target}\n"
        f"Intended Business Rule: {plain_english}\n"
        f"{extra_ctx}"
        f"Broken Expression: {broken_expression}\n"
        f"Compiler Error: {error_msg}\n\n"
        f"Please repair the expression so it is syntactically valid boolean logic in {file_type.upper()}.\n"
        f"Important Rules:\n"
        f"- Preserve all legitimate RBAC/role branches and authorized multi-branch conditions present in the actual policy.\n"
        f"- Output strictly a JSON object: {{\"repaired_expression\": \"<valid boolean expr>\"}}\n"
        f"- Do NOT wrap with markdown prose or explanation."
    )

    try:
        response_text = llm_fn(repair_prompt)
        if not response_text:
            return None

        # Extract JSON
        clean_objs = clean_llm_json_response(response_text)
        if clean_objs and isinstance(clean_objs, list):
            repaired = clean_objs[0].get("repaired_expression")
            if repaired and isinstance(repaired, str):
                return repaired.strip()
    except Exception:
        pass

    return None


def _normalize_fb_op(operation: str) -> str:
    """Normalizes AI operation text to canonical Firestore compiler mode."""
    op_lower = (operation or "").strip().lower()
    if "create" in op_lower:
        return "create"
    if "update" in op_lower:
        return "update"
    if "delete" in op_lower:
        return "delete"
    if "write" in op_lower or "insert" in op_lower:
        return "write"
    return "read"


def validate_and_compile_expression(
    expr_str: str,
    file_type: str,
    rules_functions: Optional[Dict[str, Any]] = None,
    wildcards: Optional[List[str]] = None,
    sql_schema: Optional[Dict[str, str]] = None,
    operation: str = "write",
) -> Tuple[bool, Any, str]:
    """Compiles an expression string into AST + dry Z3 compilation; returns (is_valid, ast_node, error_msg)."""
    if not expr_str or not isinstance(expr_str, str):
        return False, None, "Empty expression"

    import z3

    if file_type == "sql":
        from .z3_compiler import Z3Compiler, UnsupportedSyntaxError

        try:
            ast_node = sqlglot.parse_one(expr_str, read="postgres")
            if ast_node is None:
                return False, None, "sqlglot returned None AST"

            compiler = Z3Compiler(schema=sql_schema or {})
            compiler.infer_types(ast_node, ast_node)
            z3_expr = compiler.compile(ast_node)
            if not getattr(compiler, "faithfully_compiled", True) or getattr(compiler, "unsupported_clauses", []):
                clauses = "; ".join(getattr(compiler, "unsupported_clauses", [])) or "Unsupported SQL construct"
                return False, None, f"Unsupported SQL Z3 construct: {clauses}"
            if z3_expr is None or not z3.is_bool(z3_expr):
                return False, None, "SQL invariant expression must evaluate to a Z3 Boolean formula"
            return True, ast_node, ""
        except (UnsupportedSyntaxError, z3.Z3Exception, Exception) as e:
            return False, None, str(e)
    else:
        from .firebase_loader import (
            CallNode,
            ExprNode,
            ExprParser,
            FirebaseZ3Compiler,
            FirestoreUnsupportedSyntaxError,
            check_inlined_helper_errors,
            inline_functions,
            tokenize_expr,
        )

        builtin_firestore_funcs = {
            "get", "exists", "getafter", "existsafter",
            "int", "float", "bool", "string", "list", "map",
            "timestamp", "duration", "latlng", "path", "debug",
        }

        def _find_unknown_call(node: Optional[ExprNode]) -> Optional[str]:
            if node is None:
                return None
            if isinstance(node, CallNode):
                if node.func_name.lower() not in builtin_firestore_funcs:
                    return node.func_name
            for attr in ("obj", "expr", "left", "right", "cond", "true_expr", "false_expr", "key"):
                found = _find_unknown_call(getattr(node, attr, None))
                if found:
                    return found
            for list_attr in ("args", "elements"):
                for item in getattr(node, list_attr, None) or []:
                    found = _find_unknown_call(item)
                    if found:
                        return found
            return None

        try:
            tokens = tokenize_expr(expr_str)
            ast_node = ExprParser(tokens).parse()
            if ast_node is None:
                return False, None, "ExprParser returned None AST"

            if rules_functions:
                helper_errs = check_inlined_helper_errors(ast_node, rules_functions)
                if helper_errs:
                    return False, None, helper_errs
                ast_node = inline_functions(ast_node, rules_functions)

            unknown_call = _find_unknown_call(ast_node)
            if unknown_call:
                return False, None, f"Undefined Firestore helper function '{unknown_call}()'"

            compiler = FirebaseZ3Compiler(
                wildcards=wildcards or [],
                operation=_normalize_fb_op(operation),
            )
            compiler.infer_types(ast_node, ast_node)
            z3_expr = compiler.compile(ast_node)
            if z3_expr is None or not z3.is_bool(z3_expr):
                return False, None, "Firestore invariant expression must evaluate to a Z3 Boolean formula"
            return True, ast_node, ""
        except (FirestoreUnsupportedSyntaxError, z3.Z3Exception, SyntaxError, Exception) as e:
            return False, None, str(e)


def _collect_validation_contexts(
    target_files: List[str],
    inline_rules_content: Optional[str] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, List[str]], Dict[str, Dict[str, str]]]:
    """Collects helper functions, wildcards by path, and SQL table schemas from target files for dry Z3 validation."""
    rules_funcs_by_file: Dict[str, Dict[str, Any]] = {}
    wildcards_by_path: Dict[str, List[str]] = {}
    sql_schemas_by_table: Dict[str, Dict[str, str]] = {}

    if inline_rules_content:
        try:
            from .firebase_loader import parse_firestore_rules_with_context

            _, _, allow_rules, funcs, _ = parse_firestore_rules_with_context(inline_rules_content)
            rules_funcs_by_file["__inline__"] = funcs
            for r in allow_rules:
                wildcards_by_path[r.path] = list(r.wildcards)
        except Exception:
            pass

    for tf in target_files:
        if not tf or not os.path.exists(tf):
            continue
        try:
            with open(tf, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception:
            continue

        base = os.path.basename(tf).lower()
        if tf.endswith(".rules"):
            try:
                from .firebase_loader import parse_firestore_rules_with_context

                _, _, allow_rules, funcs, _ = parse_firestore_rules_with_context(content, file_path=tf)
                rules_funcs_by_file[base] = funcs
                for r in allow_rules:
                    wildcards_by_path[r.path] = list(r.wildcards)
            except Exception:
                continue
        elif tf.endswith(".sql"):
            try:
                from .schema_loader import extract_schemas

                schemas = extract_schemas(content)
                for tbl, cols in schemas.items():
                    sql_schemas_by_table[tbl.lower()] = cols
            except Exception:
                continue

    return rules_funcs_by_file, wildcards_by_path, sql_schemas_by_table


def generate_codebase_invariants(
    bundle_context: str,
    target_files: List[str],
    custom_llm_fn: Optional[Callable[[str], Optional[str]]] = None,
    _inline_rules_content: Optional[str] = None,
) -> List[InvariantSpec]:
    """Analyzes whole-codebase context bundle and generates dual-format verified invariants.

    Uses a Self-Healing AST + dry Z3 Compilation Validation Gate with 1 automatic LLM repair attempt.
    """
    llm_caller = custom_llm_fn if custom_llm_fn else query_llm
    target_list_str = "\n".join([f"- {os.path.basename(tf)}" for tf in target_files])
    rules_funcs_by_file, wildcards_by_path, sql_schemas_by_table = _collect_validation_contexts(
        target_files, inline_rules_content=_inline_rules_content
    )

    prompt = (
        "You are MathGuard, an autonomous AI formal verification security engine.\n"
        "Analyze the whole application repository context below (READMEs, business documentation, backend API routes, and database schemas / security rules).\n"
        "Your task is to infer critical business safety invariants (House Rules) that must mathematically NEVER be violated.\n\n"
        "CRITICAL SYNTHESIS & SYNTAX RULES:\n"
        "1. Scope invariants accurately by operation and actor:\n"
        "   - On Firestore `create`, validate incoming fields on `request.resource.data`; on `update`/`delete`, validate existing ownership on `resource.data` and immutable/protected fields with `!request.resource.data.diff(resource.data).affectedKeys().hasAny(['...'])`.\n"
        "   - For multi-branch rules (`||` / `OR`), you MUST preserve ALL legitimate authorized branches (e.g., `ownerBranch || selfAcknowledgeShrinkBranch || safeCounterBranch || isSuperAdmin() || isAdmin() || isModerator()` or SQL `user_id = ... OR role = 'admin'`) — NEVER emit a partial single-branch paraphrase that omits valid RBAC/role checks, bounded self-service branches, or safe counter updates permitted by the actual policy.\n"
        "   - Remember MathGuard verifies whether granting policy P implies invariant I (P => I). Never confuse read rules with write-only mutations.\n"
        "2. Output strictly valid single-expression boolean predicates (NO semicolons, NO SQL DDL, NO rule blocks):\n"
        "   - Supported Firestore operators: `==`, `!=`, `&&`, `||`, `!`, `<`, `<=`, `>`, `>=`, `.get(field, default)`, `.keys().hasAny([...])`, `.diff(resource.data).affectedKeys().hasAny([...])`, `is bool/int/string/list/map`, `in`.\n"
        "   - Ensure types are consistent (e.g., if using `.get('flag', false)`, compare as Bool, never `== 'true'`).\n"
        "   - For SQL targets, output valid PostgreSQL WHERE boolean expressions using exact column names and `current_setting(...)` / `auth.uid()`.\n"
        "3. `target` MUST match an exact Firestore rule path (e.g. `/items/{itemId}`) or exact SQL table name present in the target files below.\n\n"
        f"Target Security Files in Repo:\n{target_list_str}\n\n"
        "For each rule, infer:\n"
        "1. plain_english: A clear, human-understandable description of the safety property for founders and developers.\n"
        "2. formal_expression: The exact mathematical boolean expression in the target file's syntax (PostgreSQL SQL or Firebase Security Rules) that must evaluate to TRUE whenever access or action is allowed.\n"
        "3. evidence: The exact source file and line/quote from the documentation or backend code where you learned this business rule.\n"
        "4. file: The specific target schema/policy file this invariant applies to.\n"
        "5. target: The database table or Firestore match path.\n"
        "6. operation: The relevant action (e.g., 'RLS Policy', 'read', 'write', 'create', 'update', 'delete').\n\n"
        "Format your output strictly as a JSON list of objects:\n"
        "[\n"
        "  {\n"
        '    "id": "inv_descriptive_id",\n'
        '    "file": "path/to/schema.sql or firestore.rules",\n'
        '    "target": "invoices or /wallets/{userId}",\n'
        '    "operation": "RLS Policy or update",\n'
        '    "plain_english": "Users can only withdraw positive amounts up to their current balance.",\n'
        '    "formal_expression": "withdraw_amount > 0 AND withdraw_amount <= balance",\n'
        '    "evidence": "README.md: \'Users can only withdraw positive amounts up to their current balance\'"\n'
        "  }\n"
        "]\n\n"
        f"Codebase Context:\n{bundle_context}\n"
    )

    raw_response = llm_caller(prompt)
    if not raw_response:
        return []

    candidates = clean_llm_json_response(raw_response)
    if not candidates:
        return []

    validated_specs: List[InvariantSpec] = []

    for item in candidates:
        file_ref = item.get("file", "")
        formal_expr = item.get("formal_expression")
        if not formal_expr:
            # Fallback to 'invariant' if LLM used alternative key
            formal_expr = item.get("invariant")

        if not formal_expr:
            continue

        target = item.get("target", "target")
        op = item.get("operation", "RLS Policy")
        plain_en = item.get("plain_english", formal_expr)
        evidence = item.get("evidence", "Codebase context")
        inv_id = item.get("id", f"inv_{len(validated_specs) + 1}")

        # Determine language type based on target or file extension
        is_sql = (
            file_ref.endswith(".sql")
            or "select" in formal_expr.lower()
            or "current_setting" in formal_expr.lower()
            or "auth.uid()" in formal_expr.lower()
            or not file_ref.endswith(".rules") and not target.startswith("/")
        )
        file_type = "sql" if is_sql else "rules"

        base_ref = os.path.basename(file_ref).lower() if file_ref else ""
        matched_funcs = rules_funcs_by_file.get(base_ref) or rules_funcs_by_file.get("__inline__") or {}
        if not matched_funcs and len(rules_funcs_by_file) == 1:
            matched_funcs = next(iter(rules_funcs_by_file.values()))
        matched_wildcards = wildcards_by_path.get(target) or re.findall(r"\{([a-zA-Z0-9_]+)", target)
        matched_schema = sql_schemas_by_table.get(target.lower())

        # 1. First Validation Attempt through AST + Dry Z3 Compiler
        is_valid, ast_node, error_msg = validate_and_compile_expression(
            formal_expr,
            file_type,
            rules_functions=matched_funcs,
            wildcards=matched_wildcards,
            sql_schema=matched_schema,
            operation=op,
        )

        # 2. Self-Healing Repair Attempt (if broken or Z3 type-mismatched)
        if not is_valid:
            logger.info(f"Self-healing: repairing expression '{formal_expr}': {error_msg}")
            repaired_expr = attempt_ast_repair(
                broken_expression=formal_expr,
                error_msg=error_msg,
                file_type=file_type,
                target=target,
                plain_english=plain_en,
                llm_fn=llm_caller,
            )
            if repaired_expr:
                is_valid, ast_node, error_msg = validate_and_compile_expression(
                    repaired_expr,
                    file_type,
                    rules_functions=matched_funcs,
                    wildcards=matched_wildcards,
                    sql_schema=matched_schema,
                    operation=op,
                )
                if is_valid:
                    formal_expr = repaired_expr

        # 3. Final Gate: Keep only validly compiled expressions
        if is_valid and ast_node is not None:
            validated_specs.append(
                InvariantSpec(
                    target=target,
                    operation=op,
                    expression_str=formal_expr,
                    expression_ast=ast_node,
                    source="AI-INFERRED",
                    description=f"{plain_en} (Evidence: {evidence})",
                    id=inv_id,
                    plain_english=plain_en,
                    evidence=evidence,
                    file_path=file_ref,
                )
            )

    return validated_specs


def attempt_semantic_invariant_repair(
    broken_spec: InvariantSpec,
    policy_sql: str,
    counterexample: Optional[Dict[str, Any]],
    file_type: str,
    llm_fn: Optional[Callable[[str], Optional[str]]],
    rules_functions: Optional[Dict[str, Any]] = None,
    wildcards: Optional[List[str]] = None,
    sql_schema: Optional[Dict[str, str]] = None,
    contradiction_reason: str = "",
) -> Optional[InvariantSpec]:
    """Requests 1 semantic repair from LLM when an AI invariant contradicts a legitimate policy branch."""
    if llm_fn is None:
        return None

    cex_summary = format_counterexample_summary(counterexample)
    lang_label = "PostgreSQL SQL" if file_type == "sql" else "Firebase Firestore Security Rules"
    repair_prompt = (
        f"You are MathGuard's formal verification repair assistant.\n"
        f"An AI-inferred invariant for target `{broken_spec.target}` ({broken_spec.operation}) failed Z3 verification (`policy => invariant`), "
        f"not because the policy lacks security, but because the invariant appears narrower than legitimate RBAC or multi-branch permissions in the actual policy.\n\n"
        f"Target Language: {lang_label}\n"
        f"Target: {broken_spec.target}\n"
        f"Operation: {broken_spec.operation}\n"
        f"Intended Business Rule: {broken_spec.plain_english or broken_spec.description}\n"
        f"Actual Security Policy Condition:\n{policy_sql}\n\n"
        f"Current Partial/Broken Invariant:\n{broken_spec.expression_str}\n\n"
        f"Contradiction Diagnosis: {contradiction_reason or 'Contradicted legitimate policy branch'}\n"
        f"Z3 Counterexample: {cex_summary}\n\n"
        f"Task:\n"
        f"- Repair the invariant so it preserves ALL legitimate RBAC/role checks (e.g. admin, superadmin, moderator, staff) and legitimate authorized multi-branch conditions present in the actual policy condition above.\n"
        f"- Do NOT weaken genuine security constraints or replace with trivial tautologies like `true`.\n"
        f"- Output strictly valid single-expression boolean logic in {file_type.upper()} as JSON: {{\"repaired_expression\": \"<valid boolean expr>\"}} (or {{\"repaired_expression\": null}} if unnecessary)."
    )

    try:
        response_text = llm_fn(repair_prompt)
        if not response_text:
            return None
        clean_objs = clean_llm_json_response(response_text)
        if not clean_objs or not isinstance(clean_objs, list):
            return None
        repaired = clean_objs[0].get("repaired_expression")
        if not repaired or not isinstance(repaired, str):
            return None
        repaired_clean = repaired.strip()
        if repaired_clean.lower().rstrip(";") in ("true", "false", "1=1", "1 == 1"):
            return None
        if re.sub(r"\s+", "", repaired_clean) == re.sub(r"\s+", "", broken_spec.expression_str or ""):
            return None

        is_valid, ast_node, _ = validate_and_compile_expression(
            repaired_clean,
            file_type=file_type,
            rules_functions=rules_functions,
            wildcards=wildcards,
            sql_schema=sql_schema,
            operation=broken_spec.operation,
        )
        if not is_valid or ast_node is None:
            return None

        return InvariantSpec(
            target=broken_spec.target,
            operation=broken_spec.operation,
            expression_str=repaired_clean,
            expression_ast=ast_node,
            source=broken_spec.source or "AI-INFERRED",
            description=broken_spec.description,
            id=broken_spec.id,
            plain_english=broken_spec.plain_english,
            evidence=broken_spec.evidence,
            file_path=broken_spec.file_path,
            clause=broken_spec.clause,
        )
    except Exception:
        return None


def _extract_sql_or_branches(node: Any, max_branches: int = 48) -> List[Any]:
    """Splits SQL AST top-level OR disjunctions while distributing outer ANDs."""
    import sqlglot.expressions as exp

    while isinstance(node, exp.Paren):
        node = node.this
    if isinstance(node, exp.Or):
        return _extract_sql_or_branches(node.left, max_branches) + _extract_sql_or_branches(node.right, max_branches)
    if isinstance(node, exp.And):
        lb = _extract_sql_or_branches(node.left, max_branches)
        rb = _extract_sql_or_branches(node.right, max_branches)
        if len(lb) * len(rb) <= max_branches:
            return [exp.And(this=l_item, expression=r_item) for l_item in lb for r_item in rb]
    return [node]


def _is_sql_rbac_branch(branch: Any) -> bool:
    """Checks whether a SQL AST branch represents an explicit admin/moderator/role RBAC check."""
    sql_str = branch.sql() if hasattr(branch, "sql") else str(branch)
    sql_lower = sql_str.lower()
    if re.search(
        r"auth\.role\(\)\s*(?:=|in)\s*\(?\s*'[^']*(?:admin|service_role|moderator|staff)",
        sql_lower,
    ):
        return True
    if re.search(
        r"current_setting\s*\(\s*'[^']*(?:role|admin|mod|staff|super)[^']*'[^)]*\)\s*(?:=|in)\s*\(?\s*'(?:admin|superadmin|moderator|staff|service_role|true)'",
        sql_lower,
    ):
        return True
    if re.search(
        r"auth\.jwt\(\)[\s\S]*?(?:'role'|'roles'|'is_admin'|'admin'|'staff'|'moderator')[\s\S]*?(?:'admin'|'superadmin'|'moderator'|'staff'|'service_role'|true)",
        sql_lower,
    ):
        return True
    if re.search(
        r"\b(?:is_admin|isadmin|is_super_admin|is_moderator|is_staff)\b\s*(?:=|is)\s*true\b",
        sql_lower,
    ):
        return True
    return False


def check_ai_sql_contradiction(
    policy_expr: Any,
    inv_expr: Any,
    schema: Optional[Dict[str, str]] = None,
) -> Tuple[bool, str]:
    """Checks via Z3 whether a failing SQL AI-INFERRED invariant solely contradicts explicit RBAC branches."""
    if policy_expr is None or inv_expr is None:
        return False, ""

    import z3
    from .z3_compiler import Z3Compiler

    branches = _extract_sql_or_branches(policy_expr)
    rbac_branches = [b for b in branches if _is_sql_rbac_branch(b)]

    try:
        comp = Z3Compiler(schema=schema or {})
        comp.infer_types(policy_expr, inv_expr)
        pol_z3 = comp.compile(policy_expr)
        inv_z3 = comp.compile(inv_expr)
        if not z3.is_bool(pol_z3) or not z3.is_bool(inv_z3):
            return False, ""

        # Check 1: RBAC exclusion proof (excluding RBAC role branches makes policy => AI invariant hold)
        if rbac_branches:
            rbac_z3s = []
            for rb in rbac_branches:
                rz = comp.compile(rb)
                if z3.is_bool(rz):
                    rbac_z3s.append(rz)
            if rbac_z3s:
                s = z3.Solver()
                s.add(pol_z3 == z3.BoolVal(True))
                s.add(z3.Not(inv_z3))
                for rz in rbac_z3s:
                    s.add(z3.Not(rz))
                if s.check() == z3.unsat:
                    return True, "counterexample relies exclusively on explicit SQL RBAC/role branch(es)"

        # Check 2: Multi-branch partial paraphrase (>= 1 branch satisfies AI, all violating branches are RBAC)
        if len(branches) >= 2:
            satisfied = 0
            violating: List[Any] = []
            for br in branches:
                br_z3 = comp.compile(br)
                if not z3.is_bool(br_z3):
                    continue
                bs = z3.Solver()
                bs.add(br_z3 == z3.BoolVal(True))
                bs.add(z3.Not(inv_z3))
                if bs.check() == z3.unsat:
                    satisfied += 1
                else:
                    violating.append(br)
            if satisfied >= 1 and violating and all(_is_sql_rbac_branch(vb) for vb in violating):
                return True, f"AI invariant omitted {len(violating)} explicit SQL RBAC branch(es)"
    except Exception:
        return False, ""

    return False, ""


def generate_ai_invariants(
    content: str,
    file_type: str,  # "sql" or "rules"
    custom_llm_fn: Optional[Callable[[str], Optional[str]]] = None,
) -> List[InvariantSpec]:
    """Backward-compatible single-file generator used during unit file verification."""
    return generate_codebase_invariants(
        bundle_context=f"Single File:\n```\n{content}\n```",
        target_files=[f"file.{file_type}"],
        custom_llm_fn=custom_llm_fn,
        _inline_rules_content=content if file_type == "rules" else None,
    )
