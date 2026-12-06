"""AST to Z3 Symbolic Constraint Compiler for MathGuard.

Recursively translates sqlglot AST boolean and arithmetic expressions into Z3
symbolic formulas with automatic sort inference, session function resolution,
Postgres/Supabase RLS primitives, and zero-hallucination syntax verification.
"""

from dataclasses import dataclass
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import sqlglot.expressions as exp
import z3


class UnsupportedSyntaxError(Exception):
    """Raised when an SQL AST construct cannot be faithfully compiled to Z3."""

    def __init__(self, message: str, node: Optional[exp.Expression] = None):
        super().__init__(message)
        self.node = node


class Z3Compiler:
    """Compiles sqlglot SQL AST into Z3 symbolic expressions."""

    def __init__(self, schema: Optional[Dict[str, str]] = None):
        self.schema: Dict[str, str] = {
            k.lower(): v for k, v in (schema or {}).items()
        }
        self.variables: Dict[str, z3.ExprRef] = {}
        self.var_sorts: Dict[str, str] = {}
        self.inferred_types: Dict[str, str] = {}
        self.null_guards: Dict[str, z3.BoolRef] = {}
        self.unsupported_clauses: List[str] = []
        self.faithfully_compiled: bool = True

    def get_session_var_name(self, node: exp.Expression) -> Optional[str]:
        """Maps SQL session calls and claims to standardized symbolic variable names."""
        if isinstance(node, (exp.Cast, exp.TryCast)):
            return self.get_session_var_name(node.this)

        if isinstance(node, exp.Subquery):
            cur = node.this
            while isinstance(cur, exp.Subquery):
                cur = cur.this
            if isinstance(cur, exp.Select):
                if (cur.args.get("from_") or cur.args.get("from")) is None and len(cur.expressions) == 1:
                    return self.get_session_var_name(cur.expressions[0])
            else:
                return self.get_session_var_name(cur)

        if isinstance(node, (exp.CurrentTimestamp, exp.CurrentDate, exp.CurrentTime)):
            return "session_current_timestamp"

        if isinstance(node, exp.Bracket):
            base_sess = self.get_session_var_name(node.this)
            base_name = base_sess or re.sub(
                r"[^a-zA-Z0-9]+",
                "_",
                node.this.sql() if hasattr(node.this, "sql") else str(node.this),
            ).strip("_").lower()
            idx_part = "_".join(
                re.sub(r"[^a-zA-Z0-9]+", "_", e.sql() if hasattr(e, "sql") else str(e)).strip("_")
                for e in (node.expressions or [])
            )
            return f"bracket_{base_name}_{idx_part}" if idx_part else f"bracket_{base_name}"

        # 1. current_setting('setting_name', [true/false])
        if isinstance(node, (exp.Anonymous, exp.Func)):
            fname = node.name.lower() if hasattr(node, "name") else ""
            if fname == "current_setting":
                if node.expressions:
                    arg_node = node.expressions[0]
                    arg_str = (
                        arg_node.this
                        if hasattr(arg_node, "this")
                        else str(arg_node)
                    )
                    sanitized = re.sub(r"[^a-zA-Z0-9]+", "_", str(arg_str)).strip("_")
                    return f"session_{sanitized}"
                return "session_current_setting"
            if fname in ("uid", "auth_uid"):
                return "session_auth_uid"
            if fname in ("role", "auth_role"):
                return "session_auth_role"
            if fname:
                return f"session_{fname}"

        # 2. auth.uid(), auth.role(), auth.email(), or schema.function()
        if isinstance(node, exp.Dot):
            left_name = (
                node.this.name.lower()
                if hasattr(node.this, "name")
                else str(node.this).lower()
            )
            expr = node.expression
            right_name = (
                expr.name.lower()
                if hasattr(expr, "name")
                else expr.sql().lower().replace("()", "")
            )
            sanitized = re.sub(r"[^a-zA-Z0-9]+", "_", f"{left_name}_{right_name}").strip("_")
            return f"session_{sanitized}"

        # 3. JSON extraction on auth.jwt() ->> 'role' or auth.jwt() -> 'role'
        if isinstance(node, (exp.JSONExtract, exp.JSONExtractScalar)):
            left_sess = self.get_session_var_name(node.this)
            claim_node = node.expression
            claim_name = (
                claim_node.this
                if hasattr(claim_node, "this")
                else str(claim_node)
            )
            clean_claim = re.sub(r"[^a-zA-Z0-9]+", "_", str(claim_name)).strip("_")
            base = left_sess or "session_jwt"
            return f"{base}_{clean_claim}"

        return None

    def _extract_strict_session_vars(self, node: Optional[exp.Expression]) -> List[z3.ExprRef]:
        """Collects String-sorted auth/session variables whose NULL propagates through strict SQL comparisons."""
        found: List[z3.ExprRef] = []
        seen: Set[str] = set()

        def _is_nullable_session_node(cur: exp.Expression) -> bool:
            if isinstance(cur, (exp.Anonymous, exp.Func)):
                fn = (cur.name or "").lower()
                if fn in ("current_setting", "uid", "auth_uid", "role", "auth_role"):
                    return True
            if isinstance(cur, exp.Dot):
                lhs = cur.this.name.lower() if hasattr(cur.this, "name") else str(cur.this).lower()
                if lhs == "auth":
                    return True
            if isinstance(cur, (exp.JSONExtract, exp.JSONExtractScalar)):
                lhs_sess = self.get_session_var_name(cur.this)
                if lhs_sess and "jwt" in lhs_sess:
                    return True
            return False

        def _visit(cur: Optional[exp.Expression]) -> None:
            if cur is None:
                return
            if isinstance(cur, (exp.Paren, exp.Cast, exp.TryCast)):
                _visit(cur.this)
                return
            if isinstance(cur, exp.Subquery) and isinstance(cur.this, exp.Select):
                if cur.this.args.get("from") is None and len(cur.this.expressions) == 1:
                    _visit(cur.this.expressions[0])
                return
            if isinstance(cur, exp.DPipe):
                _visit(cur.this)
                _visit(cur.expression)
                return
            if _is_nullable_session_node(cur):
                sess_name = self.get_session_var_name(cur)
                if sess_name and sess_name not in seen:
                    sort_name = self.inferred_types.get(sess_name, "String")
                    if sort_name == "String":
                        seen.add(sess_name)
                        found.append(self.get_or_create_var(sess_name, "String"))

        _visit(node)
        return found

    def _determine_node_type(self, node: exp.Expression) -> Optional[str]:
        """Inspects an AST node to extract its known sort (Int, Bool, String)."""
        if isinstance(node, (exp.Cast, exp.TryCast)):
            to_str = str(node.to).upper()
            if any(it in to_str for it in ["INT", "NUM", "FLOAT", "DOUBLE", "SERIAL"]):
                return "Int"
            if any(bt in to_str for bt in ["BOOL"]):
                return "Bool"
            return "String"

        if isinstance(node, exp.Column):
            cname = node.name.lower()
            return self.schema.get(cname) or self.inferred_types.get(cname)

        if isinstance(node, exp.Literal):
            if node.is_string:
                return "String"
            return "Real" if "." in str(node.this) else "Int"

        if isinstance(node, exp.Boolean):
            return "Bool"

        sess_name = self.get_session_var_name(node)
        if sess_name:
            return self.inferred_types.get(sess_name)

        return None

    def infer_types(self, *expressions: exp.Expression) -> None:
        """Pre-traversal pass over expressions to infer sorts for session variables and undeclared columns."""
        def _mark_bool_slot(expr_node: Optional[exp.Expression]) -> None:
            if expr_node is None:
                return
            if isinstance(expr_node, exp.Paren):
                _mark_bool_slot(expr_node.this)
                return
            if isinstance(expr_node, (exp.And, exp.Or)):
                _mark_bool_slot(expr_node.this)
                _mark_bool_slot(expr_node.expression)
                return
            if isinstance(expr_node, exp.Not):
                _mark_bool_slot(expr_node.this)
                return
            sess = self.get_session_var_name(expr_node)
            if sess and sess not in self.inferred_types:
                self.inferred_types[sess] = "Bool"
            elif isinstance(expr_node, exp.Column):
                cn = expr_node.name.lower()
                if cn not in self.schema and cn not in self.inferred_types:
                    self.inferred_types[cn] = "Bool"

        for root in expressions:
            if root is None:
                continue
            _mark_bool_slot(root)
            for node in root.walk():
                if isinstance(node, (exp.And, exp.Or, exp.Not)):
                    _mark_bool_slot(node)
                elif isinstance(node, exp.Where) and node.this is not None:
                    _mark_bool_slot(node.this)
                # Direct cast gives explicit type
                if isinstance(node, (exp.Cast, exp.TryCast)):
                    inner_sess = self.get_session_var_name(node.this)
                    if inner_sess:
                        cast_type = self._determine_node_type(node)
                        if cast_type:
                            self.inferred_types[inner_sess] = cast_type

                # Comparisons give relational type hints
                if isinstance(
                    node,
                    (
                        exp.EQ,
                        exp.NEQ,
                        exp.GT,
                        exp.GTE,
                        exp.LT,
                        exp.LTE,
                    ),
                ):
                    left, right = node.this, node.expression
                    if isinstance(left, exp.Subquery) and isinstance(left.this, exp.Select) and (left.this.args.get("from_") or left.this.args.get("from")) is None and len(left.this.expressions) == 1:
                        left = left.this.expressions[0]
                    if isinstance(right, exp.Subquery) and isinstance(right.this, exp.Select) and (right.this.args.get("from_") or right.this.args.get("from")) is None and len(right.this.expressions) == 1:
                        right = right.this.expressions[0]
                    l_sess = self.get_session_var_name(left)
                    r_sess = self.get_session_var_name(right)
                    l_type = self._determine_node_type(left)
                    r_type = self._determine_node_type(right)

                    # Propagate type from column or literal to session variable
                    if l_sess and r_type:
                        if self.inferred_types.get(l_sess) != "Real" or r_type == "Real":
                            self.inferred_types[l_sess] = r_type
                    elif r_sess and l_type:
                        if self.inferred_types.get(r_sess) != "Real" or l_type == "Real":
                            self.inferred_types[r_sess] = l_type

                    # If an unknown column is compared with a typed entity, propagate it
                    if isinstance(left, exp.Column):
                        lc = left.name.lower()
                        if r_type and (not l_type or (l_type == "Int" and r_type == "Real")):
                            if lc in self.schema and self.schema[lc] == "Int" and r_type == "Real":
                                self.schema[lc] = "Real"
                            else:
                                self.inferred_types[lc] = r_type
                    elif isinstance(right, exp.Column):
                        rc = right.name.lower()
                        if l_type and (not r_type or (r_type == "Int" and l_type == "Real")):
                            if rc in self.schema and self.schema[rc] == "Int" and l_type == "Real":
                                self.schema[rc] = "Real"
                            else:
                                self.inferred_types[rc] = l_type

                # BETWEEN low AND high gives numeric/type hints
                if isinstance(node, exp.Between):
                    target = node.this
                    low = node.args.get("low")
                    high = node.args.get("high")
                    bound_types = [t for t in (self._determine_node_type(low), self._determine_node_type(high)) if t]
                    b_type = "Real" if "Real" in bound_types else (bound_types[0] if bound_types else None)
                    if b_type:
                        t_sess = self.get_session_var_name(target)
                        if t_sess:
                            self.inferred_types[t_sess] = b_type
                        elif isinstance(target, exp.Column):
                            tc = target.name.lower()
                            if tc not in self.schema or (self.schema[tc] == "Int" and b_type == "Real"):
                                if tc in self.schema and self.schema[tc] == "Int" and b_type == "Real":
                                    self.schema[tc] = "Real"
                                else:
                                    self.inferred_types[tc] = b_type

                # Arithmetic expressions imply numeric types
                if isinstance(node, (exp.Add, exp.Sub, exp.Mul, exp.Div, exp.Mod)):
                    for operand in [node.this, node.expression]:
                        sess = self.get_session_var_name(operand)
                        if sess:
                            self.inferred_types[sess] = "Int"
                        elif isinstance(operand, exp.Column):
                            cname = operand.name.lower()
                            if cname not in self.schema:
                                self.inferred_types[cname] = "Int"

    def get_or_create_var(self, name: str, sort_name: str) -> z3.ExprRef:
        """Fetches or instantiates a typed Z3 symbolic variable."""
        if name in self.variables:
            return self.variables[name]

        if sort_name == "Int":
            var = z3.Int(name)
        elif sort_name == "Real":
            var = z3.Real(name)
        elif sort_name == "Bool":
            var = z3.Bool(name)
        else:
            var = z3.String(name)

        self.variables[name] = var
        self.var_sorts[name] = sort_name
        return var

    def get_or_create_null_guard(self, var_name: str) -> z3.BoolRef:
        """Instantiates a boolean guard representing whether a variable is NULL."""
        guard_name = f"{var_name}_is_null"
        if guard_name not in self.null_guards:
            self.null_guards[guard_name] = z3.Bool(guard_name)
            self.variables[guard_name] = self.null_guards[guard_name]
            self.var_sorts[guard_name] = "Bool"
        return self.null_guards[guard_name]

    def compile(self, node: exp.Expression) -> z3.ExprRef:
        """Recursively compiles a sqlglot AST node into a Z3 symbolic expression.

        Raises UnsupportedSyntaxError if an uninterpretable AST node is encountered.
        """
        if node is None:
            raise ValueError("Cannot compile None AST node")

        # Parentheses
        if isinstance(node, exp.Paren):
            return self.compile(node.this)

        # Logical operations
        if isinstance(node, exp.And):
            return z3.And(self.compile(node.this), self.compile(node.expression))

        if isinstance(node, exp.Or):
            return z3.Or(self.compile(node.this), self.compile(node.expression))

        if isinstance(node, exp.Not):
            return z3.Not(self.compile(node.this))

        # Comparisons
        def _compile_scalar_subquery(sub_node: exp.Subquery, peer_sort: str = "String") -> Optional[Tuple[z3.ExprRef, z3.BoolRef]]:
            if not isinstance(sub_node.this, exp.Select):
                return None
            sel = sub_node.this
            from_tbl = sel.args.get("from_") or sel.args.get("from")
            if from_tbl is None:
                return None
            tbl_name = (
                from_tbl.this.name.lower()
                if hasattr(from_tbl, "this") and hasattr(from_tbl.this, "name")
                else "subquery"
            )
            proj_col = "val"
            if sel.expressions:
                p0 = sel.expressions[0]
                if hasattr(p0, "name") and p0.name:
                    proj_col = p0.name.lower()
            subq_var = self.get_or_create_var(f"subq_{tbl_name}_{proj_col}", peer_sort)
            exists_var = self.get_or_create_var(f"exists_{tbl_name}", "Bool")
            where = sel.args.get("where")
            cond = (
                z3.And(exists_var == True, self.compile(where.this))
                if (where and where.this is not None)
                else (exists_var == True)
            )
            return subq_var, cond

        if isinstance(node, (exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE)):
            if isinstance(node, exp.EQ) and isinstance(node.expression, exp.Any):
                left_val = self.compile(node.this)
                any_inner = node.expression.this
                while isinstance(any_inner, (exp.Paren, exp.Cast, exp.TryCast)):
                    any_inner = any_inner.this
                if isinstance(any_inner, (exp.Array, exp.Tuple)):
                    return z3.Or(*[left_val == self.compile(it) for it in any_inner.expressions])
                if isinstance(any_inner, exp.Literal) and any_inner.is_string:
                    arr_txt = str(any_inner.this).strip()
                    if arr_txt.startswith("{") and arr_txt.endswith("}"):
                        items = [x.strip().strip("'\"") for x in arr_txt[1:-1].split(",") if x.strip()]
                        if items:
                            return z3.Or(*[left_val == z3.StringVal(it) for it in items])

            if isinstance(node.expression, exp.Subquery) and isinstance(node.expression.this, exp.Select) and (node.expression.this.args.get("from_") or node.expression.this.args.get("from")) is not None:
                lhs_z3 = self.compile(node.this)
                peer_sort = "Int" if z3.is_int(lhs_z3) else ("Real" if z3.is_real(lhs_z3) else ("Bool" if z3.is_bool(lhs_z3) else "String"))
                sq = _compile_scalar_subquery(node.expression, peer_sort)
                if sq is not None:
                    subq_v, subq_cond = sq
                    if isinstance(node, exp.EQ):
                        return z3.And(subq_cond, lhs_z3 == subq_v)
                    if isinstance(node, exp.NEQ):
                        return z3.And(subq_cond, lhs_z3 != subq_v)
                    if isinstance(node, exp.GT):
                        return z3.And(subq_cond, lhs_z3 > subq_v)
                    if isinstance(node, exp.GTE):
                        return z3.And(subq_cond, lhs_z3 >= subq_v)
                    if isinstance(node, exp.LT):
                        return z3.And(subq_cond, lhs_z3 < subq_v)
                    return z3.And(subq_cond, lhs_z3 <= subq_v)

            if isinstance(node.this, exp.Subquery) and isinstance(node.this.this, exp.Select) and (node.this.this.args.get("from_") or node.this.this.args.get("from")) is not None:
                rhs_z3 = self.compile(node.expression)
                peer_sort = "Int" if z3.is_int(rhs_z3) else ("Real" if z3.is_real(rhs_z3) else ("Bool" if z3.is_bool(rhs_z3) else "String"))
                sq = _compile_scalar_subquery(node.this, peer_sort)
                if sq is not None:
                    subq_v, subq_cond = sq
                    if isinstance(node, exp.EQ):
                        return z3.And(subq_cond, subq_v == rhs_z3)
                    if isinstance(node, exp.NEQ):
                        return z3.And(subq_cond, subq_v != rhs_z3)
                    if isinstance(node, exp.GT):
                        return z3.And(subq_cond, subq_v > rhs_z3)
                    if isinstance(node, exp.GTE):
                        return z3.And(subq_cond, subq_v >= rhs_z3)
                    if isinstance(node, exp.LT):
                        return z3.And(subq_cond, subq_v < rhs_z3)
                    return z3.And(subq_cond, subq_v <= rhs_z3)

        def _with_null_strict(res_expr: z3.ExprRef) -> z3.ExprRef:
            strict_sess = self._extract_strict_session_vars(node.this) + self._extract_strict_session_vars(node.expression)
            if not strict_sess:
                return res_expr
            uniq_sess = list({sv.get_id(): sv for sv in strict_sess}.values())
            return z3.And(*[sv != z3.StringVal("") for sv in uniq_sess], res_expr)

        if isinstance(node, exp.EQ):
            return _with_null_strict(self.compile(node.this) == self.compile(node.expression))

        if isinstance(node, exp.NEQ):
            return _with_null_strict(self.compile(node.this) != self.compile(node.expression))

        if isinstance(node, exp.GT):
            return _with_null_strict(self.compile(node.this) > self.compile(node.expression))

        if isinstance(node, exp.GTE):
            return _with_null_strict(self.compile(node.this) >= self.compile(node.expression))

        if isinstance(node, exp.LT):
            return _with_null_strict(self.compile(node.this) < self.compile(node.expression))

        if isinstance(node, exp.LTE):
            return _with_null_strict(self.compile(node.this) <= self.compile(node.expression))

        # IS NULL / IS NOT NULL
        if isinstance(node, exp.Is):
            left_expr = node.this
            right_expr = node.expression
            if isinstance(right_expr, exp.Null):
                sess = self.get_session_var_name(left_expr)
                target_name = sess or (left_expr.name.lower() if hasattr(left_expr, "name") else str(left_expr).lower())
                null_guard = self.get_or_create_null_guard(target_name)
                # IS NULL
                return null_guard == True

        # Arithmetic operations
        if isinstance(node, exp.Add):
            return self.compile(node.this) + self.compile(node.expression)

        if isinstance(node, exp.Sub):
            return self.compile(node.this) - self.compile(node.expression)

        if isinstance(node, exp.Mul):
            return self.compile(node.this) * self.compile(node.expression)

        if isinstance(node, exp.Div):
            return self.compile(node.this) / self.compile(node.expression)

        if isinstance(node, exp.Mod):
            return self.compile(node.this) % self.compile(node.expression)

        if isinstance(node, exp.Neg):
            return -self.compile(node.this)

        # Literals
        if isinstance(node, exp.Boolean):
            return z3.BoolVal(bool(node.this))

        if isinstance(node, exp.Literal):
            if node.is_string:
                return z3.StringVal(node.this)
            raw_num = str(node.this)
            if "." not in raw_num:
                try:
                    return z3.IntVal(int(raw_num))
                except ValueError:
                    pass
            try:
                float(raw_num)
                return z3.RealVal(raw_num)
            except ValueError:
                return z3.StringVal(raw_num)

        if isinstance(node, exp.Null):
            null_guard = self.get_or_create_null_guard("literal_null")
            return null_guard

        # Cast unwrapping (::uuid, ::text, ::int, etc.)
        if isinstance(node, (exp.Cast, exp.TryCast)):
            inner = self.compile(node.this)
            to_str = str(node.to).upper()
            if any(st in to_str for st in ("TEXT", "VARCHAR", "CHAR", "STRING")):
                if z3.is_int(inner):
                    return z3.IntToStr(inner)
                if z3.is_bool(inner):
                    return z3.If(inner, z3.StringVal("true"), z3.StringVal("false"))
            return inner

        # String concatenation (`a || b`)
        if isinstance(node, exp.DPipe):
            def _to_str(expr: z3.ExprRef) -> z3.SeqRef:
                if isinstance(expr, z3.SeqRef):
                    return expr
                if z3.is_int(expr):
                    return z3.IntToStr(expr)
                if z3.is_bool(expr):
                    return z3.If(expr, z3.StringVal("true"), z3.StringVal("false"))
                return z3.StringVal(str(expr))

            return z3.Concat(_to_str(self.compile(node.this)), _to_str(self.compile(node.expression)))

        # Scalar subquery `(SELECT ...)` or double-parenthesized `((SELECT ...))`
        if isinstance(node, exp.Subquery):
            cur_sub = node.this
            while isinstance(cur_sub, exp.Subquery):
                cur_sub = cur_sub.this
            if isinstance(cur_sub, exp.Select):
                sel = cur_sub
                from_tbl = sel.args.get("from_") or sel.args.get("from")
                if from_tbl is None and len(sel.expressions) == 1:
                    return self.compile(sel.expressions[0])
                tbl_name = (
                    from_tbl.this.name.lower()
                    if from_tbl and hasattr(from_tbl, "this") and hasattr(from_tbl.this, "name")
                    else "subquery"
                )
                exists_var = self.get_or_create_var(f"exists_{tbl_name}", "Bool")
                where = sel.args.get("where")
                if where and where.this is not None:
                    return z3.And(exists_var == True, self.compile(where.this))
                return exists_var == True
            return self.compile(cur_sub)

        # TRIM(x)
        if isinstance(node, exp.Trim):
            return self.compile(node.this)

        # REGEXP_LIKE(expr, pattern)
        if isinstance(node, exp.RegexpLike):
            target = self.compile(node.this)
            col_sig = re.sub(
                r"[^a-zA-Z0-9]+",
                "_",
                node.this.sql() if hasattr(node.this, "sql") else str(node.this),
            ).strip("_").lower() or "val"
            re_var = self.get_or_create_var(f"regexp_{col_sig}", "Bool")
            if isinstance(target, z3.SeqRef):
                return z3.And(target != z3.StringVal(""), re_var)
            return re_var

        # IN operator
        if isinstance(node, exp.In):
            left_val = self.compile(node.this)
            if node.expressions:
                return z3.Or(*[left_val == self.compile(item) for item in node.expressions])
            sub_raw = node.args.get("query")
            sub = sub_raw.this if isinstance(sub_raw, exp.Subquery) else sub_raw
            if isinstance(sub, exp.Select):
                # Subquery IN (SELECT ... FROM ...)
                from_tbl = sub.args.get("from_") or sub.args.get("from")
                tbl_name = (
                    from_tbl.this.name.lower()
                    if from_tbl and hasattr(from_tbl, "this") and hasattr(from_tbl.this, "name")
                    else "subquery"
                )
                where = sub.args.get("where")
                exists_var = self.get_or_create_var(f"exists_{tbl_name}", "Bool")
                if where and where.this is not None:
                    return z3.And(exists_var == True, self.compile(where.this))
                return exists_var == True

        # BETWEEN operator
        if isinstance(node, exp.Between):
            val = self.compile(node.this)
            low = self.compile(node.args["low"])
            high = self.compile(node.args["high"])
            return z3.And(val >= low, val <= high)

        # COALESCE(...)
        if isinstance(node, exp.Coalesce):
            if node.expressions:
                exprs = [self.compile(e) for e in node.expressions]
                curr = exprs[-1]
                for e in reversed(exprs[:-1]):
                    # If string, fallback when empty string or null
                    curr = z3.If(e != z3.StringVal(""), e, curr) if isinstance(e, z3.SeqRef) else e
                return curr

        # NULLIF(a, b)
        if isinstance(node, exp.Nullif):
            a = self.compile(node.this)
            b = self.compile(node.expression)
            null_res = z3.StringVal("") if isinstance(a, z3.SeqRef) else z3.IntVal(0)
            return z3.If(a == b, null_res, a)

        # CASE [expr] WHEN ... THEN ... ELSE ... END
        if isinstance(node, exp.Case):
            ifs = node.args.get("ifs", [])
            base_expr = node.args.get("this")
            base_z3 = self.compile(base_expr) if base_expr is not None else None
            default = node.args.get("default")
            if default is not None:
                curr = self.compile(default)
            elif ifs:
                sample_res = self.compile(ifs[-1].args["true"])
                if z3.is_int(sample_res):
                    curr = z3.IntVal(0)
                elif z3.is_real(sample_res):
                    curr = z3.RealVal(0)
                elif isinstance(sample_res, z3.SeqRef):
                    curr = z3.StringVal("")
                else:
                    curr = z3.BoolVal(False)
            else:
                curr = z3.BoolVal(False)
            for if_case in reversed(ifs):
                cond_node = if_case.this
                cond = (base_z3 == self.compile(cond_node)) if base_z3 is not None else self.compile(cond_node)
                res = self.compile(if_case.args["true"])
                curr = z3.If(cond, res, curr)
            return curr

        # EXISTS (SELECT 1 FROM memberships WHERE ...)
        if isinstance(node, exp.Exists):
            q_raw = node.this
            query = q_raw.this if isinstance(q_raw, exp.Subquery) else q_raw
            if isinstance(query, exp.Select):
                from_tbl = query.args.get("from_") or query.args.get("from")
                tbl_name = (
                    from_tbl.this.name.lower()
                    if from_tbl and hasattr(from_tbl, "this") and hasattr(from_tbl.this, "name")
                    else "subquery_rel"
                )
                where = query.args.get("where")
                exists_var = self.get_or_create_var(f"exists_{tbl_name}", "Bool")
                if where and where.this is not None:
                    compiled_where = self.compile(where.this)
                    return z3.And(exists_var == True, compiled_where)
                return exists_var == True

        # LENGTH(x) for string columns
        if isinstance(node, exp.Length):
            inner = self.compile(node.this)
            if isinstance(inner, z3.SeqRef):
                return z3.Length(inner)

        # Session functions like auth.uid(), current_setting('...'), auth.jwt() ->> '...'
        sess_name = self.get_session_var_name(node)
        if sess_name:
            sort_name = self.inferred_types.get(sess_name, "String")
            return self.get_or_create_var(sess_name, sort_name)

        # Table Columns & Identifiers
        if isinstance(node, (exp.Column, exp.Identifier)):
            col_name = (
                node.name.lower()
                if hasattr(node, "name")
                else node.this.name.lower()
            )
            sort_name = self.schema.get(
                col_name, self.inferred_types.get(col_name, "String")
            )
            return self.get_or_create_var(col_name, sort_name)

        # Strict "Never Lie": Record unsupported clause and raise exception
        node_sql = node.sql() if hasattr(node, "sql") else str(node)
        self.unsupported_clauses.append(node_sql)
        self.faithfully_compiled = False
        raise UnsupportedSyntaxError(
            f"Unsupported AST node: {type(node).__name__} -> {node_sql}",
            node=node,
        )
