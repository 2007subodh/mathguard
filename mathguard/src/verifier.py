"""Mathematical Verifier for MathGuard.

Executes Z3 SMT solver against negated policy invariants to mathematically
prove safety (UNSAT) or generate concrete counterexample payloads (SAT).
Enforces zero-hallucination reporting and distinguishes UNSUPPORTED syntax
from proven bugs or safety proofs.
"""

from dataclasses import dataclass, field
import os
import time
from typing import Any, Dict, List, Optional

import z3

from .schema_loader import PolicyTarget, parse_sql_file
from .z3_compiler import UnsupportedSyntaxError, Z3Compiler


@dataclass
class VariableAssignment:
    """Represents a concrete variable assignment in a counterexample."""

    name: str
    sort: str
    value: Any
    display: str


@dataclass
class VerificationResult:
    """Formal verification result for a SQL or Firestore policy target."""

    file_path: str
    table_name: str
    target_type: str
    policy_name: str
    policy_sql: str
    invariant_sql: str
    is_safe: bool
    status: str  # "PROVEN SAFE (UNSAT)", "BUG FOUND (SAT)", "UNVERIFIED (UNSUPPORTED_SYNTAX)", "ERROR"
    solve_time_ms: float
    counterexample: Optional[Dict[str, Any]] = None
    counterexample_details: Optional[List[VariableAssignment]] = None
    error: Optional[str] = None
    source: str = "EXPLICIT"
    description: Optional[str] = None
    plain_english: Optional[str] = None
    evidence: Optional[str] = None
    severity: str = "SAFE"
    classification_reason: Optional[str] = None
    sensitive_fields_leaked: Optional[List[str]] = None
    fix_advice: Optional[Any] = None
    operation: str = ""
    clause: str = "USING"
    unsupported_clause: Optional[str] = None
    replay_status: Optional[str] = None  # None | "CONFIRMED_EXPLOIT" | "BLOCKED_BY_ENGINE" | "REPLAY_SKIPPED" | "REPLAY_ERROR"
    replay_details: Optional[str] = None
    line_no: Optional[int] = None
    suppression: Optional[Dict[str, Any]] = None
    stale_approval: bool = False


def verify_target(target: PolicyTarget) -> VerificationResult:
    """Formally verifies a single PolicyTarget against its safety invariant."""
    start_time = time.perf_counter()

    # 1. Handle immediate status overrides (Missing RLS, View bypass, Definer leaks, Non-RLS info)
    if target.status_override:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        if target.status_override == "INFO_NON_RLS":
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.table_name,
                target_type=target.target_type,
                policy_name=target.policy_name or "schema",
                policy_sql=target.policy_sql,
                invariant_sql=target.invariant_sql,
                is_safe=True,
                status="INFO (NON_RLS_SCHEMA)",
                solve_time_ms=elapsed_ms,
                source=target.source,
                description=target.description,
                severity="SAFE",
                classification_reason=target.override_reason,
            )
        elif target.status_override == "SAFE_DEFAULT_DENY":
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.table_name,
                target_type=target.target_type,
                policy_name=target.policy_name or "default_deny_rls",
                policy_sql=target.policy_sql,
                invariant_sql=target.invariant_sql,
                is_safe=True,
                status="PROVEN SAFE (DEFAULT DENY)",
                solve_time_ms=elapsed_ms,
                source=target.source,
                description=target.description,
                severity="SAFE",
                classification_reason=target.override_reason,
            )
        elif target.status_override.startswith("CRITICAL"):
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.table_name,
                target_type=target.target_type,
                policy_name=target.policy_name or "critical_finding",
                policy_sql=target.policy_sql,
                invariant_sql=target.invariant_sql,
                is_safe=False,
                status="BUG FOUND (SAT)",
                solve_time_ms=elapsed_ms,
                source=target.source,
                description=target.description,
                severity="CRITICAL",
                classification_reason=target.override_reason,
                operation=target.operation,
                clause=target.clause,
            )
        elif target.status_override == "UNVERIFIED":
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.table_name,
                target_type=target.target_type,
                policy_name=target.policy_name or "unverified",
                policy_sql=target.policy_sql,
                invariant_sql=target.invariant_sql,
                is_safe=False,
                status="UNVERIFIED (UNSUPPORTED_SYNTAX)",
                solve_time_ms=elapsed_ms,
                error=target.unverified_reason,
                source=target.source,
                description=target.description,
                severity="UNVERIFIED",
                classification_reason=f"Unsupported syntax: {target.unverified_reason}",
                operation=target.operation,
                clause=target.clause,
                unsupported_clause=target.unverified_reason,
            )

    compiler = Z3Compiler(target.schema)
    try:
        # Pre-pass to infer sort compatibility for session functions
        compiler.infer_types(target.policy_expr, target.invariant_expr)

        # Symbolic AST compilation
        z3_policy = compiler.compile(target.policy_expr)
        z3_invariant = compiler.compile(target.invariant_expr)

        # Strict "Never Lie" check
        if not compiler.faithfully_compiled or compiler.unsupported_clauses:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.table_name,
                target_type=target.target_type,
                policy_name=target.policy_name or "policy",
                policy_sql=target.policy_sql,
                invariant_sql=target.invariant_sql,
                is_safe=False,
                status="UNVERIFIED (UNSUPPORTED_SYNTAX)",
                solve_time_ms=elapsed_ms,
                error=f"Unsupported syntax clauses: {', '.join(compiler.unsupported_clauses)}",
                source=target.source,
                description=target.description,
                plain_english=target.plain_english,
                evidence=target.evidence,
                operation=target.operation,
                clause=target.clause,
                unsupported_clause=", ".join(compiler.unsupported_clauses),
            )

        solver = z3.Solver()
        # House Rule: Database allows row/action (policy == True) AND invariant is violated
        solver.add(z3_policy == True)
        solver.add(z3.Not(z3_invariant))

        # Add background null constraints if any null guards were registered
        for ng_name, ng_var in compiler.null_guards.items():
            base_var_name = ng_name[:-8] if ng_name.endswith("_is_null") else ng_name
            if base_var_name in compiler.variables:
                base_expr = compiler.variables[base_var_name]
                if isinstance(base_expr, z3.SeqRef):
                    # When session value is non-null, string cannot be empty
                    if base_var_name.startswith("session_") or "auth_uid" in base_var_name:
                        solver.add(z3.Implies(z3.Not(ng_var), base_expr != z3.StringVal("")))

        check_res = solver.check()
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        if check_res == z3.unsat:
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.table_name,
                target_type=target.target_type,
                policy_name=target.policy_name or "policy",
                policy_sql=target.policy_sql,
                invariant_sql=target.invariant_sql,
                is_safe=True,
                status="PROVEN SAFE (UNSAT)",
                solve_time_ms=elapsed_ms,
                counterexample=None,
                counterexample_details=None,
                source=target.source,
                description=target.description,
                plain_english=target.plain_english,
                evidence=target.evidence,
                operation=target.operation,
                clause=target.clause,
            )
        elif check_res == z3.sat:
            model = solver.model()
            counterexample: Dict[str, Any] = {}
            details: List[VariableAssignment] = []

            # Extract concrete values for every variable in the formula
            for var_name, var_expr in sorted(compiler.variables.items()):
                sort_name = compiler.var_sorts.get(var_name, "Unknown")
                eval_val = model.eval(var_expr, model_completion=True)

                if z3.is_int_value(eval_val):
                    py_val: Any = eval_val.as_long()
                    display_str = str(py_val)
                elif z3.is_bool(eval_val):
                    py_val = z3.is_true(eval_val)
                    display_str = "true" if py_val else "false"
                elif z3.is_string_value(eval_val):
                    py_val = eval_val.as_string()
                    display_str = f"'{py_val}'"
                else:
                    py_val = str(eval_val)
                    display_str = py_val

                counterexample[var_name] = py_val
                details.append(
                    VariableAssignment(
                        name=var_name,
                        sort=sort_name,
                        value=py_val,
                        display=display_str,
                    )
                )

            return VerificationResult(
                file_path=target.file_path,
                table_name=target.table_name,
                target_type=target.target_type,
                policy_name=target.policy_name or "policy",
                policy_sql=target.policy_sql,
                invariant_sql=target.invariant_sql,
                is_safe=False,
                status="BUG FOUND (SAT)",
                solve_time_ms=elapsed_ms,
                counterexample=counterexample,
                counterexample_details=details,
                source=target.source,
                description=target.description,
                plain_english=target.plain_english,
                evidence=target.evidence,
                operation=target.operation,
                clause=target.clause,
            )
        else:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return VerificationResult(
                file_path=target.file_path,
                table_name=target.table_name,
                target_type=target.target_type,
                policy_name=target.policy_name or "policy",
                policy_sql=target.policy_sql,
                invariant_sql=target.invariant_sql,
                is_safe=False,
                status="UNKNOWN (UNDECIDABLE)",
                solve_time_ms=elapsed_ms,
                error="Z3 solver returned unknown",
                source=target.source,
                description=target.description,
                plain_english=target.plain_english,
                evidence=target.evidence,
                operation=target.operation,
                clause=target.clause,
            )

    except UnsupportedSyntaxError as e:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return VerificationResult(
            file_path=target.file_path,
            table_name=target.table_name,
            target_type=target.target_type,
            policy_name=target.policy_name or "policy",
            policy_sql=target.policy_sql,
            invariant_sql=target.invariant_sql,
            is_safe=False,
            status="UNVERIFIED (UNSUPPORTED_SYNTAX)",
            solve_time_ms=elapsed_ms,
            error=str(e),
            source=target.source,
            description=target.description,
            plain_english=target.plain_english,
            evidence=target.evidence,
            operation=target.operation,
            clause=target.clause,
            unsupported_clause=str(e),
        )
    except Exception as e:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return VerificationResult(
            file_path=target.file_path,
            table_name=target.table_name,
            target_type=target.target_type,
            policy_name=target.policy_name or "policy",
            policy_sql=target.policy_sql,
            invariant_sql=target.invariant_sql,
            is_safe=False,
            status="ERROR",
            solve_time_ms=elapsed_ms,
            error=str(e),
            source=target.source,
            description=target.description,
            plain_english=target.plain_english,
            evidence=target.evidence,
            operation=target.operation,
            clause=target.clause,
        )


def verify_file(
    file_path: str,
    auto_laws: bool = True,
    use_ai: bool = False,
    lockfile_path: Optional[str] = None,
    repo_context: Optional[Dict[str, Any]] = None,
    replay: bool = False,
    repo_policy_tables: Optional[set] = None,
    repo_helper_functions: Optional[Dict[str, Any]] = None,
    repo_sql_state: Optional[Dict[str, Any]] = None,
) -> List[VerificationResult]:
    """Parses and verifies all targets in a SQL or Firebase rules file."""
    if file_path.endswith(".rules"):
        from .firebase_loader import verify_firebase_file
        results = verify_firebase_file(
            file_path,
            auto_laws=auto_laws,
            use_ai=use_ai,
            lockfile_path=lockfile_path,
            repo_context=repo_context,
        )
    else:
        targets = parse_sql_file(
            file_path,
            auto_laws=auto_laws,
            use_ai=use_ai,
            lockfile_path=lockfile_path,
            repo_policy_tables=repo_policy_tables,
            extra_helper_functions=repo_helper_functions,
            repo_sql_state=repo_sql_state,
        )
        results = [verify_target(t) for t in targets]

    if replay and results:
        from .emulator_runner import replay_verification_results
        replay_verification_results(results)

    return results
