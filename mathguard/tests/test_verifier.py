"""Test suite for MathGuard verification engine.

Verifies that:
- 01_buggy_tenant_leak.sql returns BUG FOUND (SAT)
- 02_safe_tenant_isolation.sql returns PROVEN SAFE (UNSAT)
- 03_buggy_wallet_withdraw.sql returns BUG FOUND (SAT)
- 04_safe_wallet_withdraw.sql returns PROVEN SAFE (UNSAT)
- AST-to-Z3 compiler correctly matches session sorts and extracts counterexamples
"""

import os
import sys
import pytest
import sqlglot
import z3

# Ensure both mathguard directory and parent directory are in sys.path
mathguard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(mathguard_dir)
for p in [mathguard_dir, parent_dir]:
    if p not in sys.path:
        sys.path.insert(0, p)

try:
    from mathguard.src.schema_loader import (
        extract_parens_content,
        map_sql_type_to_z3_sort,
        parse_sql_file,
    )
    from mathguard.src.verifier import verify_file, verify_target
    from mathguard.src.z3_compiler import Z3Compiler
except ImportError:
    from src.schema_loader import (
        extract_parens_content,
        map_sql_type_to_z3_sort,
        parse_sql_file,
    )
    from src.verifier import verify_file, verify_target
    from src.z3_compiler import Z3Compiler


EXAMPLES_DIR = os.path.join(mathguard_dir, "examples")


def test_01_buggy_tenant_leak():
    """File 01 has an operator precedence bug leaking rows across orgs when is_public = true."""
    file_path = os.path.join(EXAMPLES_DIR, "01_buggy_tenant_leak.sql")
    results = verify_file(file_path)

    assert len(results) == 1
    res = results[0]

    assert res.is_safe is False
    assert "BUG FOUND" in res.status
    assert res.counterexample is not None

    cex = res.counterexample
    assert "org_id" in cex
    assert "session_app_current_org_id" in cex
    assert "is_public" in cex

    # Verify that the counterexample violates the invariant: org_id != session_app_current_org_id
    assert cex["org_id"] != cex["session_app_current_org_id"]
    # And satisfies the buggy policy because is_public is true
    assert cex["is_public"] is True


def test_02_safe_tenant_isolation():
    """File 02 has parentheses correctly enclosing the OR condition, enforcing org_id."""
    file_path = os.path.join(EXAMPLES_DIR, "02_safe_tenant_isolation.sql")
    results = verify_file(file_path)

    assert len(results) == 1
    res = results[0]

    assert res.is_safe is True
    assert "PROVEN SAFE" in res.status
    assert res.counterexample is None


def test_03_buggy_wallet_withdraw():
    """File 03 allows negative withdraw_amount (withdraw_amount != 0), letting users inflate balances."""
    file_path = os.path.join(EXAMPLES_DIR, "03_buggy_wallet_withdraw.sql")
    results = verify_file(file_path)

    assert len(results) == 1
    res = results[0]

    assert res.is_safe is False
    assert "BUG FOUND" in res.status
    assert res.counterexample is not None

    cex = res.counterexample
    assert "balance" in cex
    assert "withdraw_amount" in cex
    assert "new_balance" in cex

    # Check that in the counterexample, new_balance is NOT < balance (invariant violated)
    assert cex["new_balance"] >= cex["balance"]
    assert cex["withdraw_amount"] != 0
    # Negative withdrawal means new_balance = balance - withdraw_amount >= balance
    assert cex["withdraw_amount"] < 0


def test_04_safe_wallet_withdraw():
    """File 04 enforces positive withdraw_amount, balance >= withdraw_amount, and exact subtraction."""
    file_path = os.path.join(EXAMPLES_DIR, "04_safe_wallet_withdraw.sql")
    results = verify_file(file_path)

    assert len(results) == 1
    res = results[0]

    assert res.is_safe is True
    assert "PROVEN SAFE" in res.status
    assert res.counterexample is None


def test_parens_extractor_nested():
    """Tests balanced parentheses extractor with arbitrarily nested parentheses and quotes."""
    sql = "USING (org_id = current_setting('app.current_org_id') AND (a = (b + 1)))"
    extracted = extract_parens_content(sql, "USING")
    assert extracted == "org_id = current_setting('app.current_org_id') AND (a = (b + 1))"


def test_session_type_inference():
    """Tests that session functions automatically inherit the sort of the column compared against."""
    schema = {"user_uuid": "String", "user_count": "Int"}
    compiler = Z3Compiler(schema)

    expr1 = sqlglot.parse_one("user_uuid = auth.uid()", read="postgres")
    compiler.infer_types(expr1)
    assert compiler.inferred_types.get("session_auth_uid") == "String"

    z3_expr = compiler.compile(expr1)
    assert isinstance(z3_expr, z3.BoolRef)


def test_missing_invariant_error(tmp_path):
    """Tests that a SQL file without -- INVARIANT raises an informative ValueError."""
    bad_file = tmp_path / "bad.sql"
    bad_file.write_text("CREATE TABLE t (id INT);", encoding="utf-8")

    with pytest.raises(ValueError, match="Missing required '-- INVARIANT:"):
        verify_file(str(bad_file))
