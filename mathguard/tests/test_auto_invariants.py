"""Test suite for MathGuard Universal Laws, AI Invariants, and Lockfile (.mathguard.yml).

Verifies that:
- 09_raw_uncommented_firestore.rules triggers Universal Laws (auth_gate, tenant_isolation,
  balance_integrity, no_privilege_escalation) with zero comments.
- 10_raw_uncommented_sql.sql triggers Cross-Tenant Isolation with zero comments.
- Lockfile (.mathguard.yml) initializes, serializes, filters, and loads locked rules.
- Neuro-symbolic AST validation strictly discards invalid or hallucinated AI expressions.
- Backward compatibility is 100% maintained for explicit INVARIANT comments.
"""

import json
import os
import sys
import pytest
import yaml

# Ensure mathguard directory and parent directory are in sys.path
mathguard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(mathguard_dir)
for p in [mathguard_dir, parent_dir]:
    if p not in sys.path:
        sys.path.insert(0, p)

from mathguard.src.ai_invariants import generate_ai_invariants
from mathguard.src.config_loader import (
    get_locked_invariants_for_file,
    init_lockfile,
    load_lockfile,
    save_lockfile,
)
from mathguard.src.verifier import verify_file


EXAMPLES_DIR = os.path.join(mathguard_dir, "examples")


def test_09_raw_uncommented_firestore_auto_laws():
    """File 09 has ZERO comments. Universal Laws must synthesize invariants and catch all bugs."""
    file_path = os.path.join(EXAMPLES_DIR, "09_raw_uncommented_firestore.rules")
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Verify that file has zero INVARIANT comments
    assert "INVARIANT" not in content

    results = verify_file(file_path)
    assert len(results) >= 4

    sources = {r.source for r in results}
    assert any("auth_gate" in s for s in sources)
    assert any("tenant_isolation" in s for s in sources)
    assert any("balance_integrity" in s for s in sources)
    assert any("no_privilege_escalation" in s for s in sources)

    # 1. Check that auth_gate caught the public bio update leak (SAT)
    auth_bugs = [r for r in results if "auth_gate" in r.source and not r.is_safe]
    assert len(auth_bugs) > 0

    # 2. Check that balance tampering was caught (SAT)
    balance_bugs = [r for r in results if "balance_integrity" in r.source and not r.is_safe]
    assert len(balance_bugs) > 0
    # At least one counterexample should demonstrate balance increase
    wallet_cex = balance_bugs[0].counterexample
    assert "new_balance" in wallet_cex

    # 3. Check that admin privilege escalation was caught (SAT)
    admin_bugs = [r for r in results if "no_privilege_escalation" in r.source and not r.is_safe]
    assert len(admin_bugs) > 0


def test_10_raw_uncommented_sql_auto_laws():
    """File 10 has ZERO comments. Cross-Tenant Isolation auto-law must catch draft leak."""
    file_path = os.path.join(EXAMPLES_DIR, "10_raw_uncommented_sql.sql")
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Verify that file has zero INVARIANT comments
    assert "INVARIANT" not in content

    results = verify_file(file_path)
    assert len(results) >= 1

    tenant_isolation_results = [r for r in results if "tenant_isolation" in r.source]
    assert len(tenant_isolation_results) == 1
    res = tenant_isolation_results[0]

    # Must find SAT bug
    assert res.is_safe is False
    assert "BUG FOUND" in res.status
    assert res.counterexample is not None

    cex = res.counterexample
    # Counterexample proves draft document leaked to another org
    assert cex["is_draft"] is True
    assert cex["org_id"] != cex["session_app_current_org_id"]


def test_lockfile_generation_and_loading(tmp_path):
    """Tests initializing .mathguard.yml, loading locked rules, and filtering disabled rules."""
    sql_file = os.path.join(EXAMPLES_DIR, "10_raw_uncommented_sql.sql")
    lockfile_path = str(tmp_path / ".mathguard.yml")

    # 1. Initialize lockfile
    count = init_lockfile([sql_file], lockfile_path=lockfile_path, use_ai=False)
    assert count >= 1
    assert os.path.exists(lockfile_path)

    # 2. Load and verify lockfile contents
    config = load_lockfile(lockfile_path)
    rules = config.get("rules", [])
    assert len(rules) == count
    first_rule = rules[0]
    assert "target" in first_rule
    assert "invariant" in first_rule
    assert first_rule["enabled"] is True

    # 3. Retrieve locked invariants for the file
    locked_specs = get_locked_invariants_for_file(sql_file, lockfile_path=lockfile_path)
    assert len(locked_specs) == count

    # 4. Disable one rule and verify it is excluded
    rules[0]["enabled"] = False
    save_lockfile(lockfile_path, rules)

    filtered_specs = get_locked_invariants_for_file(sql_file, lockfile_path=lockfile_path)
    assert len(filtered_specs) == count - 1


def test_ai_invariants_neuro_symbolic_filtering():
    """Tests that valid AI invariants are accepted and syntactically invalid ones are discarded."""
    # Mock LLM returning one valid SQL invariant and one syntactically invalid one
    mock_llm_response = json.dumps(
        [
            {
                "target": "org_documents",
                "operation": "RLS Policy",
                "invariant": "org_id = current_setting('app.current_org_id')",
                "description": "Tenant isolation invariant",
            },
            {
                "target": "org_documents",
                "operation": "RLS Policy",
                "invariant": "THIS IS COMPLETELY INVALID SQL &&& @@@ %%%",
                "description": "Hallucinated garbage",
            },
        ]
    )

    dummy_sql = "CREATE TABLE org_documents (id INT, org_id TEXT);"
    validated = generate_ai_invariants(
        dummy_sql,
        file_type="sql",
        custom_llm_fn=lambda prompt: mock_llm_response,
    )

    # Must accept the valid invariant and discard the invalid one
    assert len(validated) == 1
    assert validated[0].expression_str == "org_id = current_setting('app.current_org_id')"
    assert validated[0].source == "AI-INFERRED"

    # Test Firestore mock response
    mock_firestore_response = json.dumps(
        [
            {
                "target": "/users/{userId}",
                "operation": "read",
                "invariant": "request.auth != null && request.auth.uid == userId",
                "description": "Owner only access",
            },
            {
                "target": "/users/{userId}",
                "operation": "read",
                "invariant": "bad_syntax_unclosed_paren((((((",
                "description": "Invalid AST",
            },
        ]
    )

    dummy_rules = "rules_version = '2'; service cloud.firestore {}"
    validated_rules = generate_ai_invariants(
        dummy_rules,
        file_type="rules",
        custom_llm_fn=lambda prompt: mock_firestore_response,
    )

    assert len(validated_rules) == 1
    assert validated_rules[0].expression_str == "request.auth != null && request.auth.uid == userId"
    assert validated_rules[0].source == "AI-INFERRED"


def test_backward_compatibility_explicit_comments():
    """Files 01-08 with explicit comments should continue to produce exactly 1 result."""
    for i in range(1, 9):
        ext = ".rules" if i >= 5 else ".sql"
        name = f"0{i}"
        matching = [f for f in os.listdir(EXAMPLES_DIR) if f.startswith(name) and f.endswith(ext)]
        assert len(matching) == 1, f"Missing example file {name}"
        fpath = os.path.join(EXAMPLES_DIR, matching[0])
        results = verify_file(fpath)
        assert len(results) == 1, f"Expected exactly 1 result for explicit file {matching[0]}, got {len(results)}"
        assert results[0].source == "EXPLICIT"
