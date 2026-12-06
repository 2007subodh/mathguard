"""Test suite for MathGuard Codebase AI Invariant Discovery Engine.

Verifies:
- Whole-Codebase Context Scanner (repo_scanner.py) correctly discovers schemas,
  rules, documentation, and routes while ignoring build/venv folders.
- Self-Healing AST Validation Gate automatically repairs syntax errors or discards
  persistently invalid expressions.
- The 'discover' command runs end-to-end, evaluates Z3 proofs against real schemas,
  and persists plain-English rules, formal invariants, and evidence to .mathguard.yml.
"""

import json
import os
import sys
import pytest

# Ensure mathguard directory and parent directory are in sys.path
mathguard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(mathguard_dir)
for p in [mathguard_dir, parent_dir]:
    if p not in sys.path:
        sys.path.insert(0, p)

from mathguard.src.repo_scanner import scan_repository
from mathguard.src.ai_invariants import (
    attempt_ast_repair,
    generate_codebase_invariants,
    validate_and_compile_expression,
)
from mathguard.src.config_loader import discover_and_verify_repository, load_lockfile


SAMPLE_APP_DIR = os.path.join(mathguard_dir, "examples", "sample_fintech_app")


def test_repo_scanner_discovers_and_scores_properly():
    """Verifies that repo_scanner finds targets, context files, and ignores build folders."""
    bundle = scan_repository(SAMPLE_APP_DIR)

    # 1. Target security files
    target_basenames = [os.path.basename(tf) for tf in bundle.target_files]
    assert "schema_and_rls.sql" in target_basenames
    assert "firestore.rules" in target_basenames

    # 2. Context files
    context_basenames = [os.path.basename(cf.path) for cf in bundle.context_files]
    assert "README.md" in context_basenames
    assert "routes.py" in context_basenames

    # 3. Discovered database entities
    assert "invoices" in bundle.discovered_entities
    assert "wallets" in bundle.discovered_entities

    # 4. Context bundle formatted structure
    assert "# CODEBASE CONTEXT BUNDLE" in bundle.formatted_context
    assert "TARGET SECURITY DEFINITIONS" in bundle.formatted_context
    assert "APPLICATION BUSINESS LOGIC & CONTEXT" in bundle.formatted_context
    assert bundle.char_count > 500


def test_self_healing_ast_validation_gate_repair_success():
    """Verifies that an expression with broken syntax is successfully repaired via 1 retry."""
    broken_expression = "invoices.org_id ==== ??? current_setting('app.org')"

    # Mock repair LLM function that returns a validly repaired PostgreSQL expression
    def mock_repair_llm(prompt: str) -> str:
        assert "Broken Expression" in prompt
        assert "Compiler Error" in prompt
        return json.dumps({"repaired_expression": "org_id = current_setting('app.current_org_id')"})

    # 1. Initial compilation should fail
    is_valid, _, error_msg = validate_and_compile_expression(broken_expression, file_type="sql")
    assert is_valid is False
    assert error_msg != ""

    # 2. Attempt automatic repair
    repaired = attempt_ast_repair(
        broken_expression=broken_expression,
        error_msg=error_msg,
        file_type="sql",
        target="invoices",
        plain_english="Invoices must match tenant org_id",
        llm_fn=mock_repair_llm,
    )

    assert repaired == "org_id = current_setting('app.current_org_id')"
    # 3. Validate repaired expression compiles cleanly
    is_valid_repaired, ast_node, _ = validate_and_compile_expression(repaired, file_type="sql")
    assert is_valid_repaired is True
    assert ast_node is not None


def test_self_healing_ast_validation_gate_persistent_failure_discarded():
    """Verifies that if repair also produces broken syntax, the expression is safely discarded."""
    broken_expression = "THIS CANNOT COMPILE !#@$%^&*"

    # Mock repair LLM that still returns invalid garbage
    def mock_unhelpful_repair(prompt: str) -> str:
        return json.dumps({"repaired_expression": "STILL INVALID GARBAGE %%%"})

    mock_bundle_context = "README.md: Invoices are private."
    target_files = ["db/schema.sql"]

    # Candidate with broken syntax
    mock_candidates = json.dumps([
        {
            "id": "inv_broken",
            "file": "db/schema.sql",
            "target": "invoices",
            "operation": "RLS Policy",
            "plain_english": "Broken rule",
            "formal_expression": broken_expression,
            "evidence": "README.md",
        }
    ])

    # Call generator with mock that tries and fails to repair
    def mock_llm_flow(prompt: str) -> str:
        if "Compiler Error" in prompt:
            return mock_unhelpful_repair(prompt)
        return mock_candidates

    specs = generate_codebase_invariants(
        bundle_context=mock_bundle_context,
        target_files=target_files,
        custom_llm_fn=mock_llm_flow,
    )

    # Must be discarded gracefully without raising an exception
    assert len(specs) == 0


def test_discover_end_to_end_mocked(tmp_path):
    """Verifies that discover scans, infers dual invariants, runs Z3, and writes .mathguard.yml."""
    lockfile_path = str(tmp_path / ".mathguard.yml")

    # Mock LLM returning accurate dual-format invariants extracted from README and routes
    mock_llm_response = json.dumps([
        {
            "id": "inv_invoice_tenant_isolation",
            "file": "db/schema_and_rls.sql",
            "target": "invoices",
            "operation": "RLS Policy",
            "plain_english": "Each company's invoices must be strictly private to that organization.",
            "formal_expression": "org_id = current_setting('app.current_org_id')",
            "evidence": "README.md: 'Each company\'s invoices are strictly private to that company'",
        },
        {
            "id": "inv_wallet_no_arbitrary_credit",
            "file": "firebase/firestore.rules",
            "target": "/wallets/{userId}",
            "operation": "update",
            "plain_english": "Users can never arbitrarily inflate or credit their own wallet balance during an update.",
            "formal_expression": "request.resource.data.balance <= resource.data.balance",
            "evidence": "README.md: 'Users can never arbitrarily inflate or credit their own wallet balance during an update'",
        },
    ])

    results, locked_count, bundle = discover_and_verify_repository(
        repo_dir=SAMPLE_APP_DIR,
        lockfile_path=lockfile_path,
        use_ai=True,
        custom_llm_fn=lambda prompt: mock_llm_response,
    )

    # 1. Verification results check
    assert len(results) >= 2
    # Verify that Z3 found the bugs in both flawed targets
    invoice_bugs = [r for r in results if r.table_name == "invoices" and not r.is_safe]
    assert len(invoice_bugs) > 0
    # In the counterexample, is_draft must be true
    assert invoice_bugs[0].counterexample["is_draft"] is True

    wallet_bugs = [r for r in results if r.table_name == "/wallets/{userId}" and not r.is_safe]
    assert len(wallet_bugs) > 0
    # In the counterexample, new_balance must exceed doc_balance
    assert wallet_bugs[0].counterexample["new_balance"] > wallet_bugs[0].counterexample.get("doc_balance", -1)

    # 2. Lockfile check
    assert os.path.exists(lockfile_path)
    config = load_lockfile(lockfile_path)
    rules = config.get("rules", [])
    assert len(rules) == locked_count
    assert locked_count >= 2

    # Verify that plain_english and evidence were preserved in the lockfile
    ai_rules = [r for r in rules if r.get("source") == "AI-INFERRED"]
    assert len(ai_rules) >= 2
    for ar in ai_rules:
        assert ar.get("plain_english") != ""
        assert ar.get("evidence") != ""
