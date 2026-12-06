"""Test suite for MathGuard Firebase Cloud Firestore Security Rules verifier.

Verifies that:
- 05_buggy_firestore_leak.rules returns BUG FOUND (SAT)
- 06_safe_firestore_isolation.rules returns PROVEN SAFE (UNSAT)
- 07_buggy_firestore_wallet.rules returns BUG FOUND (SAT)
- 08_safe_firestore_wallet.rules returns PROVEN SAFE (UNSAT)
- Helper functions with let-bindings inline cleanly
- List membership ('in') translates to disjunctions
- Path wildcards and auth state axioms are correctly enforced
"""

import os
import sys
import pytest
import z3

# Ensure mathguard directory and parent directory are in sys.path
mathguard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(mathguard_dir)
for p in [mathguard_dir, parent_dir]:
    if p not in sys.path:
        sys.path.insert(0, p)

try:
    from mathguard.src.firebase_loader import (
        ExprParser,
        FirebaseZ3Compiler,
        inline_functions,
        parse_firestore_rules,
        tokenize_expr,
        verify_firebase_file,
    )
    from mathguard.src.verifier import verify_file
except ImportError:
    from src.firebase_loader import (
        ExprParser,
        FirebaseZ3Compiler,
        inline_functions,
        parse_firestore_rules,
        tokenize_expr,
        verify_firebase_file,
    )
    from src.verifier import verify_file


EXAMPLES_DIR = os.path.join(mathguard_dir, "examples")


def test_05_buggy_firestore_leak():
    """File 05: Operator precedence bug allows unauthenticated reads when isPublic = true."""
    file_path = os.path.join(EXAMPLES_DIR, "05_buggy_firestore_leak.rules")
    results = verify_file(file_path)

    assert len(results) == 1
    res = results[0]

    assert res.is_safe is False
    assert "BUG FOUND" in res.status
    assert res.counterexample is not None

    cex = res.counterexample
    # Unauthenticated caller can access document
    assert cex["auth_is_authenticated"] is False
    assert cex["doc_isPublic"] is True
    # Verify auth axiom: unauthenticated users have empty uid
    assert cex["auth_uid"] == ""


def test_06_safe_firestore_isolation():
    """File 06: Formally proven safe with explicit parentheses requiring auth."""
    file_path = os.path.join(EXAMPLES_DIR, "06_safe_firestore_isolation.rules")
    results = verify_file(file_path)

    assert len(results) == 1
    res = results[0]

    assert res.is_safe is True
    assert "PROVEN SAFE" in res.status
    assert res.counterexample is None


def test_07_buggy_firestore_wallet():
    """File 07: Missing balance non-increase check lets users inflate their balance arbitrarily."""
    file_path = os.path.join(EXAMPLES_DIR, "07_buggy_firestore_wallet.rules")
    results = verify_file(file_path)

    assert len(results) == 1
    res = results[0]

    assert res.is_safe is False
    assert "BUG FOUND" in res.status
    assert res.counterexample is not None

    cex = res.counterexample
    # The new balance is strictly greater than existing balance (printing money!)
    assert cex["new_balance"] > cex["doc_balance"]
    assert cex["new_balance"] >= 0
    assert cex["auth_is_authenticated"] is True


def test_08_safe_firestore_wallet():
    """File 08: Formally proven safe transfer rule."""
    file_path = os.path.join(EXAMPLES_DIR, "08_safe_firestore_wallet.rules")
    results = verify_file(file_path)

    assert len(results) == 1
    res = results[0]

    assert res.is_safe is True
    assert "PROVEN SAFE" in res.status
    assert res.counterexample is None


def test_helper_functions_and_let_bindings():
    """Tests custom helper functions with let-bindings and parameter substitution."""
    rules_text = """
    rules_version = '2';
    service cloud.firestore {
      function isSignedIn() {
        return request.auth != null;
      }

      function isOwner(userId) {
        let signedIn = isSignedIn();
        return signedIn && request.auth.uid == userId;
      }

      match /databases/{database}/documents {
        match /profiles/{userId} {
          // INVARIANT [read]: request.auth != null
          allow read: if isOwner(userId);
        }
      }
    }
    """
    targets, _ = parse_firestore_rules(rules_text, file_path="test_helpers.rules")
    assert len(targets) == 1
    target = targets[0]

    compiler = FirebaseZ3Compiler(target.wildcards)
    compiler.infer_types(target.rule_ast, target.invariant_ast)
    z3_policy = compiler.compile(target.rule_ast)
    z3_inv = compiler.compile(target.invariant_ast)

    solver = z3.Solver()
    for bg in compiler.background_constraints:
        solver.add(bg)
    solver.add(z3_policy == True)
    solver.add(z3.Not(z3_inv))

    # Should prove UNSAT (safe) because isOwner requires isSignedIn() which requires auth != null
    assert solver.check() == z3.unsat


def test_list_in_operator():
    """Tests that 'in' list membership expands to disjunctions."""
    rules_text = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /posts/{postId} {
          // INVARIANT [create]: new.role == 'admin' || new.role == 'editor'
          allow create: if request.resource.data.role in ['admin', 'editor'];
        }
      }
    }
    """
    targets, _ = parse_firestore_rules(rules_text, file_path="test_list.rules")
    assert len(targets) == 1
    target = targets[0]

    compiler = FirebaseZ3Compiler(target.wildcards)
    compiler.infer_types(target.rule_ast, target.invariant_ast)
    z3_policy = compiler.compile(target.rule_ast)
    z3_inv = compiler.compile(target.invariant_ast)

    solver = z3.Solver()
    for bg in compiler.background_constraints:
        solver.add(bg)
    solver.add(z3_policy == True)
    solver.add(z3.Not(z3_inv))

    # Should prove UNSAT (safe)
    assert solver.check() == z3.unsat


def test_no_invariants_notice(capsys):
    """Tests that a .rules file without // INVARIANT comments returns an empty list without error."""
    rules_text = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /items/{itemId} {
          allow read, write: if true;
        }
      }
    }
    """
    targets, discovered = parse_firestore_rules(rules_text, file_path="no_inv.rules")
    assert len(targets) == 0
    assert len(discovered) == 1
    assert discovered[0][0] == "/items/{itemId}"
    assert "read" in discovered[0][1] and "write" in discovered[0][1]
