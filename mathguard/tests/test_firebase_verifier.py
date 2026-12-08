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
        build_firebase_targets,
        inline_functions,
        parse_firestore_rules,
        tokenize_expr,
        verify_firebase_file,
        verify_firebase_target,
    )
    from mathguard.src.universal_laws import InvariantSpec
    from mathguard.src.verifier import verify_file
except ImportError:
    from src.firebase_loader import (
        ExprParser,
        FirebaseZ3Compiler,
        build_firebase_targets,
        inline_functions,
        parse_firestore_rules,
        tokenize_expr,
        verify_firebase_file,
        verify_firebase_target,
    )
    from src.universal_laws import InvariantSpec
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


def test_overlapping_wildcard_match_or_composition_detects_bypass(tmp_path):
    """Overlapping broader match blocks (e.g. /{document=**}) OR-compose into /users/{userId} and break subscriptionPlan protection."""
    rules_text = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /{document=**} {
          allow write: if true;
        }
        match /users/{userId} {
          allow read: if request.auth != null && request.auth.uid == userId;
          allow update: if request.auth != null && request.auth.uid == userId
            && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'subscriptionPlan']);
        }
      }
    }
    """
    rules_file = tmp_path / "overlap_bypass.rules"
    rules_file.write_text(rules_text, encoding="utf-8")

    # 1. Specific invariant on /users/{userId} update protecting subscriptionPlan MUST fail (SAT) due to /{document=**}
    inv_expr = "!request.resource.data.diff(resource.data).affectedKeys().hasAny(['subscriptionPlan'])"
    inv_spec = InvariantSpec(
        target="/users/{userId}",
        operation="update",
        expression_str=inv_expr,
        expression_ast=ExprParser(tokenize_expr(inv_expr)).parse(),
        source="EXPLICIT",
        description="Users cannot modify subscriptionPlan",
    )
    targets, _ = build_firebase_targets(
        str(rules_file),
        content=rules_text,
        auto_laws=False,
        extra_specs=[inv_spec],
    )
    user_update_targets = [t for t in targets if t.path == "/users/{userId}" and t.operation == "update"]
    assert len(user_update_targets) == 1
    res = verify_firebase_target(user_update_targets[0])
    assert res.is_safe is False
    assert "BUG FOUND (SAT)" in res.status

    # 2. Full auto_laws verification flags BOTH standalone /{document=**} AND /users/{userId} update, while /users/{userId} read remains safe
    auto_results = verify_firebase_file(str(rules_file), auto_laws=True)
    broad_write = [r for r in auto_results if r.table_name == "/{document=**}" and "write" in r.operation]
    user_update = [r for r in auto_results if r.table_name == "/users/{userId}" and "update" in r.operation]
    user_read = [r for r in auto_results if r.table_name == "/users/{userId}" and "read" in r.operation]

    assert broad_write and any(not r.is_safe and "BUG FOUND" in r.status for r in broad_write)
    assert user_update and any(not r.is_safe and "BUG FOUND" in r.status for r in user_update)
    assert user_read and all(r.is_safe for r in user_read)


def test_overlapping_nested_recursive_and_single_wildcard_alignment(tmp_path):
    """Tests /users/{userId}/{rest=**} (0+ segments in v2) and single-segment {var} wildcard renaming."""
    # 1. /users/{userId}/{rest=**} overlaps /users/{userId} in rules_version = '2'
    rules_rest = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /users/{userId} {
          allow update: if request.auth != null && request.auth.uid == userId
            && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['subscriptionPlan']);
          match /{rest=**} {
            allow write: if true;
          }
        }
      }
    }
    """
    inv_expr = "!request.resource.data.diff(resource.data).affectedKeys().hasAny(['subscriptionPlan'])"
    inv_spec = InvariantSpec(
        target="/users/{userId}",
        operation="update",
        expression_str=inv_expr,
        expression_ast=ExprParser(tokenize_expr(inv_expr)).parse(),
        source="EXPLICIT",
        description="Users cannot modify subscriptionPlan",
    )
    targets, _ = build_firebase_targets(
        str(tmp_path / "rest_overlap.rules"),
        content=rules_rest,
        auto_laws=False,
        extra_specs=[inv_spec],
    )
    assert len(targets) == 1
    res = verify_firebase_target(targets[0])
    assert res.is_safe is False
    assert "BUG FOUND (SAT)" in res.status

    # 2. Single-segment wildcard alignment: /{collection}/{uid} aligned onto /users/{userId} preserves owner proof
    rules_single_aligned = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /{collection}/{uid} {
          allow update: if request.auth != null && request.auth.uid == uid;
        }
        match /users/{userId} {
          allow update: if false;
        }
      }
    }
    """
    owner_inv = "request.auth != null && request.auth.uid == userId"
    owner_spec = InvariantSpec(
        target="/users/{userId}",
        operation="update",
        expression_str=owner_inv,
        expression_ast=ExprParser(tokenize_expr(owner_inv)).parse(),
        source="EXPLICIT",
        description="Only owner can update user doc",
    )
    aligned_targets, _ = build_firebase_targets(
        str(tmp_path / "single_aligned.rules"),
        content=rules_single_aligned,
        auto_laws=False,
        extra_specs=[owner_spec],
    )
    assert len(aligned_targets) == 1
    aligned_res = verify_firebase_target(aligned_targets[0])
    assert aligned_res.is_safe is True
    assert "PROVEN SAFE" in aligned_res.status


def test_non_overlapping_paths_do_not_falsely_merge(tmp_path):
    """Disjoint paths (/posts/{postId} vs /users/{userId}) and default-deny /{document=**} must not falsely merge."""
    rules_text = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /{document=**} {
          allow read, write: if false;
        }
        match /posts/{postId} {
          allow write: if true;
        }
        match /users/{userId} {
          allow read: if request.auth != null && request.auth.uid == userId;
          allow update: if request.auth != null && request.auth.uid == userId
            && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'subscriptionPlan']);
        }
      }
    }
    """
    rules_file = tmp_path / "disjoint.rules"
    rules_file.write_text(rules_text, encoding="utf-8")

    inv_expr = "!request.resource.data.diff(resource.data).affectedKeys().hasAny(['subscriptionPlan'])"
    inv_spec = InvariantSpec(
        target="/users/{userId}",
        operation="update",
        expression_str=inv_expr,
        expression_ast=ExprParser(tokenize_expr(inv_expr)).parse(),
        source="EXPLICIT",
        description="Users cannot modify subscriptionPlan",
    )
    explicit_targets, _ = build_firebase_targets(
        str(rules_file),
        content=rules_text,
        auto_laws=False,
        extra_specs=[inv_spec],
    )
    assert len(explicit_targets) == 1
    assert verify_firebase_target(explicit_targets[0]).is_safe is True

    auto_results = verify_firebase_file(str(rules_file), auto_laws=True)
    user_results = [r for r in auto_results if r.table_name == "/users/{userId}"]
    catchall_results = [r for r in auto_results if r.table_name == "/{document=**}"]
    post_results = [r for r in auto_results if r.table_name == "/posts/{postId}"]

    assert user_results and all(r.is_safe for r in user_results)
    assert catchall_results and all(r.is_safe for r in catchall_results)
    assert post_results and any(not r.is_safe and "BUG FOUND" in r.status for r in post_results)
