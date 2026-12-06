"""Comprehensive Production Verification Test Suite for MathGuard Formal Engine.

Covers:
1. SQL Multi-Table & Multi-Policy Verification
2. SQL Security Definer, View Security Invoker, and Missing RLS Detection
3. SQL Advanced Postgres SMT Syntax: IS NULL, COALESCE, NULLIF, CASE WHEN, IN, ANY, EXISTS
4. Non-RLS SQL Schema Detection
5. Firestore Cross-Resource Trust Graph (Indirect Privilege Escalation)
6. Firestore SMT Modeling: .diff(), .affectedKeys().hasOnly(), ternary (? :), array membership
7. Safe Social Reaction Counter Verification (Zero sort mismatch)
8. AST Scanner: Comments & FlutterSecureStorage Filtering
9. Lockfile Rule Hash Invalidation on Rule Modification
10. App-Write Compatibility Checks
"""

import os
import sys
import tempfile
import shutil
import pytest
import sqlglot

from mathguard.src.verifier import verify_file, VerificationResult
from mathguard.src.schema_loader import parse_sql_file, detect_non_rls_sql
from mathguard.src.firebase_loader import (
    parse_firestore_rules_full,
    verify_firebase_file,
    FirebaseZ3Compiler,
    ExprParser,
    tokenize_expr,
)
from mathguard.src.repo_scanner import (
    strip_comments,
    scan_sensitive_fields_per_collection,
    check_app_write_compatibility,
    classify_entity_access_type,
)
from mathguard.src.policy_classifier import (
    classify_result,
    classify_results,
    SEVERITY_CRITICAL,
    SEVERITY_NEEDS_CONFIRMATION,
    SEVERITY_APPROVED_PUBLIC_READ,
    SEVERITY_SAFE,
)
from mathguard.src.config_loader import (
    approve_pattern_in_lockfile,
    get_approved_patterns,
    load_lockfile,
)


# ---------------------------------------------------------------------------
# 1. SQL Multi-Table & Multi-Policy Verification
# ---------------------------------------------------------------------------

def test_sql_multi_table_and_multi_policy_verification():
    """Verifies that all tables and policies in a complex multi-table SQL file are parsed and verified."""
    sql = """
    CREATE TABLE public.users (
        id UUID PRIMARY KEY,
        email TEXT,
        is_admin BOOLEAN DEFAULT false
    );
    ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;

    CREATE TABLE public.posts (
        id UUID PRIMARY KEY,
        author_id UUID NOT NULL,
        content TEXT,
        is_published BOOLEAN DEFAULT true
    );
    ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;

    CREATE POLICY users_select_policy ON public.users
        FOR SELECT
        USING (id = auth.uid());

    CREATE POLICY posts_select_policy ON public.posts
        FOR SELECT
        USING (is_published = true OR author_id = auth.uid());

    CREATE POLICY posts_update_policy ON public.posts
        FOR UPDATE
        USING (author_id = auth.uid())
        WITH CHECK (author_id = auth.uid());
    """
    targets = parse_sql_file(sql, is_content=True, auto_laws=True)
    # Must discover policies on both users and posts
    tables = {t.table_name for t in targets}
    assert "users" in tables
    assert "posts" in tables

    # Verify each target
    from mathguard.src.verifier import verify_target
    results = [verify_target(t) for t in targets]
    assert len(results) >= 2


def test_sql_missing_rls_flagged_critical():
    """Tables without ENABLE ROW LEVEL SECURITY are flagged CRITICAL immediately."""
    sql = """
    CREATE TABLE secret_tokens (
        id INT PRIMARY KEY,
        token TEXT,
        user_id INT
    );

    CREATE TABLE public_posts (
        id INT PRIMARY KEY,
        body TEXT
    );
    ALTER TABLE public_posts ENABLE ROW LEVEL SECURITY;

    CREATE POLICY post_policy ON public_posts FOR SELECT USING (true);
    """
    targets = parse_sql_file(sql, is_content=True, auto_laws=True)
    missing_rls = [t for t in targets if t.status_override == "CRITICAL_MISSING_RLS"]
    assert len(missing_rls) == 1
    assert missing_rls[0].table_name == "secret_tokens"

    from mathguard.src.verifier import verify_target
    res = verify_target(missing_rls[0])
    assert res.is_safe is False
    assert res.severity == "CRITICAL"


def test_sql_update_missing_with_check_flagged_critical():
    """An UPDATE policy using USING but omitting WITH CHECK on tables with immutable columns is flagged CRITICAL."""
    sql = """
    CREATE TABLE workspaces (
        id UUID PRIMARY KEY,
        org_id UUID NOT NULL,
        name TEXT
    );
    ALTER TABLE workspaces ENABLE ROW LEVEL SECURITY;

    CREATE POLICY workspace_update_policy ON workspaces
        FOR UPDATE
        USING (org_id = current_setting('app.current_org_id')::uuid);
    """
    targets = parse_sql_file(sql, is_content=True, auto_laws=True)
    missing_check = [t for t in targets if t.clause == "UPDATE_MISSING_WITH_CHECK"]
    assert len(missing_check) == 1
    assert missing_check[0].table_name == "workspaces"


def test_sql_view_without_security_invoker_flagged_critical():
    """CREATE VIEW without security_invoker = true is flagged CRITICAL because it bypasses RLS."""
    sql = """
    CREATE TABLE orders (
        id INT PRIMARY KEY,
        user_id INT,
        amount NUMERIC
    );
    ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
    CREATE POLICY order_policy ON orders FOR SELECT USING (user_id = auth.uid());

    CREATE VIEW active_orders AS
        SELECT * FROM orders WHERE amount > 0;
    """
    targets = parse_sql_file(sql, is_content=True, auto_laws=True)
    view_targets = [t for t in targets if t.status_override == "CRITICAL_VIEW_SECURITY_INVOKER"]
    assert len(view_targets) == 1
    assert view_targets[0].table_name == "active_orders"


def test_sql_security_definer_function_vulnerabilities_flagged_critical():
    """CREATE FUNCTION ... SECURITY DEFINER lacking SET search_path or auth.uid() check is flagged CRITICAL."""
    sql = """
    CREATE TABLE accounts (id INT, balance INT);
    ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;

    CREATE OR REPLACE FUNCTION transfer_funds(to_id INT, amount INT)
    RETURNS void
    SECURITY DEFINER
    AS $$
    BEGIN
        UPDATE accounts SET balance = balance + amount WHERE id = to_id;
    END;
    $$ LANGUAGE plpgsql;
    """
    targets = parse_sql_file(sql, is_content=True, auto_laws=True)
    func_targets = [t for t in targets if t.status_override == "CRITICAL_SECURITY_DEFINER"]
    assert len(func_targets) == 1
    assert "transfer_funds" in func_targets[0].table_name


def test_sql_advanced_postgres_rls_expressions():
    """Z3Compiler compiles real-world Postgres RLS expressions: IS NULL, COALESCE, NULLIF, CASE, IN, ANY, EXISTS."""
    sql = """
    CREATE TABLE documents (
        id UUID PRIMARY KEY,
        tenant_id UUID,
        owner_id UUID,
        status TEXT,
        category TEXT,
        is_deleted BOOLEAN
    );
    ALTER TABLE documents ENABLE ROW LEVEL SECURITY;

    CREATE POLICY doc_complex_policy ON documents
        FOR SELECT
        USING (
            is_deleted IS NOT NULL
            AND (is_deleted = false OR is_deleted IS NULL)
            AND COALESCE(status, 'draft') = 'published'
            AND NULLIF(category, '') IS NOT NULL
            AND (CASE WHEN status = 'archived' THEN false ELSE true END)
            AND category IN ('news', 'tech', 'science')
            AND tenant_id = current_setting('app.tenant_id', true)::uuid
            AND EXISTS (SELECT 1 FROM memberships WHERE org_id = tenant_id AND user_id = auth.uid())
        );
    """
    targets = parse_sql_file(sql, is_content=True, auto_laws=True)
    policy_targets = [t for t in targets if "doc_complex_policy" in t.policy_name]
    assert len(policy_targets) >= 1

    from mathguard.src.verifier import verify_target
    res = verify_target(policy_targets[0])
    # Must compile without throwing NotImplementedError or UnsupportedSyntaxError
    assert res.status in ("PROVEN SAFE (UNSAT)", "BUG FOUND (SAT)")


def test_sql_non_rls_schema_info_classification():
    """Plain schema with zero RLS or policies is classified as INFO (NON_RLS_SCHEMA)."""
    sql = """
    CREATE TABLE products (
        id INT AUTO_INCREMENT PRIMARY KEY,
        title VARCHAR(255) NOT NULL,
        price DECIMAL(10,2) NOT NULL
    );

    CREATE TABLE categories (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(100) NOT NULL
    );
    """
    targets = parse_sql_file(sql, is_content=True, auto_laws=True)
    assert len(targets) == 1
    assert targets[0].status_override == "INFO_NON_RLS"


# ---------------------------------------------------------------------------
# 2. Firestore Cross-Resource Trust & Advanced SMT Verification
# ---------------------------------------------------------------------------

def test_firestore_indirect_privilege_escalation_flagged_critical():
    """Cross-resource get(...) trusting data from a client-writable collection is flagged CRITICAL."""
    rules = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /admin_settings/{settingId} {
          allow read: if true;
          allow write: if request.auth != null; // Vulnerable open write!
        }

        match /sensitive_data/{docId} {
          allow read, write: if get(/databases/$(database)/documents/admin_settings/$(request.auth.uid)).data.isAdmin == true;
        }
      }
    }
    """
    targets, _, _ = parse_firestore_rules_full(rules, file_path="escalation.rules")
    trust_bugs = [t for t in targets if t.status_override == "CRITICAL_INDIRECT_PRIVILEGE_ESCALATION"]
    assert len(trust_bugs) >= 1
    assert "admin_settings" in trust_bugs[0].path


def test_firestore_smt_diff_and_affected_keys_immutability(tmp_path):
    """SMT modeling of request.resource.data.diff(resource.data).affectedKeys().hasOnly(...) proves safe updates."""
    rules = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /posts/{postId} {
          allow read: if true;
          // Only reactions, totalReactions, and viewCount can be updated by non-authors
          allow update: if request.auth != null &&
            request.resource.data.diff(resource.data).affectedKeys().hasOnly(['reactions', 'totalReactions', 'viewCount']);
        }
      }
    }
    """
    rules_file = tmp_path / "posts.rules"
    rules_file.write_text(rules, encoding="utf-8")
    results = verify_firebase_file(str(rules_file), auto_laws=True)
    update_results = [r for r in results if "update" in r.target_type]
    assert len(update_results) >= 1
    # Must solve without sort mismatch crashes!
    assert update_results[0].status in ("PROVEN SAFE (UNSAT)", "BUG FOUND (SAT)")


def test_firestore_ternary_operator_and_array_in_membership():
    """Ternary operator ? : and array in membership compile cleanly into Z3."""
    expr = "(request.auth.token.role in ['admin', 'moderator']) ? true : (resource.data.isPublic == true)"
    compiler = FirebaseZ3Compiler(wildcards=["database", "docId"], operation="read")
    ast = ExprParser(tokenize_expr(expr)).parse()
    z3_ast = compiler.compile(ast)
    assert z3_ast is not None


def test_firestore_published_post_update_hole_critical():
    """An update rule allowing non-owners to modify published posts is classified CRITICAL."""
    res = VerificationResult(
        file_path="firestore.rules",
        table_name="/posts/{postId}",
        target_type="Firestore Rule (update)",
        policy_name="allow update",
        policy_sql="request.auth != null && (resource.data.status == 'published' || resource.data.authorId == request.auth.uid)",
        invariant_sql="request.auth.uid == resource.data.authorId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.5,
        operation="update",
    )
    sev, reason, _ = classify_result(res)
    assert sev == SEVERITY_CRITICAL
    assert "Cross-user modification" in reason


# ---------------------------------------------------------------------------
# 3. Code Scanner & App Write Compatibility
# ---------------------------------------------------------------------------

def test_scanner_strip_comments_and_ignore_local_storage(tmp_path):
    """Comments with sensitive words (// WALLET) and FlutterSecureStorage do not pollute DB schemas."""
    dart_code = """
    // WALLET: Local balance cache for offline UI display
    final storage = FlutterSecureStorage();
    await storage.write(key: 'wallet_cached_balance', value: '100');

    // Actual Firestore query
    FirebaseFirestore.instance.collection('public_profiles').doc(uid).set({
      'username': 'alice',
      'avatarUrl': 'https://example.com/pic.png',
    });
    """
    clean_code = strip_comments(dart_code, ".dart")
    assert "// WALLET" not in clean_code

    test_file = tmp_path / "test_service.dart"
    test_file.write_text(dart_code, encoding="utf-8")

    sensitive_map = scan_sensitive_fields_per_collection(str(tmp_path), target_entities={"public_profiles"})
    assert "public_profiles" not in sensitive_map or len(sensitive_map["public_profiles"]) == 0


def test_check_app_write_compatibility(tmp_path):
    """Detects when client app updates protected keys (e.g. role) prohibited by security rules."""
    app_code = """
    void updateUserRole() async {
      await FirebaseFirestore.instance.collection('users').doc(uid).update({
        'role': 'admin',
        'displayName': 'SuperUser',
      });
    }
    """
    (tmp_path / "user_service.dart").write_text(app_code, encoding="utf-8")

    rules_content = """
    rules_version = '2';
    service cloud.firestore {
      match /databases/{database}/documents {
        match /users/{userId} {
          allow update: if request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'is_admin']) == false;
        }
      }
    }
    """
    warnings = check_app_write_compatibility(str(tmp_path), rules_content)
    assert len(warnings) == 1
    assert warnings[0].field_name == "role"
    assert warnings[0].entity == "users"


# ---------------------------------------------------------------------------
# 4. Lockfile Rule Hash Invalidation
# ---------------------------------------------------------------------------

def test_lockfile_rule_hash_invalidation(tmp_path):
    """When a rule's SQL/rules text changes in source code, previous approval is invalidated."""
    lockfile = str(tmp_path / ".mathguard.yml")

    # 1. Approve initial rule
    initial_rule = "request.auth != null && request.auth.uid == resource.data.userId"
    approve_pattern_in_lockfile(
        lockfile_path=lockfile,
        file_path="firestore.rules",
        target="/flashes/{flashId}",
        operation="read",
        pattern_type="public_read_owner_write",
        rule_sql=initial_rule,
    )

    approved = get_approved_patterns(lockfile)
    assert "/flashes/{flashId}" in approved

    # 2. Verify with matching rule text -> APPROVED_PUBLIC_READ
    match_res = VerificationResult(
        file_path="firestore.rules",
        table_name="/flashes/{flashId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql=initial_rule,
        invariant_sql="request.auth.uid == authorId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="read",
    )
    sev, _, _ = classify_result(match_res, approved_patterns=approved, companion_write_safe=True)
    assert sev == SEVERITY_APPROVED_PUBLIC_READ

    # 3. Rule text modified by attacker/developer! -> Approval invalidated, falls back to NEEDS_CONFIRMATION
    modified_rule = "true"  # Changed from initial_rule
    modified_res = VerificationResult(
        file_path="firestore.rules",
        table_name="/flashes/{flashId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql=modified_rule,
        invariant_sql="request.auth.uid == authorId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="read",
    )
    sev_mod, reason_mod, _ = classify_result(modified_res, approved_patterns=approved, companion_write_safe=True)
    assert sev_mod == SEVERITY_NEEDS_CONFIRMATION
    assert "Cross-user READ allowed" in reason_mod
