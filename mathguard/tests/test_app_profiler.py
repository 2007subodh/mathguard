"""End-to-End Tests for Automatic App-Mode Detection & Query-Pattern Mirroring.

Tests:
1. Archetype classification (social, fintech, saas, general).
2. Manifest and README keyword scoring.
3. Lockfile app_mode override.
4. Social Feed Query auto-approval with delete-mutation safety lock.
5. Fintech / Owner-Only Query escalation to CRITICAL (Unused Cross-User Read Hole).
6. B2B SaaS tenant boundary isolation.
"""

import os
import shutil
import tempfile
import pytest

from mathguard.src.app_profiler import (
    MODE_SOCIAL,
    MODE_FINTECH,
    MODE_SAAS,
    MODE_GENERAL,
    AppProfile,
    profile_application,
)
from mathguard.src.repo_scanner import (
    scan_query_patterns_per_collection,
    scan_sensitive_fields_per_collection,
)
from mathguard.src.policy_classifier import (
    SEVERITY_CRITICAL,
    SEVERITY_APPROVED_PUBLIC_READ,
    SEVERITY_SAFE,
    classify_result,
    classify_results,
)
from mathguard.src.verifier import VerificationResult, verify_file
from mathguard.src.config_loader import load_lockfile, save_lockfile


def test_app_mode_classification_archetypes():
    temp_dir = tempfile.mkdtemp()
    try:
        # 1. Social App Directory
        social_dir = os.path.join(temp_dir, "social_app")
        os.makedirs(social_dir)
        with open(os.path.join(social_dir, "pubspec.yaml"), "w", encoding="utf-8") as f:
            f.write("name: my_social_app\ndependencies:\n  image_picker: ^1.0.0\n  share_plus: ^7.0.0\n")
        with open(os.path.join(social_dir, "README.md"), "w", encoding="utf-8") as f:
            f.write("# Social Community Feed App\nA photo and video sharing feed.\n")

        profile_social = profile_application(
            social_dir,
            target_entities={"posts", "stories", "comments", "likes"},
        )
        assert profile_social.mode == MODE_SOCIAL
        assert profile_social.confidence > 0.5
        assert any("social" in ind.lower() for ind in profile_social.indicators)

        # 2. Fintech App Directory
        fintech_dir = os.path.join(temp_dir, "fintech_app")
        os.makedirs(fintech_dir)
        with open(os.path.join(fintech_dir, "package.json"), "w", encoding="utf-8") as f:
            f.write('{"name": "wallet-pay", "dependencies": {"stripe": "^12.0.0", "plaid": "^11.0.0"}}\n')

        profile_fintech = profile_application(
            fintech_dir,
            target_entities={"wallets", "transactions", "ledger", "bank_accounts"},
        )
        assert profile_fintech.mode == MODE_FINTECH
        assert any("fintech" in ind.lower() for ind in profile_fintech.indicators)

        # 3. SaaS App Directory
        saas_dir = os.path.join(temp_dir, "saas_app")
        os.makedirs(saas_dir)
        with open(os.path.join(saas_dir, "README.md"), "w", encoding="utf-8") as f:
            f.write("# B2B Multi-Tenant SaaS Platform\nManage organizations, teams, and workspace tenants.\n")

        profile_saas = profile_application(
            saas_dir,
            target_entities={"organizations", "workspaces", "tenants", "memberships"},
        )
        assert profile_saas.mode == MODE_SAAS

        # 4. General App Directory (No dominant archetype)
        gen_dir = os.path.join(temp_dir, "gen_app")
        os.makedirs(gen_dir)
        profile_gen = profile_application(gen_dir, target_entities={"misc_data", "items"})
        assert profile_gen.mode == MODE_GENERAL
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_lockfile_app_mode_override():
    temp_dir = tempfile.mkdtemp()
    try:
        lockfile_path = os.path.join(temp_dir, ".mathguard.yml")
        # Save explicit override
        save_lockfile(lockfile_path, rules_data=[], app_mode="fintech")

        # Even with social entities, lockfile override MUST take precedence!
        profile = profile_application(
            temp_dir,
            target_entities={"posts", "flashes", "comments"},
            lockfile_path=lockfile_path,
        )
        assert profile.mode == MODE_FINTECH
        assert profile.confidence == 1.0
        assert "Explicit override" in profile.indicators[0]
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_query_pattern_scanner_feed_vs_owner():
    temp_dir = tempfile.mkdtemp()
    try:
        # Create Dart file with feed and owner queries
        dart_file = os.path.join(temp_dir, "post_service.dart")
        with open(dart_file, "w", encoding="utf-8") as f:
            f.write("""
            class FeedService {
              final _db = FirebaseFirestore.instance;

              Stream<QuerySnapshot> getPosts() {
                return _db.collection('posts').orderBy('createdAt', descending: true).limit(20).snapshots();
              }

              Future<DocumentSnapshot> getSavingsGoal(String uid) {
                return _db.collection('savings_goals').doc(uid).get();
              }
            }
            """)

        patterns = scan_query_patterns_per_collection(temp_dir)
        assert "posts" in patterns
        assert "FEED_QUERY" in patterns["posts"]

        assert "savings_goals" in patterns
        assert "OWNER_ONLY_QUERY" in patterns["savings_goals"]
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_social_feed_query_auto_approval_and_delete_lock():
    # 1. READ on /posts/{postId} with FEED_QUERY and safe owner write -> AUTO-APPROVED
    read_result = VerificationResult(
        file_path="firestore.rules",
        table_name="/posts/{postId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="request.auth != null",
        invariant_sql="request.auth.uid == resource.data.userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
    )
    # Companion write rule is safe
    sev, reason, _ = classify_result(
        read_result,
        sensitive_fields_by_entity={"posts": set()},
        companion_write_safe=True,
        app_mode=MODE_SOCIAL,
        query_patterns_by_entity={"posts": {"FEED_QUERY"}},
    )
    assert sev == SEVERITY_APPROVED_PUBLIC_READ
    assert "Verified Feed Pattern" in reason

    # 2. But if DELETE is unlocked (anyone can delete someone else's post),
    # then the DELETE mutation MUST be CRITICAL!
    delete_result = VerificationResult(
        file_path="firestore.rules",
        table_name="/posts/{postId}",
        target_type="Firestore Rule (delete)",
        policy_name="allow delete",
        policy_sql="true",
        invariant_sql="request.auth.uid == resource.data.userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
    )
    sev_del, reason_del, _ = classify_result(
        delete_result,
        sensitive_fields_by_entity={"posts": set()},
        companion_write_safe=False,
        app_mode=MODE_SOCIAL,
        query_patterns_by_entity={"posts": {"FEED_QUERY"}},
    )
    assert sev_del == SEVERITY_CRITICAL
    assert "Cross-user modification" in reason_del

    # 3. And Safety Lock trips on READ if companion write/delete is broken!
    sev_locked_read, reason_locked_read, _ = classify_result(
        read_result,
        sensitive_fields_by_entity={"posts": set()},
        companion_write_safe=False,
        app_mode=MODE_SOCIAL,
        query_patterns_by_entity={"posts": {"FEED_QUERY"}},
    )
    assert sev_locked_read == SEVERITY_CRITICAL
    assert "Safety Lock Tripped" in reason_locked_read


def test_fintech_owner_only_query_escalation_to_critical():
    # /savings_goals allows cross-user read, BUT app code only ever runs OWNER_ONLY_QUERY.
    # MathGuard must immediately escalate this to CRITICAL as an Unused Cross-User Read Hole!
    savings_read = VerificationResult(
        file_path="firestore.rules",
        table_name="/savings_goals/{goalId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="request.auth != null",
        invariant_sql="request.auth.uid == resource.data.userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.2,
    )
    sev, reason, _ = classify_result(
        savings_read,
        sensitive_fields_by_entity={"savings_goals": set()},
        companion_write_safe=True,
        app_mode=MODE_FINTECH,
        query_patterns_by_entity={"savings_goals": {"OWNER_ONLY_QUERY"}},
    )
    assert sev == SEVERITY_CRITICAL
    assert "Unused Cross-User Read Hole" in reason
    assert "OWNER_ONLY_QUERY" in reason


def test_b2b_saas_tenant_isolation_boundary():
    temp_dir = tempfile.mkdtemp()
    try:
        # SQL file with org_id multi-tenancy
        sql_file = os.path.join(temp_dir, "saas_schema.sql")
        with open(sql_file, "w", encoding="utf-8") as f:
            f.write("""
            CREATE TABLE workspaces (
                id UUID PRIMARY KEY,
                org_id UUID NOT NULL,
                name TEXT NOT NULL,
                is_shared BOOLEAN DEFAULT false
            );

            -- INVARIANT org_id = current_setting('app.current_org_id')
            CREATE POLICY org_boundary_policy ON workspaces
                FOR ALL
                USING (current_setting('app.current_org_id') <> '' AND org_id = current_setting('app.current_org_id') AND is_shared = true);
            """)

        results = verify_file(sql_file, auto_laws=True)
        assert len(results) >= 1
        res = results[0]
        # Invariant enforces org_id = current_setting('app.current_org_id')
        assert res.is_safe is True
        assert res.status == "PROVEN SAFE (UNSAT)"

        profile = profile_application(temp_dir, target_entities={"workspaces"})
        assert profile.mode == MODE_SAAS
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
