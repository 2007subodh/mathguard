"""Regression test suite for MathGuard core soundness, Z3 modeling, Universal Laws,
AI dry-Z3 gate, and CLI discover/verify/review pipeline consistency.
"""

import json
import os
import shutil
import sys
import pytest

mathguard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(mathguard_dir)
for p in (mathguard_dir, parent_dir):
    if p not in sys.path:
        sys.path.insert(0, p)

from mathguard.src.verifier import VerificationResult, verify_file
from mathguard.src.schema_loader import parse_sql_file
from mathguard.src.firebase_loader import (
    build_firebase_targets,
    parse_firestore_rules_with_context,
    verify_firebase_file,
    verify_firebase_target,
)
from mathguard.src.config_loader import (
    approve_pattern_in_lockfile,
    discover_and_verify_repository,
    get_locked_invariants_for_file,
    load_lockfile,
    save_lockfile,
)
from mathguard.src.policy_classifier import (
    SEVERITY_APPROVED_PUBLIC_READ,
    SEVERITY_CRITICAL,
    SEVERITY_ERROR,
    SEVERITY_NEEDS_CONFIRMATION,
    SEVERITY_SAFE,
    SEVERITY_UNVERIFIED,
    classify_results,
)
from mathguard.src.ai_invariants import (
    generate_codebase_invariants,
    validate_and_compile_expression,
)


EXAMPLES_DIR = os.path.join(mathguard_dir, "examples")


# ---------------------------------------------------------------------------
# Area 1: No True Fallback, Extended Firestore Syntax, Sort & Helper Inlining
# ---------------------------------------------------------------------------

def test_unsupported_syntax_emits_unverified_never_true_fallback(tmp_path):
    """Parse failures on allow conditions must emit UNVERIFIED, never fake allow:true CRITICALs."""
    rules_path = tmp_path / "unsupported.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /notes/{noteId} {
      allow read: if request.auth != null && request.auth.uid == resource.data.authorId && [x for x in items];
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=True, use_ai=False)
    assert len(results) >= 1
    assert all(r.status == "UNVERIFIED (UNSUPPORTED_SYNTAX)" for r in results)
    assert all(r.severity == SEVERITY_UNVERIFIED for r in results)
    assert all(not r.is_safe for r in results)
    # Must NEVER produce a fake True rule condition
    assert all(r.policy_sql != "true" for r in results)


def test_is_type_check_has_all_size_keys_and_list_path_get(tmp_path):
    """Real-world Firestore rules with `is <type>`, `.hasAll()`, `.size()`, `.keys()`, float, and list .get() compile cleanly."""
    rules_path = tmp_path / "syntax.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /listings/{listingId} {
      // INVARIANT [create]: request.auth != null && request.resource.data.authorId == request.auth.uid
      allow create: if request.auth != null
        && request.resource.data.authorId == request.auth.uid
        && request.resource.data.tags is list
        && request.resource.data.meta is map
        && request.resource.data.title is string
        && request.resource.data.active is bool
        && request.resource.data.score >= 0.5
        && request.resource.data.tags.size() > 0
        && request.resource.data.keys().hasAll(['authorId', 'title'])
        && request.resource.data.get(['stats', 'views'], 0) == 0;
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=False)
    assert len(results) == 1
    assert results[0].is_safe is True
    assert results[0].status == "PROVEN SAFE (UNSAT)"


def test_get_default_sort_precedence_and_ref_path_namespacing(tmp_path):
    """Explicit default literal sort wins over heuristic, and external get() namespaces doc variables by path."""
    rules_path = tmp_path / "get_sorts.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /orgs/{orgId} {
      allow write: if false;
    }
    match /articles/{articleId} {
      // INVARIANT [read]: resource.data.isPublic == 'public' && get(/databases/$(database)/documents/orgs/$(resource.data.orgId)).data.get('isPublic', false) == true && resource.data.get('customFlag', false) == false
      allow read: if request.auth != null
        && resource.data.get('isPublic', 'private') == 'public'
        && resource.data.get('customFlag', false) == false
        && get(/databases/$(database)/documents/orgs/$(resource.data.orgId)).data.get('isPublic', false) == true;
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=False)
    assert len(results) == 1
    # Zero Z3Exception: sort mismatch despite `isPublic` having String on article and Bool on org!
    assert results[0].status == "PROVEN SAFE (UNSAT)"
    assert results[0].is_safe is True


def test_keys_has_any_vs_diff_affected_keys_semantics(tmp_path):
    """!keys().hasAny(K) on create holds absent fields to default values; !diff().affectedKeys().hasAny(K) on update preserves new == doc."""
    rules_path = tmp_path / "immutability.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /members/{memberId} {
      // INVARIANT [create]: request.resource.data.isAdmin == false && request.resource.data.role != 'admin'
      allow create: if request.auth != null
        && request.auth.uid == memberId
        && !request.resource.data.keys().hasAny(['isAdmin', 'role']);

      // INVARIANT [update]: request.resource.data.role == resource.data.role && request.resource.data.isAdmin == resource.data.isAdmin
      allow update: if request.auth != null
        && request.auth.uid == memberId
        && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'isAdmin']);
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=False)
    assert len(results) == 2
    assert all(r.is_safe for r in results)


def test_locked_invariant_helper_inlining(tmp_path):
    """Helper functions inside locked invariants from .mathguard.yml must be inlined against .rules definitions."""
    rules_path = tmp_path / "app.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isDocOwner(uidField) {
      return request.auth != null && request.auth.uid == uidField;
    }
    match /journals/{journalId} {
      allow update: if isDocOwner(resource.data.authorId);
    }
  }
}
""",
        encoding="utf-8",
    )
    lock_path = tmp_path / ".mathguard.yml"
    save_lockfile(
        str(lock_path),
        [
            {
                "file": str(rules_path),
                "target": "/journals/{journalId}",
                "operation": "update",
                "invariant": "isDocOwner(resource.data.authorId)",
                "source": "LOCKFILE",
                "description": "Helper invariant test",
                "enabled": True,
            }
        ],
    )

    specs = get_locked_invariants_for_file(str(rules_path), str(lock_path))
    assert len(specs) == 1
    results = verify_firebase_file(str(rules_path), auto_laws=True, lockfile_path=str(lock_path))
    assert any(r.source == "LOCKFILE" and r.is_safe for r in results)
    assert not any(r.status == "ERROR" for r in results)


# ---------------------------------------------------------------------------
# Area 2: Generic Universal Laws (No uid collision, Relational, Counter, RBAC)
# ---------------------------------------------------------------------------

def test_no_uid_substring_collision_and_ownership_variants(tmp_path):
    """Fields like `guideId` must not be mistaken for user UID, while participants/members/exists work."""
    rules_path = tmp_path / "ownership.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /channels/{channelId} {
      allow read: if request.auth != null && request.auth.uid in resource.data.participants;
    }
    match /threads/{threadId} {
      allow read: if request.auth != null && resource.data.members.hasAny([request.auth.uid]);
    }
    match /rooms/{roomId} {
      allow read: if request.auth != null && exists(/databases/$(database)/documents/rooms/$(roomId)/members/$(request.auth.uid));
    }
    match /tours/{tourId} {
      allow read: if request.auth != null && resource.data.guideId == 'public_tour';
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=True)
    by_path = {}
    for r in results:
        by_path.setdefault(r.table_name, []).append(r)

    assert all(r.is_safe for r in by_path["/channels/{channelId}"])
    assert all(r.is_safe for r in by_path["/threads/{threadId}"])
    assert all(r.is_safe for r in by_path["/rooms/{roomId}"])

    # Tours only checks guideId == 'public_tour' (NOT an owner UID field!) so tenant_isolation must flag BUG!
    tour_tenant_bugs = [r for r in by_path["/tours/{tourId}"] if not r.is_safe]
    assert len(tour_tenant_bugs) >= 1


def test_create_uses_request_resource_and_update_rejects_request_resource_hijack(tmp_path):
    """Create validates request.resource.data, while update checking only request.resource.data is a CRITICAL hijack bug."""
    rules_path = tmp_path / "create_vs_update.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /entries/{entryId} {
      allow create: if request.auth != null && request.auth.uid == request.resource.data.creatorId;
      allow update: if request.auth != null && request.auth.uid == request.resource.data.creatorId;
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=True)
    create_res = [r for r in results if "create" in (r.operation or r.policy_name)]
    update_res = [r for r in results if "update" in (r.operation or r.policy_name)]

    assert len(create_res) >= 1
    assert all(r.is_safe for r in create_res)

    # Update checking only incoming request.resource.data.creatorId allows taking over someone else's document!
    assert any(not r.is_safe for r in update_res)


def test_counter_only_update_exempt_from_single_owner_law(tmp_path):
    """Legitimate counter-only updates with .diff().affectedKeys().hasOnly(['likeCount']) must not trigger fake single-owner bugs."""
    rules_path = tmp_path / "counters.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /articles/{articleId} {
      allow update: if request.auth != null
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['likeCount', 'viewCount']);
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=True)
    assert len(results) >= 1
    assert all(r.is_safe for r in results)


def test_trusted_rbac_vs_untrusted_privilege_escalation(tmp_path):
    """Trusted write-locked admin doc lets admin branches prove SAFE cleanly without Law 4 misfiring on content paths."""
    trusted_rules = tmp_path / "trusted_rbac.rules"
    trusted_rules.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isAdmin() {
      return request.auth != null && get(/databases/$(database)/documents/users/$(request.auth.uid)).data.isAdmin == true;
    }
    match /users/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow create, delete: if false;
      allow update: if request.auth != null && request.auth.uid == userId && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'role']);
    }
    match /items/{itemId} {
      allow read: if request.auth != null;
      allow update: if isAdmin() || (request.auth != null && request.auth.uid == resource.data.authorId);
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(trusted_rules), auto_laws=True)
    classified = classify_results(results)
    # /users/{userId} and /items/{itemId} writes must be PROVEN SAFE (UNSAT), zero CRITICAL write bugs!
    write_bugs = [r for r in classified if r.severity == SEVERITY_CRITICAL and ("write" in (r.operation or "") or "update" in (r.operation or "") or "create" in (r.operation or ""))]
    assert len(write_bugs) == 0


def test_sql_relational_exists_and_jwt_admin_laws(tmp_path):
    """SQL Universal Laws recognize EXISTS team membership and JWT admin claim branches cleanly."""
    sql_path = tmp_path / "team_rls.sql"
    sql_path.write_text(
        """CREATE TABLE team_members (
    team_id TEXT NOT NULL,
    user_id TEXT NOT NULL
);

CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL,
    title TEXT NOT NULL
);

ALTER TABLE team_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY member_isolation ON team_members
    FOR ALL
    USING (current_setting('request.jwt.claim.sub', true) <> '' AND user_id = current_setting('request.jwt.claim.sub', true))
    WITH CHECK (current_setting('request.jwt.claim.sub', true) <> '' AND user_id = current_setting('request.jwt.claim.sub', true));

CREATE POLICY project_team_or_admin ON projects
    FOR ALL
    USING (
        current_setting('request.jwt.claim.role', true) = 'admin'
        OR (
            current_setting('request.jwt.claim.sub', true) <> ''
            AND EXISTS (
                SELECT 1 FROM team_members tm
                WHERE tm.team_id = projects.team_id
                  AND tm.user_id = current_setting('request.jwt.claim.sub', true)
            )
        )
    )
    WITH CHECK (
        current_setting('request.jwt.claim.role', true) = 'admin'
        OR (
            current_setting('request.jwt.claim.sub', true) <> ''
            AND EXISTS (
                SELECT 1 FROM team_members tm
                WHERE tm.team_id = projects.team_id
                  AND tm.user_id = current_setting('request.jwt.claim.sub', true)
            )
        )
    );
""",
        encoding="utf-8",
    )

    results = verify_file(str(sql_path), auto_laws=True, use_ai=False)
    assert len(results) >= 2
    assert all(r.is_safe for r in results)


# ---------------------------------------------------------------------------
# Area 3: Error / Unverified Safety Lock Isolation & Pipeline Consistency
# ---------------------------------------------------------------------------

def test_error_and_unverified_never_trip_safety_lock_or_count_critical():
    """UNVERIFIED and ERROR write results must never poison Safety Lock or inflate Critical bug counts."""
    raw_results = [
        VerificationResult(
            file_path="firestore.rules",
            table_name="/stories/{storyId}",
            target_type="Firestore Rule (read)",
            policy_name="allow read",
            policy_sql="true",
            invariant_sql="request.auth != null",
            is_safe=False,
            status="BUG FOUND (SAT)",
            solve_time_ms=1.0,
            operation="read",
        ),
        VerificationResult(
            file_path="firestore.rules",
            table_name="/stories/{storyId}",
            target_type="Firestore Rule (write)",
            policy_name="allow write",
            policy_sql="complex()",
            invariant_sql="request.auth != null",
            is_safe=False,
            status="UNVERIFIED (UNSUPPORTED_SYNTAX)",
            solve_time_ms=1.0,
            operation="write",
        ),
        VerificationResult(
            file_path="firestore.rules",
            table_name="/comments/{commentId}",
            target_type="Firestore Rule (update)",
            policy_name="allow update",
            policy_sql="bad()",
            invariant_sql="request.auth != null",
            is_safe=False,
            status="ERROR",
            solve_time_ms=1.0,
            operation="update",
        ),
    ]

    classified = classify_results(
        raw_results,
        approved_patterns={"/stories/{storyId}": {"approved": True, "enabled": True}},
        app_mode="social",
    )

    assert classified[0].severity == SEVERITY_APPROVED_PUBLIC_READ
    assert classified[1].severity == SEVERITY_UNVERIFIED
    assert classified[2].severity == SEVERITY_ERROR

    critical_count = sum(1 for r in classified if r.severity == SEVERITY_CRITICAL)
    assert critical_count == 0


def test_unified_discover_verify_review_consistency_on_examples(tmp_path):
    """discover -> verify -> classify across built-in examples produces matching counts, zero duplicates, and zero ERRORs."""
    for app_name in ("sample_social_app", "sample_fintech_app"):
        src_app = os.path.join(EXAMPLES_DIR, app_name)
        dst_app = tmp_path / app_name
        shutil.copytree(src_app, dst_app)
        lockfile = str(dst_app / ".mathguard.yml")

        discover_results, locked_count, bundle = discover_and_verify_repository(
            repo_dir=str(dst_app),
            lockfile_path=lockfile,
            use_ai=False,
        )
        assert locked_count > 0
        assert len(discover_results) > 0
        assert all(r.status != "ERROR" for r in discover_results)

        # Now run post-discover verification on exact same target files with generated lockfile
        verify_raw = []
        for tf in bundle.target_files:
            verify_raw.extend(verify_file(tf, auto_laws=True, use_ai=False, lockfile_path=lockfile))

        assert all(r.status != "ERROR" for r in verify_raw)
        # Rule count verified must match cleanly (discover vs verify)
        assert len(verify_raw) == len(discover_results)

        classified_disc = classify_results(
            discover_results,
            sensitive_fields_by_entity=bundle.sensitive_fields_by_entity,
            query_patterns_by_entity=bundle.query_patterns_by_entity,
        )
        classified_ver = classify_results(
            verify_raw,
            sensitive_fields_by_entity=bundle.sensitive_fields_by_entity,
            query_patterns_by_entity=bundle.query_patterns_by_entity,
        )

        def _bucket_counts(items):
            return (
                sum(1 for r in items if r.severity == SEVERITY_SAFE),
                sum(1 for r in items if r.severity == SEVERITY_APPROVED_PUBLIC_READ),
                sum(1 for r in items if r.severity == SEVERITY_NEEDS_CONFIRMATION),
                sum(1 for r in items if r.severity == SEVERITY_CRITICAL),
                sum(1 for r in items if r.severity in (SEVERITY_UNVERIFIED, SEVERITY_ERROR)),
            )

        disc_buckets = _bucket_counts(classified_disc)
        ver_buckets = _bucket_counts(classified_ver)
        assert sum(disc_buckets) == len(classified_disc)
        assert sum(ver_buckets) == len(classified_ver)
        assert disc_buckets == ver_buckets


# ---------------------------------------------------------------------------
# Area 4: AI Dry-Z3 Compile Gate & Repair Validation
# ---------------------------------------------------------------------------

def test_ai_dry_z3_gate_repairs_sort_mismatch_and_discards_persistent_mismatch(tmp_path):
    """Dry Z3 check inside AI invariant gate catches sort mismatch/unknown helpers and triggers repair."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isSignedIn() {
      return request.auth != null;
    }
    match /posts/{postId} {
      allow read: if isSignedIn();
      allow update: if isSignedIn() && request.auth.uid == resource.data.authorId;
    }
  }
}
""",
        encoding="utf-8",
    )

    # First verify validate_and_compile_expression directly catches sort mismatch in Firestore rules
    ok_bad, _, err_bad = validate_and_compile_expression(
        "resource.data.get('isPublic', false) == 'true'",
        file_type="rules",
    )
    assert ok_bad is False
    assert err_bad != ""

    ok_good, ast_good, _ = validate_and_compile_expression(
        "isSignedIn() && resource.data.get('isPublic', false) == true",
        file_type="rules",
        rules_functions=parse_firestore_rules_with_context(rules_file.read_text())[3],
        wildcards=["postId"],
        operation="read",
    )
    assert ok_good is True
    assert ast_good is not None

    # Now test full generate_codebase_invariants self-healing repair on Z3 sort mismatch & unknown helper
    def mock_llm_repairable(prompt: str) -> str:
        if "Compiler Error" in prompt:
            if "mysteryHelper" in prompt:
                return json.dumps({"repaired_expression": "mysteryHelper() == true"})
            return json.dumps({"repaired_expression": "isSignedIn() && resource.data.get('isPublic', false) == true"})
        return json.dumps([
            {
                "id": "inv_sort_mismatch",
                "file": "firestore.rules",
                "target": "/posts/{postId}",
                "operation": "read",
                "plain_english": "Public flag check",
                "formal_expression": "resource.data.get('isPublic', false) == 'true'",
                "evidence": "test",
            },
            {
                "id": "inv_unknown_helper",
                "file": "firestore.rules",
                "target": "/posts/{postId}",
                "operation": "update",
                "plain_english": "Unknown helper check",
                "formal_expression": "mysteryHelper()",
                "evidence": "test",
            },
        ])

    specs = generate_codebase_invariants(
        bundle_context="posts rules",
        target_files=[str(rules_file)],
        custom_llm_fn=mock_llm_repairable,
    )
    # First repaired cleanly; second persistently invalid after repair -> discarded!
    assert len(specs) == 1
    assert specs[0].id == "inv_sort_mismatch"
    assert specs[0].expression_str == "isSignedIn() && resource.data.get('isPublic', false) == true"


# ---------------------------------------------------------------------------
# Area 5: Targeted Regression Tests for Issues 1-4
# ---------------------------------------------------------------------------

def test_indirect_privilege_escalation_dedup_negative_flags_and_parent_docs(tmp_path):
    """Deduplicates escalations per (target_path, field), handles negative ban/disabled flags, and checks third-party writes."""
    # 1. Safe rules with isNotBanned(), moderator capability canReviewReports, adminUids, and commentsDisabled
    safe_rules = """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isNotBanned() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isBanned', false) == false;
    }
    function isSuperAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isSuperAdmin', false) == true ||
             request.auth.uid in get(/databases/$(database)/documents/app_config/permissions).data.adminUids;
    }
    function isAdmin() {
      return isSuperAdmin() ||
             get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isAdmin', false) == true;
    }
    function isReportModerator() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('canReviewReports', false) == true;
    }
    match /app_config/permissions {
      allow read: if request.auth != null;
      allow write: if false;
    }
    match /users/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow create: if request.auth != null && request.auth.uid == userId &&
        !request.resource.data.keys().hasAny(['isSuperAdmin', 'isAdmin', 'canReviewReports']);
      allow update: if request.auth != null && (
        (request.auth.uid == userId && isNotBanned() &&
         !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isSuperAdmin', 'isAdmin', 'canReviewReports', 'isBanned'])) ||
        isSuperAdmin() ||
        (isAdmin() && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isSuperAdmin'])) ||
        (isReportModerator() && isNotBanned() &&
         request.resource.data.diff(resource.data).affectedKeys().hasOnly(['unacknowledged_warnings', 'isBanned']))
      );
    }
    match /posts/{postId} {
      allow create: if request.auth != null && isNotBanned() && request.resource.data.userId == request.auth.uid;
      allow update: if request.auth != null && isNotBanned() && (
        (request.auth.uid == resource.data.userId &&
         !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin'])) ||
        request.resource.data.diff(resource.data).affectedKeys().hasOnly(['stats'])
      );
      match /comments/{commentId} {
        allow create: if request.auth != null && isNotBanned() &&
          request.resource.data.authorId == request.auth.uid &&
          get(/databases/$(database)/documents/posts/$(postId)).data.get('commentsDisabled', false) != true;
      }
    }
  }
}
"""
    safe_file = tmp_path / "safe_trust.rules"
    safe_file.write_text(safe_rules, encoding="utf-8")
    safe_targets, _ = build_firebase_targets(str(safe_file), content=safe_rules, auto_laws=True)
    safe_escs = [t for t in safe_targets if t.status_override == "CRITICAL_INDIRECT_PRIVILEGE_ESCALATION"]
    assert safe_escs == []

    # 2. Vulnerable isBanned update (user can clear doc_isBanned == True) + vulnerable admin_settings across multiple callers -> deduplicated!
    vuln_rules = """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isNotBanned() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isBanned', false) == false;
    }
    function isCustomAdmin() {
      return get(/databases/$(database)/documents/admin_settings/$(request.auth.uid)).data.isAdmin == true;
    }
    match /admin_settings/{settingId} {
      allow write: if request.auth != null;
    }
    match /users/{userId} {
      allow create: if request.auth != null && request.auth.uid == userId;
      // Buggy: does not forbid removing isBanned!
      allow update: if request.auth != null && request.auth.uid == userId;
    }
    match /posts/{postId} {
      allow create: if request.auth != null && isNotBanned() && request.resource.data.userId == request.auth.uid;
      allow update: if isCustomAdmin() || (request.auth != null && request.auth.uid == resource.data.userId);
    }
    match /comments/{commentId} {
      allow create: if request.auth != null && isNotBanned() && request.resource.data.authorId == request.auth.uid;
      allow delete: if isCustomAdmin() || (request.auth != null && request.auth.uid == resource.data.authorId);
    }
  }
}
"""
    vuln_file = tmp_path / "vuln_trust.rules"
    vuln_file.write_text(vuln_rules, encoding="utf-8")
    vuln_targets, _ = build_firebase_targets(str(vuln_file), content=vuln_rules, auto_laws=True)
    vuln_escs = [t for t in vuln_targets if t.status_override == "CRITICAL_INDIRECT_PRIVILEGE_ESCALATION"]

    # Deduplicated: exactly 1 entry for (/admin_settings/{settingId}, isAdmin) and 1 entry for (/users/{userId}, isBanned)
    admin_escs = [e for e in vuln_escs if e.path == "/admin_settings/{settingId}"]
    banned_escs = [e for e in vuln_escs if e.path == "/users/{userId}"]
    assert len(admin_escs) == 1
    assert "/posts/{postId}" in (admin_escs[0].description or "")
    assert "/comments/{commentId}" in (admin_escs[0].description or "")
    assert len(banned_escs) == 1
    assert "/posts/{postId}" in (banned_escs[0].description or "")
    assert "/comments/{commentId}" in (banned_escs[0].description or "")


def test_per_branch_has_only_counter_and_mod_branches(tmp_path):
    """Evaluates affectedKeys().hasOnly(...) per || branch so safe counters/mod branches pass while open updates fail."""
    rules_path = tmp_path / "per_branch.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isNotBanned() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isBanned', false) == false;
    }
    function isAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isAdmin', false) == true;
    }
    function isReportModerator() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('canReviewReports', false) == true;
    }
    match /users/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow create, delete: if false;
      allow update: if request.auth != null && request.auth.uid == userId &&
        !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'canReviewReports', 'isBanned']);
    }
    // 1. Safe comment update: author edits OR safe reaction/reply counters
    match /comments/{commentId} {
      allow update: if request.auth != null && isNotBanned() && (
        (request.auth.uid == resource.data.authorId &&
         request.resource.data.diff(resource.data).affectedKeys().hasOnly(['text', 'isEdited', 'editedAt'])) ||
        request.resource.data.diff(resource.data).affectedKeys().hasOnly(['reactions', 'totalReactions', 'rankingScore', 'replyCount'])
      );
    }
    // 2. Safe post update: author OR safe stats OR trusted admin/mod branch
    match /posts/{postId} {
      allow update: if request.auth != null && isNotBanned() && (
        (request.auth.uid == resource.data.userId &&
         !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin'])) ||
        request.resource.data.diff(resource.data).affectedKeys().hasOnly(['pollVotesTotal', 'top_comment_text', 'stats']) ||
        ((isAdmin() || isReportModerator()) &&
         request.resource.data.diff(resource.data).affectedKeys().hasOnly(['isAudioMutedByCopyright']))
      );
    }
    // 3. Unsafe flash update: only !hasAny(['superReacts']) without owner or hasOnly whitelist -> MUST FAIL!
    match /unsafe_flashes/{flashId} {
      allow update: if request.auth != null &&
        !request.resource.data.diff(resource.data).affectedKeys().hasAny(['superReacts']);
    }
    // 4. Unsafe mixed counter branch containing 'text' -> MUST FAIL!
    match /unsafe_mixed/{docId} {
      allow update: if request.auth != null && (
        request.auth.uid == resource.data.authorId ||
        request.resource.data.diff(resource.data).affectedKeys().hasOnly(['reactions', 'text'])
      );
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=True)
    by_path = {}
    for r in results:
        by_path.setdefault(r.table_name, []).append(r)

    assert all(r.is_safe for r in by_path["/comments/{commentId}"])
    assert all(r.is_safe for r in by_path["/posts/{postId}"])
    assert any(not r.is_safe and "tenant_isolation" in r.source for r in by_path["/unsafe_flashes/{flashId}"])
    assert any(not r.is_safe and "tenant_isolation" in r.source for r in by_path["/unsafe_mixed/{docId}"])


def test_repo_context_propagation_verify_review_and_shard_fallback(tmp_path):
    """verify and review propagate repo_context identically to discover, and standalone shard fallback works."""
    from mathguard.main import run_review, run_verification

    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /posts/{postId} {
      allow read: if true;
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
      allow update, delete: if request.auth != null && request.auth.uid == resource.data.userId;

      match /metric_shards/{shardId} {
        allow read: if request.auth != null;
        allow write: if request.auth != null;
      }
    }
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "feed_service.dart").write_text(
        """
        void loadFeed() {
          FirebaseFirestore.instance.collection('posts').orderBy('createdAt').limit(10).snapshots();
          FirebaseFirestore.instance.collection('metric_shards').snapshots();
        }
        """,
        encoding="utf-8",
    )

    # 1. Standalone verify_file without repo_context uses *shard* fallback -> zero shard write failures
    standalone_res = verify_file(str(rules_file), auto_laws=True)
    shard_write_bugs = [
        r for r in standalone_res
        if "metric_shards" in r.table_name and "write" in (r.operation or "") and not r.is_safe
    ]
    assert shard_write_bugs == []

    # 2. Full discover vs verify_file with repo_context agree on exact target counts and classification
    lockfile = str(tmp_path / ".mathguard.yml")
    disc_res, _, bundle = discover_and_verify_repository(str(tmp_path), lockfile_path=lockfile, use_ai=False)
    ver_res = verify_file(
        str(rules_file),
        auto_laws=True,
        lockfile_path=lockfile,
        repo_context={"entity_classifications": bundle.entity_classifications},
    )
    assert len(disc_res) == len(ver_res)
    classified_ver = classify_results(
        ver_res,
        sensitive_fields_by_entity=bundle.sensitive_fields_by_entity,
        query_patterns_by_entity=bundle.query_patterns_by_entity,
    )
    assert not any(r.severity == SEVERITY_CRITICAL for r in classified_ver)

    # 3. CLI run_verification and run_review run cleanly with zero critical bugs (exit code 0)
    assert run_verification([str(tmp_path)], auto_laws=True, lockfile_path=lockfile) == 0
    assert run_review([str(tmp_path)], non_interactive=True, lockfile_path=lockfile) == 0


def test_repo_scanner_no_auth_password_collision_and_intake_create(tmp_path):
    """Auth controllers/calls never pollute users with password, and admin-triaged intake creates verify cleanly."""
    from mathguard.src.repo_scanner import scan_sensitive_fields_per_collection

    # 1. Auth screen with .collection('users') variable payload and password controller/call later in file
    (tmp_path / "login_screen.dart").write_text(
        """
        class _LoginScreenState {
          final _passwordController = TextEditingController();
          Future<void> _authenticate() async {
            final Map<String, dynamic> userData = {
              'user_gender': 'Female',
              'is_new_user': true,
            };
            await FirebaseFirestore.instance
                .collection('users')
                .doc(credential.user!.uid)
                .set(userData, SetOptions(merge: true));

            await FirebaseFirestore.instance
                .collection('users')
                .doc(credential.user!.uid)
                .collection('private')
                .doc('info')
                .set({
              'user_dob': '2000-01-01',
            }, SetOptions(merge: true));

            await AccountManager().saveCurrentAccountSession(
              password: _passwordController.text.trim(),
            );
            await FirebaseAuth.instance.signInWithEmailAndPassword(
              email: 'a@b.com',
              password: _passwordController.text.trim(),
            );
          }
        }
        """,
        encoding="utf-8",
    )

    sens_map = scan_sensitive_fields_per_collection(str(tmp_path), target_entities={"users", "private"})
    assert "password" not in {f.lower() for f in sens_map.get("users", set())}

    # 2. Admin/moderator-triaged intake collections (reports, tickets) vs unauthenticated create
    rules_file = tmp_path / "intake.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isAdmin', false) == true;
    }
    function isReportModerator() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('canReviewReports', false) == true;
    }
    match /users/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow write: if false;
    }
    match /reports/{reportId} {
      allow create: if request.auth != null;
      allow read, update: if request.auth != null && (isAdmin() || isReportModerator());
    }
    match /tickets/{ticketId} {
      allow create: if request.auth != null;
      allow read, update, delete: if request.auth != null && isAdmin();
    }
    match /unauth_reports/{reportId} {
      allow create: if true;
      allow read, update: if request.auth != null && isAdmin();
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_file), auto_laws=True)
    classified = classify_results(results)

    for target_path in ("/reports/{reportId}", "/tickets/{ticketId}"):
        target_res = [r for r in classified if r.table_name == target_path]
        assert len(target_res) >= 1
        assert all(r.is_safe for r in target_res)
        assert all(r.severity == SEVERITY_SAFE for r in target_res)

    # Unauthenticated intake create MUST still fail Law 1 auth_gate as CRITICAL
    unauth_res = [r for r in classified if r.table_name == "/unauth_reports/{reportId}" and "create" in (r.operation or "")]
    assert any(not r.is_safe and r.severity == SEVERITY_CRITICAL for r in unauth_res)


def test_review_approval_social_catalog_vs_sensitive_and_fintech(tmp_path):
    """Verify non-sensitive social/catalog reads route to NEEDS_CONFIRMATION -> APPROVED_PUBLIC_READ while sensitive/unsafe stay CRITICAL."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /articles/{articleId}/reactions/{userId} {
      allow read: if request.auth != null;
      allow create, delete: if request.auth != null && request.auth.uid == userId;
    }
    match /tags_catalog/{tagId} {
      allow read: if true;
      allow create: if request.auth != null;
      allow update, delete: if false;
    }
    match /profiles/{profileId} {
      allow read: if request.auth != null;
      allow create, update: if request.auth != null && request.auth.uid == profileId;
    }
    match /notifications/{noteId} {
      allow read: if request.auth != null;
      allow write: if request.auth != null;
    }
  }
}
""",
        encoding="utf-8",
    )
    app_dir = tmp_path / "lib"
    app_dir.mkdir()
    (app_dir / "main.dart").write_text(
        """
class Repo {
  void load() {
    FirebaseFirestore.instance.collectionGroup('reactions').where('userId', isEqualTo: uid).get();
    FirebaseFirestore.instance.collection('tags_catalog').get();
    FirebaseFirestore.instance.collection('profiles').doc(uid).update({'fcm_tokens': t, 'gp_balance': 50});
    FirebaseFirestore.instance.collection('notifications').where('userId', isEqualTo: uid).get();
  }
}
""",
        encoding="utf-8",
    )

    raw_results = verify_firebase_file(str(rules_file), auto_laws=True)
    classified_social = classify_results(
        raw_results,
        sensitive_fields_by_entity={"profiles": {"fcm_tokens", "gp_balance"}},
        query_patterns_by_entity={"reactions": {"OWNER_ONLY_QUERY"}},
        app_mode="social",
    )

    reactions_reads = [
        r for r in classified_social
        if r.table_name == "/articles/{articleId}/reactions/{userId}" and r.operation == "read"
    ]
    unsafe_reactions_reads = [r for r in reactions_reads if not r.is_safe]
    assert unsafe_reactions_reads and all(r.severity == SEVERITY_NEEDS_CONFIRMATION for r in unsafe_reactions_reads)

    catalog_reads = [
        r for r in classified_social
        if r.table_name == "/tags_catalog/{tagId}" and r.operation == "read"
    ]
    unsafe_catalog_reads = [r for r in catalog_reads if not r.is_safe]
    assert len(unsafe_catalog_reads) >= 1
    assert all(r.severity == SEVERITY_NEEDS_CONFIRMATION for r in unsafe_catalog_reads)

    profiles_reads = [
        r for r in classified_social
        if r.table_name == "/profiles/{profileId}" and r.operation == "read"
    ]
    assert any(r.severity == SEVERITY_CRITICAL for r in profiles_reads)

    notif_reads = [
        r for r in classified_social
        if r.table_name == "/notifications/{noteId}" and r.operation == "read"
    ]
    assert any(r.severity == SEVERITY_CRITICAL for r in notif_reads)

    # Fintech mode MUST keep OWNER_ONLY_QUERY cross-user reads strictly CRITICAL
    classified_fintech = classify_results(
        raw_results,
        sensitive_fields_by_entity={"profiles": {"fcm_tokens", "gp_balance"}},
        query_patterns_by_entity={"reactions": {"OWNER_ONLY_QUERY"}},
        app_mode="fintech",
    )
    fintech_reactions = [
        r for r in classified_fintech
        if r.table_name == "/articles/{articleId}/reactions/{userId}" and r.operation == "read"
    ]
    assert any(r.severity == SEVERITY_CRITICAL for r in fintech_reactions)

    # Full discover -> approve in lockfile -> re-discover roundtrip
    results_1, _, _ = discover_and_verify_repository(str(tmp_path), use_ai=False)
    lock_path = str(tmp_path / ".mathguard.yml")
    rules_ref = results_1[0].file_path if results_1 else str(rules_file)
    approve_pattern_in_lockfile(lock_path, rules_ref, "/articles/{articleId}/reactions/{userId}", operation="read")
    approve_pattern_in_lockfile(lock_path, rules_ref, "/tags_catalog/{tagId}", operation="read")
    # Even if an unsafe or sensitive target were approved in the lockfile, real issues stay CRITICAL
    approve_pattern_in_lockfile(lock_path, rules_ref, "/profiles/{profileId}", operation="read")
    approve_pattern_in_lockfile(lock_path, rules_ref, "/notifications/{noteId}", operation="read")

    raw_2, _, bundle_2 = discover_and_verify_repository(str(tmp_path), lockfile_path=lock_path, use_ai=False)
    from mathguard.src.config_loader import get_approved_patterns
    results_2 = classify_results(
        raw_2,
        sensitive_fields_by_entity=bundle_2.sensitive_fields_by_entity,
        approved_patterns=get_approved_patterns(lock_path),
        app_mode="social",
        query_patterns_by_entity=bundle_2.query_patterns_by_entity,
    )
    for approved_path in ("/articles/{articleId}/reactions/{userId}", "/tags_catalog/{tagId}"):
        rs = [r for r in results_2 if r.table_name == approved_path and r.operation == "read"]
        approved_or_unsafe = [r for r in rs if not r.is_safe or r.severity == SEVERITY_APPROVED_PUBLIC_READ]
        assert approved_or_unsafe and all(r.severity == SEVERITY_APPROVED_PUBLIC_READ for r in approved_or_unsafe)

    profiles_after = [r for r in results_2 if r.table_name == "/profiles/{profileId}" and r.operation == "read"]
    assert any(r.severity == SEVERITY_CRITICAL for r in profiles_after)
    notif_after = [r for r in results_2 if r.table_name == "/notifications/{noteId}" and r.operation == "read"]
    assert any(r.severity == SEVERITY_CRITICAL for r in notif_after)


def test_hashing_sha256_injective_and_hash_bound_sender_isolation(tmp_path):
    """Verify hashing.sha256 chains model injectively in Z3 and satisfy Law 2 caller isolation."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function anonHash(roomId) {
      return hashing.sha256(request.auth.uid + '_' + roomId).toHexString().lower();
    }
    match /rooms/{roomId} {
      allow read: if request.auth != null && request.auth.uid in resource.data.members;
      allow create: if request.auth != null && request.resource.data.creatorId == request.auth.uid;
      allow update, delete: if request.auth != null && resource.data.creatorId == request.auth.uid;

      match /messages/{messageId} {
        allow read: if request.auth != null && request.auth.uid in get(/databases/$(database)/documents/rooms/$(roomId)).data.members;
        allow create: if request.auth != null && request.resource.data.senderHash == anonHash(roomId);
        allow delete: if request.auth != null && resource.data.senderHash == anonHash(roomId);
      }

      match /unbounded_msgs/{msgId} {
        allow delete: if request.auth != null;
      }
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_file), auto_laws=True)
    classified = classify_results(results)

    for op in ("create", "delete", "read"):
        msg_res = [
            r for r in classified
            if r.table_name == "/rooms/{roomId}/messages/{messageId}" and r.operation == op
        ]
        assert msg_res, f"Missing result for messages {op}"
        assert all(r.is_safe and r.severity == SEVERITY_SAFE for r in msg_res), f"Expected SAFE for messages {op}: {msg_res}"

    unbounded_del = [
        r for r in classified
        if r.table_name == "/rooms/{roomId}/unbounded_msgs/{msgId}" and r.operation == "delete"
    ]
    assert any(not r.is_safe and r.severity == SEVERITY_CRITICAL for r in unbounded_del)


def test_write_locked_admin_config_read_skips_owner_law_enforces_auth(tmp_path):
    """Verify write-locked non-PII ADMIN_CONFIG reads skip Law 2 per-user ownership while keeping Law 1 auth_gate."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /app_config/permissions {
      allow read: if request.auth != null;
      allow write: if false;
    }
    match /app_config/feature_flags {
      allow read: if true;
      allow write: if false;
    }
    match /app_config/writable_cfg {
      allow read: if request.auth != null;
      allow write: if request.auth != null;
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(
        str(rules_file),
        auto_laws=True,
        repo_context={"entity_classifications": {"permissions": "ADMIN_CONFIG", "feature_flags": "ADMIN_CONFIG", "writable_cfg": "ADMIN_CONFIG"}},
    )
    classified = classify_results(results)

    perm_reads = [r for r in classified if r.table_name == "/app_config/permissions" and r.operation == "read"]
    assert perm_reads and all(r.is_safe and r.severity == SEVERITY_SAFE for r in perm_reads)

    banner_reads = [r for r in classified if r.table_name == "/app_config/feature_flags" and r.operation == "read"]
    assert any(not r.is_safe and "request.auth != null" in (r.invariant_sql or "") for r in banner_reads)

    writable_reads = [r for r in classified if r.table_name == "/app_config/writable_cfg" and r.operation == "read"]
    assert any(not r.is_safe and r.severity == SEVERITY_CRITICAL for r in writable_reads)


def test_numeric_self_quota_and_bounded_self_join_trust_graph(tmp_path):
    """Verify self-quota reads on caller user doc and bounded self-join membership updates clear trust/Law2 checks cleanly."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function canJoinRoom() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('stats_joined_count', 0) < 10;
    }

    match /users/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow create: if request.auth != null && request.auth.uid == userId
                    && !request.resource.data.keys().hasAny(['isAdmin', 'stats_joined_count']);
      allow update: if request.auth != null && request.auth.uid == userId
                    && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'stats_joined_count']);
      allow delete: if false;
    }

    match /rooms/{roomId} {
      allow read: if request.auth != null && (resource.data.get('type', '') == 'public' || request.auth.uid in resource.data.participants);
      allow create: if request.auth != null && request.resource.data.creatorId == request.auth.uid;
      allow update: if request.auth != null && (
        resource.data.creatorId == request.auth.uid ||
        (
          resource.data.get('type', '') == 'public' &&
          canJoinRoom() &&
          request.resource.data.diff(resource.data).affectedKeys().hasOnly(['participants']) &&
          !(request.auth.uid in resource.data.participants) &&
          request.auth.uid in request.resource.data.participants &&
          request.resource.data.participants.hasAll(resource.data.participants) &&
          request.resource.data.participants.size() == resource.data.participants.size() + 1
        )
      );
      allow delete: if request.auth != null && resource.data.creatorId == request.auth.uid;
    }

    match /unsafe_rooms/{roomId} {
      allow read: if request.auth != null;
      allow update: if request.auth != null && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['participants']);
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_file), auto_laws=True)
    classified = classify_results(results)

    trust_escalations = [
        r for r in classified
        if not r.is_safe and (
            "indirect_privilege" in (r.policy_name or "").lower()
            or "indirect privilege" in (r.description or "").lower()
            or "trust_escalation" in (r.target_type or "").lower()
        )
    ]
    assert not trust_escalations, f"Unexpected trust escalation false positives: {trust_escalations}"

    user_res = [r for r in classified if r.table_name == "/users/{userId}"]
    assert user_res and all(r.is_safe and r.severity == SEVERITY_SAFE for r in user_res), f"Expected SAFE for users: {user_res}"

    for op in ("read", "create", "update", "delete"):
        room_res = [r for r in classified if r.table_name == "/rooms/{roomId}" and r.operation == op]
        assert room_res and all(r.is_safe and r.severity == SEVERITY_SAFE for r in room_res), f"Expected SAFE for rooms {op}: {room_res}"

    unsafe_upd = [r for r in classified if r.table_name == "/unsafe_rooms/{roomId}" and r.operation == "update"]
    assert any(not r.is_safe and r.severity == SEVERITY_CRITICAL for r in unsafe_upd)


def test_gated_public_room_messages_and_append_only_catalog_create(tmp_path):
    """Verify public/global gated messages reads and authenticated append-only catalog creates pass while unguarded variants fail."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /rooms/{roomId} {
      allow read: if request.auth != null && (resource.data.get('type', '') == 'global' || request.auth.uid in resource.data.participants);
      allow create: if request.auth != null && request.resource.data.creatorId == request.auth.uid;
      allow update, delete: if request.auth != null && resource.data.creatorId == request.auth.uid;

      match /messages/{msgId} {
        allow read: if request.auth != null && (
          get(/databases/$(database)/documents/rooms/$(roomId)).data.get('type', '') == 'global' ||
          request.auth.uid in get(/databases/$(database)/documents/rooms/$(roomId)).data.participants
        );
        allow create: if request.auth != null && request.resource.data.senderId == request.auth.uid;
      }
    }

    match /unguarded_rooms/{roomId}/messages/{msgId} {
      allow read: if request.auth != null;
      allow write: if false;
    }

    match /shared_tags/{tagId} {
      allow read: if request.auth != null;
      allow create: if request.auth != null;
      allow update, delete: if false;
    }

    match /unauth_catalog/{tagId} {
      allow read: if request.auth != null;
      allow create: if true;
      allow update, delete: if false;
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_file), auto_laws=True)
    classified = classify_results(results)

    room_msg_read = [r for r in classified if r.table_name == "/rooms/{roomId}/messages/{msgId}" and r.operation == "read"]
    assert room_msg_read and all(r.is_safe and r.severity == SEVERITY_SAFE for r in room_msg_read)

    unguarded_msg_read = [r for r in classified if r.table_name == "/unguarded_rooms/{roomId}/messages/{msgId}" and r.operation == "read"]
    assert any(not r.is_safe and r.severity == SEVERITY_CRITICAL for r in unguarded_msg_read)

    tag_creates = [r for r in classified if r.table_name == "/shared_tags/{tagId}" and r.operation == "create"]
    assert tag_creates and all(r.is_safe and r.severity == SEVERITY_SAFE for r in tag_creates)

    tag_reads = [r for r in classified if r.table_name == "/shared_tags/{tagId}" and r.operation == "read"]
    assert tag_reads and all(r.severity != SEVERITY_CRITICAL for r in tag_reads)

    unauth_creates = [r for r in classified if r.table_name == "/unauth_catalog/{tagId}" and r.operation == "create"]
    assert any(not r.is_safe and r.severity == SEVERITY_CRITICAL for r in unauth_creates)


def test_partial_ai_invariant_multibranch_rbac_dropped_when_unrepaired(tmp_path):
    """Partial AI paraphrase omitting RBAC/self-ack branches triggers repair; if still narrow while Universal Laws pass, it is dropped cleanly."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isNotBanned() {
      return get(/databases/$(database)/documents/accounts/$(request.auth.uid)).data.get('isBanned', false) == false;
    }
    function isAdmin() {
      return request.auth.uid in get(/databases/$(database)/documents/settings/rbac).data.adminUids ||
             get(/databases/$(database)/documents/accounts/$(request.auth.uid)).data.get('isAdmin', false) == true;
    }
    function isModerator() {
      return get(/databases/$(database)/documents/accounts/$(request.auth.uid)).data.get('canModerate', false) == true;
    }

    match /settings/rbac {
      allow read: if request.auth != null;
      allow write: if false;
    }

    match /accounts/{accountId} {
      allow read: if request.auth != null && request.auth.uid == accountId;
      allow create: if request.auth != null && request.auth.uid == accountId &&
                    !request.resource.data.keys().hasAny(['isAdmin', 'canModerate', 'isBanned', 'alerts']);
      allow update: if request.auth != null && (
        (request.auth.uid == accountId && isNotBanned() &&
         !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'canModerate', 'isBanned', 'alerts'])) ||
        (request.auth.uid == accountId && isNotBanned() &&
         request.resource.data.diff(resource.data).affectedKeys().hasOnly(['alerts']) &&
         resource.data.get('alerts', []) is list &&
         request.resource.data.get('alerts', null) is list &&
         request.resource.data.get('alerts', []).size() < resource.data.get('alerts', []).size() &&
         resource.data.get('alerts', []).hasAll(request.resource.data.get('alerts', []))) ||
        (isAdmin() && isNotBanned()) ||
        (isModerator() && isNotBanned() &&
         resource.data.get('isAdmin', false) != true &&
         request.resource.data.diff(resource.data).affectedKeys().hasOnly(['alerts', 'isBanned']))
      );
      allow delete: if false;
    }
  }
}
""",
        encoding="utf-8",
    )

    calls = []

    def mock_llm(prompt: str):
        calls.append(prompt)
        if "Actual Security Policy Condition:" in prompt or "repaired_expression" in prompt:
            # Simulate offline / failed repair returning null
            return json.dumps({"repaired_expression": None})
        return json.dumps([
            {
                "id": "inv_accounts_update_partial",
                "file": "firestore.rules",
                "target": "/accounts/{accountId}",
                "operation": "update",
                "plain_english": "Only unbanned owners can update non-privileged fields.",
                "formal_expression": (
                    "request.auth != null && request.auth.uid == accountId && isNotBanned() && "
                    "!request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'canModerate', 'isBanned', 'alerts'])"
                ),
                "evidence": "firestore.rules: allow update",
            }
        ])

    lock_path = str(tmp_path / ".mathguard.yml")
    results, _, _ = discover_and_verify_repository(
        str(tmp_path), lockfile_path=lock_path, use_ai=True, custom_llm_fn=mock_llm
    )
    classified = classify_results(results)

    # 1. Semantic repair MUST have been attempted with the actual policy context
    assert len(calls) >= 2
    assert any("Actual Security Policy Condition:" in p for p in calls[1:])

    # 2. Partial AI paraphrase was dropped; Universal Laws verify accounts update cleanly with zero CRITICAL bugs
    acct_updates = [r for r in classified if r.table_name == "/accounts/{accountId}" and r.operation == "update"]
    assert acct_updates and all(r.is_safe and r.severity == SEVERITY_SAFE for r in acct_updates)

    # 3. Broken AI rule MUST NOT be locked into .mathguard.yml
    cfg = load_lockfile(lock_path)
    ai_update_locked = [
        r for r in cfg.get("rules", [])
        if r.get("target") == "/accounts/{accountId}" and r.get("operation") == "update" and r.get("source") == "AI-INFERRED"
    ]
    assert not ai_update_locked


def test_partial_ai_invariant_semantic_repair_accepted_when_valid(tmp_path):
    """When semantic repair adds the omitted RBAC branch and passes Z3 UNSAT, the repaired AI invariant is locked and verified safe."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /settings/rbac {
      allow read: if request.auth != null;
      allow write: if false;
    }
    match /records/{recordId} {
      allow read: if request.auth != null && resource.data.ownerId == request.auth.uid;
      allow create: if request.auth != null && request.resource.data.ownerId == request.auth.uid;
      allow update: if request.auth != null && (
        resource.data.ownerId == request.auth.uid ||
        request.auth.uid in get(/databases/$(database)/documents/settings/rbac).data.adminUids
      );
      allow delete: if false;
    }
  }
}
""",
        encoding="utf-8",
    )

    def mock_llm(prompt: str):
        if "Actual Security Policy Condition:" in prompt or "repaired_expression" in prompt:
            return json.dumps({
                "repaired_expression": (
                    "request.auth != null && (resource.data.ownerId == request.auth.uid || "
                    "request.auth.uid in get(/databases/$(database)/documents/settings/rbac).data.adminUids)"
                )
            })
        return json.dumps([
            {
                "id": "inv_records_update",
                "file": "firestore.rules",
                "target": "/records/{recordId}",
                "operation": "update",
                "plain_english": "Only record owner can update.",
                "formal_expression": "request.auth != null && resource.data.ownerId == request.auth.uid",
                "evidence": "firestore.rules: allow update",
            }
        ])

    lock_path = str(tmp_path / ".mathguard.yml")
    results, _, _ = discover_and_verify_repository(
        str(tmp_path), lockfile_path=lock_path, use_ai=True, custom_llm_fn=mock_llm
    )
    classified = classify_results(results)

    rec_updates = [r for r in classified if r.table_name == "/records/{recordId}" and r.operation == "update"]
    assert any(r.source == "AI-INFERRED" and r.is_safe and r.severity == SEVERITY_SAFE for r in rec_updates)

    cfg = load_lockfile(lock_path)
    locked_ai = [
        r for r in cfg.get("rules", [])
        if r.get("target") == "/records/{recordId}" and r.get("operation") == "update" and r.get("source") == "AI-INFERRED"
    ]
    assert len(locked_ai) == 1 and "adminUids" in locked_ai[0]["invariant"]


def test_genuine_security_bug_and_domain_invariant_still_critical(tmp_path):
    """Reconciliation never drops genuine Universal Law failures or real missing domain constraints (SQL & Firestore)."""
    # 1. Firestore genuine bug + genuine domain invariant on create
    fb_dir = tmp_path / "fb_repo"
    fb_dir.mkdir()
    (fb_dir / "firestore.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /open_profiles/{profileId} {
      allow read: if request.auth != null && request.auth.uid == profileId;
      allow update: if request.auth != null; // Missing owner check!
    }
    match /wallets/{walletId} {
      allow read: if request.auth != null && request.auth.uid == walletId;
      allow create: if request.auth != null && request.auth.uid == walletId;
    }
  }
}
""",
        encoding="utf-8",
    )

    def mock_fb_llm(prompt: str):
        if "repaired_expression" in prompt:
            return json.dumps({"repaired_expression": None})
        return json.dumps([
            {
                "id": "inv_wallet_zero",
                "file": "firestore.rules",
                "target": "/wallets/{walletId}",
                "operation": "create",
                "plain_english": "New wallets must initialize balance to 0.",
                "formal_expression": "request.resource.data.balance == 0",
                "evidence": "wallet_service: zero initial balance",
            }
        ])

    fb_results, _, _ = discover_and_verify_repository(str(fb_dir), use_ai=True, custom_llm_fn=mock_fb_llm)
    fb_classified = classify_results(fb_results)

    open_upd = [r for r in fb_classified if r.table_name == "/open_profiles/{profileId}" and r.operation == "update"]
    assert any(not r.is_safe and r.severity == SEVERITY_CRITICAL for r in open_upd)

    wallet_crt = [r for r in fb_classified if r.table_name == "/wallets/{walletId}" and r.operation == "create"]
    assert any(r.source == "AI-INFERRED" and not r.is_safe and r.severity == SEVERITY_CRITICAL for r in wallet_crt)

    # 2. SQL: partial RBAC summary dropped, while missing domain invariant (withdraw_amount > 0) stays CRITICAL
    sql_dir = tmp_path / "sql_repo"
    sql_dir.mkdir()
    (sql_dir / "schema.sql").write_text(
        """
CREATE TABLE withdrawals (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL,
    balance INT NOT NULL,
    withdraw_amount INT NOT NULL
);
ALTER TABLE withdrawals ENABLE ROW LEVEL SECURITY;

CREATE POLICY withdrawals_select ON withdrawals
    FOR SELECT
    USING (auth.uid() <> '' AND (user_id = auth.uid() OR current_setting('app.user_role') = 'admin'));

CREATE POLICY withdrawals_insert ON withdrawals
    FOR INSERT
    WITH CHECK (user_id = auth.uid() AND withdraw_amount <= balance);
""",
        encoding="utf-8",
    )

    def mock_sql_llm(prompt: str):
        if "repaired_expression" in prompt:
            return json.dumps({"repaired_expression": None})
        return json.dumps([
            {
                "id": "inv_sql_partial_select",
                "file": "schema.sql",
                "target": "withdrawals",
                "operation": "RLS Policy (SELECT)",
                "plain_english": "Only owner can view withdrawal row.",
                "formal_expression": "user_id = auth.uid()",
                "evidence": "schema.sql",
            },
            {
                "id": "inv_sql_domain_positive",
                "file": "schema.sql",
                "target": "withdrawals",
                "operation": "RLS Policy (INSERT)",
                "plain_english": "Withdraw amount must be strictly positive.",
                "formal_expression": "withdraw_amount > 0 AND withdraw_amount <= balance",
                "evidence": "finance spec: positive withdrawals",
            },
        ])

    sql_results, _, _ = discover_and_verify_repository(str(sql_dir), use_ai=True, custom_llm_fn=mock_sql_llm)
    sql_classified = classify_results(sql_results)

    sel_res = [r for r in sql_classified if r.table_name == "withdrawals" and "SELECT" in (r.target_type or "")]
    assert sel_res and all(r.is_safe and r.severity == SEVERITY_SAFE for r in sel_res)

    ins_res = [r for r in sql_classified if r.table_name == "withdrawals" and "INSERT" in (r.target_type or "")]
    assert any(r.source == "AI-INFERRED" and not r.is_safe and r.severity == SEVERITY_CRITICAL for r in ins_res)


def test_discover_preserves_review_approvals_across_runs(tmp_path):
    """Re-running discover preserves REVIEW approvals (approved, access_pattern, rule_hash, source='REVIEW') unless rule text changes."""
    from mathguard.src.config_loader import approve_pattern_in_lockfile, get_approved_patterns

    rules_file = tmp_path / "firestore.rules"
    initial_read_rule = "true"
    rules_file.write_text(
        f"""rules_version = '2';
service cloud.firestore {{
  match /databases/{{database}}/documents {{
    match /stories/{{storyId}} {{
      allow read: if {initial_read_rule};
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
      allow update, delete: if request.auth != null && resource.data.userId == request.auth.uid;
    }}
  }}
}}
""",
        encoding="utf-8",
    )
    app_dir = tmp_path / "lib"
    app_dir.mkdir()
    (app_dir / "repo.dart").write_text(
        "void f() { FirebaseFirestore.instance.collection('stories').where('userId', isEqualTo: uid).get(); }",
        encoding="utf-8",
    )

    lock_path = str(tmp_path / ".mathguard.yml")
    res_1, _, b_1 = discover_and_verify_repository(str(tmp_path), lockfile_path=lock_path, use_ai=False)
    rules_ref = res_1[0].file_path if res_1 else str(rules_file)
    approve_pattern_in_lockfile(
        lockfile_path=lock_path,
        file_path=rules_ref,
        target="/stories/{storyId}",
        operation="read",
        pattern_type="public_read_owner_write",
        rule_sql=initial_read_rule,
    )

    # Re-run discover with identical rules -> REVIEW approval fields must remain intact
    res_2, _, b_2 = discover_and_verify_repository(str(tmp_path), lockfile_path=lock_path, use_ai=False)
    cfg_2 = load_lockfile(lock_path)
    review_recs = [
        r for r in cfg_2.get("rules", [])
        if r.get("target") == "/stories/{storyId}" and r.get("operation") == "read" and r.get("approved")
    ]
    assert len(review_recs) == 1
    assert review_recs[0]["source"] == "REVIEW"
    assert review_recs[0]["access_pattern"] == "public_read_owner_write"
    assert review_recs[0].get("rule_hash")

    cls_2 = classify_results(
        res_2,
        sensitive_fields_by_entity=b_2.sensitive_fields_by_entity,
        approved_patterns=get_approved_patterns(lock_path),
        app_mode="social",
        query_patterns_by_entity=b_2.query_patterns_by_entity,
    )
    story_reads_2 = [r for r in cls_2 if r.table_name == "/stories/{storyId}" and r.operation == "read" and not r.is_safe]
    assert story_reads_2 and all(r.severity == SEVERITY_APPROVED_PUBLIC_READ for r in story_reads_2)

    # Modify rule text -> hash mismatch invalidates stale approval on next discover
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /stories/{storyId} {
      allow read: if request.auth != null;
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
      allow update, delete: if request.auth != null && resource.data.userId == request.auth.uid;
    }
  }
}
""",
        encoding="utf-8",
    )
    res_3, _, b_3 = discover_and_verify_repository(str(tmp_path), lockfile_path=lock_path, use_ai=False)
    cfg_3 = load_lockfile(lock_path)
    stale_recs = [
        r for r in cfg_3.get("rules", [])
        if r.get("target") == "/stories/{storyId}" and r.get("operation") == "read" and r.get("approved")
    ]
    assert not stale_recs

    cls_3 = classify_results(
        res_3,
        sensitive_fields_by_entity=b_3.sensitive_fields_by_entity,
        approved_patterns=get_approved_patterns(lock_path),
        app_mode="social",
        query_patterns_by_entity=b_3.query_patterns_by_entity,
    )
    story_reads_3 = [r for r in cls_3 if r.table_name == "/stories/{storyId}" and r.operation == "read" and not r.is_safe]
    assert story_reads_3 and all(r.severity == SEVERITY_NEEDS_CONFIRMATION for r in story_reads_3)


def test_nested_conditional_admin_branches_and_untrusted_rejection(tmp_path):
    """Nested admin branches inside outer && guards prove safe while untrusted claims still fail."""
    rules_path = tmp_path / "nested_admin.rules"
    many_flags = " || ".join(f"resource.data.mode == 'm{i}'" for i in range(10))
    many_states = " || ".join(f"resource.data.state == 's{i}'" for i in range(8))
    rules_path.write_text(
        f"""rules_version = '2';
service cloud.firestore {{
  match /databases/{{database}}/documents {{
    function isActiveUser() {{
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isBanned', false) == false;
    }}
    function isStaffAdmin() {{
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isAdmin', false) == true
        || request.auth.uid in get(/databases/$(database)/documents/app_config/permissions).data.adminUids;
    }}

    match /app_config/permissions {{
      allow read: if request.auth != null;
      allow write: if false;
    }}
    match /users/{{userId}} {{
      allow read: if request.auth != null && request.auth.uid == userId;
      allow update: if false;
    }}
    match /items/{{itemId}} {{
      allow read: if request.auth != null;
      allow create: if request.auth != null && isActiveUser() && request.auth.uid == request.resource.data.userId;
      allow update: if request.auth != null && isActiveUser() && (
        (resource.data.get('flag', false) == true && (
          (isStaffAdmin() && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['userId', 'flag'])) ||
          request.resource.data.diff(resource.data).affectedKeys().hasOnly(['views', 'likes'])
        )) ||
        (resource.data.get('flag', false) != true && (
          (request.auth.uid == resource.data.userId && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['userId', 'flag'])) ||
          request.resource.data.diff(resource.data).affectedKeys().hasOnly(['views', 'likes'])
        ))
      );
      allow delete: if request.auth != null && isActiveUser() && (
        (resource.data.get('flag', false) == true && isStaffAdmin()) ||
        (resource.data.get('flag', false) != true && request.auth.uid == resource.data.userId)
      );
    }}
    match /deep_items/{{docId}} {{
      allow delete: if request.auth != null && ({many_flags}) && ({many_states}) && (
        (resource.data.get('flag', false) == true && isStaffAdmin()) ||
        (resource.data.get('flag', false) != true && request.auth.uid == resource.data.userId)
      );
    }}
    match /untrusted_items/{{docId}} {{
      allow delete: if request.auth != null && (
        resource.data.get('isAdmin', false) == true ||
        request.auth.uid == resource.data.userId
      );
    }}
  }}
}}
""",
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_path), auto_laws=True)

    # 1. Nested admin-branched create/update/delete on /items/{itemId} MUST all prove SAFE
    for op in ("create", "update", "delete"):
        op_res = [r for r in results if r.table_name == "/items/{itemId}" and r.operation == op]
        assert op_res, f"Expected verification results for /items/{{itemId}} {op}"
        assert all(r.is_safe for r in op_res), f"Unexpected failure on /items/{{itemId}} {op}: {op_res}"

    # 2. Because write/update/delete are safe, /items/{itemId} read MUST NOT trip Safety Lock CRITICAL
    classified = classify_results(
        results,
        query_patterns_by_entity={"items": {"has_shared_feed": True, "has_author_filtered": False}},
    )
    item_reads = [r for r in classified if r.table_name == "/items/{itemId}" and r.operation == "read" and not r.is_safe]
    assert item_reads
    assert all(r.severity == SEVERITY_NEEDS_CONFIRMATION for r in item_reads)
    assert all("Safety Lock Tripped" not in (r.classification_reason or "") for r in item_reads)

    # 3. High branch-count deep nesting (>48 cross-product branches) STILL extracts trusted admin predicates
    deep_del = [r for r in results if r.table_name == "/deep_items/{docId}" and r.operation == "delete"]
    assert deep_del and all(r.is_safe for r in deep_del)

    # 4. Self-asserted untrusted `resource.data.isAdmin` MUST still be rejected as CRITICAL
    untrusted_del = [r for r in classified if r.table_name == "/untrusted_items/{docId}" and r.operation == "delete"]
    assert any(not r.is_safe and r.severity == SEVERITY_CRITICAL for r in untrusted_del)


def test_stale_auto_law_in_lockfile_skipped_when_auto_laws_enabled(tmp_path):
    """Stale AUTO-LAW:* lockfile entries are skipped when auto_laws=True, while LOCKFILE/AI-INFERRED stay active."""
    rules_path = tmp_path / "app.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isStaffAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isAdmin', false) == true;
    }
    match /users/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow write: if false;
    }
    match /records/{recId} {
      allow delete: if request.auth != null && (
        (resource.data.get('flag', false) == true && isStaffAdmin()) ||
        (resource.data.get('flag', false) != true && request.auth.uid == resource.data.userId)
      );
    }
  }
}
""",
        encoding="utf-8",
    )

    lock_path = tmp_path / ".mathguard.yml"
    save_lockfile(
        str(lock_path),
        [
            {
                "file": str(rules_path),
                "target": "/records/{recId}",
                "operation": "delete",
                "invariant": "request.auth.uid == resource.data.userId",
                "source": "AUTO-LAW: tenant_isolation",
                "description": "Stale AUTO-LAW cached before admin branch was added",
                "enabled": True,
            },
            {
                "file": str(rules_path),
                "target": "/records/{recId}",
                "operation": "delete",
                "invariant": "request.auth != null",
                "source": "LOCKFILE",
                "description": "Custom locked auth requirement",
                "enabled": True,
            },
            {
                "file": str(rules_path),
                "target": "/records/{recId}",
                "operation": "delete",
                "invariant": "request.auth != null && ((resource.data.get('flag', false) == true && isStaffAdmin()) || request.auth.uid == resource.data.userId)",
                "source": "AI-INFERRED",
                "description": "Valid locked AI invariant",
                "enabled": True,
            },
        ],
    )

    # Direct call without skip_auto_laws returns all 3; skip_auto_laws=True filters stale AUTO-LAW only
    all_specs = get_locked_invariants_for_file(str(rules_path), str(lock_path))
    assert len(all_specs) == 3
    non_auto_specs = get_locked_invariants_for_file(str(rules_path), str(lock_path), skip_auto_laws=True)
    assert [s.source for s in non_auto_specs] == ["LOCKFILE", "AI-INFERRED"]

    # verify_firebase_file(auto_laws=True) skips stale AUTO-LAW, uses fresh AUTO-LAW + LOCKFILE + AI-INFERRED
    results = verify_firebase_file(str(rules_path), auto_laws=True, lockfile_path=str(lock_path))
    rec_del = [r for r in results if r.table_name == "/records/{recId}" and r.operation == "delete"]
    assert rec_del
    assert all(r.is_safe for r in rec_del), f"Stale AUTO-LAW leaked failure: {rec_del}"
    sources = {r.source for r in rec_del}
    assert "LOCKFILE" in sources
    assert "AI-INFERRED" in sources
    assert "AUTO-LAW: tenant_isolation" in sources

    # SQL equivalent: stale AUTO-LAW:* lockfile entry must not override fresh Universal Law synthesis
    sql_path = tmp_path / "policy.sql"
    sql_path.write_text(
        """CREATE TABLE notes (id uuid PRIMARY KEY, user_id text);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_sel ON notes FOR SELECT USING ((auth.uid() IS NOT NULL AND auth.uid() <> '' AND user_id = auth.uid()) OR auth.role() = 'admin');
""",
        encoding="utf-8",
    )
    sql_lock = tmp_path / ".mathguard.sql.yml"
    save_lockfile(
        str(sql_lock),
        [
            {
                "file": str(sql_path),
                "target": "notes",
                "operation": "RLS Policy (SELECT) (USING)",
                "invariant": "user_id = auth.uid()",
                "source": "AUTO-LAW: tenant_isolation",
                "description": "Stale SQL AUTO-LAW before admin role was added",
                "enabled": True,
            },
        ],
    )
    sql_results = verify_file(str(sql_path), auto_laws=True, lockfile_path=str(sql_lock))
    assert sql_results and all(r.is_safe for r in sql_results)

