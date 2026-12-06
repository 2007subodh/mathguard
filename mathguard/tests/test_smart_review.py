"""Unit and Integration Tests for MathGuard Smart Review & False Positive Prevention.

Tests:
1. 3-tier severity classification (CRITICAL, NEEDS_CONFIRMATION, APPROVED_PUBLIC_READ, SAFE).
2. Mixed Public/Private Field Leak detection.
3. Mandatory Safety Lock (Z3 enforces owner-locked write/delete even if read is public).
4. Zero-YAML lockfile approval workflow.
5. Codebase sensitive-field scanning across Dart and Firestore rules.
6. Vibecoder Auto-Fix Advisor guidance and AI prompt generation.
"""

import os
import shutil
import tempfile
import pytest

from mathguard.src.verifier import VerificationResult, verify_file
from mathguard.src.policy_classifier import (
    SEVERITY_CRITICAL,
    SEVERITY_NEEDS_CONFIRMATION,
    SEVERITY_APPROVED_PUBLIC_READ,
    SEVERITY_SAFE,
    classify_result,
    classify_results,
)
from mathguard.src.repo_scanner import (
    normalize_entity_name,
    scan_sensitive_fields_per_collection,
)
from mathguard.src.config_loader import (
    approve_pattern_in_lockfile,
    get_approved_patterns,
    load_lockfile,
)
from mathguard.src.fix_advisor import generate_fix_advice


SAMPLE_SOCIAL_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "examples",
    "sample_social_app",
)


def test_normalize_entity_name():
    assert normalize_entity_name("/flashes/{flashId}") == "flashes"
    assert normalize_entity_name("/databases/{database}/documents/users/{userId}") == "users"
    assert normalize_entity_name("public.users") == "users"
    assert normalize_entity_name("stories_buggy") == "stories_buggy"
    assert normalize_entity_name("") == ""


def test_sensitive_field_scanner_detects_dart_and_rules():
    sensitive_map = scan_sensitive_fields_per_collection(SAMPLE_SOCIAL_DIR)

    # users collection should have email and walletBalance detected from profile_service.dart
    assert "users" in sensitive_map
    fields_found = {f.lower() for f in sensitive_map["users"]}
    assert "email" in fields_found
    assert any("wallet" in f for f in fields_found)

    # flashes collection should have ZERO sensitive fields
    flashes_fields = sensitive_map.get("flashes", set())
    assert len(flashes_fields) == 0


def test_access_pattern_classification_tiers():
    # 1. Safe target
    safe_result = VerificationResult(
        file_path="firestore.rules",
        table_name="/users/{userId}",
        target_type="Firestore Rule (write)",
        policy_name="allow write",
        policy_sql="request.auth.uid == userId",
        invariant_sql="request.auth.uid == userId",
        is_safe=True,
        status="PROVEN SAFE (UNSAT)",
        solve_time_ms=1.0,
    )
    sev, reason, _ = classify_result(safe_result)
    assert sev == SEVERITY_SAFE

    # 2. Cross-user write bug -> ALWAYS CRITICAL
    write_bug = VerificationResult(
        file_path="firestore.rules",
        table_name="/stories_buggy/{storyId}",
        target_type="Firestore Rule (write)",
        policy_name="allow write",
        policy_sql="true",
        invariant_sql="request.auth.uid == authorId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.5,
    )
    sev, reason, _ = classify_result(write_bug)
    assert sev == SEVERITY_CRITICAL
    assert "Cross-user modification" in reason

    # 3. Explicitly sensitive entity (e.g. wallets) -> CRITICAL
    wallet_read = VerificationResult(
        file_path="firestore.rules",
        table_name="/wallets/{walletId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="true",
        invariant_sql="request.auth.uid == walletId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.2,
    )
    sev, reason, _ = classify_result(wallet_read)
    assert sev == SEVERITY_CRITICAL
    assert "sensitive" in reason.lower()

    # 4. Social read without sensitive fields -> NEEDS_CONFIRMATION
    social_read = VerificationResult(
        file_path="firestore.rules",
        table_name="/flashes/{flashId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="true",
        invariant_sql="request.auth.uid == authorId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.2,
    )
    sev, reason, _ = classify_result(social_read, sensitive_fields_by_entity={"flashes": set()})
    assert sev == SEVERITY_NEEDS_CONFIRMATION
    assert "Cross-user READ allowed on 'flashes'" in reason


def test_mixed_public_private_field_leak_critical():
    # Public read on /users/{userId}, but Dart writes 'email' and 'walletBalance'
    mixed_result = VerificationResult(
        file_path="firestore.rules",
        table_name="/users/{userId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="true",
        invariant_sql="request.auth.uid == userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.5,
    )
    sev, reason, leaked = classify_result(
        mixed_result,
        sensitive_fields_by_entity={"users": {"email", "walletBalance"}},
    )
    assert sev == SEVERITY_CRITICAL
    assert "Mixed Public/Private Field Leak" in reason
    assert leaked is not None
    assert "email" in leaked


def test_mandatory_safety_lock_unlocked_write_fails():
    # User tries to approve public read on stories_buggy, but companion write is NOT safe!
    stories_read = VerificationResult(
        file_path="firestore.rules",
        table_name="/stories_buggy/{storyId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="true",
        invariant_sql="request.auth.uid == authorId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.1,
    )
    approved = {
        "/stories_buggy/{storyId}": {
            "approved": True,
            "access_pattern": "public_read_owner_write",
        }
    }
    # If companion_write_safe is False, safety lock triggers!
    sev, reason, _ = classify_result(
        stories_read,
        approved_patterns=approved,
        companion_write_safe=False,
    )
    assert sev == SEVERITY_CRITICAL
    assert "Safety Lock Tripped" in reason


def test_approved_public_read_transition():
    # When flashes read is approved and companion write is verified safe
    flashes_read = VerificationResult(
        file_path="firestore.rules",
        table_name="/flashes/{flashId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="true",
        invariant_sql="request.auth.uid == authorId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
    )
    approved = {
        "/flashes/{flashId}": {
            "approved": True,
            "access_pattern": "public_read_owner_write",
        }
    }
    sev, reason, _ = classify_result(
        flashes_read,
        approved_patterns=approved,
        companion_write_safe=True,
    )
    assert sev == SEVERITY_APPROVED_PUBLIC_READ
    assert "Approved public/social read pattern" in reason


def test_lockfile_approval_persistence():
    temp_dir = tempfile.mkdtemp()
    try:
        lock_path = os.path.join(temp_dir, ".mathguard.yml")
        approve_pattern_in_lockfile(
            lockfile_path=lock_path,
            file_path="firebase/firestore.rules",
            target="/flashes/{flashId}",
            operation="read",
            pattern_type="public_read_owner_write",
        )
        patterns = get_approved_patterns(lock_path)
        assert "/flashes/{flashId}" in patterns
        assert patterns["/flashes/{flashId}"]["access_pattern"] == "public_read_owner_write"
        assert patterns["/flashes/{flashId}"]["approved"] is True
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def test_fix_advisor_generates_actionable_advice():
    # 1. Mixed leak advice
    res_mixed = VerificationResult(
        file_path="firestore.rules",
        table_name="/users/{userId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="true",
        invariant_sql="request.auth.uid == userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
    )
    advice = generate_fix_advice(res_mixed, sensitive_fields=["email", "walletBalance"])
    assert advice.category == "MIXED_PUBLIC_PRIVATE_LEAK"
    assert "Split into Public and Private Collections" in advice.suggested_fix_code
    assert "Separate sensitive fields" in advice.ai_prompt

    # 2. Write bug advice
    res_write = VerificationResult(
        file_path="firestore.rules",
        table_name="/stories_buggy/{storyId}",
        target_type="Firestore Rule (write)",
        policy_name="allow write",
        policy_sql="true",
        invariant_sql="request.auth.uid == authorId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
    )
    advice_write = generate_fix_advice(res_write)
    assert advice_write.category == "CROSS_USER_WRITE"
    assert "request.auth.uid" in advice_write.suggested_fix_code
    assert "Ensure users can only write" in advice_write.ai_prompt


def test_full_pipeline_on_sample_social_app():
    rules_file = os.path.join(SAMPLE_SOCIAL_DIR, "firebase", "firestore.rules")
    raw_results = verify_file(rules_file, auto_laws=True)
    assert len(raw_results) > 0

    sensitive_map = scan_sensitive_fields_per_collection(SAMPLE_SOCIAL_DIR)
    classified = classify_results(raw_results, sensitive_fields_by_entity=sensitive_map)

    severities = {r.table_name: r.severity for r in classified}
    # /users/{userId} read MUST be CRITICAL because of email + walletBalance
    users_read = next(r for r in classified if r.table_name == "/users/{userId}" and "read" in r.target_type)
    assert users_read.severity == SEVERITY_CRITICAL
    assert users_read.sensitive_fields_leaked is not None
    assert "email" in users_read.sensitive_fields_leaked

    # /stories_buggy/{storyId} write MUST be CRITICAL
    stories_write = next(r for r in classified if r.table_name == "/stories_buggy/{storyId}" and "write" in r.target_type)
    assert stories_write.severity == SEVERITY_CRITICAL

    # /flashes/{flashId} read MUST be NEEDS_CONFIRMATION (no sensitive fields)
    flashes_read = next(r for r in classified if r.table_name == "/flashes/{flashId}" and "read" in r.target_type)
    assert flashes_read.severity == SEVERITY_NEEDS_CONFIRMATION
