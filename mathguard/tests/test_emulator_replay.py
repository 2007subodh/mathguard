"""Unit and live Firestore Emulator integration tests for MathGuard Hybrid Exploit Replay."""

import io
import os
import sys
import pytest

mathguard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(mathguard_dir)
for p in (mathguard_dir, parent_dir):
    if p not in sys.path:
        sys.path.insert(0, p)

from mathguard import main as cli_main
from mathguard.src.emulator_runner import (
    REPLAY_BLOCKED_BY_ENGINE,
    REPLAY_CONFIRMED_EXPLOIT,
    REPLAY_ERROR,
    REPLAY_SKIPPED,
    _extract_rules_metadata,
    ensure_firestore_harness_ready,
    replay_verification_results,
    translate_counterexample_to_firestore_case,
)
from mathguard.src.policy_classifier import (
    SEVERITY_CRITICAL,
    SEVERITY_NEEDS_CONFIRMATION,
    SEVERITY_SAFE,
    classify_results,
)
from mathguard.src.verifier import VerificationResult, verify_file


def test_translate_counterexample_auth_empty_uid_wildcards_and_nested_maps(tmp_path):
    """Non-empty auth UID remapping, wildcard segments, {document=**}, and nested .get paths translate cleanly."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /accounts/{accountId}/feed/{document=**} {
      allow read: if request.auth != null && get(/databases/$(database)/documents/accounts/$(request.auth.uid)).data.get(['stats', 'tuned_in'], 0) < 100;
    }
  }
}
""",
        encoding="utf-8",
    )
    meta = _extract_rules_metadata(str(rules_file))
    res = VerificationResult(
        file_path=str(rules_file),
        table_name="/accounts/{accountId}/feed/{document=**}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="request.auth != null && get(/databases/$(database)/documents/accounts/$(request.auth.uid)).data.get(['stats', 'tuned_in'], 0) < 100",
        invariant_sql="request.auth.uid == accountId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="read",
        counterexample={
            "auth_is_authenticated": True,
            "auth_uid": "",
            "path_accountId": "owner_1",
            "path_document": "post_9",
            "ref_accounts_request_auth_uid_stats_tuned_in": 5,
        },
    )

    tc, skip_reason = translate_counterexample_to_firestore_case(res, meta, case_id="0")
    assert skip_reason is None and tc is not None
    assert tc["target_path"] == "accounts/owner_1/feed/post_9"
    assert tc["collection_path"] == "accounts/owner_1/feed"
    assert tc["auth"] is not None
    assert tc["auth"]["uid"] != "" and tc["auth"]["uid"] != "owner_1"

    seed_map = {s["path"]: s["data"] for s in tc["seed_docs"]}
    caller_doc_path = f"accounts/{tc['auth']['uid']}"
    assert caller_doc_path in seed_map
    assert seed_map[caller_doc_path]["stats"]["tuned_in"] == 5

    # Unauthenticated counterexample translates to auth=None
    unauth_res = VerificationResult(
        file_path=str(rules_file),
        table_name="/accounts/{accountId}/feed/{document=**}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="true",
        invariant_sql="request.auth != null",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="read",
        counterexample={
            "auth_is_authenticated": False,
            "auth_uid": "",
            "path_accountId": "owner_1",
        },
    )
    tc_unauth, _ = translate_counterexample_to_firestore_case(unauth_res, meta, case_id="1")
    assert tc_unauth is not None
    assert tc_unauth["auth"] is None


def test_translate_counterexample_create_update_diff_lists_and_refs(tmp_path):
    """Create omits existing target doc and respects new_has_*; update builds diff payload and ref seeds."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /settings/rbac {
      allow read: if request.auth != null;
      allow write: if false;
    }
    match /rooms/{roomId} {
      allow create: if request.auth != null && !request.resource.data.keys().hasAny(['isAdmin']);
      allow update: if request.auth != null && (
        request.auth.uid in get(/databases/$(database)/documents/settings/rbac).data.adminUids ||
        request.auth.uid in resource.data.members
      );
    }
  }
}
""",
        encoding="utf-8",
    )
    meta = _extract_rules_metadata(str(rules_file))

    # 1. Create must NOT pre-seed target path and must omit new_has_isAdmin=False
    create_res = VerificationResult(
        file_path=str(rules_file),
        table_name="/rooms/{roomId}",
        target_type="Firestore Rule (create)",
        policy_name="allow create",
        policy_sql="request.auth != null && !request.resource.data.keys().hasAny(['isAdmin'])",
        invariant_sql="request.resource.data.ownerId == request.auth.uid",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="create",
        counterexample={
            "auth_is_authenticated": True,
            "auth_uid": "attacker_b",
            "path_roomId": "room_1",
            "new_has_isAdmin": False,
            "new_has_title": True,
            "new_title": "hi",
            "new_ownerId": "victim_a",
        },
    )
    tc_create, _ = translate_counterexample_to_firestore_case(create_res, meta, case_id="c1")
    assert tc_create is not None
    assert not any(sd["path"] == "rooms/room_1" for sd in tc_create["seed_docs"])
    assert "isAdmin" not in tc_create["payload"]
    assert tc_create["payload"]["title"] == "hi"
    assert tc_create["payload"]["ownerId"] == "victim_a"

    # 2. Update reconstructs array membership + cross-resource ref docs + changed_* diff payload
    update_res = VerificationResult(
        file_path=str(rules_file),
        table_name="/rooms/{roomId}",
        target_type="Firestore Rule (update)",
        policy_name="allow update",
        policy_sql="request.auth != null && (request.auth.uid in get(/databases/$(database)/documents/settings/rbac).data.adminUids || request.auth.uid in resource.data.members)",
        invariant_sql="request.auth.uid == resource.data.ownerId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="update",
        counterexample={
            "auth_is_authenticated": True,
            "auth_uid": "mod_b",
            "path_roomId": "room_1",
            "doc_ownerId": "owner_a",
            "doc_has_ownerId": True,
            "in_auth_uid_in_doc_members": True,
            "in_auth_uid_in_ref_settings_rbac_adminUids": True,
            "changed_title": True,
            "doc_has_title": True,
            "doc_title": "old",
            "new_title": "old",
        },
    )
    tc_upd, _ = translate_counterexample_to_firestore_case(update_res, meta, case_id="u1")
    assert tc_upd is not None
    seed_map = {sd["path"]: sd["data"] for sd in tc_upd["seed_docs"]}
    assert "rooms/room_1" in seed_map
    assert "mod_b" in seed_map["rooms/room_1"]["members"]
    assert "settings/rbac" in seed_map
    assert "mod_b" in seed_map["settings/rbac"]["adminUids"]
    assert tc_upd["payload"]["title"] != seed_map["rooms/room_1"]["title"]


def test_translate_skips_storage_and_missing_counterexamples(tmp_path):
    """Storage rules and structural findings without counterexamples report REPLAY_SKIPPED honestly."""
    storage_file = tmp_path / "storage.rules"
    storage_file.write_text("rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{allPaths=**} { allow read, write: if false; } } }", encoding="utf-8")

    st_res = VerificationResult(
        file_path=str(storage_file),
        table_name="/{allPaths=**}",
        target_type="Storage Rule (read)",
        policy_name="allow read",
        policy_sql="true",
        invariant_sql="request.auth != null",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="read",
        counterexample={"auth_is_authenticated": False, "storage_doc_size": 0},
    )
    structural_res = VerificationResult(
        file_path=str(tmp_path / "firestore.rules"),
        table_name="/users/{userId}",
        target_type="Cross-Resource Trust Vulnerability",
        policy_name="allow update",
        policy_sql="true",
        invariant_sql="no_client_tamper",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=0.1,
        operation="trust_escalation",
        counterexample=None,
    )
    (tmp_path / "firestore.rules").write_text("rules_version = '2'; service cloud.firestore { match /databases/{d}/documents { match /users/{u} { allow read: if true; } } }", encoding="utf-8")

    replay_verification_results([st_res, structural_res])
    assert st_res.replay_status == REPLAY_SKIPPED
    assert structural_res.replay_status == REPLAY_SKIPPED


def test_classifier_and_safety_lock_respect_replay_statuses():
    """BLOCKED_BY_ENGINE downgrades to SAFE and avoids Safety Lock; CONFIRMED/SKIPPED/ERROR keep Z3 severity."""
    # False-alarm write contradicted by real engine MUST NOT stay CRITICAL or trip Safety Lock on read!
    blocked_write = VerificationResult(
        file_path="firestore.rules",
        table_name="/stories/{storyId}",
        target_type="Firestore Rule (update)",
        policy_name="allow update",
        policy_sql="request.auth != null",
        invariant_sql="request.auth.uid == resource.data.userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=2.0,
        operation="update",
        replay_status=REPLAY_BLOCKED_BY_ENGINE,
        replay_details="Firestore Emulator denied UPDATE (permission-denied)",
    )
    social_read = VerificationResult(
        file_path="firestore.rules",
        table_name="/stories/{storyId}",
        target_type="Firestore Rule (read)",
        policy_name="allow read",
        policy_sql="request.auth != null",
        invariant_sql="request.auth.uid == resource.data.userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=2.0,
        operation="read",
        replay_status=REPLAY_CONFIRMED_EXPLOIT,
        replay_details="Firestore Emulator allowed GET",
    )
    confirmed_write = VerificationResult(
        file_path="firestore.rules",
        table_name="/notes/{noteId}",
        target_type="Firestore Rule (update)",
        policy_name="allow update",
        policy_sql="request.auth != null",
        invariant_sql="request.auth.uid == resource.data.userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=2.0,
        operation="update",
        replay_status=REPLAY_CONFIRMED_EXPLOIT,
        replay_details="Firestore Emulator allowed UPDATE",
    )
    errored_write = VerificationResult(
        file_path="firestore.rules",
        table_name="/comments/{commentId}",
        target_type="Firestore Rule (delete)",
        policy_name="allow delete",
        policy_sql="request.auth != null",
        invariant_sql="request.auth.uid == resource.data.userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=2.0,
        operation="delete",
        replay_status=REPLAY_ERROR,
        replay_details="Timeout starting emulator",
    )
    skipped_write = VerificationResult(
        file_path="schema.sql",
        table_name="invoices",
        target_type="RLS Policy (UPDATE)",
        policy_name="inv_upd",
        policy_sql="true",
        invariant_sql="user_id = auth.uid()",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=2.0,
        operation="UPDATE",
        replay_status=REPLAY_SKIPPED,
        replay_details="No Postgres DSN",
    )

    classified = classify_results(
        [blocked_write, social_read, confirmed_write, errored_write, skipped_write],
        app_mode="social",
        query_patterns_by_entity={"stories": {"OWNER_ONLY_QUERY"}},
    )
    assert blocked_write.severity == SEVERITY_SAFE
    assert "Blocked by real engine during replay; Z3 static approximation overridden" in (blocked_write.classification_reason or "")
    # Safety Lock did NOT trip on /stories/{storyId} read because blocked_write was overridden
    assert social_read.severity == SEVERITY_NEEDS_CONFIRMATION
    assert confirmed_write.severity == SEVERITY_CRITICAL
    assert errored_write.severity == SEVERITY_CRITICAL
    assert skipped_write.severity == SEVERITY_CRITICAL


def test_batched_replay_called_once_per_file(tmp_path):
    """replay_verification_results executes all SAT cases for a file in a single batch call."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /a/{id} { allow read: if true; allow write: if request.auth != null; }
  }
}
""",
        encoding="utf-8",
    )
    r1 = VerificationResult(
        file_path=str(rules_file), table_name="/a/{id}", target_type="Firestore Rule (read)",
        policy_name="allow read", policy_sql="true", invariant_sql="request.auth != null",
        is_safe=False, status="BUG FOUND (SAT)", solve_time_ms=1.0, operation="read",
        counterexample={"auth_is_authenticated": False, "path_id": "1"},
    )
    r2 = VerificationResult(
        file_path=str(rules_file), table_name="/a/{id}", target_type="Firestore Rule (write)",
        policy_name="allow write", policy_sql="request.auth != null", invariant_sql="request.auth.uid == id",
        is_safe=False, status="BUG FOUND (SAT)", solve_time_ms=1.0, operation="write",
        counterexample={"auth_is_authenticated": True, "auth_uid": "B", "path_id": "A"},
    )
    safe_r = VerificationResult(
        file_path=str(rules_file), table_name="/safe/{id}", target_type="Firestore Rule (read)",
        policy_name="allow read", policy_sql="request.auth.uid == id", invariant_sql="request.auth.uid == id",
        is_safe=True, status="PROVEN SAFE (UNSAT)", solve_time_ms=1.0, operation="read",
    )

    batch_calls = []

    def fake_batch(fpath, cases):
        batch_calls.append((fpath, cases))
        return {
            cases[0]["case_id"]: (REPLAY_CONFIRMED_EXPLOIT, "allowed unauth GET"),
            cases[1]["case_id"]: (REPLAY_BLOCKED_BY_ENGINE, "denied WRITE"),
        }, None

    replay_verification_results([r1, r2, safe_r], firestore_batch_fn=fake_batch)
    assert len(batch_calls) == 1
    assert len(batch_calls[0][1]) == 2
    assert r1.replay_status == REPLAY_CONFIRMED_EXPLOIT
    assert r2.replay_status == REPLAY_BLOCKED_BY_ENGINE
    assert safe_r.replay_status is None


def test_postgres_replay_skips_cleanly_when_unavailable(tmp_path, monkeypatch):
    """SQL SAT counterexamples mark REPLAY_SKIPPED cleanly when no Postgres DSN is configured."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("MATHGUARD_PG_DSN", raising=False)
    sql_file = tmp_path / "schema.sql"
    sql_file.write_text("CREATE TABLE t (id INT, user_id TEXT); ALTER TABLE t ENABLE ROW LEVEL SECURITY;", encoding="utf-8")

    sql_res = VerificationResult(
        file_path=str(sql_file),
        table_name="t",
        target_type="RLS Policy (SELECT)",
        policy_name="p",
        policy_sql="true",
        invariant_sql="user_id = auth.uid()",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="SELECT",
        counterexample={"user_id": "A", "session_auth_uid": "B"},
    )
    replay_verification_results([sql_res])
    assert sql_res.replay_status == REPLAY_SKIPPED
    assert "PostgreSQL" in (sql_res.replay_details or "")


def test_cli_verify_summary_and_panel_with_mocked_replay(tmp_path, monkeypatch):
    """CLI verify --replay prints [VERIFIED IN REAL EMULATOR] and False Alarms Caught by Replay."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /open_notes/{noteId} {
      allow read: if request.auth != null && request.auth.uid == noteId;
      allow update: if request.auth != null;
    }
    match /approx_notes/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow create: if request.auth != null;
    }
  }
}
""",
        encoding="utf-8",
    )

    import mathguard.src.emulator_runner as er

    def fake_replay(results, **_kwargs):
        for r in results:
            if not r.is_safe and r.table_name == "/open_notes/{noteId}":
                r.replay_status = REPLAY_CONFIRMED_EXPLOIT
                r.replay_details = "Allowed update by attacker"
            elif not r.is_safe and r.table_name == "/approx_notes/{userId}":
                r.replay_status = REPLAY_BLOCKED_BY_ENGINE
                r.replay_details = "Denied create by engine"
        return results

    monkeypatch.setattr(er, "replay_verification_results", fake_replay)
    if "src.emulator_runner" in sys.modules:
        monkeypatch.setattr(sys.modules["src.emulator_runner"], "replay_verification_results", fake_replay)
    elif hasattr(cli_main, "src") and hasattr(cli_main.src, "emulator_runner"):
        monkeypatch.setattr(cli_main.src.emulator_runner, "replay_verification_results", fake_replay)
    else:
        import importlib
        try:
            src_er = importlib.import_module("src.emulator_runner")
            monkeypatch.setattr(src_er, "replay_verification_results", fake_replay)
        except ImportError:
            pass

    buf = io.StringIO()
    from rich.console import Console
    monkeypatch.setattr(cli_main, "console", Console(file=buf, force_terminal=False, width=200))
    ec = cli_main.run_verification([str(rules_file)], auto_laws=True, replay=True)
    out = buf.getvalue()
    assert ec == 0
    assert "VERIFIED IN REAL EMULATOR" in out
    assert "False Alarms Caught by Replay" in out
    assert "1 Blocked by Engine (False Alarms Caught)" in out


def test_real_firestore_emulator_end_to_end_replay(tmp_path):
    """Boots real Firebase Firestore Emulator to distinguish confirmed exploits from static Z3 approximations."""
    ready, reason = ensure_firestore_harness_ready(auto_install=False)
    if not ready:
        pytest.skip(f"Firestore Emulator prerequisites unavailable: {reason}")

    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /open_profiles/{profileId} {
      allow read: if request.auth != null && request.auth.uid == profileId;
      allow update: if request.auth != null;
    }
    match /scoped_items/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow create: if request.auth != null &&
                    request.resource.data.code.matches('^' + request.auth.uid + '$') &&
                    request.resource.data.code.matches('^' + userId + '$');
    }
  }
}
""",
        encoding="utf-8",
    )

    results = verify_file(str(rules_file), auto_laws=True, replay=True)
    classified = classify_results(results)

    open_upd = [r for r in classified if r.table_name == "/open_profiles/{profileId}" and r.operation == "update"]
    assert any(
        r.replay_status == REPLAY_CONFIRMED_EXPLOIT and r.severity == SEVERITY_CRITICAL
        for r in open_upd
    ), f"Expected CONFIRMED_EXPLOIT on open_profiles update, got: {open_upd}"

    scoped_crt = [r for r in classified if r.table_name == "/scoped_items/{userId}" and r.operation == "create"]
    assert scoped_crt and any(
        r.replay_status == REPLAY_BLOCKED_BY_ENGINE
        for r in scoped_crt
    ) and all(
        r.severity == SEVERITY_SAFE for r in scoped_crt
    ), f"Expected BLOCKED_BY_ENGINE -> SAFE on scoped_items create, got: {scoped_crt}"
