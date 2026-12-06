"""Unit and live Firestore Emulator integration tests for MathGuard App-Flow Compatibility."""

import os
import sys
import pytest

mathguard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(mathguard_dir)
for p in (mathguard_dir, parent_dir):
    if p not in sys.path:
        sys.path.insert(0, p)

from mathguard import main as cli_main
from mathguard.src.app_flow_extractor import (
    COMPAT_BROKEN,
    COMPAT_PASS,
    COMPAT_SKIPPED,
    AppFlowSpec,
    extract_app_flows,
)
from mathguard.src.emulator_runner import (
    REPLAY_BLOCKED_BY_ENGINE,
    REPLAY_CONFIRMED_EXPLOIT,
    ensure_firestore_harness_ready,
    run_app_compatibility_suite,
    run_hybrid_emulator_pass,
)
from mathguard.src.verifier import VerificationResult


def _patch_dual_module(monkeypatch, suffix: str, attr: str, value):
    """Patches both mathguard.src.<suffix> and src.<suffix> when main.py imports src.* directly."""
    import importlib

    mod_mg = importlib.import_module(f"mathguard.src.{suffix}")
    monkeypatch.setattr(mod_mg, attr, value)
    try:
        mod_src = importlib.import_module(f"src.{suffix}")
        if mod_src is not mod_mg:
            monkeypatch.setattr(mod_src, attr, value)
    except ImportError:
        pass


def _write_sample_rules(tmp_path) -> str:
    rules_path = tmp_path / "firestore.rules"
    rules_path.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow get: if request.auth != null;
      allow create, update: if request.auth != null && request.auth.uid == userId;
      match /activity_feed/{notifId} {
        allow list, get: if request.auth != null && request.auth.uid == userId;
      }
    }
    match /posts/{postId} {
      allow get, list: if request.auth != null;
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
      allow update: if request.auth != null && (
        request.resource.data.diff(resource.data).affectedKeys().hasOnly(['stats', 'updatedAt']) ||
        resource.data.userId == request.auth.uid
      );
      allow delete: if request.auth != null && resource.data.userId == request.auth.uid;
      match /likes/{likeId} {
        allow get, list: if request.auth != null;
        allow create, delete: if request.auth != null && likeId == request.auth.uid;
      }
    }
    match /items/{itemId} {
      allow list, get: if request.auth != null;
      allow create, update: if request.auth != null && request.resource.data.ownerId == request.auth.uid;
    }
  }
}
""",
        encoding="utf-8",
    )
    return str(rules_path)


def test_extract_chained_subcollections_and_local_vars_dart(tmp_path):
    """Preserves chained subcollections, local payload vars, SetOptions(merge: true), and unmatched paths."""
    rules_file = _write_sample_rules(tmp_path)
    dart_file = tmp_path / "lib" / "services" / "post_service.dart"
    dart_file.parent.mkdir(parents=True)
    dart_file.write_text(
        """
class PostService {
  Future<void> toggleLike(String postId) async {
    final user = FirebaseAuth.instance.currentUser;
    if (user == null) return;
    await _db
        .collection('posts')
        .doc(postId)
        .collection('likes')
        .doc(user.uid)
        .set({
      'createdAt': FieldValue.serverTimestamp(),
    });

    final Map<String, dynamic> updateData = {
      'stats.likes': FieldValue.increment(1),
      'tempFlag': FieldValue.delete(),
      'updatedAt': FieldValue.serverTimestamp(),
    };
    await _db.collection('posts').doc(postId).update(updateData);
  }

  Future<void> syncProfile(String title) async {
    final uid = FirebaseAuth.instance.currentUser?.uid;
    await _db.collection('users').doc(uid).set({
      'displayName': title,
    }, SetOptions(merge: true));
    await _db.collection('users').doc(uid).collection('activity_feed').where('isRead', isEqualTo: false).get();
    await _db.collection('nonexistent_dead_col').doc('doc1').get();
  }
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[rules_file])
    assert flows, "Expected Dart flows to be extracted"

    like_flows = [f for f in flows if f.matched_rule_path == "/posts/{postId}/likes/{likeId}" and f.operation == "create"]
    assert len(like_flows) == 1
    assert like_flows[0].doc_path_template == "posts/{postId}/likes/{actor_uid}"
    assert like_flows[0].actor_scope == "self"

    post_updates = [f for f in flows if f.matched_rule_path == "/posts/{postId}" and f.operation == "update"]
    assert len(post_updates) == 1
    assert post_updates[0].written_fields["stats.likes"] == {"__mathguard_field_value__": "increment", "delta": 1}
    assert post_updates[0].written_fields["tempFlag"] == {"__mathguard_field_value__": "delete"}
    assert post_updates[0].written_fields["updatedAt"] == {"__mathguard_field_value__": "serverTimestamp"}

    merge_ops = sorted(
        f.operation for f in flows if f.matched_rule_path == "/users/{userId}" and "displayName" in f.payload_keys
    )
    assert merge_ops == ["create", "update"]

    feed_flows = [f for f in flows if f.matched_rule_path == "/users/{userId}/activity_feed/{notifId}"]
    assert len(feed_flows) == 1
    assert feed_flows[0].operation == "list"
    assert feed_flows[0].actor_scope == "self"
    assert any(qf.get("field") == "isRead" and qf.get("value") is False for qf in feed_flows[0].query_filters)

    unmatched = [f for f in flows if f.collection_path == "nonexistent_dead_col"]
    assert len(unmatched) == 1
    assert unmatched[0].matched_rule_path is None


def test_extract_modular_ts_web_v9_and_merge_and_array_mutations(tmp_path):
    """Supports modular Web v9 getDocs(query(collection(...), where...)), setDoc merge, and updateDoc arrays."""
    rules_file = _write_sample_rules(tmp_path)
    ts_file = tmp_path / "src" / "client.ts"
    ts_file.parent.mkdir(parents=True)
    ts_file.write_text(
        """
import { getFirestore, collection, doc, query, where, orderBy, limit, getDocs, setDoc, updateDoc, arrayUnion, arrayRemove, increment } from 'firebase/firestore';
const db = getFirestore();

export async function runClientOps(currentUser: any, postId: string) {
  await getDocs(query(collection(db, 'items'), where('category', '==', 'books'), orderBy('score', 'desc'), limit(20)));
  await setDoc(doc(db, 'users', currentUser.uid), { displayName: 'Alice', bio: 'hi' }, { merge: true });
  await updateDoc(doc(db, 'posts', postId), {
    tags: arrayUnion('news'),
    removed: arrayRemove('old'),
    'stats.views': increment(1),
  });
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[rules_file])
    item_lists = [f for f in flows if f.matched_rule_path == "/items/{itemId}" and f.operation == "list"]
    assert len(item_lists) == 1
    assert any(qf.get("kind") == "where" and qf.get("field") == "category" and qf.get("value") == "books" for qf in item_lists[0].query_filters)
    assert any(qf.get("kind") == "limit" and qf.get("value") == 20 for qf in item_lists[0].query_filters)

    user_merge = sorted(f.operation for f in flows if f.matched_rule_path == "/users/{userId}")
    assert user_merge == ["create", "update"]

    post_upd = [f for f in flows if f.matched_rule_path == "/posts/{postId}" and f.operation == "update"]
    assert len(post_upd) == 1
    assert post_upd[0].written_fields["tags"] == {"__mathguard_field_value__": "arrayUnion", "elements": ["news"]}
    assert post_upd[0].written_fields["removed"] == {"__mathguard_field_value__": "arrayRemove", "elements": ["old"]}
    assert post_upd[0].written_fields["stats.views"] == {"__mathguard_field_value__": "increment", "delta": 1}


def test_skip_admin_sdk_files_and_deduplicate_examples(tmp_path):
    """Skips backend firebase-admin / python admin SDK files and deduplicates duplicate client flows."""
    rules_file = _write_sample_rules(tmp_path)

    fn_js = tmp_path / "functions" / "index.js"
    fn_js.parent.mkdir(parents=True)
    fn_js.write_text(
        """
const admin = require('firebase-admin');
admin.initializeApp();
exports.job = async () => {
  await admin.firestore().collection('users').doc('admin_target').update({ isSuperAdmin: true });
};
""",
        encoding="utf-8",
    )

    py_script = tmp_path / "scripts" / "migrate.py"
    py_script.parent.mkdir(parents=True)
    py_script.write_text(
        """
import firebase_admin
from firebase_admin import firestore
db = firestore.client()
db.collection('items').document('x').set({'ownerId': 'server'})
""",
        encoding="utf-8",
    )

    c1 = tmp_path / "lib" / "a.dart"
    c2 = tmp_path / "lib" / "b.dart"
    c1.parent.mkdir(parents=True)
    c1.write_text("Future<void> f() async { await _db.collection('posts').doc(pid).get(); }\n", encoding="utf-8")
    c2.write_text("Future<void> g() async { await _db.collection('posts').doc(otherId).get(); }\n", encoding="utf-8")

    flows = extract_app_flows(str(tmp_path), rules_files=[rules_file])
    assert all("functions" not in f.file_path and "scripts" not in f.file_path for f in flows)
    get_posts = [f for f in flows if f.matched_rule_path == "/posts/{postId}" and f.operation == "get"]
    assert len(get_posts) == 1
    assert len(get_posts[0].examples) == 2


def test_lockfile_app_flows_overrides_and_ignores(tmp_path):
    """Loads .mathguard.yml app_flows ignores and golden custom flows."""
    rules_file = _write_sample_rules(tmp_path)
    dart_file = tmp_path / "lib" / "client.dart"
    dart_file.parent.mkdir(parents=True)
    dart_file.write_text(
        """
Future<void> run(String pid) async {
  await _db.collection('posts').doc(pid).get();
  await _db.collection('posts').doc(pid).delete();
}
""",
        encoding="utf-8",
    )
    lockfile = tmp_path / ".mathguard.yml"
    lockfile.write_text(
        """rules: []
app_flows:
  - path: /posts/{postId}
    operation: get
    ignore: true
  - path: posts/custom_post
    operation: update
    actor_scope: self
    actor_uid: custom_owner
    expect: allow
    seed_docs:
      - path: posts/custom_post
        data:
          userId: custom_owner
    payload:
      title: updated
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[rules_file], lockfile_path=str(lockfile))
    assert not any(f.matched_rule_path == "/posts/{postId}" and f.operation == "get" for f in flows)
    assert any(f.matched_rule_path == "/posts/{postId}" and f.operation == "delete" for f in flows)
    custom = [f for f in flows if f.doc_path_template == "posts/custom_post"]
    assert len(custom) == 1
    assert custom[0].custom_actor_uid == "custom_owner"
    assert custom[0].written_fields == {"title": "updated"}


def test_hybrid_single_boot_batch_and_postgres_compat_graceful_skip(tmp_path, monkeypatch):
    """Runs Z3 exploit replay + app compat in a single batch call and skips SQL flows cleanly without Postgres."""
    rules_file = _write_sample_rules(tmp_path)
    res = VerificationResult(
        file_path=rules_file,
        table_name="/users/{userId}",
        target_type="Firestore Rule (get)",
        policy_name="allow get",
        policy_sql="request.auth != null",
        invariant_sql="request.auth.uid == userId",
        is_safe=False,
        status="BUG FOUND (SAT)",
        solve_time_ms=1.0,
        operation="get",
        counterexample={"auth_is_authenticated": True, "auth_uid": "attacker", "path_userId": "victim"},
    )
    flow_pass = AppFlowSpec(
        flow_id="f_ok",
        file_path="lib/a.dart",
        line_no=10,
        snippet="get",
        collection_path="posts",
        doc_path_template="posts/{postId}",
        matched_rule_path="/posts/{postId}",
        operation="get",
        actor_scope="self",
        rules_file=rules_file,
    )
    flow_broken = AppFlowSpec(
        flow_id="f_bad",
        file_path="lib/b.dart",
        line_no=20,
        snippet="update",
        collection_path="posts",
        doc_path_template="posts/{postId}",
        matched_rule_path="/posts/{postId}",
        operation="update",
        actor_scope="other",
        written_fields={"userId": "hijacked"},
        payload_keys=["userId"],
        rules_file=rules_file,
    )
    sql_flow = AppFlowSpec(
        flow_id="f_sql",
        file_path="app.py",
        line_no=5,
        snippet="SELECT 1",
        collection_path="orders",
        doc_path_template="orders/1",
        matched_rule_path="orders",
        operation="get",
        actor_scope="self",
        rules_file=str(tmp_path / "schema.sql"),
    )

    batch_calls = []

    def fake_batch(rf, cases):
        batch_calls.append((rf, [c["case_id"] for c in cases]))
        return {
            "replay:0": (REPLAY_BLOCKED_BY_ENGINE, "PERMISSION_DENIED: false alarm"),
            "compat:0": (REPLAY_CONFIRMED_EXPLOIT, "Operation allowed by Firestore rules"),
            "compat:1": (REPLAY_BLOCKED_BY_ENGINE, "PERMISSION_DENIED: owner check failed"),
        }, None

    for env_key in ("DATABASE_URL", "MATHGUARD_PG_DSN", "PGHOST", "POSTGRES_URL"):
        monkeypatch.delenv(env_key, raising=False)

    run_hybrid_emulator_pass(
        verification_results=[res],
        compat_flows=[flow_pass, flow_broken, sql_flow],
        run_replay=True,
        run_compat=True,
        firestore_batch_fn=fake_batch,
    )

    assert len(batch_calls) == 1
    assert batch_calls[0][1] == ["replay:0", "compat:0", "compat:1"]
    assert res.replay_status == REPLAY_BLOCKED_BY_ENGINE
    assert flow_pass.replay_status == COMPAT_PASS
    assert flow_broken.replay_status == COMPAT_BROKEN
    assert sql_flow.replay_status == COMPAT_SKIPPED


def test_cli_verify_compat_and_compat_subcommand_exit_codes(tmp_path, monkeypatch):
    """CLI verify --compat and compat subcommand fail with exit code 1 on COMPAT_BROKEN and 0 on COMPAT_PASS."""
    rules_file = _write_sample_rules(tmp_path)

    def make_flows(status):
        return [
            AppFlowSpec(
                flow_id="f0",
                file_path="lib/a.dart",
                line_no=12,
                snippet="update",
                collection_path="posts",
                doc_path_template="posts/{postId}",
                matched_rule_path="/posts/{postId}",
                operation="update",
                actor_scope="self",
                written_fields={"title": "ok"},
                payload_keys=["title"],
                rules_file=rules_file,
                replay_status=status,
                replay_details="Simulated verdict",
            )
        ]

    state = {"status": COMPAT_BROKEN}

    def fake_extract(repo_dir, rules_files=None, lockfile_path=None):
        return make_flows(None)

    def fake_hybrid(verification_results=None, compat_flows=None, run_replay=False, run_compat=False, **kwargs):
        for fl in compat_flows or []:
            fl.replay_status = state["status"]
            fl.replay_details = "Simulated PERMISSION_DENIED" if state["status"] == COMPAT_BROKEN else "ALLOW"

    _patch_dual_module(monkeypatch, "app_flow_extractor", "extract_app_flows", fake_extract)
    _patch_dual_module(monkeypatch, "emulator_runner", "run_hybrid_emulator_pass", fake_hybrid)

    assert cli_main.run_compat([str(tmp_path)]) == 1
    assert cli_main.run_verification([str(tmp_path)], auto_laws=True, use_ai=False, compat=True) == 1

    state["status"] = COMPAT_PASS
    assert cli_main.run_compat([str(tmp_path)]) == 0
    assert cli_main.run_verification([str(tmp_path)], auto_laws=True, use_ai=False, compat=True) == 0


def test_real_emulator_app_flow_compat_pass_and_broken(tmp_path):
    """Runs extracted Dart + TS app flows against the real Firebase Firestore Emulator."""
    ready, reason = ensure_firestore_harness_ready(auto_install=False)
    if not ready:
        pytest.skip(f"Firestore emulator harness unavailable: {reason}")

    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow get: if request.auth != null;
      allow create, update: if request.auth != null && request.auth.uid == userId;
    }
    match /posts/{postId} {
      allow get, list: if request.auth != null;
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
      allow update: if request.auth != null && (
        request.resource.data.diff(resource.data).affectedKeys().hasOnly(['stats']) ||
        (request.resource.data.diff(resource.data).affectedKeys().hasOnly(['tags']) &&
         request.resource.data.tags.size() <= resource.data.tags.size())
      );
      match /likes/{likeId} {
        allow create, delete: if request.auth != null && likeId == request.auth.uid;
      }
    }
  }
}
""",
        encoding="utf-8",
    )

    dart_file = tmp_path / "lib" / "app_ops.dart"
    dart_file.parent.mkdir(parents=True)
    dart_file.write_text(
        """
class AppOps {
  Future<void> validSelfAndSubcollection(String postId) async {
    final uid = FirebaseAuth.instance.currentUser?.uid;
    await _db.collection('users').doc(uid).set({
      'displayName': 'Bob',
    }, SetOptions(merge: true));

    await _db.collection('posts').doc(postId).collection('likes').doc(uid).set({
      'createdAt': FieldValue.serverTimestamp(),
    });

    await _db.collection('posts').doc(postId).update({
      'stats.likes': FieldValue.increment(1),
    });

    await _db.collection('posts').doc(postId).update({
      'tags': FieldValue.arrayRemove(['item_1']),
    });
  }

  Future<void> brokenUnauthorizedUpdate(String postId) async {
    await _db.collection('posts').doc(postId).update({
      'isFeatured': true,
    });
  }
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[str(rules_file)])
    assert flows
    run_app_compatibility_suite(flows)

    by_key = {(f.matched_rule_path, f.operation, tuple(f.payload_keys)): f for f in flows}
    assert by_key[("/users/{userId}", "create", ("displayName",))].replay_status == COMPAT_PASS
    assert by_key[("/users/{userId}", "update", ("displayName",))].replay_status == COMPAT_PASS
    assert by_key[("/posts/{postId}/likes/{likeId}", "create", ("createdAt",))].replay_status == COMPAT_PASS
    assert by_key[("/posts/{postId}", "update", ("stats.likes",))].replay_status == COMPAT_PASS
    assert by_key[("/posts/{postId}", "update", ("tags",))].replay_status == COMPAT_PASS
    assert by_key[("/posts/{postId}", "update", ("isFeatured",))].replay_status == COMPAT_BROKEN


def test_generic_dart_null_assert_uid_flat_array_opaque_skip_and_immutable_field_seed(tmp_path):
    """Covers Dart user!.uid, flat arrayUnion elems, opaque .toMap() skips, and immutable resource.data seeding."""
    ready, reason = ensure_firestore_harness_ready(auto_install=False)
    if not ready:
        pytest.skip(f"Firestore emulator harness unavailable: {reason}")

    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /accounts/{accountId} {
      allow create: if request.auth != null && request.auth.uid == accountId;
    }
    match /rooms/{roomId} {
      allow create: if request.auth != null && request.resource.data.ownerId == request.auth.uid;
      allow update: if request.auth != null &&
        request.auth.uid in resource.data.members &&
        request.resource.data.members == resource.data.members &&
        request.resource.data.roomType == resource.data.roomType;
    }
  }
}
""",
        encoding="utf-8",
    )

    dart_file = tmp_path / "lib" / "room_client.dart"
    dart_file.parent.mkdir(parents=True)
    dart_file.write_text(
        """
class RoomClient {
  Future<void> signupAndUpdate(dynamic cred, String roomId, String mentionedUserIds, dynamic roomModel) async {
    final Map<String, dynamic> profileData = {'nick': 'alice'};
    profileData['acceptedTerms'] = true;
    await _db.collection('accounts').doc(cred.user!.uid).set(profileData);

    await _db.collection('rooms').doc(roomId).update({
      'lastMsg': 'hi',
      'mentionedUserIds': FieldValue.arrayUnion([mentionedUserIds]),
    });

    await _db.collection('rooms').doc().set(roomModel.toMap());
  }
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[str(rules_file)])
    run_app_compatibility_suite(flows)

    acct_create = [f for f in flows if f.matched_rule_path == "/accounts/{accountId}" and f.operation == "create"][0]
    assert acct_create.doc_path_template == "accounts/{actor_uid}"
    assert acct_create.written_fields.get("acceptedTerms") is True
    assert acct_create.replay_status == COMPAT_PASS

    room_upd = [f for f in flows if f.matched_rule_path == "/rooms/{roomId}" and f.operation == "update"][0]
    au_elems = room_upd.written_fields["mentionedUserIds"]["elements"]
    assert all(not isinstance(el, list) for el in au_elems)
    assert room_upd.replay_status == COMPAT_PASS

    room_opaque = [f for f in flows if f.matched_rule_path == "/rooms/{roomId}" and f.operation == "create"][0]
    assert room_opaque.is_opaque_payload is True
    assert room_opaque.replay_status == COMPAT_SKIPPED


def test_merge_set_partial_patch_and_upsert_pass_vs_non_merge_create_fail(tmp_path):
    """SetOptions(merge: true) partial mutations/upserts pass via update while true non-merge create bugs still fail."""
    ready, reason = ensure_firestore_harness_ready(auto_install=False)
    if not ready:
        pytest.skip(f"Firestore emulator harness unavailable: {reason}")

    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /threads/{threadId}/messages/{messageId} {
      allow create: if request.auth != null && request.resource.data.senderId == request.auth.uid;
      allow update: if request.auth != null && (
        request.resource.data.diff(resource.data).affectedKeys().hasOnly(['reactions']) ||
        request.resource.data.diff(resource.data).affectedKeys().hasOnly(['pinned'])
      );
    }
    match /accounts/{accountId} {
      allow create: if request.auth != null && request.auth.uid == accountId &&
                    !request.resource.data.keys().hasAny(['tokens']);
      allow update: if request.auth != null && request.auth.uid == accountId;
    }
  }
}
""",
        encoding="utf-8",
    )

    dart_file = tmp_path / "lib" / "messaging.dart"
    dart_file.parent.mkdir(parents=True)
    dart_file.write_text(
        """
class MessagingService {
  Future<void> toggleReaction(String threadId, String msgId) async {
    final uid = FirebaseAuth.instance.currentUser!.uid;
    await _db.collection('threads').doc(threadId).collection('messages').doc(msgId).set({
      'reactions': {uid: '🔥'},
    }, SetOptions(merge: true));

    await _db.collection('accounts').doc(uid).set({
      'tokens': FieldValue.arrayUnion(['tok_1']),
    }, SetOptions(merge: true));

    await _db.collection('threads').doc(threadId).collection('messages').doc(msgId).set({
      'pinned': true,
    }, SetOptions(merge: true));

    await _db.collection('threads').doc(threadId).collection('messages').doc(msgId).set({
      'text': 'missing sender',
    });
  }
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[str(rules_file)])
    run_app_compatibility_suite(flows)

    reaction_flows = [f for f in flows if "reactions" in f.payload_keys]
    assert [f.operation for f in reaction_flows] == ["update"]
    assert reaction_flows[0].replay_status == COMPAT_PASS

    token_flows = [f for f in flows if "tokens" in f.payload_keys]
    assert [f.operation for f in token_flows] == ["update"]
    assert token_flows[0].replay_status == COMPAT_PASS

    pinned_flows = [f for f in flows if "pinned" in f.payload_keys]
    assert pinned_flows
    assert all(f.replay_status == COMPAT_PASS for f in pinned_flows)

    broken_create = [f for f in flows if "text" in f.payload_keys and f.operation == "create"]
    assert len(broken_create) == 1
    assert broken_create[0].replay_status == COMPAT_BROKEN


def test_cross_method_self_uid_param_and_helper_uid_binding(tmp_path):
    """Cross-file caller UID params (`newUid`, `uid`, `userId`) bind to {actor_uid} while target IDs stay distinct."""
    ready, reason = ensure_firestore_harness_ready(auto_install=False)
    if not ready:
        pytest.skip(f"Firestore emulator harness unavailable: {reason}")

    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow update: if request.auth != null && request.auth.uid == userId;
      match /private/info {
        allow write: if request.auth != null && request.auth.uid == userId;
      }
    }
  }
}
""",
        encoding="utf-8",
    )

    caller_file = tmp_path / "lib" / "screens" / "auth_screen.dart"
    caller_file.parent.mkdir(parents=True)
    caller_file.write_text(
        """
Future<void> onLogin() async {
  final current = FirebaseAuth.instance.currentUser?.uid;
  if (current != null) {
    await AccountHelper().rebindPushToken(current);
  }
}
""",
        encoding="utf-8",
    )

    helper_file = tmp_path / "lib" / "services" / "account_helper.dart"
    helper_file.parent.mkdir(parents=True)
    helper_file.write_text(
        """
class AccountHelper {
  Future<void> rebindPushToken(String incomingUid) async {
    await FirebaseFirestore.instance.collection('users').doc(incomingUid).collection('private').doc('info').set({
      'devices': FieldValue.arrayUnion(['dev_1']),
    }, SetOptions(merge: true));
  }

  Future<void> unbindPushToken(String? uid) async {
    if (uid == null) return;
    await FirebaseFirestore.instance.collection('users').doc(uid).set({
      'devices': FieldValue.arrayRemove(['dev_1']),
    }, SetOptions(merge: true));
  }

  Future<void> saveTheme(String userId) async {
    await FirebaseFirestore.instance.collection('users').doc(userId).update({'theme': 'dark'});
  }

  Future<void> brokenPokeOther(String targetUserId) async {
    await FirebaseFirestore.instance.collection('users').doc(targetUserId).update({'pokeCount': 1});
  }
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[str(rules_file)])
    run_app_compatibility_suite(flows)

    rebind = [f for f in flows if f.matched_rule_path == "/users/{userId}/private/info"][0]
    assert rebind.doc_path_template == "users/{actor_uid}/private/info"
    assert rebind.replay_status == COMPAT_PASS

    unbind = [f for f in flows if "devices" in f.payload_keys and f.matched_rule_path == "/users/{userId}"][0]
    assert unbind.doc_path_template == "users/{actor_uid}"
    assert unbind.replay_status == COMPAT_PASS

    theme = [f for f in flows if "theme" in f.payload_keys][0]
    assert theme.doc_path_template == "users/{actor_uid}"
    assert theme.replay_status == COMPAT_PASS

    poke_other = [f for f in flows if "pokeCount" in f.payload_keys][0]
    assert poke_other.actor_scope == "other"
    assert poke_other.replay_status == COMPAT_BROKEN


def test_role_aware_admin_and_moderator_flows_in_emulator(tmp_path):
    """Infers admin/moderator actor scopes from privilege fields, guards, and moderation paths cleanly."""
    ready, reason = ensure_firestore_harness_ready(auto_install=False)
    if not ready:
        pytest.skip(f"Firestore emulator harness unavailable: {reason}")

    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isSuperAdmin() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isSuperAdmin', false) == true ||
             request.auth.uid in get(/databases/$(database)/documents/app_config/permissions).data.adminUids;
    }
    function isAdmin() {
      return isSuperAdmin() ||
             get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('isAdmin', false) == true;
    }
    function isModerator() {
      return get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('canReviewReports', false) == true;
    }

    match /users/{userId} {
      allow get: if request.auth != null;
      allow update: if request.auth != null && (
        isSuperAdmin() ||
        (isAdmin() && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isSuperAdmin'])) ||
        (isModerator() && resource.data.get('isSuperAdmin', false) != true && resource.data.get('isAdmin', false) != true &&
         request.resource.data.diff(resource.data).affectedKeys().hasOnly(['isBanned', 'unacknowledged_warnings']))
      );
    }
    match /reports/{reportId} {
      allow create: if request.auth != null;
      allow read, update: if request.auth != null && (isAdmin() || isModerator());
    }
    match /posts/{postId} {
      allow create: if request.auth != null && (
        request.resource.data.get('mediaType', '') != 'poll' ||
        isAdmin() ||
        get(/databases/$(database)/documents/users/$(request.auth.uid)).data.get('canCreatePolls', false) == true
      );
      allow update: if request.auth != null && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['pinnedCommentId']);
    }
  }
}
""",
        encoding="utf-8",
    )

    admin_ui = tmp_path / "lib" / "screens" / "admin_panel_screen.dart"
    admin_ui.parent.mkdir(parents=True)
    admin_ui.write_text(
        """
class AdminPanelScreen {
  Future<void> syncSuperAdmin() async {
    final uid = FirebaseAuth.instance.currentUser?.uid;
    final configDoc = await FirebaseFirestore.instance.collection('app_config').doc('permissions').get();
    final adminUids = List<String>.from(configDoc.data()?['adminUids'] ?? []);
    if (adminUids.contains(uid)) {
      await FirebaseFirestore.instance.collection('users').doc(uid).update({'isSuperAdmin': true});
    }
  }
}
""",
        encoding="utf-8",
    )

    svc = tmp_path / "lib" / "services" / "ops_service.dart"
    svc.parent.mkdir(parents=True)
    svc.write_text(
        """
class OpsService {
  Future<bool> isAdmin() async => false;
  Future<bool> canCreatePolls() async => false;

  Future<void> grantPollAccess(String targetUserId) async {
    if (!await isAdmin()) return;
    await _db.collection('users').doc(targetUserId).update({'canCreatePolls': true});
  }

  Future<void> createPollPost() async {
    final user = FirebaseAuth.instance.currentUser!;
    if (!await canCreatePolls()) return;
    await _db.collection('posts').doc().set({'userId': user.uid, 'mediaType': 'poll'});
  }

  Future<void> submitReport() async {
    final user = FirebaseAuth.instance.currentUser!;
    await _db.collection('reports').add({'reporterId': user.uid, 'status': 'pending'});
  }

  Future<void> streamPendingReports() async {
    await _db.collection('reports').where('status', isEqualTo: 'pending').get();
  }

  Future<void> resolveReport(String reportId) async {
    await _db.collection('reports').doc(reportId).update({'status': 'resolved'});
  }

  Future<void> banUser(String userId) async {
    await _db.collection('users').doc(userId).update({'isBanned': true});
  }

  Future<void> brokenRegularUserPin(String postId, String cid) async {
    await _db.collection('posts').doc(postId).update({'pinnedCommentId': cid});
  }
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[str(rules_file)])
    run_app_compatibility_suite(flows)

    super_admin = [f for f in flows if "isSuperAdmin" in f.payload_keys][0]
    assert super_admin.actor_scope == "admin"
    assert super_admin.replay_status == COMPAT_PASS
    assert "unprivileged caller properly denied" in (super_admin.replay_details or "")

    grant_poll = [f for f in flows if "canCreatePolls" in f.payload_keys][0]
    assert grant_poll.actor_scope == "admin"
    assert grant_poll.replay_status == COMPAT_PASS

    create_poll = [f for f in flows if "poll" in str(f.written_fields.get("mediaType", ""))][0]
    assert create_poll.actor_scope == "admin"
    assert create_poll.replay_status == COMPAT_PASS

    submit_rep = [f for f in flows if f.matched_rule_path == "/reports/{reportId}" and f.operation == "create"][0]
    assert submit_rep.actor_scope == "self"
    assert submit_rep.replay_status == COMPAT_PASS

    list_rep = [f for f in flows if f.matched_rule_path == "/reports/{reportId}" and f.operation == "list"][0]
    assert list_rep.actor_scope == "moderator"
    assert list_rep.replay_status == COMPAT_PASS

    resolve_rep = [f for f in flows if f.matched_rule_path == "/reports/{reportId}" and f.operation == "update"][0]
    assert resolve_rep.actor_scope == "moderator"
    assert resolve_rep.replay_status == COMPAT_PASS

    ban_user = [f for f in flows if "isBanned" in f.payload_keys][0]
    assert ban_user.actor_scope == "moderator"
    assert ban_user.replay_status == COMPAT_PASS

    broken_pin = [f for f in flows if "pinnedCommentId" in f.payload_keys][0]
    assert broken_pin.actor_scope == "self"
    assert broken_pin.replay_status == COMPAT_BROKEN


def test_create_flow_with_isadmin_blocklist_never_pre_seeds_target_doc(tmp_path):
    """Rule create blocklists like !keys().hasAny(['isAdmin']) must NOT pre-seed users/{actor_uid} and turn create into update."""
    ready, reason = ensure_firestore_harness_ready(auto_install=False)
    if not ready:
        pytest.skip(f"Firestore emulator harness unavailable: {reason}")

    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow create: if request.auth != null && request.auth.uid == userId &&
                    !request.resource.data.keys().hasAny(['isAdmin', 'isSuperAdmin']) &&
                    request.resource.data.get('parental_consent_status', 'pending') != 'approved';
      allow update: if request.auth != null && request.auth.uid == userId &&
                    !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'requires_parental_consent']);
    }
  }
}
""",
        encoding="utf-8",
    )

    dart_file = tmp_path / "lib" / "signup.dart"
    dart_file.parent.mkdir(parents=True)
    dart_file.write_text(
        """
Future<void> completeSignup(dynamic cred) async {
  await FirebaseFirestore.instance.collection('users').doc(cred.user!.uid).set({
    'is_new_user': true,
    'requires_parental_consent': true,
    'parental_consent_status': 'pending',
  });
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[str(rules_file)])
    run_app_compatibility_suite(flows)

    signup_create = [f for f in flows if f.matched_rule_path == "/users/{userId}" and f.operation == "create"][0]
    assert signup_create.doc_path_template == "users/{actor_uid}"
    assert signup_create.replay_status == COMPAT_PASS


def test_signup_merge_set_emits_create_only_not_update(tmp_path):
    """Sign-up merge-set on user/profile doc inside account creation branch must emit create-only."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow create: if request.auth != null && request.auth.uid == userId;
      allow update: if request.auth != null && request.auth.uid == userId &&
                    !request.resource.data.diff(resource.data).affectedKeys().hasAny(['requires_parental_consent', 'parental_consent_status']);
    }
  }
}
""",
        encoding="utf-8",
    )

    dart_file = tmp_path / "lib" / "auth_flow.dart"
    dart_file.parent.mkdir(parents=True)
    dart_file.write_text(
        """
class AuthFlow {
  Future<void> handleAuth(bool isLogin) async {
    if (isLogin) {
      await FirebaseAuth.instance.signInWithEmailAndPassword(email: 'a', password: 'b');
    } else {
      final credential = await FirebaseAuth.instance.createUserWithEmailAndPassword(email: 'a', password: 'b');
      if (credential.user != null) {
        final Map<String, dynamic> profileData = {
          'is_new_user': true,
          'created_at': FieldValue.serverTimestamp(),
          'requires_parental_consent': true,
          'parental_consent_status': 'pending',
        };
        await FirebaseFirestore.instance
            .collection('users')
            .doc(credential.user!.uid)
            .set(profileData, SetOptions(merge: true));
      }
    }
  }

  Future<void> finishOnboarding(String uid) async {
    await FirebaseFirestore.instance
        .collection('users')
        .doc(uid)
        .set({'is_new_user': false, 'bio': 'hello'}, SetOptions(merge: true));
  }
}
""",
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path), rules_files=[str(rules_file)])
    signup_flows = [f for f in flows if "requires_parental_consent" in f.payload_keys]
    assert [f.operation for f in signup_flows] == ["create"]

    onboarding_flows = [f for f in flows if "bio" in f.payload_keys]
    assert sorted(f.operation for f in onboarding_flows) == ["create", "update"]

    ready, _ = ensure_firestore_harness_ready(auto_install=False)
    if ready:
        run_app_compatibility_suite(signup_flows)
        assert signup_flows[0].replay_status == COMPAT_PASS

