"""Tests for Step 2 Developer Ergonomics: Auditable `mathguard-allow` & Lockfile UX."""

import importlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MATHGUARD_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT_DIR, MATHGUARD_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mathguard import main as cli_main
from mathguard.src.check_runner import run_check_analysis
from mathguard.src.ci_formatter import build_json_report, build_sarif_report
from mathguard.src.config_loader import (
    approve_pattern_in_lockfile,
    load_lockfile,
    save_lockfile,
)
from mathguard.src.policy_classifier import (
    SEVERITY_APPROVED_PUBLIC_READ,
    SEVERITY_CRITICAL,
    SEVERITY_NEEDS_CONFIRMATION,
)
from mathguard.src.suppressions import parse_file_suppressions


def _patch_dual_module(monkeypatch, suffix: str, attr: str, value: Any) -> None:
    for prefix in ("mathguard.src", "src"):
        try:
            mod = importlib.import_module(f"{prefix}.{suffix}")
            monkeypatch.setattr(mod, attr, value)
        except ImportError:
            pass


# ---------------------------------------------------------------------------
# 1. Parser & Validation Guardrails
# ---------------------------------------------------------------------------

def test_suppression_parser_reason_validation_across_languages(tmp_path: Path) -> None:
    rules_f = tmp_path / "firestore.rules"
    rules_f.write_text(
        """rules_version = '2';
// mathguard-allow: public-read reason="Intentional public product catalog"
// mathguard-allow: public-read
// mathguard-allow: cross-layer reason="ok"
// mathguard-allow: bogus-cat reason="Unsupported category test"
""",
        encoding="utf-8",
    )
    idx_rules = parse_file_suppressions(str(rules_f))
    assert 2 in idx_rules.by_line
    assert idx_rules.by_line[2][0].category == "public-read"
    assert idx_rules.by_line[2][0].reason == "Intentional public product catalog"
    assert len(idx_rules.warnings) == 3  # missing reason, < 5 char reason, unsupported category

    sql_f = tmp_path / "schema.sql"
    sql_f.write_text(
        """-- mathguard-allow: public-read reason="Public reference lookup table"
CREATE POLICY pub ON ref_items FOR SELECT USING (true);
""",
        encoding="utf-8",
    )
    idx_sql = parse_file_suppressions(str(sql_f))
    assert idx_sql.by_line[1][0].comment_style == "dash"
    assert idx_sql.by_line[1][0].category == "public-read"

    py_f = tmp_path / "api.py"
    py_f.write_text(
        """# mathguard-allow: public-endpoint reason="Public unauthenticated health ping"
@app.post("/ping")
def ping():
    return {"ok": True}
""",
        encoding="utf-8",
    )
    idx_py = parse_file_suppressions(str(py_f))
    assert idx_py.by_line[1][0].comment_style == "hash"
    assert idx_py.by_line[1][0].category == "public-endpoint"


# ---------------------------------------------------------------------------
# 2. Inline Suppressions + Safety Guardrails Across Rules / Backend / Compat
# ---------------------------------------------------------------------------

def test_inline_suppressions_full_stack_and_sarif_in_source(tmp_path: Path, monkeypatch) -> None:
    rules_f = tmp_path / "firestore.rules"
    rules_f.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /profiles/{profileId} {
      // mathguard-allow: mixed-public-private reason="Intentional directory profile card with contact info"
      allow read: if true;
      allow create: if request.auth != null && request.auth.uid == profileId;
      allow update, delete: if request.auth != null && request.auth.uid == profileId;
    }
    match /credits_ledger/{entryId} {
      // mathguard-allow: cross-layer reason="Client sets temporary note; server Cloud Function settles final amount"
      allow create: if request.auth != null && request.auth.uid == request.resource.data.userId;
      allow update: if request.auth != null && request.auth.uid == resource.data.userId
                    && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['credit_bonus']);
    }
  }
}
""",
        encoding="utf-8",
    )

    fn_file = tmp_path / "functions" / "index.ts"
    fn_file.parent.mkdir()
    fn_file.write_text(
        """
import { onRequest, onCall, HttpsError } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';

// mathguard-allow: public-endpoint reason="Intentional anonymous waitlist signup endpoint"
export const joinWaitlist = onRequest(async (req, res) => {
  await admin.firestore().collection('waitlist').add({ tag: req.body.tag });
  res.json({ ok: true });
});

export const applyCreditBonus = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Auth required');
  await admin.firestore().runTransaction(async (tx) => {
    tx.set(admin.firestore().collection('credits_ledger').doc(), {
      userId: request.auth!.uid,
      credit_bonus: 50,
    });
  });
  return { ok: true };
});
""",
        encoding="utf-8",
    )

    client_file = tmp_path / "lib" / "repo.dart"
    client_file.parent.mkdir()
    client_file.write_text(
        """
class Repo {
  Future<void> syncProfileAndFallback(String uid) async {
    await FirebaseFirestore.instance.collection('profiles').doc(uid).set({'email': 'demo@example.com'});
    // mathguard-allow: compat reason="Legacy fallback write cleanly denied by rules and swallowed"
    await FirebaseFirestore.instance.collection('credits_ledger').doc('fixed_id').update({'note': 'legacy'});
  }
}
""",
        encoding="utf-8",
    )

    def fake_hybrid(verification_results=None, compat_flows=None, **kwargs):
        for fl in (compat_flows or []):
            if fl.operation == "update" and "credits_ledger" in fl.doc_path_template:
                fl.replay_status = "COMPAT_BROKEN"
                fl.replay_details = "PERMISSION_DENIED on fallback update"
            else:
                fl.replay_status = "COMPAT_PASS"
                fl.replay_details = "Allowed"

    _patch_dual_module(monkeypatch, "emulator_runner", "run_hybrid_emulator_pass", fake_hybrid)

    outcome = run_check_analysis(
        [str(tmp_path)],
        replay=False,
        compat=True,
        backend=True,
    )
    assert outcome.exit_code == 0
    assert outcome.critical_rule_count == 0
    assert outcome.broken_compat_count == 0
    assert outcome.backend_vuln_count == 0
    assert outcome.suppressed_count >= 4  # mixed-public-private (get/list) + cross-layer + public-endpoint + compat

    sup_cats = {s["category"] for s in outcome.suppressions}
    assert sup_cats == {"mixed-public-private", "cross-layer", "public-endpoint", "compat"}

    json_rep = build_json_report(
        command="check",
        target=str(tmp_path),
        exit_code=outcome.exit_code,
        results=outcome.results,
        compat_flows=outcome.compat_flows,
        backend_report=outcome.backend_report,
        suppression_warnings=outcome.suppression_warnings,
    )
    assert json_rep["summary"]["suppressed_count"] == outcome.suppressed_count
    assert len(json_rep["suppressions"]) == outcome.suppressed_count

    sarif_rep = build_sarif_report(
        command="check",
        target=str(tmp_path),
        exit_code=outcome.exit_code,
        results=outcome.results,
        compat_flows=outcome.compat_flows,
        backend_report=outcome.backend_report,
    )
    run0 = sarif_rep["runs"][0]
    assert run0["properties"]["criticalCount"] == 0
    assert run0["properties"]["compatBrokenCount"] == 0
    assert run0["properties"]["backendVulnCount"] == 0
    assert run0["properties"]["suppressedCount"] == outcome.suppressed_count

    sarif_suppressed = [res for res in run0["results"] if res.get("suppressions")]
    assert len(sarif_suppressed) == outcome.suppressed_count
    for sr in sarif_suppressed:
        assert sr["suppressions"][0]["kind"] == "inSource"
        assert len(sr["suppressions"][0]["justification"]) >= 5


def test_inline_suppression_refuses_blind_writes_and_admin_escalation(tmp_path: Path) -> None:
    rules_f = tmp_path / "firestore.rules"
    rules_f.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /wallets/{docId} {
      // mathguard-allow: public-read reason="Trying to suppress unauthenticated write rule"
      allow write: if true;
      allow read: if true; // mathguard-allow: public-read reason="Trying to bypass companion write safety lock"
    }
  }
}
""",
        encoding="utf-8",
    )

    sql_f = tmp_path / "policy.sql"
    sql_f.write_text(
        """CREATE TABLE ledger (id INT, balance INT);
ALTER TABLE ledger ENABLE ROW LEVEL SECURITY;
-- mathguard-allow: public-read reason="Attempting to suppress blind WITH CHECK"
CREATE POLICY blind_all ON ledger FOR ALL USING (true) WITH CHECK (true);
""",
        encoding="utf-8",
    )

    py_api = tmp_path / "admin_api.py"
    py_api.write_text(
        """# mathguard-allow: public-endpoint reason="Attempting to suppress admin role escalation"
@app.post("/admin/promote")
def promote_user(req):
    db.collection("users").doc(req.uid).update({"isAdmin": True})
    return {"ok": True}
""",
        encoding="utf-8",
    )

    outcome = run_check_analysis([str(tmp_path)], replay=False, compat=False, backend=True)
    assert outcome.exit_code == 1
    assert outcome.critical_rule_count >= 2
    assert outcome.backend_vuln_count >= 1
    assert outcome.suppressed_count == 0
    assert len(outcome.suppression_warnings) >= 3


def test_cli_text_prints_suppression_summary_and_warnings(tmp_path: Path, monkeypatch) -> None:
    import io
    from rich.console import Console

    rules_f = tmp_path / "firestore.rules"
    rules_f.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /catalog/{itemId} {
      // mathguard-allow: public-read reason="Public product listing feed"
      allow read: if true;
      allow write: if false;
    }
    match /tags/{tagId} {
      // mathguard-allow: public-read
      allow read: if true;
      allow write: if false;
    }
  }
}
""",
        encoding="utf-8",
    )

    buf = io.StringIO()
    monkeypatch.setattr(cli_main, "console", Console(file=buf, force_terminal=False, width=160))
    ec = cli_main.run_check([str(tmp_path)], replay=False, compat=False, backend=False)
    rendered = buf.getvalue()
    assert ec == 0
    assert "Inline Suppressions: 2 finding(s) suppressed via `mathguard-allow`" in rendered
    assert "Suppression Warning:" in rendered


# ---------------------------------------------------------------------------
# 3. Rule-Hash Drift Detection & Non-Destructive `--update-lockfile` UX
# ---------------------------------------------------------------------------

def test_rule_hash_drift_blocks_tier3_social_auto_approval(tmp_path: Path) -> None:
    rules_f = tmp_path / "firestore.rules"
    orig_read_cond = "true"
    rules_f.write_text(
        f"""rules_version = '2';
service cloud.firestore {{
  match /databases/{{database}}/documents {{
    match /posts/{{postId}} {{
      allow read: if {orig_read_cond};
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
      allow update, delete: if request.auth != null && resource.data.userId == request.auth.uid;
    }}
  }}
}}
""",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        "db.collection('posts').orderBy('created_at').limit(10).get();",
        encoding="utf-8",
    )
    lock_path = str(tmp_path / ".mathguard.yml")
    approve_pattern_in_lockfile(
        lockfile_path=lock_path,
        file_path=str(rules_f),
        target="/posts/{postId}",
        operation="read",
        pattern_type="public_read_owner_write",
        app_mode="social",
        rule_sql=orig_read_cond,
    )

    # Matching rule hash -> stays APPROVED_PUBLIC_READ
    o1 = run_check_analysis([str(tmp_path)], lockfile_path=lock_path, replay=False, compat=False, backend=False)
    posts_r1 = [r for r in o1.results if r.table_name == "/posts/{postId}" and r.operation == "read"][0]
    assert posts_r1.severity == SEVERITY_APPROVED_PUBLIC_READ
    assert o1.stale_approvals_count == 0

    # Edit underlying `.rules` condition -> stale hash MUST invalidate even with FEED_QUERY + social app_mode
    rules_f.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /posts/{postId} {
      allow read: if request.auth == null || true;
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
      allow update, delete: if request.auth != null && resource.data.userId == request.auth.uid;
    }
  }
}
""",
        encoding="utf-8",
    )
    o2 = run_check_analysis([str(tmp_path)], lockfile_path=lock_path, replay=False, compat=False, backend=False)
    posts_reads_2 = [r for r in o2.results if r.table_name == "/posts/{postId}" and r.operation in ("read", "get", "list")]
    assert posts_reads_2 and all(r.severity == SEVERITY_NEEDS_CONFIRMATION and r.stale_approval for r in posts_reads_2)
    assert o2.stale_approvals_count == len(posts_reads_2)
    assert "Stale lockfile approval" in (posts_reads_2[0].classification_reason or "")


def test_update_lockfile_and_accept_public_reads_preserve_custom_sections(tmp_path: Path) -> None:
    rules_f = tmp_path / "firestore.rules"
    rules_f.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /flashes/{flashId} {
      allow read: if true;
      allow create: if request.auth != null && request.resource.data.userId == request.auth.uid;
      allow update, delete: if request.auth != null && resource.data.userId == request.auth.uid;
    }
    match /brands/{brandId} {
      allow read: if true;
      allow write: if false;
    }
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "feed.ts").write_text(
        "db.collection('flashes').orderBy('created_at').limit(10).get();",
        encoding="utf-8",
    )

    lock_path = tmp_path / ".mathguard.yml"
    lock_path.write_text(
        """version: '1.0'
description: Custom Team Lockfile
app_mode: social
app_flows:
- collection: flashes
  operation: list
  actor: self
  expect: allow
backend_public_endpoints:
- healthCheck
- publicCatalog
rules:
- file: firestore.rules
  target: /flashes/{flashId}
  operation: create
  invariant: request.auth != null && request.resource.data.userId == request.auth.uid
  source: CUSTOM
  description: Custom golden write invariant
  enabled: true
""",
        encoding="utf-8",
    )

    # 1. `check --update-lockfile` locks confirmed feed read & computes rule_hash deterministically
    ec1 = cli_main.run_check(
        [str(tmp_path)],
        lockfile_path=str(lock_path),
        replay=False,
        compat=False,
        backend=False,
        update_lockfile=True,
    )
    assert ec1 == 0
    first_bytes = lock_path.read_text(encoding="utf-8")

    # Running again produces byte-for-byte identical YAML (minimal git diffs!)
    ec2 = cli_main.run_check(
        [str(tmp_path)],
        lockfile_path=str(lock_path),
        replay=False,
        compat=False,
        backend=False,
        update_lockfile=True,
    )
    assert ec2 == 0
    assert lock_path.read_text(encoding="utf-8") == first_bytes

    cfg = load_lockfile(str(lock_path))
    assert cfg["app_mode"] == "social"
    assert cfg["app_flows"] == [{"collection": "flashes", "operation": "list", "actor": "self", "expect": "allow"}]
    assert cfg["backend_public_endpoints"] == ["healthCheck", "publicCatalog"]
    custom_entries = [r for r in cfg["rules"] if r.get("source") == "CUSTOM"]
    assert len(custom_entries) == 1 and custom_entries[0]["target"] == "/flashes/{flashId}"
    assert any(r.get("target") == "/flashes/{flashId}" and r.get("approved") and r.get("rule_hash") for r in cfg["rules"])

    # 2. `review --accept-public-reads` confirms remaining unreviewed non-sensitive public read (`/brands/{brandId}`)
    ec3 = cli_main.run_review(
        [str(tmp_path)],
        lockfile_path=str(lock_path),
        accept_public_reads=True,
    )
    assert ec3 == 0
    cfg2 = load_lockfile(str(lock_path))
    assert cfg2["app_flows"] == cfg["app_flows"]
    assert cfg2["backend_public_endpoints"] == ["healthCheck", "publicCatalog"]
    assert any(r.get("target") == "/brands/{brandId}" and r.get("approved") and r.get("rule_hash") for r in cfg2["rules"])
