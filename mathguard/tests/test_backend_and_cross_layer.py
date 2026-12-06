"""Unit tests for MathGuard Full-Stack Backend & Cross-Layer Security Scanner."""

import io
import os
import sys

mathguard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(mathguard_dir)
for p in (mathguard_dir, parent_dir):
    if p not in sys.path:
        sys.path.insert(0, p)

from mathguard import main as cli_main
from mathguard.src.backend_scanner import (
    BACKEND_ADMIN_NO_ROLE_CHECK,
    BACKEND_CALLABLE_EXPOSED_TO_CLIENT,
    BACKEND_TRUSTED_CLIENT_INPUT,
    BACKEND_UNAUTH_ENDPOINT,
    BACKEND_UNVERIFIED_WEBHOOK,
    CROSS_LAYER_SPLIT_PROTECTION,
    analyze_cross_layer_security,
    extract_backend_endpoints,
)


def test_firebase_oncall_v1_v2_and_non_http_trigger_exclusion(tmp_path):
    """Detects unauthenticated v1/v2 callables & HTTP handlers while ignoring Firestore/PubSub triggers."""
    fn_dir = tmp_path / "functions"
    fn_dir.mkdir(parents=True)
    (fn_dir / "index.js").write_text(
        """
const functions = require("firebase-functions/v1");
const { onCall } = require("firebase-functions/v2/https");
const admin = require("firebase-admin");
const db = admin.firestore();

exports.safeProfilePing = functions.region('us-central1').https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError("unauthenticated", "Login required");
  return { uid: context.auth.uid };
});

exports.openV2Callable = onCall(async (request) => {
  await db.collection("logs").add({ note: request.data.note });
  return { ok: true };
});

exports.publicHealthCheck = functions.https.onCall(async () => {
  // @mathguard-public
  return { status: "ok" };
});

exports.onPostCreated = functions.firestore.document("posts/{postId}").onCreate(async (snap) => {
  return snap.ref.update({ indexed: true });
});

exports.nightlyCleanup = functions.pubsub.schedule("every 24 hours").onRun(async () => {
  await db.collection("tmp").doc("a").delete();
  return null;
});

exports.onUserSignup = functions.auth.user().onCreate(async (user) => {
  await db.collection("users").doc(user.uid).set({ welcome: true });
});
""",
        encoding="utf-8",
    )

    eps = extract_backend_endpoints(str(tmp_path))
    names = {ep.name for ep in eps}
    assert "safeProfilePing" in names
    assert "openV2Callable" in names
    assert "publicHealthCheck" in names
    assert "onPostCreated" not in names
    assert "nightlyCleanup" not in names
    assert "onUserSignup" not in names

    report = analyze_cross_layer_security(str(tmp_path))
    unauth = [f for f in report.backend_findings if f.issue_type == BACKEND_UNAUTH_ENDPOINT]
    assert [f.endpoint_name for f in unauth] == ["openV2Callable"]


def test_express_nextjs_supabase_and_fastapi_endpoints(tmp_path):
    """Audits Express, Next.js App Router, Supabase Edge, and FastAPI endpoints accurately."""
    (tmp_path / "server.js").write_text(
        """
const express = require("express");
const router = express.Router();

router.get("/api/public-catalog", async (req, res) => {
  res.json({ ok: true });
});

router.post("/api/guarded-note", requireAuth, async (req, res) => {
  await db.collection("notes").add({ text: req.body.text, userId: req.user.uid });
  res.json({ ok: true });
});

router.post("/api/open-order", async (req, res) => {
  await db.collection("orders").add({ total: 10 });
  res.json({ created: true });
});
""",
        encoding="utf-8",
    )

    next_route = tmp_path / "app" / "api" / "ledger" / "route.ts"
    next_route.parent.mkdir(parents=True)
    next_route.write_text(
        """
export async function POST(req: Request) {
  const body = await req.json();
  await prisma.ledger.create({ data: { val: body.val } });
  return Response.json({ ok: true });
}
""",
        encoding="utf-8",
    )

    edge_fn = tmp_path / "supabase" / "functions" / "sync-profile" / "index.ts"
    edge_fn.parent.mkdir(parents=True)
    edge_fn.write_text(
        """
Deno.serve(async (req) => {
  await supabase.from("profiles").update({ bio: "new" });
  return new Response("ok");
});
""",
        encoding="utf-8",
    )

    py_api = tmp_path / "api.py"
    py_api.write_text(
        """
@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/safe-items")
def create_safe(user = Depends(get_current_user)):
    db.add(user)
    return {"ok": True}

@app.delete("/items/{item_id}")
def delete_unsafe(item_id: str):
    db.delete(item_id)
    return {"deleted": True}
""",
        encoding="utf-8",
    )

    report = analyze_cross_layer_security(str(tmp_path))
    unauth_eps = {f.endpoint_name for f in report.backend_findings if f.issue_type == BACKEND_UNAUTH_ENDPOINT}
    assert "POST /api/open-order" in unauth_eps
    assert "POST /api/ledger" in unauth_eps
    assert "sync-profile" in unauth_eps
    assert "DELETE /items/{item_id}" in unauth_eps
    assert "GET /api/public-catalog" not in unauth_eps
    assert "POST /api/guarded-note" not in unauth_eps
    assert "GET /health" not in unauth_eps
    assert "POST /safe-items" not in unauth_eps


def test_missing_admin_role_check_and_lockfile_allowlist_restriction(tmp_path):
    """Flags privileged endpoints without role checks; allowlist never suppresses admin or webhook checks."""
    fn_dir = tmp_path / "functions"
    fn_dir.mkdir()
    (fn_dir / "index.js").write_text(
        """
const functions = require("firebase-functions/v1");
const admin = require("firebase-admin");

exports.migrateAllUsers = functions.https.onCall(async (data, context) => {
  return await runUserBackfill();
});

exports.safeAdminBan = functions.https.onCall(async (data, context) => {
  if (!context.auth || !context.auth.token.isAdmin) {
    throw new functions.https.HttpsError("permission-denied", "Admin required");
  }
  await admin.firestore().collection("users").doc(data.targetUserId).update({ isBanned: true });
});

exports.stripeWebhook = functions.https.onRequest(async (req, res) => {
  const event = req.body;
  await admin.firestore().collection("subscriptions").doc(event.id).set({ active: true });
  res.json({ received: true });
});
""",
        encoding="utf-8",
    )

    lockfile = tmp_path / ".mathguard.yml"
    lockfile.write_text(
        """version: '1.0'
rules: []
backend_public_endpoints:
  - migrateAllUsers
  - stripeWebhook
""",
        encoding="utf-8",
    )

    report = analyze_cross_layer_security(str(tmp_path), lockfile_path=str(lockfile))
    by_type = {(f.issue_type, f.endpoint_name) for f in report.backend_findings}

    # Public allowlist suppresses BACKEND_UNAUTH_ENDPOINT for migrateAllUsers, NEVER BACKEND_ADMIN_NO_ROLE_CHECK!
    assert (BACKEND_UNAUTH_ENDPOINT, "migrateAllUsers") not in by_type
    assert (BACKEND_ADMIN_NO_ROLE_CHECK, "migrateAllUsers") in by_type
    assert (BACKEND_ADMIN_NO_ROLE_CHECK, "safeAdminBan") not in by_type
    # Webhook sig check NEVER suppressed!
    assert (BACKEND_UNVERIFIED_WEBHOOK, "stripeWebhook") in by_type


def test_unvalidated_amount_tampering_idor_and_signed_webhooks(tmp_path):
    """Catches trusted client amounts & IDOR writes while allowing validated amounts, owner checks, & verified webhooks."""
    fn_dir = tmp_path / "functions"
    fn_dir.mkdir()
    (fn_dir / "index.js").write_text(
        """
const functions = require("firebase-functions/v1");
const admin = require("firebase-admin");
const db = admin.firestore();

exports.unsafeCreditWallet = functions.https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError("unauthenticated", "Login required");
  const amount = parseInt(data.amount);
  await db.collection("users").doc(context.auth.uid).update({
    balance: admin.firestore.FieldValue.increment(amount),
  });
});

exports.unsafePurchase = functions.https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError("unauthenticated", "Login required");
  const cost = data.cost;
  await db.collection("users").doc(context.auth.uid).update({
    credits: admin.firestore.FieldValue.increment(-cost),
  });
});

exports.safePurchaseCatalog = functions.https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError("unauthenticated", "Login required");
  const packDoc = await db.collection("catalog").doc(data.packId).get();
  const price = packDoc.data().price;
  await db.collection("users").doc(context.auth.uid).update({
    credits: admin.firestore.FieldValue.increment(-price),
  });
});

exports.unsafeProfileMutate = functions.https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError("unauthenticated", "Login required");
  const targetUserId = data.userId;
  await db.collection("users").doc(targetUserId).update({ nickname: data.nick });
});

exports.safeSelfProfileMutate = functions.https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError("unauthenticated", "Login required");
  const targetUserId = data.userId;
  if (targetUserId !== context.auth.uid) {
    throw new functions.https.HttpsError("permission-denied", "Forbidden");
  }
  await db.collection("users").doc(targetUserId).update({ nickname: data.nick });
});

exports.safeStripeWebhook = functions.https.onRequest(async (req, res) => {
  const sig = req.headers["stripe-signature"];
  const event = stripe.webhooks.constructEvent(req.rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET);
  await db.collection("orders").doc(event.id).set({ paid: true });
  res.json({ received: true });
});
""",
        encoding="utf-8",
    )

    report = analyze_cross_layer_security(str(tmp_path))
    input_bugs = [f for f in report.backend_findings if f.issue_type == BACKEND_TRUSTED_CLIENT_INPUT]
    bug_eps = {f.endpoint_name for f in input_bugs}
    assert "unsafeCreditWallet" in bug_eps
    assert "unsafePurchase" in bug_eps
    assert "unsafeProfileMutate" in bug_eps
    assert "safePurchaseCatalog" not in bug_eps
    assert "safeSelfProfileMutate" not in bug_eps
    assert not any(f.endpoint_name == "safeStripeWebhook" for f in report.backend_findings)


def test_cross_layer_split_protection_firestore_sql_and_client_callable_links(tmp_path):
    """Detects split-protection leaks across Firestore rules / SQL RLS and frontend callable links."""
    (tmp_path / "firestore.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow update: if request.auth != null && request.auth.uid == userId &&
                    !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isAdmin', 'vipUntil']);
    }
  }
}
""",
        encoding="utf-8",
    )

    (tmp_path / "schema.sql").write_text(
        """
CREATE TABLE wallets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  balance INT NOT NULL
);
ALTER TABLE wallets ENABLE ROW LEVEL SECURITY;
CREATE POLICY wallets_self_update ON wallets FOR UPDATE TO authenticated USING (auth.uid() = user_id);
""",
        encoding="utf-8",
    )

    fn_dir = tmp_path / "functions"
    fn_dir.mkdir()
    (fn_dir / "index.js").write_text(
        """
const functions = require("firebase-functions/v1");
const admin = require("firebase-admin");
const db = admin.firestore();

exports.spendCreditsAndGrantVip = functions.https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError("unauthenticated", "Auth required");
  return await db.runTransaction(async (tx) => {
    const userRef = db.collection("users").doc(context.auth.uid);
    tx.update(userRef, {
      credits: admin.firestore.FieldValue.increment(-50),
      vipUntil: admin.firestore.FieldValue.serverTimestamp(),
    });
  });
});

exports.openBackfillAdmin = functions.https.onCall(async (data, context) => {
  await db.collection("users").doc("u1").update({ isAdmin: true });
});
""",
        encoding="utf-8",
    )

    (tmp_path / "api.js").write_text(
        """
const express = require("express");
const router = express.Router();
router.post("/api/deduct-wallet", requireAuth, async (req, res) => {
  await pool.query("BEGIN");
  await pool.query("UPDATE wallets SET balance = balance - 10 WHERE user_id = $1", [req.user.id]);
  res.json({ ok: true });
});
""",
        encoding="utf-8",
    )

    client_dir = tmp_path / "lib"
    client_dir.mkdir()
    (client_dir / "client.dart").write_text(
        """
Future<void> triggerAdmin() async {
  await FirebaseFunctions.instance.httpsCallable('openBackfillAdmin').call({});
}
""",
        encoding="utf-8",
    )

    report = analyze_cross_layer_security(
        str(tmp_path),
        target_files=[str(tmp_path / "firestore.rules"), str(tmp_path / "schema.sql")],
    )

    split_leaks = [f for f in report.cross_layer_findings if f.issue_type == CROSS_LAYER_SPLIT_PROTECTION]
    split_pairs = {(f.framework, f.target_field) for f in split_leaks}
    # `credits` is missing from users/{userId} !affectedKeys().hasAny(...) -> MUST be flagged!
    assert ("cross_layer_firestore", "credits") in split_pairs
    # `vipUntil` IS blocked by !affectedKeys().hasAny(['isAdmin', 'vipUntil']) -> MUST NOT false-alarm!
    assert ("cross_layer_firestore", "vipUntil") not in split_pairs
    # Postgres `wallets.balance` guarded by `/api/deduct-wallet` transaction -> MUST be flagged!
    assert ("cross_layer_sql", "balance") in split_pairs

    exposed = [f for f in report.cross_layer_findings if f.issue_type == BACKEND_CALLABLE_EXPOSED_TO_CLIENT]
    assert len(exposed) == 1
    assert exposed[0].endpoint_name == "openBackfillAdmin"
    assert any("client.dart" in loc for loc in exposed[0].client_callsites)


def test_cli_backend_subcommand_and_verify_discover_integration(tmp_path, monkeypatch):
    """CLI `backend`, `verify --backend`, and `discover` auto-detect exit 1 on backend bugs and 0 when clean."""
    rules = tmp_path / "firestore.rules"
    rules.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow update: if request.auth != null && request.auth.uid == userId;
    }
  }
}
""",
        encoding="utf-8",
    )
    fn_dir = tmp_path / "functions"
    fn_dir.mkdir()
    idx_js = fn_dir / "index.js"
    idx_js.write_text(
        """
const functions = require("firebase-functions/v1");
exports.openFn = functions.https.onCall(async () => {
  return { ok: true };
});
""",
        encoding="utf-8",
    )

    buf = io.StringIO()
    from rich.console import Console
    monkeypatch.setattr(cli_main, "console", Console(file=buf, force_terminal=False, width=180))

    assert cli_main.run_backend([str(tmp_path)]) == 1
    assert "Full-Stack Backend & Cross-Layer Security Report" in buf.getvalue()
    assert cli_main.run_verification([str(rules)], auto_laws=True, backend=True) == 1
    assert cli_main.run_discover(str(tmp_path), use_ai=False) == 1

    # Fix endpoint auth cleanly and ensure exit code becomes 0
    idx_js.write_text(
        """
const functions = require("firebase-functions/v1");
exports.safeFn = functions.https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError("unauthenticated", "Login required");
  return { ok: true };
});
""",
        encoding="utf-8",
    )
    assert cli_main.run_backend([str(tmp_path)]) == 0
    assert cli_main.run_verification([str(rules)], auto_laws=True, backend=True) == 0


def test_cross_layer_firestore_create_value_pins_and_permissive_checks(tmp_path) -> None:
    from mathguard.src.backend_scanner import _is_field_protected_in_rules_condition

    # Strict create safe-literal pins and key absence checks protect fields
    assert _is_field_protected_in_rules_condition(
        "((request.auth != null) && (request.resource.data.get('isPinned', false) == false))",
        "create",
        "isPinned",
    )[0] is True
    assert _is_field_protected_in_rules_condition(
        "request.auth != null && request.resource.data.get(['stats', 'credits'], 0) == 0",
        "create",
        "stats.credits",
    )[0] is True
    assert _is_field_protected_in_rules_condition(
        "request.auth != null && request.resource.data.isFeatured == false",
        "create",
        "isFeatured",
    )[0] is True
    assert _is_field_protected_in_rules_condition(
        "request.auth != null && !(('isLocked' in request.resource.data))",
        "create",
        "isLocked",
    )[0] is True
    assert _is_field_protected_in_rules_condition(
        "request.resource.data.get(['stats', 'credits'], 0) == resource.data.get(['stats', 'credits'], 0)",
        "update",
        "stats.credits",
    )[0] is True

    # Permissive inequality/range or unsafe non-zero literal pins MUST stay flagged
    assert _is_field_protected_in_rules_condition(
        "request.auth != null && request.resource.data.get('credits', 0) >= 0",
        "create",
        "credits",
    )[0] is False
    assert _is_field_protected_in_rules_condition(
        "request.auth != null && request.resource.data.get('tier', 'basic') != 'enterprise'",
        "create",
        "tier",
    )[0] is False
    assert _is_field_protected_in_rules_condition(
        "request.auth != null && request.resource.data.get('isPinned', false) == true",
        "create",
        "isPinned",
    )[0] is False
    assert _is_field_protected_in_rules_condition(
        "request.auth != null && request.resource.data.get('credits', 0) == 50",
        "create",
        "credits",
    )[0] is False

    # End-to-end backend + rules scan with create safe-pins produces 0 cross-layer findings
    rules = tmp_path / "firestore.rules"
    rules.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /accounts/{uid} {
      allow create: if request.auth != null && request.auth.uid == uid
                    && request.resource.data.get(['stats', 'credits'], 0) == 0;
      allow update: if request.auth != null && request.auth.uid == uid
                    && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['stats']);
      match /entries/{entryId} {
        allow create: if request.auth != null && request.auth.uid == uid
                      && request.resource.data.get('isPinned', false) == false;
        allow update: if request.auth != null && request.auth.uid == uid
                      && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['isPinned']);
      }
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
import { onCall, HttpsError } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const rewardCredits = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Auth required');
  await admin.firestore().runTransaction(async (tx) => {
    const ref = admin.firestore().collection('accounts').doc(request.auth!.uid);
    tx.update(ref, { 'stats.credits': admin.firestore.FieldValue.increment(10) });
  });
  return { ok: true };
});
export const pinEntry = onCall(async (request) => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Auth required');
  await admin.firestore().collection('accounts').doc(request.auth.uid)
    .collection('entries').doc(request.data.entryId).update({ isPinned: true });
  return { ok: true };
});
""",
        encoding="utf-8",
    )

    report = analyze_cross_layer_security(str(tmp_path), target_files=[str(rules)])
    assert report.backend_findings == []
    assert report.cross_layer_findings == []

