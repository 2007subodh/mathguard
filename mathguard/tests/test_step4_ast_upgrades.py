"""Step 4 AST Upgrade Regression Tests: sqlglot SQL AST + Tree-sitter multi-language AST + Z3/Emulator P2."""

from pathlib import Path

from mathguard.src.app_flow_extractor import AppFlowSpec, extract_app_flows
from mathguard.src.backend_scanner import (
    BACKEND_ADMIN_NO_ROLE_CHECK,
    BACKEND_UNAUTH_ENDPOINT,
    CROSS_LAYER_SPLIT_PROTECTION,
    analyze_cross_layer_security,
)
from mathguard.src.emulator_runner import _extract_rules_metadata, translate_app_flow_to_firestore_case
from mathguard.src.firebase_loader import verify_firebase_file
from mathguard.src.repo_scanner import check_app_write_compatibility
from mathguard.src.verifier import verify_file


def test_sql_ast_quoted_policies_check_binding_real_literals_and_subqueries(tmp_path: Path) -> None:
    """P0.1: Quoted policy names, strict CHECK table binding, decimal literals, IN/EXISTS subqueries."""
    sql_file = tmp_path / "policies_and_checks.sql"
    sql_file.write_text(
        """
        CREATE TABLE public.accounts (
            id uuid PRIMARY KEY,
            owner_id uuid NOT NULL,
            fee_rate numeric NOT NULL CHECK (fee_rate >= 0.2 AND fee_rate <= 1.0)
        );

        CREATE TABLE public.orders (
            id uuid PRIMARY KEY,
            account_id uuid NOT NULL,
            buyer_id uuid NOT NULL
        );

        ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

        CREATE POLICY "Can view own account"
            ON public.accounts
            FOR SELECT
            USING (owner_id = auth.uid());

        CREATE POLICY "Users manage orders for owned accounts"
            ON public.orders
            FOR ALL
            USING (
                buyer_id = auth.uid()
                AND account_id IN (SELECT id FROM public.accounts WHERE owner_id = auth.uid())
            )
            WITH CHECK (
                buyer_id = auth.uid()
                AND EXISTS (SELECT 1 FROM public.accounts a WHERE a.id = account_id AND a.owner_id = auth.uid())
            );
        """,
        encoding="utf-8",
    )

    results = verify_file(str(sql_file))
    assert not any(r.status == "ERROR" for r in results)
    assert any(r.policy_name == "Can view own account" and r.is_safe for r in results)
    # CHECK constraint on accounts must stay bound to accounts (not orders!)
    account_checks = [r for r in results if r.target_type == "CHECK Constraint"]
    assert account_checks
    assert all("orders" not in (r.table_name or "") for r in account_checks)
    assert any("accounts" in (r.table_name or "") and r.is_safe for r in account_checks)


def test_sql_ast_contextual_security_definer(tmp_path: Path) -> None:
    """P0.1: Hardened trigger and internal SECURITY DEFINER functions are safe; unpinned triggers and exposed RPCs fail."""
    sql_file = tmp_path / "security_definer.sql"
    sql_file.write_text(
        """
        CREATE TABLE public.profiles (id uuid PRIMARY KEY);

        -- 1a. Trigger function with pinned search_path (not directly RPC-callable -> safe without auth.uid/REVOKE)
        CREATE OR REPLACE FUNCTION public.handle_new_user()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            INSERT INTO public.profiles (id) VALUES (NEW.id);
            RETURN NEW;
        END;
        $$;

        -- 1b. Trigger function WITHOUT SET search_path (search_path hijacking risk -> must fail)
        CREATE OR REPLACE FUNCTION public.unpinned_trigger()
        RETURNS trigger AS $$
        BEGIN
            INSERT INTO public.profiles (id) VALUES (NEW.id);
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER;

        -- 2. Hardened helper with search_path + REVOKE FROM PUBLIC
        CREATE OR REPLACE FUNCTION public.internal_sync()
        RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            UPDATE public.profiles SET id = id;
        END;
        $$;
        REVOKE ALL ON FUNCTION public.internal_sync() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION public.internal_sync() TO service_role;

        -- 3. Unhardened callable SECURITY DEFINER RPC without search_path hardening
        CREATE OR REPLACE FUNCTION public.unsafe_admin_wipe()
        RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        AS $$
        BEGIN
            DELETE FROM public.profiles;
        END;
        $$;
        GRANT EXECUTE ON FUNCTION public.unsafe_admin_wipe() TO authenticated;
        """,
        encoding="utf-8",
    )

    results = verify_file(str(sql_file))
    definer_bugs = [r for r in results if r.status == "BUG FOUND (SAT)" and "SECURITY DEFINER" in (r.target_type or r.policy_name or "")]
    bug_names = " ".join(f"{r.table_name} {r.policy_name}" for r in definer_bugs)
    assert "unsafe_admin_wipe" in bug_names
    assert "unpinned_trigger" in bug_names
    assert "handle_new_user" not in bug_names
    assert "internal_sync" not in bug_names


def test_ast_transitive_admin_sdk_and_test_seed_exclusion(tmp_path: Path) -> None:
    """P0.2: Cross-file Admin SDK factory wrappers, tests, and seed scripts are excluded from compat flows."""
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}',
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "lib" / "firebaseAdmin.ts").write_text(
        """
        import { getFirestore } from "firebase-admin/firestore";
        export function getAdminDb() {
            return getFirestore();
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "jobs").mkdir(parents=True)
    (tmp_path / "src" / "jobs" / "serverSync.ts").write_text(
        """
        import { getAdminDb } from "@/lib/firebaseAdmin";
        export async function runServerSync() {
            const db = getAdminDb();
            await db.collection("payouts").doc("p1").set({ amount: 500 });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "__tests__").mkdir(parents=True)
    (tmp_path / "src" / "__tests__" / "rules.test.ts").write_text(
        """
        import { doc, setDoc } from "firebase/firestore";
        export async function testWrite(db: any) {
            await setDoc(doc(db, "payouts", "p1"), { hacked: true });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "scripts").mkdir(parents=True)
    (tmp_path / "scripts" / "seed-emulator.ts").write_text(
        """
        import { doc, setDoc } from "firebase/firestore";
        export async function seedDb(db: any) {
            await setDoc(doc(db, "payouts", "seed1"), { seeded: true });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "client").mkdir(parents=True)
    (tmp_path / "src" / "client" / "notes.ts").write_text(
        """
        import { collection, addDoc } from "firebase/firestore";
        export async function createNote(db: any, uid: string) {
            return addDoc(collection(db, "notes"), { ownerId: uid, title: "Hello" });
        }
        """,
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path))
    cols = {f.collection_path for f in flows}
    files = {f.file_path.replace("\\", "/") for f in flows}
    assert "notes" in cols
    assert "payouts" not in cols
    assert not any("serverSync" in p or "rules.test" in p or "seed-emulator" in p for p in files)

    rules_txt = """
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            match /notes/{id} { allow read, create: if request.auth != null; }
          }
        }
        """
    (tmp_path / "firestore.rules").write_text(rules_txt, encoding="utf-8")
    compat = check_app_write_compatibility(str(tmp_path), rules_txt)
    assert not any("seed-emulator" in c.file_path or "rules.test" in c.file_path for c in compat)


def test_ast_client_constant_collections_composite_ids_spreads_and_dart_tomap(tmp_path: Path) -> None:
    """P1: Constants (as const), doc('col/id'), composite ids, spreads, and Dart .toMap()/SetOptions."""
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "collections.ts").write_text(
        """
        export const COLLECTIONS = {
            TASKS: "tasks",
            LIKES: "likes",
        } as const;
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "taskClient.ts").write_text(
        """
        import { doc, setDoc, onSnapshot } from "firebase/firestore";
        import { COLLECTIONS } from "./collections";

        export function watchLike(db: any, catId: string, uid: string, cb: any) {
            return onSnapshot(doc(db, `${COLLECTIONS.LIKES}/${catId}:${uid}`), cb);
        }

        export async function saveTask(db: any, taskId: string, uid: string) {
            const base = { ownerId: uid, status: "open" };
            const payload = { ...base, priority: 1 };
            await setDoc(doc(db, `${COLLECTIONS.TASKS}/${taskId}`), payload);
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "lib" / "models").mkdir(parents=True)
    (tmp_path / "lib" / "models" / "cat_like.dart").write_text(
        """
        class CatLikeModel {
          final String catId;
          final String userId;
          CatLikeModel({required this.catId, required this.userId});
          Map<String, dynamic> toMap() {
            return {
              'catId': catId,
              'userId': userId,
            };
          }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "lib" / "api.dart").write_text(
        """
        import 'models/cat_like.dart';
        Future<void> upsertLike(dynamic db, String catId, String uid, CatLikeModel model) async {
          await db.collection('cat_likes').doc('${catId}:${uid}').set(model.toMap(), SetOptions(merge: true));
        }
        """,
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path))
    by_col = {(f.collection_path, f.operation): f for f in flows}
    assert ("likes", "get") in by_col
    assert "{catId}:{uid}" in by_col[("likes", "get")].doc_path_template or "{actor_uid}" in by_col[("likes", "get")].doc_path_template
    assert ("tasks", "create") in by_col
    assert {"ownerId", "status", "priority"}.issubset(set(by_col[("tasks", "create")].written_fields.keys()))
    assert ("cat_likes", "update") in by_col or ("cat_likes", "create") in by_col
    cat_flow = by_col.get(("cat_likes", "update")) or by_col[("cat_likes", "create")]
    assert {"catId", "userId"}.issubset(set(cat_flow.written_fields.keys()))


def test_backend_ast_barrel_reexport_auth_and_cross_layer_fixes(tmp_path: Path) -> None:
    """P1: Cross-file barrel re-exports for backend auth/role helpers & storage.rules/affectedKeys exclusion."""
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}',
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "lib" / "admin-auth.ts").write_text(
        """
        export async function requireAdminRequest(req: Request) {
            const cookie = req.headers.get("authorization");
            if (!cookie) throw new Error("Unauthorized");
            return { role: "admin" };
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib" / "env.ts").write_text(
        """
        export { requireAdminRequest } from "@/lib/admin-auth";
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "api" / "admin" / "models").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "admin" / "models" / "route.ts").write_text(
        """
        import { requireAdminRequest } from "@/lib/env";
        export async function PATCH(request: Request) {
            await requireAdminRequest(request);
            const body = await request.json();
            return Response.json({ ok: true, id: body.id });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "api" / "billing").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "billing" / "route.ts").write_text(
        """
        export async function POST(req: Request) {
            const user = req.auth;
            if (!user) return Response.json({ error: "unauth" }, { status: 401 });
            await db.runTransaction(async (tx: any) => {
                await tx.update(db.collection("wallets").doc(user.uid), { role: "vip", balance: 100 });
            });
            return Response.json({ ok: true });
        }
        """,
        encoding="utf-8",
    )
    # storage.rules must NEVER trigger cross-layer matches against Firestore fields
    (tmp_path / "storage.rules").write_text(
        """
        rules_version = '2';
        service firebase.storage {
          match /b/{bucket}/o {
            match /wallets/{allPaths=**} {
              allow read, write: if request.auth != null;
            }
          }
        }
        """,
        encoding="utf-8",
    )
    # Protected Firestore rules using affectedKeys().hasAny + value pin + hasRole(...)
    (tmp_path / "firestore.rules").write_text(
        """
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            function hasRole(r) {
              return request.auth != null && get(/databases/$(database)/documents/users/$(request.auth.uid)).data.role == r;
            }
            match /wallets/{uid} {
              allow create: if request.auth != null && request.auth.uid == uid
                && request.resource.data.get('role', 'user') == 'user'
                && request.resource.data.balance == 0;
              allow update: if hasRole('platform_super_admin')
                || (request.auth != null && request.auth.uid == uid
                    && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['role', 'balance']));
            }
          }
        }
        """,
        encoding="utf-8",
    )

    rep = analyze_cross_layer_security(str(tmp_path))
    issues = [(f.issue_type, f.file_path.replace("\\", "/"), f.target_field) for f in rep.backend_findings]
    assert not any(
        t in (BACKEND_UNAUTH_ENDPOINT, BACKEND_ADMIN_NO_ROLE_CHECK) and "admin/models/route.ts" in fp
        for t, fp, _ in issues
    )
    assert not any(t == CROSS_LAYER_SPLIT_PROTECTION for t, _, _ in issues)


def test_firestore_z3_map_literal_nullable_ternary_and_precondition_seeding(tmp_path: Path) -> None:
    """P2: Empty {} maps, nullable ternaries in Z3, composite segments, and caller get() doc seeding."""
    rules_file = tmp_path / "firestore.rules"
    rules_file.write_text(
        """
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            match /likes/{likeId} {
              allow get: if request.auth != null
                && (resource != null ? resource.data.ownerId : null) == request.auth.uid;
              allow create: if request.auth != null
                && request.resource.data.get('deletionRequest', {}) == {}
                && get(/databases/$(database)/documents/profiles/$(request.auth.uid)).data.pairId == request.resource.data.pairId;
            }
            match /profiles/{uid} {
              allow get: if request.auth != null && request.auth.uid == uid;
            }
          }
        }
        """,
        encoding="utf-8",
    )

    results = verify_firebase_file(str(rules_file))
    assert not any(r.status in ("ERROR", "UNVERIFIED (UNSUPPORTED_SYNTAX)") for r in results)

    meta = _extract_rules_metadata(str(rules_file))
    flow = AppFlowSpec(
        flow_id="like_create",
        file_path="src/api.ts",
        line_no=1,
        snippet="setDoc(doc(db, `likes/${catId}:${uid}`), { pairId })",
        operation="create",
        collection_path="likes",
        doc_path_template="likes/{catId}:{actor_uid}",
        actor_scope="self",
        written_fields={"pairId": "shared_pair_1"},
        matched_rule_path="/likes/{likeId}",
    )
    case, skip = translate_app_flow_to_firestore_case(flow, meta)
    assert skip is None and case is not None
    assert "flow_actor_uid" in case["target_path"]
    assert ":" in case["target_path"]
    seed_paths = {d["path"]: d["data"] for d in case["seed_docs"]}
    assert "profiles/flow_actor_uid" in seed_paths
    assert "pairId" in seed_paths["profiles/flow_actor_uid"]
