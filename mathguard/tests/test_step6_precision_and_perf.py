"""Step 6 Regression Tests: Perf, SQL NULL-strict & Helper Inlining, Monorepo/Backend Precision, Compat."""

from pathlib import Path

from mathguard.src.app_flow_extractor import extract_app_flows
from mathguard.src.backend_scanner import (
    BACKEND_TRUSTED_CLIENT_INPUT,
    BACKEND_UNAUTH_ENDPOINT,
    BACKEND_UNVERIFIED_WEBHOOK,
    analyze_cross_layer_security,
)
from mathguard.src.check_runner import run_check_analysis
from mathguard.src.emulator_runner import run_hybrid_emulator_pass
from mathguard.src.repo_scanner import scan_sensitive_fields_per_collection
from mathguard.src.schema_loader import collect_sql_helper_functions, parse_sql_file
from mathguard.src.verifier import verify_file, verify_target


def test_step6_sql_null_strict_mod_subquery_and_cross_file_helper(tmp_path: Path) -> None:
    """SQL NULL-strict equality, (SELECT ... FROM ...) scalar subqueries, Mod %, TO service_role, and cross-migration helpers."""
    mig = tmp_path / "supabase" / "migrations"
    mig.mkdir(parents=True)

    (mig / "001_base.sql").write_text(
        """
        CREATE TABLE public.developers (
            id BIGINT PRIMARY KEY,
            claimed_by UUID NOT NULL
        );
        ALTER TABLE public.developers ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "dev self" ON public.developers FOR SELECT USING ((SELECT auth.uid() = claimed_by));

        CREATE TYPE account_role_enum AS ENUM ('owner', 'admin', 'agent', 'viewer');
        CREATE TABLE public.profiles (
            id UUID PRIMARY KEY,
            user_id UUID NOT NULL,
            account_id UUID NOT NULL,
            account_role account_role_enum
        );
        ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "own profile" ON public.profiles FOR SELECT USING (user_id = auth.uid());

        CREATE OR REPLACE FUNCTION is_account_member(
            target_account_id UUID,
            min_role account_role_enum DEFAULT 'viewer'
        ) RETURNS BOOLEAN
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
        AS $$
            SELECT EXISTS (
                SELECT 1 FROM profiles p
                WHERE p.user_id = auth.uid()
                  AND p.account_id = target_account_id
                  AND CASE p.account_role
                        WHEN 'owner' THEN 4
                        WHEN 'admin' THEN 3
                        WHEN 'agent' THEN 2
                        WHEN 'viewer' THEN 1
                      END >= CASE min_role
                        WHEN 'owner' THEN 4
                        WHEN 'admin' THEN 3
                        WHEN 'agent' THEN 2
                        WHEN 'viewer' THEN 1
                      END
            );
        $$;
        """,
        encoding="utf-8",
    )

    (mig / "002_domain.sql").write_text(
        """
        CREATE TABLE public.wallets (
            id UUID PRIMARY KEY,
            developer_id BIGINT NOT NULL,
            balance BIGINT CHECK (balance >= 0)
        );
        ALTER TABLE public.wallets ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "own wallet" ON public.wallets FOR SELECT
            USING (developer_id = (SELECT id FROM developers WHERE claimed_by = auth.uid()));

        CREATE TABLE public.league_cities (
            id UUID PRIMARY KEY,
            size INT CHECK (size BETWEEN 12 AND 40 AND size % 2 = 0)
        );
        ALTER TABLE public.league_cities ENABLE ROW LEVEL SECURITY;

        CREATE TABLE public.account_invitations (
            id UUID PRIMARY KEY,
            account_id UUID NOT NULL,
            role account_role_enum NOT NULL
        );
        ALTER TABLE public.account_invitations ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "admin invites" ON public.account_invitations FOR ALL
            USING (is_account_member(account_id, 'admin'))
            WITH CHECK (is_account_member(account_id, 'admin'));

        CREATE TABLE public.service_logs (
            id UUID PRIMARY KEY,
            user_id UUID,
            msg TEXT
        );
        ALTER TABLE public.service_logs ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "service only" ON public.service_logs FOR INSERT TO service_role WITH CHECK (true);

        CREATE TABLE public.broken_notes (
            id UUID PRIMARY KEY,
            user_id UUID NOT NULL
        );
        ALTER TABLE public.broken_notes ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "wide open" ON public.broken_notes FOR SELECT USING (true);
        """,
        encoding="utf-8",
    )

    outcome = run_check_analysis([str(tmp_path)], replay=False, compat=False, backend=False)
    assert not any("UNVERIFIED" in (r.status or "") or r.status == "ERROR" for r in outcome.results)

    crit_tables = {r.table_name.split(".")[-1] for r in outcome.results if r.severity == "CRITICAL"}
    assert "broken_notes" in crit_tables
    for safe_tbl in ("developers", "profiles", "wallets", "account_invitations", "service_logs"):
        assert safe_tbl not in crit_tables


def test_step6_firestore_int_role_inlined_helper(tmp_path: Path) -> None:
    """Inlined Firestore helpers using integer roles (`d.role is int && d.role in [0,1,2]`) do not trigger String vs Int sort error."""
    rules = tmp_path / "firestore.rules"
    rules.write_text(
        """
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            function validMember(d) {
              return d.uid is string && d.role is int && d.role in [0, 1, 2];
            }
            match /farms/{farm}/members/{uid} {
              allow get: if request.auth != null && request.auth.uid == uid;
              allow create, update: if request.auth != null && request.auth.uid == uid && validMember(request.resource.data);
            }
          }
        }
        """,
        encoding="utf-8",
    )
    results = verify_file(str(rules))
    assert not any("UNVERIFIED" in (r.status or "") or r.status == "ERROR" for r in results)


def test_step6_backend_monorepo_map_set_python_imports_and_helper_idor(tmp_path: Path) -> None:
    """Covers monorepo @/* aliases, call_expression wrappers, GET Map.set, OpenAPI clients, Python ancestor deps, and helper input.userId IDOR separation."""
    # 1. Monorepo Next.js app with `withUserAuth(...)`, `status: err || 401`, GET Map.set, and { userId: user.id } -> claimJob(input)
    web = tmp_path / "apps" / "web"
    (web / "lib").mkdir(parents=True)
    (web / "app" / "api" / "projects").mkdir(parents=True)
    (web / "app" / "api" / "presence").mkdir(parents=True)
    (web / "app" / "api" / "detector").mkdir(parents=True)
    (web / "app" / "api" / "admin" / "login").mkdir(parents=True)

    (web / "tsconfig.json").write_text('{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./*"]}}}', encoding="utf-8")
    (web / "lib" / "auth.ts").write_text(
        """
        import { NextResponse } from "next/server";
        export async function requireUser() {
            const { data } = await supabase.auth.getUser();
            if (!data.user) return { user: null, response: NextResponse.json({ error: "unauth" }, { status: 401 }) };
            return { user: data.user, response: null };
        }
        export function withUserAuth(fn: (user: any) => Promise<Response>) {
            return async () => {
                const auth = await requireUser();
                if (!auth.user) return auth.response!;
                return fn(auth.user);
            };
        }
        """,
        encoding="utf-8",
    )
    (web / "app" / "api" / "projects" / "route.ts").write_text(
        """
        import { NextResponse } from "next/server";
        import { withUserAuth } from "@/lib/auth";
        export const POST = withUserAuth(async (user) => {
            await db.from("projects").insert({ owner_id: user.id });
            return NextResponse.json({ ok: true });
        });
        """,
        encoding="utf-8",
    )
    (web / "app" / "api" / "presence" / "route.ts").write_text(
        """
        import { NextResponse } from "next/server";
        export async function GET() {
            const byDev = new Map<string, number>();
            byDev.set("alice", 1);
            return NextResponse.json({ count: byDev.size });
        }
        """,
        encoding="utf-8",
    )
    (web / "lib" / "jobs.ts").write_text(
        """
        export async function claimUserDetectorJob(input: { userId: string }) {
            return await db.from("jobs").update({ status: "claimed" }).eq("user_id", input.userId);
        }
        """,
        encoding="utf-8",
    )
    (web / "app" / "api" / "detector" / "route.ts").write_text(
        """
        import { NextResponse } from "next/server";
        import { requireUser } from "@/lib/auth";
        import { claimUserDetectorJob } from "@/lib/jobs";
        export async function POST() {
            const { user, response } = await requireUser();
            if (!user) return response!;
            await claimUserDetectorJob({ userId: user.id });
            return NextResponse.json({ ok: true });
        }
        """,
        encoding="utf-8",
    )
    (web / "app" / "api" / "admin" / "login" / "route.ts").write_text(
        """
        import { NextResponse } from "next/server";
        export async function POST(req: Request) {
            return NextResponse.json({ ok: true });
        }
        """,
        encoding="utf-8",
    )

    # 2. Python FastAPI route using ancestor `deps.py` (`from deps import get_current_user`) + OpenAPI client `.POST('/v2/...', { params })`
    (tmp_path / "api" / "routes").mkdir(parents=True)
    (tmp_path / "api" / "deps.py").write_text(
        """
        from fastapi import Depends
        async def get_current_user():
            return {"id": "u1"}
        """,
        encoding="utf-8",
    )
    (tmp_path / "api" / "routes" / "docs.py").write_text(
        """
        from fastapi import APIRouter, Depends
        from deps import get_current_user
        router = APIRouter()
        @router.delete("/docs/{doc_id}")
        async def delete_doc(doc_id: str, user = Depends(get_current_user)):
            db.delete(doc_id)
            return {"ok": True}
        """,
        encoding="utf-8",
    )
    (tmp_path / "client.ts").write_text(
        """
        export async function callApi(managementApiV2Client: any) {
            return await managementApiV2Client.POST('/v2/projects', { params: { path: { ref: 'abc' } } });
        }
        """,
        encoding="utf-8",
    )
    # 3. True positive IDOR + unverified webhook MUST still be caught
    (web / "app" / "api" / "idor" / "route.ts").parent.mkdir(parents=True)
    (web / "app" / "api" / "idor" / "route.ts").write_text(
        """
        import { NextResponse } from "next/server";
        import { requireUser } from "@/lib/auth";
        export async function POST(req: Request) {
            const { user, response } = await requireUser();
            if (!user) return response!;
            const { targetUserId } = await req.json();
            await db.from("profiles").update({ bio: "pwn" }).eq("user_id", targetUserId);
            return NextResponse.json({ ok: true });
        }
        """,
        encoding="utf-8",
    )
    (web / "app" / "api" / "webhooks" / "wa" / "route.ts").parent.mkdir(parents=True)
    (web / "app" / "api" / "webhooks" / "wa" / "route.ts").write_text(
        """
        export async function POST(req: Request) {
            const body = await req.json();
            await db.from("messages").insert({ body });
            return Response.json({ ok: true });
        }
        """,
        encoding="utf-8",
    )

    rep = analyze_cross_layer_security(str(tmp_path))
    be_hits = [(f.issue_type, f.endpoint_name) for f in rep.backend_findings]
    for safe_ep in ("POST /api/projects", "GET /api/presence", "POST /api/detector", "POST /api/admin/login", "DELETE /docs/{doc_id}", "POST /v2/projects"):
        assert not any(ep == safe_ep for _, ep in be_hits), f"Unexpected FP on {safe_ep}: {be_hits}"
    assert any(t == BACKEND_TRUSTED_CLIENT_INPUT and ep == "POST /api/idor" for t, ep in be_hits)
    assert any(t == BACKEND_UNVERIFIED_WEBHOOK and "/webhooks/wa" in ep for t, ep in be_hits)


def test_step6_compat_sql_fk_id_and_supabase_service_vs_ssr_helpers(tmp_path: Path) -> None:
    """`.eq('id', ...)` never overwrites `user_id`; exclusive service_role helpers are tainted while SSR `usage.ts` still flags missing RLS."""
    mig = tmp_path / "supabase" / "migrations"
    mig.mkdir(parents=True)
    (mig / "001.sql").write_text(
        """
        CREATE TABLE public.notifications (id UUID PRIMARY KEY, user_id UUID NOT NULL, is_read BOOLEAN);
        ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "own notif" ON public.notifications FOR UPDATE USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

        CREATE TABLE public.ai_usage_log (id UUID PRIMARY KEY, user_id UUID NOT NULL, tokens INT);
        ALTER TABLE public.ai_usage_log ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "select own usage" ON public.ai_usage_log FOR SELECT USING (auth.uid() = user_id);
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "cron").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "draft").mkdir(parents=True)
    (tmp_path / "src" / "app" / "notifs").mkdir(parents=True)

    (tmp_path / "src" / "lib" / "cron_helper.ts").write_text(
        """
        import type { SupabaseClient } from "@supabase/supabase-js";
        export async function sweepOld(db: SupabaseClient) {
            await db.from("ai_usage_log").insert({ tokens: 1 });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "api" / "cron" / "route.ts").write_text(
        """
        import { createAdminClient } from "@/lib/supabase/admin";
        import { sweepOld } from "../../../lib/cron_helper";
        export async function POST() {
            const admin = createAdminClient();
            await sweepOld(admin);
            return Response.json({ ok: true });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib" / "ai_usage.ts").write_text(
        """
        import type { SupabaseClient } from "@supabase/supabase-js";
        export async function recordUsage(supabase: SupabaseClient, uid: string) {
            await supabase.from("ai_usage_log").insert({ user_id: uid, tokens: 5 });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "api" / "draft" / "route.ts").write_text(
        """
        import { createClient } from "@/lib/supabase/server";
        import { recordUsage } from "../../../lib/ai_usage";
        export async function POST() {
            const supabase = await createClient();
            await recordUsage(supabase, "u1");
            return Response.json({ ok: true });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "notifs" / "page.tsx").write_text(
        """
        import { createBrowserClient } from "@supabase/ssr";
        export async function markRead(id: string) {
            const sb = createBrowserClient();
            await sb.from("notifications").update({ is_read: true }).eq("id", id);
        }
        """,
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path))
    files = {f.file_path.replace("\\", "/") for f in flows}
    assert "src/lib/cron_helper.ts" not in files
    assert "src/lib/ai_usage.ts" in files
    assert "src/app/notifs/page.tsx" in files

    run_hybrid_emulator_pass(compat_flows=flows, run_replay=False, run_compat=True)
    notif_flow = next(f for f in flows if f.file_path.replace("\\", "/") == "src/app/notifs/page.tsx")
    assert notif_flow.replay_status == "COMPAT_PASS"
    usage_flow = next(f for f in flows if f.file_path.replace("\\", "/") == "src/lib/ai_usage.ts")
    assert usage_flow.replay_status == "COMPAT_BROKEN"


def test_step6_sensitive_field_scanner_single_pass(tmp_path: Path) -> None:
    """Single-pass model field scanner accurately detects sensitive fields across entities."""
    (tmp_path / "models.dart").write_text(
        """
        class UserModel {
            final String id;
            final String email;
            final String phoneNumber;
        }
        class PostModel {
            final String id;
            final String title;
        }
        """,
        encoding="utf-8",
    )
    res = scan_sensitive_fields_per_collection(str(tmp_path), target_entities={"users", "posts"})
    assert "users" in res
    assert "email" in res["users"] or "phonenumber" in {x.lower() for x in res["users"]}
    assert not res.get("posts")


def test_step6_nested_subquery_any_cast_slice_computed_key_and_express_mount(tmp_path: Path) -> None:
    """Covers ((SELECT EXISTS(...))), ANY('{...}'::enum[]), Firestore [0:N] slice, computed map keys, store.set Map, and onRequest(opts, app)."""
    mig = tmp_path / "supabase" / "migrations"
    mig.mkdir(parents=True)
    (mig / "001.sql").write_text(
        """
        CREATE TABLE public.project_api_keys (id UUID PRIMARY KEY, token TEXT, permission TEXT);
        ALTER TABLE public.project_api_keys ENABLE ROW LEVEL SECURITY;
        CREATE TABLE public.changelogs (id UUID PRIMARY KEY, org_id UUID, title TEXT);
        ALTER TABLE public.changelogs ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "api key" ON public.changelogs FOR ALL
            USING ((SELECT EXISTS (SELECT 1 FROM project_api_keys WHERE token = (current_setting('request.headers', true)::json ->> 'x-key') AND permission = ANY('{full_access}'::text[]))));
        """,
        encoding="utf-8",
    )
    (tmp_path / "firestore.rules").write_text(
        """
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            match /families/{familyId} {
              allow get: if request.auth != null && request.auth.uid in resource.data.memberUids;
              allow update: if request.auth != null && request.resource.data.members[0:resource.data.members.size()] == resource.data.members;
            }
          }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "client.ts").write_text(
        """
        export async function react(taskId: string, emoji: string) {
            await updateDoc(doc(db, "families", taskId), { [`members.${emoji}`]: true });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "rate-limit.ts").write_text(
        """
        const store = new Map<string, number>();
        export function bump(k: string) { store.set(k, 1); store.delete(k); return true; }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "api" / "ghost").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "ghost" / "route.ts").write_text(
        """
        import { NextResponse } from "next/server";
        import { bump } from "../../../rate-limit";
        export async function GET() { bump("k"); return NextResponse.json({ ok: true }); }
        """,
        encoding="utf-8",
    )
    (tmp_path / "functions").mkdir()
    (tmp_path / "functions" / "index.ts").write_text(
        """
        import express from "express";
        import { onRequest } from "firebase-functions/v2/https";
        const app = express();
        app.get("/health", (req, res) => res.json({ ok: true }));
        export const api = onRequest({ cors: true, invoker: "public" }, app);
        """,
        encoding="utf-8",
    )

    out = run_check_analysis([str(tmp_path)], replay=False, compat=False, backend=True)
    assert not any("UNVERIFIED" in (r.status or "") or r.status == "ERROR" for r in out.results)
    flows = extract_app_flows(str(tmp_path), rules_files=[str(tmp_path / "firestore.rules")])
    assert all("`" not in k and "[" not in k for fl in flows for k in fl.payload_keys)
    be_names = [f.endpoint_name for f in (out.backend_report.backend_findings if out.backend_report else [])]
    assert "GET /api/ghost" not in be_names
    assert "api" not in be_names
