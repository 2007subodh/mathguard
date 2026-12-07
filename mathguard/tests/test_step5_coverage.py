"""Step 5 Regression Tests: Part A precision polish + Part B Supabase/Next.js/Edge/Payment coverage."""

from pathlib import Path

from mathguard.src.app_flow_extractor import COMPAT_BROKEN, COMPAT_PASS, extract_app_flows
from mathguard.src.backend_scanner import (
    BACKEND_TRUSTED_CLIENT_INPUT,
    BACKEND_UNAUTH_ENDPOINT,
    BACKEND_UNVERIFIED_WEBHOOK,
    analyze_cross_layer_security,
)
from mathguard.src.check_runner import run_check_analysis
from mathguard.src.emulator_runner import (
    _extract_rules_metadata,
    run_hybrid_emulator_pass,
    translate_app_flow_to_firestore_case,
)
from mathguard.src.verifier import verify_file


def test_part_a_quoted_trigger_and_default_deny_rls(tmp_path: Path) -> None:
    """Part A.1: pg_dump quoted RETURNS "trigger" is skipped; zero-policy ENABLE RLS is SAFE default-deny."""
    mig_dir = tmp_path / "supabase" / "migrations"
    mig_dir.mkdir(parents=True)

    # 1. pg_dump quoted trigger (pinned search_path) + standalone zero-policy RLS table `audit_logs` + table `notes` whose policy is in 002
    (mig_dir / "001_schema.sql").write_text(
        """
        CREATE OR REPLACE FUNCTION "public"."handle_new_user"() RETURNS "trigger"
        LANGUAGE "plpgsql" SECURITY DEFINER SET search_path = public
        AS $$
        BEGIN
            RETURN NEW;
        END;
        $$;

        CREATE TABLE public.audit_logs (id uuid PRIMARY KEY);
        ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

        CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid);
        ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
        """,
        encoding="utf-8",
    )
    (mig_dir / "002_notes_rls.sql").write_text(
        """
        CREATE POLICY "Users read own notes" ON public.notes FOR SELECT USING (user_id = auth.uid());
        """,
        encoding="utf-8",
    )

    outcome = run_check_analysis([str(tmp_path)], replay=False, compat=False, backend=False)
    assert outcome.error_message is None
    assert not any("handle_new_user" in (r.table_name or "") for r in outcome.results)
    assert not any(r.status.startswith("UNVERIFIED") for r in outcome.results)
    deny_res = [r for r in outcome.results if "audit_logs" in (r.table_name or "")]
    assert len(deny_res) == 1
    assert deny_res[0].is_safe is True
    assert deny_res[0].status == "PROVEN SAFE (DEFAULT DENY)"
    assert "default-deny" in (deny_res[0].classification_reason or "").lower()

    # Single-file direct verify_file check
    single = verify_file(str(mig_dir / "001_schema.sql"))
    assert not any("handle_new_user" in (r.table_name or "") for r in single)
    assert any(r.table_name in ("audit_logs", "public.audit_logs") and r.status == "PROVEN SAFE (DEFAULT DENY)" for r in single)


def test_part_a_behavioral_auth_helper_get_viewer(tmp_path: Path) -> None:
    """Part A.2: Multi-hop helper (getViewer -> getAuthedDeveloper) + 401 null guard is recognized as auth."""
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}',
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "lib" / "auth-core.ts").write_text(
        """
        import { cookies } from "next/headers";
        export async function getAuthedDeveloper() {
            const cookieStore = await cookies();
            const tok = cookieStore.get("session")?.value;
            if (!tok) return null;
            return { dev: { id: 42 } };
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib" / "service.ts").write_text(
        """
        import { getAuthedDeveloper } from "@/lib/auth-core";
        export async function getViewer() {
            const authed = await getAuthedDeveloper();
            return authed?.dev ?? null;
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "api" / "leagues").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "leagues" / "route.ts").write_text(
        """
        import { NextResponse } from "next/server";
        import { getViewer } from "@/lib/service";
        export async function POST(req: Request) {
            const viewer = await getViewer();
            if (!viewer) return NextResponse.json({ error: "Sign in first" }, { status: 401 });
            const body = await req.json();
            return NextResponse.json({ ok: true, name: body.name });
        }
        """,
        encoding="utf-8",
    )

    rep = analyze_cross_layer_security(str(tmp_path))
    assert not any(
        f.issue_type == BACKEND_UNAUTH_ENDPOINT and "leagues/route.ts" in f.file_path.replace("\\", "/")
        for f in rep.backend_findings
    )


def test_part_a_multihop_firestore_precondition_seeding(tmp_path: Path) -> None:
    """Part A.3: Multi-hop helper chain (inMyPair -> myPairId -> myUser) seeds matching wildcard and resource join."""
    (tmp_path / "firestore.rules").write_text(
        """
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            function signedIn() { return request.auth != null; }
            function myUser() { return get(/databases/$(database)/documents/users/$(request.auth.uid)); }
            function myPairId() { return myUser().data.pairId; }
            function inMyPair(pid) {
              return signedIn() && pid != null && myUser() != null && myPairId() != null && pid == myPairId();
            }
            match /users/{uid} {
              allow get: if signedIn();
            }
            match /goldJars/{pairId} {
              allow get: if inMyPair(pairId);
            }
            match /tasks/{taskId} {
              allow get: if inMyPair(resource.data.pairId);
            }
          }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "client.ts").write_text(
        """
        import { doc, getDoc } from "firebase/firestore";
        export async function loadPair(db: any, pairId: string, taskId: string) {
            await getDoc(doc(db, "goldJars", pairId));
            await getDoc(doc(db, "tasks", taskId));
        }
        """,
        encoding="utf-8",
    )

    meta = _extract_rules_metadata(str(tmp_path / "firestore.rules"))
    flows = extract_app_flows(str(tmp_path))
    jar_flow = next(f for f in flows if f.collection_path == "goldJars")
    task_flow = next(f for f in flows if f.collection_path == "tasks")

    jar_case, jar_skip = translate_app_flow_to_firestore_case(jar_flow, meta)
    assert jar_skip is None and jar_case is not None
    jar_seeds = {d["path"]: d["data"] for d in jar_case["seed_docs"]}
    assert jar_seeds["users/flow_actor_uid"]["pairId"] == "flow_pairId_1"

    task_case, task_skip = translate_app_flow_to_firestore_case(task_flow, meta)
    assert task_skip is None and task_case is not None
    task_seeds = {d["path"]: d["data"] for d in task_case["seed_docs"]}
    assert task_seeds["users/flow_actor_uid"]["pairId"] == task_seeds["tasks/flow_taskId_1"]["pairId"]


def test_part_b_supabase_client_compat_and_admin_separation(tmp_path: Path, monkeypatch) -> None:
    """Part B.4: Extracts @supabase/supabase-js browser flows, excludes service_role, and evaluates RLS offline via Z3."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("MATHGUARD_PG_DSN", raising=False)

    (tmp_path / "supabase" / "migrations").mkdir(parents=True)
    (tmp_path / "supabase" / "migrations" / "001_todos.sql").write_text(
        """
        CREATE TABLE public.todos (
            id uuid PRIMARY KEY,
            user_id uuid NOT NULL,
            title text NOT NULL
        );
        CREATE TABLE public.admin_audit (
            id uuid PRIMARY KEY,
            event text NOT NULL
        );
        ALTER TABLE public.todos ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.admin_audit ENABLE ROW LEVEL SECURITY;

        CREATE POLICY "Users read own todos" ON public.todos FOR SELECT USING (user_id = auth.uid());
        CREATE POLICY "Users insert own todos" ON public.todos FOR INSERT WITH CHECK (user_id = auth.uid());
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "lib" / "supabaseAdmin.ts").write_text(
        """
        import { createClient } from "@supabase/supabase-js";
        export const supabaseAdmin = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
        export async function writeAudit() {
            await supabaseAdmin.from("admin_audit").insert({ event: "server" });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "components").mkdir(parents=True)
    (tmp_path / "src" / "components" / "Todos.tsx").write_text(
        """
        "use client";
        import { createBrowserClient } from "@supabase/ssr";
        const supabase = createBrowserClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

        export async function fetchTodos(userId: string) {
            return supabase.from("todos").select("*").eq("user_id", userId);
        }
        export async function addTodo(currentUserId: string, title: string) {
            return supabase.from("todos").insert({ user_id: currentUserId, title }).select();
        }
        export async function clientWriteAudit() {
            return supabase.from("admin_audit").insert({ event: "tamper" });
        }
        """,
        encoding="utf-8",
    )

    flows = extract_app_flows(str(tmp_path))
    assert not any("supabaseAdmin" in f.file_path for f in flows)
    run_hybrid_emulator_pass(compat_flows=flows, run_compat=True)

    by_op = {(f.collection_path, f.operation): f for f in flows}
    assert ("todos", "select") in by_op
    assert by_op[("todos", "select")].replay_status == COMPAT_PASS
    assert ("todos", "insert") in by_op
    assert by_op[("todos", "insert")].replay_status == COMPAT_PASS
    assert ("admin_audit", "insert") in by_op
    assert by_op[("admin_audit", "insert")].replay_status == COMPAT_BROKEN


def test_part_b_nextjs_server_actions_edge_functions_and_payments(tmp_path: Path) -> None:
    """Part B.5 & B.6: Server Actions, Edge Functions verify_jwt=false / service_role IDOR, webhooks & checkout tampering."""
    # 1. Next.js Server Actions ("use server")
    (tmp_path / "src" / "app" / "actions.ts").parent.mkdir(parents=True)
    (tmp_path / "src" / "app" / "actions.ts").write_text(
        """
        "use server";
        export async function unsafeBuyCredits(userId: string, credits: number) {
            const session = await stripe.checkout.sessions.create({
                line_items: [{ price_data: { unit_amount: credits }, quantity: 1 }],
            });
            await db.collection("users").doc(userId).update({ credits });
            return session.url;
        }
        export async function readPublicCatalog() {
            return db.collection("catalog").get();
        }
        """,
        encoding="utf-8",
    )

    # 2. Supabase Edge Functions + config.toml (verify_jwt = false)
    (tmp_path / "supabase" / "config.toml").parent.mkdir(parents=True)
    (tmp_path / "supabase" / "config.toml").write_text(
        """
        [functions.public-admin]
        verify_jwt = false
        """,
        encoding="utf-8",
    )
    (tmp_path / "supabase" / "functions" / "public-admin").mkdir(parents=True)
    (tmp_path / "supabase" / "functions" / "public-admin" / "index.ts").write_text(
        """
        Deno.serve(async (req) => {
            const { targetUserId } = await req.json();
            await sb.from("wallets").update({ balance: 999 }).eq("user_id", targetUserId);
            return new Response("ok");
        });
        """,
        encoding="utf-8",
    )

    # 3. Webhooks: unverified Razorpay vs verified Stripe
    (tmp_path / "src" / "app" / "api" / "webhooks" / "razorpay").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "webhooks" / "razorpay" / "route.ts").write_text(
        """
        export async function POST(request: Request) {
            const payload = await request.json();
            await db.collection("orders").doc(payload.id).update({ paid: true });
            return Response.json({ received: true });
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src" / "app" / "api" / "webhooks" / "stripe").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "webhooks" / "stripe" / "route.ts").write_text(
        """
        export async function POST(request: Request) {
            const sig = request.headers.get("stripe-signature");
            const rawBody = await request.text();
            const event = stripe.webhooks.constructEvent(rawBody, sig!, process.env.STRIPE_WEBHOOK_SECRET!);
            return Response.json({ id: event.id });
        }
        """,
        encoding="utf-8",
    )

    # 4. Safe checkout with server catalog lookup
    (tmp_path / "src" / "app" / "api" / "checkout").mkdir(parents=True)
    (tmp_path / "src" / "app" / "api" / "checkout" / "route.ts").write_text(
        """
        export async function POST(request: Request) {
            const user = await getCurrentUser();
            if (!user) return Response.json({ error: "Unauthorized" }, { status: 401 });
            const { planId } = await request.json();
            const product = await stripe.prices.retrieve(planId);
            const session = await stripe.checkout.sessions.create({
                line_items: [{ price: product.id, quantity: 1 }],
            });
            return Response.json({ url: session.url });
        }
        """,
        encoding="utf-8",
    )

    rep = analyze_cross_layer_security(str(tmp_path))
    findings = [(f.issue_type, f.file_path.replace("\\", "/"), f.endpoint_name) for f in rep.backend_findings]

    # Server Action unsafeBuyCredits flagged for unauth + trusted client input/IDOR; readPublicCatalog NOT flagged unauth
    assert any(t == BACKEND_UNAUTH_ENDPOINT and "actions.ts" in fp and "unsafeBuyCredits" in ep for t, fp, ep in findings)
    assert any(t == BACKEND_TRUSTED_CLIENT_INPUT and "actions.ts" in fp and "unsafeBuyCredits" in ep for t, fp, ep in findings)
    assert not any("readPublicCatalog" in ep for _, _, ep in findings)

    # Edge function public-admin flagged unauth (verify_jwt = false)
    assert any(t == BACKEND_UNAUTH_ENDPOINT and "public-admin/index.ts" in fp for t, fp, _ in findings)

    # Razorpay webhook missing signature flagged; Stripe constructEvent passes cleanly
    assert any(t == BACKEND_UNVERIFIED_WEBHOOK and "webhooks/razorpay/route.ts" in fp for t, fp, _ in findings)
    assert not any("webhooks/stripe/route.ts" in fp for _, fp, _ in findings)

    # Checkout route with stripe.prices.retrieve passes cleanly
    assert not any("api/checkout/route.ts" in fp for _, fp, _ in findings)
