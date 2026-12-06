# MathGuard Real-Repo Benchmark Baseline (Pre-Tree-Sitter AST)

- **Generated (UTC):** `2026-12-01T17:21:31Z`
- **Mode:** `--no-replay` (per-repo timeout: `120s`)
- **Corpus:** `26` pinned repositories (`firebase=13, supabase=13`)

## Aggregate Quantitative Results

| Metric | Value |
|---|---:|
| Repositories Evaluated | 26 |
| Crashes / Timeouts | 0 / 0 |
| Total Runtime / Avg per Repo | 489.88s / 18.84s |
| `total_rules_checked` | 1917 |
| `safe_count` / `approved_public_read_count` | 857 / 21 |
| `needs_confirmation_count` | 62 |
| `critical_count` | 650 |
| `unverified_count` / `error_count` | 197 / 130 |
| `compat.total` | 267 |
| `compat.passed` | 54 |
| `compat.broken` | 179 |
| `compat.skipped` / `compat.error` | 34 / 0 |
| `backend.endpoints_scanned` | 775 |
| `backend_findings` | 365 |
| `cross_layer_findings` | 84 |

## Breakdown by Stack

| Stack | Repos | Crashes | Timeouts | Rules Checked | Critical | Unverified | Compat Total | Compat Pass | Compat Broken | Compat Skip | Backend | Cross-Layer |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `firebase` | 13 | 0 | 0 | 1216 | 375 | 97 | 267 | 54 | 179 | 34 | 38 | 22 |
| `supabase` | 13 | 0 | 0 | 701 | 275 | 100 | 0 | 0 | 0 | 0 | 327 | 62 |

## Per-Repository Results

| Repository | Stack | Status | Time (s) | Rules | Critical | Unverif | Compat (T/P/B/S) | Backend | Cross-Layer | Notes |
|---|---|---|---:|---:|---:|---:|---|---:|---:|---|
| [vuejs/vuefire](https://github.com/vuejs/vuefire) | `firebase` | `findings` | 6.65 | 141 | 93 | 0 | 0/0/0/0 | 1 | 0 |  |
| [Flowdesktech/flowvault](https://github.com/Flowdesktech/flowvault) | `firebase` | `findings` | 23.66 | 44 | 14 | 2 | 9/2/7/0 | 2 | 0 |  |
| [t04glovern/catbox](https://github.com/t04glovern/catbox) | `firebase` | `findings` | 16.01 | 13 | 7 | 0 | 3/1/2/0 | 0 | 0 |  |
| [ArpadGBondor/Leave-Management](https://github.com/ArpadGBondor/Leave-Management) | `firebase` | `ok` | 2.82 | 38 | 0 | 0 | 0/0/0/0 | 0 | 0 |  |
| [M-oliveda/sentient-archive_functions](https://github.com/M-oliveda/sentient-archive_functions) | `firebase` | `findings` | 22.75 | 43 | 10 | 0 | 38/11/25/2 | 5 | 0 |  |
| [MayMourad/SMAC-ADNOCMZ-Khutwa](https://github.com/MayMourad/SMAC-ADNOCMZ-Khutwa) | `firebase` | `findings` | 17.02 | 38 | 5 | 1 | 2/1/1/0 | 0 | 0 |  |
| [sathvik-zoldyck/risk-awareness-platform](https://github.com/sathvik-zoldyck/risk-awareness-platform) | `firebase` | `findings` | 25.39 | 82 | 35 | 1 | 51/6/16/29 | 0 | 0 |  |
| [Abduep53/mathematics-olympiad-platform](https://github.com/Abduep53/mathematics-olympiad-platform) | `firebase` | `findings` | 18.08 | 43 | 1 | 0 | 3/0/3/0 | 6 | 0 |  |
| [Javiermder/Tunapp](https://github.com/Javiermder/Tunapp) | `firebase` | `findings` | 12.71 | 170 | 38 | 39 | 0/0/0/0 | 0 | 0 |  |
| [mohsinmomin440/campusos-ai-college-erp](https://github.com/mohsinmomin440/campusos-ai-college-erp) | `firebase` | `findings` | 95.63 | 300 | 127 | 0 | 100/4/96/0 | 17 | 11 |  |
| [Tech-aficionado/darestake](https://github.com/Tech-aficionado/darestake) | `firebase` | `findings` | 20.45 | 73 | 21 | 0 | 4/2/2/0 | 0 | 0 |  |
| [naudh123/rentit_clean](https://github.com/naudh123/rentit_clean) | `firebase` | `findings` | 28.90 | 179 | 23 | 53 | 40/24/16/0 | 7 | 11 |  |
| [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit) | `supabase` | `findings` | 13.35 | 2 | 2 | 0 | 0/0/0/0 | 6 | 0 |  |
| [dimthink/PriceAI](https://github.com/dimthink/PriceAI) | `supabase` | `findings` | 36.38 | 206 | 142 | 14 | 0/0/0/0 | 127 | 15 |  |
| [srizzon/git-city](https://github.com/srizzon/git-city) | `supabase` | `findings` | 71.37 | 230 | 83 | 56 | 0/0/0/0 | 78 | 27 |  |
| [supabase/mcp](https://github.com/supabase/mcp) | `supabase` | `findings` | 5.55 | 1 | 0 | 1 | 0/0/0/0 | 9 | 0 |  |
| [ArnasDon/wacrm](https://github.com/ArnasDon/wacrm) | `supabase` | `findings` | 21.98 | 164 | 28 | 10 | 0/0/0/0 | 50 | 15 |  |
| [scosman/CMSaasStarter](https://github.com/scosman/CMSaasStarter) | `supabase` | `ok` | 1.33 | 4 | 0 | 0 | 0/0/0/0 | 0 | 0 |  |
| [lucasastorian/llmwiki](https://github.com/lucasastorian/llmwiki) | `supabase` | `findings` | 14.37 | 55 | 18 | 13 | 0/0/0/0 | 13 | 0 |  |
| [firecrawl/open-scouts](https://github.com/firecrawl/open-scouts) | `supabase` | `findings` | 6.43 | 2 | 0 | 0 | 0/0/0/0 | 8 | 2 |  |
| [ShenSeanChen/launch-mvp-stripe-nextjs-supabase](https://github.com/ShenSeanChen/launch-mvp-stripe-nextjs-supabase) | `supabase` | `findings` | 1.89 | 4 | 0 | 0 | 0/0/0/0 | 1 | 0 |  |
| [cognitrack-app/cognitrack](https://github.com/cognitrack-app/cognitrack) | `firebase` | `findings` | 16.97 | 52 | 1 | 1 | 17/3/11/3 | 0 | 0 |  |
| [devtodollars/mvp-boilerplate](https://github.com/devtodollars/mvp-boilerplate) | `supabase` | `findings` | 3.20 | 4 | 0 | 4 | 0/0/0/0 | 3 | 0 |  |
| [supabase/auth-helpers](https://github.com/supabase/auth-helpers) | `supabase` | `ok` | 1.84 | 1 | 0 | 0 | 0/0/0/0 | 0 | 0 |  |
| [nolly-studio/cult-directory-template](https://github.com/nolly-studio/cult-directory-template) | `supabase` | `findings` | 1.46 | 4 | 1 | 1 | 0/0/0/0 | 0 | 0 |  |
| [chroxify/feedbase](https://github.com/chroxify/feedbase) | `supabase` | `findings` | 3.69 | 24 | 1 | 1 | 0/0/0/0 | 32 | 3 |  |

---

## Real Precision & Failure-Mode Triage (Source-Verified)

To measure real-world precision and diagnose exact parser/extractor blind spots before the Step 4 Tree-sitter AST rewrite, we directly inspected source files across sampled findings from `COMPAT_BROKEN`, `COMPAT_SKIPPED`, `CRITICAL`, `UNVERIFIED`/`ERROR`, `BACKEND_*`, and `CROSS_LAYER_SPLIT_PROTECTION` outputs.

### 1. Hard Crash Discovered & Fixed During Benchmark Bring-Up
- **Crash (`12 / 26` repos initially crashed, `11 / 13` Supabase + `1 / 13` Firebase):** `mathguard check <repo_dir>` walked all `.sql` files recursively via `collect_target_files()` and called `verify_file()`, which raised an unhandled `ValueError: Missing required '-- INVARIANT: <expression>' header` on incremental DDL migrations (e.g., `01-enable-pg-net-extension.sql`, `002_add_claimed_columns.sql`, `bootstrap_core.sql`) and on `.sql` files whose `CREATE POLICY` statements were missed by regex (`20231227195622_init_user.sql`, `20231126133809_storage_schema.sql`).
- **Minimal Fix Applied:** Caught this `ValueError` in [check_runner.py](file:///d:/project/Middleman/mathguard/src/check_runner.py#L224-L259) during multi-file/directory `check` runs (skipping non-RLS DDL migrations cleanly and emitting `UNVERIFIED (UNSUPPORTED_SYNTAX)` when `CREATE POLICY` / `ENABLE ROW LEVEL SECURITY` is present in the unparsed file), backed by [test_check_non_policy_sql_migration.py](file:///d:/project/Middleman/mathguard/tests/test_check_non_policy_sql_migration.py). After this fix, **26 / 26 repos completed with 0 crashes and 0 timeouts**.

### 2. Source-Verified Triage Samples

| Layer | Repository & Source Location | Finding / Metric | Classification | Observed Root Cause in Source |
|---|---|---|---|---|
| `compat` | `naudh123/rentit_clean` (`lib/screens/listing_detail_screen.dart:40-43` vs `firestore.rules:95-96`) | `COMPAT_BROKEN` (`listings` `update`) | **True Positive (Real Bug)** | Non-owner visitor calls `.update({'viewsCount': FieldValue.increment(1)})` in `_maybeIncrementView`, which `firestore.rules:95` denies unless `ownerUid == request.auth.uid` or `isAdmin()`. |
| `compat` | `naudh123/rentit_clean` (`lib/screens/listing_detail_screen.dart:133` vs `firestore.rules:142`) | `COMPAT_BROKEN` (`chat_rooms` `create`) | **False Positive** | `roomRef.set({...}, SetOptions(merge: true))` passes `'buyerUid': buyerUid`, but Dart `SetOptions` payload/actor binding was not preserved, failing `isChatParticipant(request.resource.data)`. |
| `compat` | `Flowdesktech/flowvault` (`functions/src/index.ts:173-176, 411, 429, 485`) | `COMPAT_BROKEN` (7/7 flows) | **False Positive** | Cloud Functions Admin SDK (`db = getFirestore()`) inside `onCall` read paths (`sends`, `fileSends`, explicitly `allow read: if false` for clients) was not skipped as backend Admin SDK code. |
| `compat` | `Abduep53/mathematics-olympiad-platform` (`functions/src/getMyAttemptResult.ts:54-55`) | `COMPAT_BROKEN` (3/3 flows) | **False Positive** | Backend callable imports `getAdminFirestore()` from `./shared/admin` instead of direct `firebase-admin` `initializeApp()` in the same file, bypassing backend-file skip detection. |
| `compat` | `M-oliveda/sentient-archive_functions` (`src/routes/notes.routes.ts:77-107`, `scripts/seed-emulator.ts`) | `COMPAT_BROKEN` (25/38 flows) | **False Positive** | Express Admin SDK routes (`const db = getDb()`) and emulator seed scripts (`scripts/seed-emulator.ts`) were extracted as client SDK flows. |
| `compat` | `cognitrack-app/cognitrack` (`functions/src/*.ts`) | `COMPAT_BROKEN` (11) & `COMPAT_SKIPPED` (2) | **False Positive / Skip** | All 11 broken + 2 opaque-payload skipped (`weeklyRollup.ts:85`) flows live in `functions/src/` Admin SDK Cloud Functions. |
| `compat` | `t04glovern/catbox` (`lib/services/api.dart:61, 68` vs `firestore.rules:20-21, 38-40`) | `COMPAT_BROKEN` (2/3 flows) | **False Positive** | Dart doc ID `'${cat.documentId}:${this.firebaseUser.uid}'` was flattened to `flow_cat_documentId_this_firebaseUser_uid_1`, breaking `likeId.split(':')[1] == request.auth.uid`. |
| `compat` | `Tech-aficionado/darestake` (`src/lib/firestore.ts:310-330, 415` vs `firestore.rules:39-45`) | `COMPAT_BROKEN` (2/4 flows) | **False Positive** | `inMyPair()` calls `get(/databases/$(database)/documents/users/$(request.auth.uid)).data.pairId`; emulator harness did not seed the caller's `users` doc precondition, and `updateData` is built dynamically across lines. |
| `compat` | `sathvik-zoldyck/risk-awareness-platform` (`tests/firestore.rules.test.ts:29-182`) | `COMPAT_SKIPPED` (29/29 skips) | **Opaque/Unparsed Skip** | Rule unit tests were scanned, and `doc(db, 'users/admin1')` was mis-split as collection `users/admin1` + `{autoId}`, yielding `NO_MATCHING_RULE`. |
| `compat` | `ArpadGBondor/Leave-Management` (`src/pages/ApprovedLeaves.tsx:31`, `CalendarOfUser.tsx:27`) & `Javiermder/Tunapp` (`mobile/src/platform.ts:31`) | `compat.total = 0` (missed coverage) | **Opaque/Unparsed Skip** | Client calls use constant-keyed collection names (`firebase_collections.APPROVED_LEAVES`), template paths, or custom service wrappers (`new FarmService(new Firestore(...))`), yielding 0 extracted flows. |
| `cross_layer` | `naudh123/rentit_clean` (`firestore.rules:40, 42, 91, 95` + `functions/index.js:61-65`) | `CROSS_LAYER_SPLIT_PROTECTION` (8/8 findings) | **True Positive (Real Bug)** | Backend (`verifyAndAddCredits`, `finalizeBoost`, `adminForceActivate`) manages `lastCreditPurchaseAt`, `lastBoostedAt`, `promoExpiresAt`, `newExpiresAt`, while `firestore.rules` only blocks `role`/`isBlocked` on `/users` and omits field locks on `/listings`. |
| `cross_layer` | `mohsinmomin440/campusos-ai-college-erp` (`firestore.rules:95, 118, 119, 131, 136, 291`, `storage.rules:49`) | `CROSS_LAYER_SPLIT_PROTECTION` (11/11 findings) | **False Positive** | Rules already guard `platformRole`, `subscriptionPlan`, `role` via `isPlatformSuperAdmin()`, `hasRole(...)`, and `!request.resource.data.diff(resource.data).affectedKeys().hasAny([...])`; two findings also conflated `storage.rules:49` with Firestore fields. |
| `backend` | `dimthink/PriceAI` (`src/app/api/account/deletion-request/route.ts:22-25`), `ArnasDon/wacrm` (`src/app/api/ai/config/route.ts:75-77`), `srizzon/git-city` (`src/app/api/admin/drops/route.ts:15-20`), `firecrawl/open-scouts` (`app/api/admin/route.ts:11-38`) | `BACKEND_UNAUTH_ENDPOINT` / `BACKEND_ADMIN_NO_ROLE_CHECK` (+ `BACKEND_CALLABLE_EXPOSED_TO_CLIENT`) | **False Positive** | Endpoints enforce auth and role checks via project-specific helpers (`getCurrentUser()`, `requireRole('admin')`, `isAdminUser(user)`, `verifyAdminAccess()`) not matched by fixed regex lists. |
| `rules (sql)` | `srizzon/git-city` (`003_monetization.sql:48-50`), `nolly-studio/cult-directory-template` (`20231227195622_init_user.sql:26-30`), `chroxify/feedbase` (`20231126133809_storage_schema.sql:10-47`) | `UNVERIFIED` (100 SQL migration files across 8 repos) | **Opaque/Unparsed Skip** | `CREATE POLICY "Public read items" ON ...` uses quoted policy names containing spaces, which `schema_loader.py` regex `([a-zA-Z0-9_"]+)` fails to match. |
| `rules (sql)` | `dimthink/PriceAI` (`20260604170000_collection_locks.sql`), `ArnasDon/wacrm` (`001_initial_schema.sql:378`), `srizzon/git-city` (`001_initial_schema.sql:64`) | `CRITICAL` (`AUTO-LAW: security_definer`, 226 findings) | **False Positive (Rule Bias)** | Every `SECURITY DEFINER` function is flagged `CRITICAL` unconditionally, including `RETURNS trigger` functions (`handle_new_user`) and internal service-role lock helpers. |
| `rules (sql)` | `lucasastorian/llmwiki` (`002_document_references.sql:22-26`), `dimthink/PriceAI` (`schema.sql`), `srizzon/git-city` (`126_league_cities.sql`) | `UNVERIFIED` (`Subquery`/`In`/`Length`/`RegexpLike`) & `ERROR` (130 findings) | **Opaque/Unparsed Skip & Extractor Error** | Z3 SQL compiler lacks `IN (SELECT ...)` subqueries, `LENGTH()`, `REGEXP_LIKE()`; `CHECK (...)` regex also binds constraints to wrong tables/literals (`'126'`, `'sort mismatch'`). |
| `rules (fb)` | `Javiermder/Tunapp` (`firestore.rules:9`), `naudh123/rentit_clean` (`firestore.rules:22-24`) | `UNVERIFIED` (97 Firebase rules: 35 map-literal + 53 ternary-null) | **Opaque/Unparsed Skip** | `.get('deletionRequest', {})` fails with `Unsupported character '{'` (35 rules); `hasUserDoc() ? userData().role : null` fails with `Ternary branches have incompatible sorts: String vs Bool` (53 rules). |

---

## Top 8 Technical Failure Causes (Ranked by Observed Frequency)

1. **Admin SDK / Seed / Test File Misclassification in Compat Extractor (`165 / 267` compat flows, `61.8%`)**
   - `94` `COMPAT_BROKEN` + `7` `COMPAT_PASS` + `3` `COMPAT_SKIPPED` came from `functions/` or Express `routes/` using indirect Admin SDK wrappers (`getAdminFirestore()`, `getDb()`, module-level `db`), plus `31` `COMPAT_BROKEN` + `29` `COMPAT_SKIPPED` + `4` `COMPAT_PASS` from `tests/`, and `11` `COMPAT_BROKEN` + `2` `COMPAT_PASS` from `scripts/seed-emulator*`.
2. **Unconditional `SECURITY DEFINER` Flagging in SQL Verifier (`226 / 275` Supabase `CRITICAL` findings, `82.2%`)**
   - `schema_loader.py` emits `CRITICAL` for every `SECURITY DEFINER` function without distinguishing `RETURNS trigger`, `SET search_path`, or `REVOKE EXECUTE` posture.
3. **Auth / Role Wrapper Helper Blindness in Backend Scanner (`222` `BACKEND_UNAUTH_ENDPOINT` + `70` `BACKEND_ADMIN_NO_ROLE_CHECK` in Next.js App Router, cascading into `62` Supabase `BACKEND_CALLABLE_EXPOSED_TO_CLIENT`)**
   - Custom helpers (`getCurrentUser()`, `requireRole('admin')`, `verifyAdminAccess()`, `isAdminUser(user)`) are unrecognized by regex-based auth detection.
4. **SQL `ERROR` & `CHECK` Constraint Mis-Binding (`130 / 701` Supabase rules, `18.5%`)**
   - Naive `CHECK (...)` regex matches non-constraint expressions or attributes constraints to `list(tables_in_file)[0]`, causing `89` `Z3 expression expected` and `39` Z3 `sort mismatch` / `str.<=` errors.
5. **SQL Quoted Policy Names with Spaces Missed by Regex (`100` unverified SQL policy files across 8 of 13 Supabase repos)**
   - `CREATE POLICY "Can view own user data" ON ...` is completely skipped by `parse_all_policies()`, leaving real Supabase RLS policies unverified.
6. **Firestore `.rules` Idioms: Map Literals (`{}`) & Nullable Ternary Sorts (`88 / 97` Firebase `UNVERIFIED` rules, `90.7%`)**
   - `.get('field', {})` (`35` rules in `Tunapp`) and `cond ? strExpr : null` (`53` rules in `rentit_clean`) fail Firestore-to-Z3 translation.
7. **Dynamic Client Paths, Constant-Keyed Collections, Service Wrappers & Variable/DTO Payloads (`compat.total = 0` on `Leave-Management`, `Tunapp`; `COMPAT_BROKEN` on `catbox`, `rentit_clean`, `darestake`)**
   - `collection(db, CONST.NAME)`, `doc(db, 'col/id')` splitting, `${a}:${b}` composite IDs, custom `FarmService`/`Firestore` wrappers, `SetOptions(merge: true)` in Dart, and variable payload objects (`updateData`, `.toMap()`) break path/payload extraction.
8. **Cross-Document `.get()` Rule Preconditions & Missing `.affectedKeys().hasAny(...)` Guard Parsing (`darestake` compat + `11 / 19` `CROSS_LAYER_SPLIT_PROTECTION`)**
   - Compat emulator runs do not seed prerequisite `get(/databases/.../users/$(uid))` docs (e.g., `inMyPair()`), and `backend_scanner.py` misses `!request.resource.data.diff(resource.data).affectedKeys().hasAny([...])` and `hasRole(...)` guards in `.rules`.

---

## Before AST Rewrite Baseline Scorecard

| Dimension | Baseline Measurement (`--no-replay`, 26 repos) | Signal Quality Assessment |
|---|---:|---|
| **Execution Reliability** | **26 / 26 completed** (0 crashes after SQL `check_runner` fix; 0 timeouts; 18.84s avg/repo) | **Good after crash fix** (was **14 / 26** before fixing `check_runner.py` SQL `ValueError` crash) |
| **Firestore `.rules` Verification Coverage** | **1,119 / 1,216** rules solved (`92.0%` solved; `97` `UNVERIFIED` = `8.0%`) | High syntactic coverage, but `375` `CRITICAL` includes heavy public-read / `indirect_privilege_escalation` FPs |
| **Supabase / Postgres SQL Verification Coverage** | **471 / 701** solved (`67.2%`); **100** unverified policy files + **130** Z3 `ERROR`s (`32.8%` unparsed/errored) | **Low real RLS coverage**: quoted policy names with spaces skip most real `CREATE POLICY` rules while `SECURITY DEFINER` dominates `CRITICAL` (`226 / 275`) |
| **App-Flow `compat` Coverage & Precision** | **267 flows** across **9 / 13** Firebase repos (`54` pass, `179` broken, `34` skipped); `4` Firebase repos had `0` flows | **Noisy baseline**: `136 / 179` (`76.0%`) of `COMPAT_BROKEN` came from backend/test/seed files rather than client code; sampled client `COMPAT_BROKEN` also hit payload/ID/precondition FPs alongside real bugs (`rentit_clean`) |
| **Backend & Cross-Layer Precision** | **775** endpoints scanned; **365** backend + **84** cross-layer findings | **Mixed**: caught **8 / 8** real payment/boost split-protection bugs in `rentit_clean`, but Next.js/Firebase auth-wrapper & `affectedKeys()` blind spots drove high FPs in `PriceAI`, `git-city`, `wacrm`, `open-scouts`, `campusos` |

### Recommended Priority Targets for Step 4 (Tree-sitter AST Rewrite)

1. **P0 — SQL Policy & Schema AST (`tree-sitter` / `sqlglot` statement AST):** Replace `parse_all_policies()` and `CHECK (...)` regexes so quoted policy names with spaces (`"Users can read own..."`), multi-statement migrations, `CHECK` table bindings, `IN (SELECT ...)` / `EXISTS (SELECT ...)` subqueries, and `SECURITY DEFINER` context (`RETURNS trigger` / `REVOKE EXECUTE` / `SET search_path`) are parsed structurally.
2. **P0 — Client vs. Admin SDK & File-Role Graph (`tree-sitter-typescript` / `tree-sitter-javascript` / `tree-sitter-dart`):** Resolve imports and wrapper factories (`getAdminFirestore()`, `getDb()`, `firebase-admin/*`) plus file-role exclusions (`tests/`, `scripts/seed*`) via AST symbol resolution instead of per-file regex heuristics—eliminating >60% of `COMPAT_BROKEN` noise immediately.
3. **P1 — Client Flow Path, Constant & Payload Extraction (`tree-sitter`):** Resolve constant/enum collection names (`firebase_collections.*`), `doc(db, 'col/id')` path segments, composite interpolated doc IDs (`${a}:${b}`), variable payload objects (`updateData`, `.toMap()`, spreads), and Dart `SetOptions(merge: true)` calls.
4. **P1 — Backend Auth Call-Graph & Firestore Rule Guard AST:** Trace local/imported auth helpers (`getCurrentUser`, `requireRole`, `verifyAdminAccess`, `isAdminUser`) across module boundaries and evaluate `.diff(resource.data).affectedKeys().hasAny([...])` + `storage.rules` separation in cross-layer analysis.
5. **P2 — Firestore `.rules` Expression Completeness & Precondition Seeding:** Support `{}` empty map literals and nullable ternary sorts (`String` vs `null`) in `z3_compiler.py`, and seed `.get()` target docs inferred from rule helper preconditions during `compat` replay.
