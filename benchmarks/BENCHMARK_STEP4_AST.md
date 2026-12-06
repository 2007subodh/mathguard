# MathGuard Step 4 AST Rewrite: Before vs. After Benchmark Scorecard

- **Before (Step 3 Regex Baseline):** `2026-12-01T17:21:31Z` (`benchmarks/benchmark_baseline.json`)
- **After (Step 4 `sqlglot` + `tree-sitter` AST):** `2026-12-02T06:31:41Z` (`benchmarks/benchmark_step4.json`)
- **Mode & Corpus:** `mathguard check <repo_dir> --format json --no-replay` (`--timeout 120s`) across **26 pinned GitHub repositories** (`13` Firebase + `13` Supabase/Postgres RLS), plus full `--replay` check on a real-world `private-firebase-app` and `python -m pytest mathguard/tests -q` (**135 passed, 0 failed**).

---

## 1. Side-by-Side Aggregate Scorecard (Before vs. After)

| Metric | Step 3 (Before AST) | Step 4 (After AST) | Delta | Impact / Interpretation |
|---|---:|---:|---:|---|
| **Repositories Completed (Crash / Timeout)** | 26 / 26 (0 / 0) | 26 / 26 (0 / 0) | — | Zero crashes or timeouts across all 26 repos |
| **Total Runtime / Avg per Repo** | 489.88s / 18.84s | 672.59s / 25.87s | +37.3% | Cross-file Tree-sitter indexing + deeper AST policy parsing |
| **`total_rules_checked`** | **1,917** | **2,414** | **+497 (+25.9%)** | Previously skipped SQL policies & CHECKs now verified |
| ↳ Firebase Rules Checked | 1,216 | 1,257 | +41 (+3.4%) | `Tunapp` map-literal rules now parsed (`170 -> 211`) |
| ↳ Supabase / Postgres Rules Checked | 701 | **1,157** | **+456 (+65.0%)** | Quoted policy names (`"Can view..."`) parsed via `sqlglot` |
| **`safe_count`** | 857 | **1,299** | **+442 (+51.6%)** | Real RLS policies & Firestore helpers verified `UNSAT` |
| **`approved_public_read_count`** | 21 | **39** | +18 (+85.7%) | Public read policies cleanly classified |
| **`critical_count`** | 650 | 909 | +259 | +456 newly parsed SQL policies; `PriceAI` `SECURITY DEFINER` FPs dropped `142 -> 22` |
| **`unverified_count` (Total)** | **197** | **99** | **-98 (-49.7%)** | Nearly halved across the full 26-repo corpus |
| ↳ Firebase `unverified_count` | **97** | **11** | **-86 (-88.7%)** | `{}` map literals (`Tunapp` `39 -> 6`) & nullable ternaries (`rentit_clean` `53 -> 0`) |
| ↳ Supabase `unverified_count` | 100 | 88 | -12 (-12.0%) | Quoted-policy parsing cleared 8 repos; remaining are RLS-enabled tables without policies |
| **`error_count` (Z3 Compiler Errors)** | **130** | **5** | **-125 (-96.2%)** | Eliminated `CHECK` mis-binding & `0.2` Real/Bool slot errors (`wacrm` `116 -> 1`, `PriceAI` `4 -> 0`) |
| **`compat.total` (Client App Flows)** | **267** | **144** | **-123** | Removed `165` misclassified Admin SDK / test / seed flows while discovering new real client flows |
| **`compat.passed`** | 54 | **62** | **+8 (+14.8%)** | Higher real client coverage (`Leave-Management` `0 -> 11/11`, `catbox` `1 -> 3/3`, `cognitrack` `3 -> 6`) |
| **`compat.broken`** | **179** | **81** | **-98 (-54.7%)** | Admin SDK / test / seed noise purged (`sentient-archive` `25 -> 0`, `campusos` `96 -> 32`, `catbox` `2 -> 0`) |
| **`compat.skipped`** | **34** | **0** | **-34 (-100.0%)** | Zero compat skips across all 26 repos (`risk-awareness-platform` `29 -> 0`) |
| **`backend.endpoints_scanned`** | 775 | 758 | -17 | Test/seed handler files excluded cleanly |
| **`backend_findings`** | **365** | **113** | **-252 (-69.0%)** | Cross-file AST auth/role helper tracing (`PriceAI` `127 -> 9`, `wacrm` `50 -> 4`, `git-city` `78 -> 29`, `open-scouts` `8 -> 1`) |
| **`cross_layer_findings`** | **84** | **28** | **-56 (-66.7%)** | `storage.rules` excluded, `affectedKeys().hasAny()` & `hasRole()` recognized (`campusos` `11 -> 1`, `wacrm` `15 -> 0`, `PriceAI` `15 -> 1`) |

### Private Production App Check (`private-firebase-app`)

Executed `mathguard check <private-firebase-app> --format json` (full emulator replay + compat + backend enabled):
- **Rules:** `207` checked (`180` safe, `26` approved public read, `1` confirmed exploit, `0` unverified, `0` errors)
- **Emulator Replay:** `1` confirmed exploit, `26` approved public replayed, `0` errors/skips
- **Compat Flows:** `154` total (`147` passed, `0` broken, `7` skipped, `0` errors)
- **Backend / Cross-Layer:** `13` endpoints scanned, `0` backend findings, `0` cross-layer findings

---

## 2. Per-Repository Comparison Table (Step 3 -> Step 4)

| Repository | Stack | Rules (B -> A) | Crit (B -> A) | Unverif (B -> A) | Errors (B -> A) | Compat T/P/B/S (B -> A) | Backend (B -> A) | Cross-Layer (B -> A) |
|---|---|---:|---:|---:|---:|---|---:|---:|
| [vuejs/vuefire](https://github.com/vuejs/vuefire) | `firebase` | 141 -> 141 | 93 -> 93 | 0 -> 0 | 0 -> 0 | 0/0/0/0 -> 0/0/0/0 | 1 -> 1 | 0 -> 0 |
| [Flowdesktech/flowvault](https://github.com/Flowdesktech/flowvault) | `firebase` | 44 -> 44 | 14 -> 14 | 2 -> 2 | 0 -> 0 | 9/2/7/0 -> **4/1/3/0** | 2 -> 2 | 0 -> 0 |
| [t04glovern/catbox](https://github.com/t04glovern/catbox) | `firebase` | 13 -> 13 | 7 -> 7 | 0 -> 0 | 0 -> 0 | 3/1/2/0 -> **3/3/0/0** | 0 -> 0 | 0 -> 0 |
| [ArpadGBondor/Leave-Management](https://github.com/ArpadGBondor/Leave-Management) | `firebase` | 38 -> 38 | 0 -> 0 | 0 -> 0 | 0 -> 0 | 0/0/0/0 -> **11/11/0/0** | 0 -> 0 | 0 -> 0 |
| [M-oliveda/sentient-archive_functions](https://github.com/M-oliveda/sentient-archive_functions) | `firebase` | 43 -> 43 | 10 -> 10 | 0 -> 0 | 0 -> 0 | 38/11/25/2 -> **0/0/0/0** | 5 -> **1** | 0 -> 0 |
| [MayMourad/SMAC-ADNOCMZ-Khutwa](https://github.com/MayMourad/SMAC-ADNOCMZ-Khutwa) | `firebase` | 38 -> 38 | 5 -> 5 | 1 -> 1 | 0 -> 0 | 2/1/1/0 -> **1/1/0/0** | 0 -> 0 | 0 -> 0 |
| [sathvik-zoldyck/risk-awareness-platform](https://github.com/sathvik-zoldyck/risk-awareness-platform) | `firebase` | 82 -> 82 | 35 -> 35 | 1 -> 1 | 0 -> 0 | 51/6/16/29 -> **13/7/6/0** | 0 -> 0 | 0 -> 0 |
| [Abduep53/mathematics-olympiad-platform](https://github.com/Abduep53/mathematics-olympiad-platform) | `firebase` | 43 -> 43 | 1 -> 1 | 0 -> 0 | 0 -> 0 | 3/0/3/0 -> 4/1/3/0 | 6 -> **2** | 0 -> 0 |
| [Javiermder/Tunapp](https://github.com/Javiermder/Tunapp) | `firebase` | 170 -> **211** | 38 -> 80 | 39 -> **6** | 0 -> 0 | 0/0/0/0 -> 0/0/0/0 | 0 -> 0 | 0 -> 0 |
| [mohsinmomin440/campusos-ai-college-erp](https://github.com/mohsinmomin440/campusos-ai-college-erp) | `firebase` | 300 -> 300 | 127 -> 127 | 0 -> 0 | 0 -> 0 | 100/4/96/0 -> **36/4/32/0** | 17 -> **4** | 11 -> **1** |
| [Tech-aficionado/darestake](https://github.com/Tech-aficionado/darestake) | `firebase` | 73 -> 73 | 21 -> 21 | 0 -> 0 | 0 -> 0 | 4/2/2/0 -> 22/4/17/0 | 0 -> 0 | 0 -> 0 |
| [naudh123/rentit_clean](https://github.com/naudh123/rentit_clean) | `firebase` | 179 -> 179 | 23 -> 26 | 53 -> **0** | 0 -> 0 | 40/24/16/0 -> 40/24/16/0 | 7 -> 7 | 11 -> 11 |
| [cognitrack-app/cognitrack](https://github.com/cognitrack-app/cognitrack) | `firebase` | 52 -> 52 | 1 -> 1 | 1 -> 1 | 0 -> 0 | 17/3/11/3 -> **10/6/4/0** | 0 -> 0 | 0 -> 0 |
| [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit) | `supabase` | 2 -> **34** | 2 -> 18 | 0 -> 0 | 0 -> 0 | — | 6 -> **2** | 0 -> 0 |
| [dimthink/PriceAI](https://github.com/dimthink/PriceAI) | `supabase` | 206 -> 201 | 142 -> **22** | 14 -> **5** | 4 -> **0** | — | 127 -> **9** | 15 -> **1** |
| [srizzon/git-city](https://github.com/srizzon/git-city) | `supabase` | 230 -> **363** | 83 -> 81 | 56 -> 48 | 10 -> **4** | — | 78 -> **29** | 27 -> **12** |
| [supabase/mcp](https://github.com/supabase/mcp) | `supabase` | 1 -> 5 | 0 -> 0 | 1 -> 5 | 0 -> 0 | — | 9 -> **3** | 0 -> 0 |
| [ArnasDon/wacrm](https://github.com/ArnasDon/wacrm) | `supabase` | 164 -> **255** | 28 -> 163 | 10 -> 27 | 116 -> **1** | — | 50 -> **4** | 15 -> **0** |
| [scosman/CMSaasStarter](https://github.com/scosman/CMSaasStarter) | `supabase` | 4 -> **10** | 0 -> 10 | 0 -> 0 | 0 -> 0 | — | 0 -> 0 | 0 -> 0 |
| [lucasastorian/llmwiki](https://github.com/lucasastorian/llmwiki) | `supabase` | 55 -> 55 | 18 -> **12** | 13 -> **3** | 0 -> 0 | — | 13 -> 13 | 0 -> 0 |
| [firecrawl/open-scouts](https://github.com/firecrawl/open-scouts) | `supabase` | 2 -> **39** | 0 -> 19 | 0 -> 0 | 0 -> 0 | — | 8 -> **1** | 2 -> **0** |
| [ShenSeanChen/launch-mvp-stripe-nextjs-supabase](https://github.com/ShenSeanChen/launch-mvp-stripe-nextjs-supabase) | `supabase` | 4 -> **39** | 0 -> 29 | 0 -> 0 | 0 -> 0 | — | 1 -> 1 | 0 -> 0 |
| [devtodollars/mvp-boilerplate](https://github.com/devtodollars/mvp-boilerplate) | `supabase` | 4 -> **29** | 0 -> 14 | 4 -> **0** | 0 -> 0 | — | 3 -> 3 | 0 -> 0 |
| [supabase/auth-helpers](https://github.com/supabase/auth-helpers) | `supabase` | 1 -> 4 | 0 -> 2 | 0 -> 0 | 0 -> 0 | — | 0 -> 0 | 0 -> 0 |
| [nolly-studio/cult-directory-template](https://github.com/nolly-studio/cult-directory-template) | `supabase` | 4 -> **19** | 1 -> 15 | 1 -> **0** | 0 -> 0 | — | 0 -> 0 | 0 -> 0 |
| [chroxify/feedbase](https://github.com/chroxify/feedbase) | `supabase` | 24 -> **104** | 1 -> 104 | 1 -> **0** | 0 -> 0 | — | 32 -> 31 | 3 -> 3 |

---

## 3. Source-Verified Precision Checks on Step 4 Outputs

Direct inspection of sampled source files paired with `benchmarks/benchmark_step4.json`:

1. **`t04glovern/catbox` (`lib/services/api.dart:61, 68, 84`) — Resolved False Positives (`3/3 COMPAT_PASS`)**
   - *Before:* `doc('${cat.documentId}:${this.firebaseUser.uid}')` flattened `${...}` to an underscore identifier, causing `2/3` `COMPAT_BROKEN`.
   - *After:* Tree-sitter + `self_uid_vars` preserved `:` and resolved `this.firebaseUser.uid -> {actor_uid}` (`likes/{cat_documentId}:{actor_uid}`), matching `likeId.split(':')[1] == request.auth.uid` on all 3 client operations.
2. **`ArpadGBondor/Leave-Management` (`src/components/forms/RequestAddEditForm.tsx:159, 233, 264`, `UserCalendar.tsx:237`) — Newly Discovered Client Flows (`11/11 COMPAT_PASS`)**
   - *Before:* `0` client flows extracted because collections were referenced via an imported `as const` map (`firebase_collections`).
   - *After:* Cross-file AST constant resolution resolved `approved-leaves`, `requests`, `rejected-leaves`, `bank_holidays`, `users/{user_id}/holiday-entitlement`, and `users`, confirming all `11/11` client flows succeed in the emulator.
3. **`M-oliveda/sentient-archive_functions` & `sathvik-zoldyck/risk-awareness-platform` — Noise Purged & Real Client Bug Retained**
   - *Purged:* All `38` Admin SDK / seed flows in `sentient-archive_functions` and all `29` rule-test `COMPAT_SKIPPED` entries in `risk-awareness-platform/tests/firestore.rules.test.ts` were cleanly eliminated.
   - *Retained True Bug:* In `risk-awareness-platform/src/app/admin/questions/page.tsx:109`, `addDoc(collection(firestore, 'questions'), { ...payload, createdBy: 'admin', ... })` still reports `COMPAT_BROKEN` because the rule expects caller ownership/admin role proof and rejects literal `'admin'` under an unprivileged UID.
4. **`dimthink/PriceAI`, `mohsinmomin440/campusos-ai-college-erp`, `firecrawl/open-scouts`, `ArnasDon/wacrm` — Backend & Cross-Layer Precision**
   - *Fixed Barrel & Helper Resolution:* In `PriceAI` (`src/lib/env.ts` barrel re-exporting `requireAdminRequest` from `@/lib/admin-auth`), `backend_findings` fell `127 -> 9`. Remaining findings include real public/auth-adjacent endpoints such as `firecrawl/open-scouts/supabase/functions/send-test-email/index.ts:11` (accepts `userId` in JSON body with zero JWT verification — **True Positive**).
   - *Fixed Cross-Layer Guards:* `campusos` dropped `11 -> 1` cross-layer findings (`storage.rules` skipped, `hasRole(...)` + `.affectedKeys().hasAny([...])` recognized), while `naudh123/rentit_clean` retained its **real** credit/boost split-protection vulnerabilities (`11` findings).
5. **`naudh123/rentit_clean`, `Javiermder/Tunapp`, `srizzon/git-city`, `chroxify/feedbase` — SQL/Firestore AST Coverage & Remaining Gaps**
   - *Firestore AST:* `rentit_clean` unverified rules dropped `53 -> 0` and `Tunapp` dropped `39 -> 6` after adding `{}` map literals and nullable ternary sort alignment (`cond ? strExpr : null`).
   - *Remaining Precision Gaps Observed for Step 5:*
     1. **pg_dump Quoted `RETURNS "trigger"`** (`chroxify/feedbase/supabase/migrations/20231126133700_db_auth_schema.sql:27`): `CREATE OR REPLACE FUNCTION "public"."handle_new_user"() RETURNS "trigger"` quotes `"trigger"`, bypassing `RETURNS trigger` exclusion in `schema_loader.py`.
     2. **RLS Enabled With Zero Policies (`UNVERIFIED`)** (`dimthink/PriceAI/supabase/migrations/20260604100000_offer_feedback.sql:26`): Migrations that execute `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` without defining policies (intentional Postgres default-deny) still count as `UNVERIFIED`.
     3. **Multi-Hop Rule Helpers & Unlinked Wildcard Join** (`Tech-aficionado/darestake/src/lib/firestore-realtime.ts:79-83` vs `firestore.rules:32-44`): `inMyPair(resource.data.pairId)` delegates to `myPairId() -> myUser().data.pairId` (nested 2-hop helper rather than direct `==` on `get(...).data.pairId`), leaving `darestake` `goldJars` / `tasks` `COMPAT_BROKEN` (`17` broken).
     4. **Unrecognized Custom Auth Wrapper Names** (`srizzon/git-city/src/app/api/leagues/route.ts:26-28`): Calls `const viewer = await getViewer();` rather than `getCurrentUser()`.
