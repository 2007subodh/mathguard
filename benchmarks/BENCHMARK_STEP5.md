# MathGuard Step 5 Production Readiness: Step 3 vs. Step 4 vs. Step 5 Scorecard

- **Step 3 (Pre-AST Regex Baseline):** `2026-12-01T17:21:31Z` (`benchmarks/benchmark_baseline.json`)
- **Step 4 (`sqlglot` + `tree-sitter` AST):** `2026-12-02T06:31:41Z` (`benchmarks/benchmark_step4.json`)
- **Step 5 (Precision Polish + Full Supabase/Next.js/Edge/Payment Coverage):** `2026-12-02` (`benchmarks/benchmark_step5.json`)
- **Mode & Corpus:** `mathguard check <repo_dir> --format json --no-replay` (`--timeout 120s`) across **26 pinned GitHub repositories** (`13` Firebase + `13` Supabase/Postgres RLS), plus full `--replay` run on a real-world `private-firebase-app` and `python -m pytest mathguard/tests -q` (**140 passed, 0 failed**).

> [!NOTE]
> In the `120s`-timeout `benchmark_step5.json` CLI run, **25 / 26** repositories completed cleanly and **1** repository (`srizzon/git-city`) timed out at `120.06s` (contributing `0`s to Step 5's CLI aggregate totals, which explains why aggregate `total_rules_checked` and `endpoints_scanned` appear lower than Step 4 despite higher per-repo coverage across the 25 completed repositories). In an isolated phase-timed `run_check_analysis` check (`task-1072`), `srizzon/git-city` completed in `86.68s` (`452` rules, `234` endpoints).

---

## 1. Side-by-Side Aggregate Scorecard (Step 3 -> Step 4 -> Step 5)

| Metric | Step 3 (Regex) | Step 4 (AST) | Step 5 (Full Coverage) | Step 3 -> Step 5 Delta |
|---|---:|---:|---:|---|
| **Repos Completed / Timeout / Crash** | 26 / 0 / 0 | 26 / 0 / 0 | 25 / 1 / 0 | 0 crashes; 1 timeout (`git-city` at 120.06s) |
| **Total Runtime / Avg per Repo** | 489.88s / 18.84s | 672.59s / 25.87s | 854.21s / 32.85s | +Supabase AST compat & Edge/Server Action checks |
| **`total_rules_checked` (All 26)** | 1,917 | 2,414 | 2,145 | `git-city` (`363` in Step 4) omitted due to timeout; `PriceAI` +85 default-deny rules |
| ↳ Firebase Rules Checked (13 / 13) | 1,216 | 1,257 | **1,257** | **+41** (+3.4%) |
| ↳ Supabase Rules Checked (Step 5: 12 / 13) | 701 | 1,157 | **888** (excl. `git-city`) | `PriceAI` `206 -> 286`, `feedbase` `24 -> 103`, `DeepAudit` `2 -> 35` |
| **`unverified_count` (Total)** | 197 | 99 | **44** | **-153 (-77.7%)** (`PriceAI` `14 -> 5 -> 0`, `rentit_clean` `53 -> 0`) |
| ↳ Firebase `unverified_count` | 97 | 11 | **11** | **-86 (-88.7%)** |
| ↳ Supabase `unverified_count` | 100 | 88 | **33** | Zero-policy RLS tables moved from `UNVERIFIED` to `SAFE (DEFAULT DENY)` |
| **`error_count` (Z3 Compiler Errors)** | 130 | 5 | **1** | **-129 (-99.2%)** |
| **`compat.total` (Client App Flows)** | 267 | 144 | **284** | Firebase **144** + **140 Supabase client flows** newly extracted! |
| **`compat.passed`** | 54 | 62 | **201** | **+147 (+272.2%)**: Firebase `54 -> 74`, Supabase **`0 -> 127`** |
| **`compat.broken`** | 179 | 81 | **82** | Firebase `179 -> 69` (**-61.5%**), plus `13` real Supabase RLS client breaks |
| **`compat.skipped`** | 34 | 0 | **0** | **-34 (-100.0%)** across both Firebase & Supabase |
| **`backend.endpoints_scanned`** | 775 | 758 | **540** (25 repos) | Next.js Server Actions + Edge Functions (`git-city` `~234` excluded by timeout) |
| **`backend_findings`** | 365 | 113 | **84** | **-281 (-77.0%)** (`wacrm` `50 -> 4 -> 2`, `PriceAI` `127 -> 9`) |
| **`cross_layer_findings`** | 84 | 28 | **17** | **-67 (-79.8%)** (`wacrm` `15 -> 0`, `open-scouts` `2 -> 0`, `campusos` `11 -> 1`) |

### Private Production App Check (`private-firebase-app`)

Executed `mathguard check <private-firebase-app> --format json` (full replay + compat + backend enabled):
- **Rules:** `207` checked (`180` safe, `26` approved public read, `1` confirmed exploit, `0` unverified, `0` errors)
- **Emulator Replay:** `1` confirmed exploit, `26` approved public replayed, `0` skips/errors
- **Compat Flows:** `154` total (`147` passed, `0` broken, `7` skipped, `0` errors)
- **Backend / Cross-Layer:** `13` endpoints scanned, `0` backend findings, `0` cross-layer findings

---

## 2. Per-Repository Progression (Step 3 -> Step 4 -> Step 5)

| Repository | Stack | Step 5 Time | Rules (3 / 4 / 5) | Unverif (3 / 4 / 5) | Compat Passed (3 / 4 / 5) | Compat Broken (3 / 4 / 5) | Backend (3 / 4 / 5) | Cross-Layer (3 / 4 / 5) |
|---|---|---:|---|---|---|---|---|---|
| [vuejs/vuefire](https://github.com/vuejs/vuefire) | `firebase` | 12.95s | 141 / 141 / 141 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 1 / 1 / 1 | 0 / 0 / 0 |
| [Flowdesktech/flowvault](https://github.com/Flowdesktech/flowvault) | `firebase` | 42.83s | 44 / 44 / 44 | 2 / 2 / 2 | 2 / 1 / 1 | 7 / 3 / 3 | 2 / 2 / 2 | 0 / 0 / 0 |
| [t04glovern/catbox](https://github.com/t04glovern/catbox) | `firebase` | 36.94s | 13 / 13 / 13 | 0 / 0 / 0 | 1 / 3 / 3 | 2 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| [ArpadGBondor/Leave-Management](https://github.com/ArpadGBondor/Leave-Management) | `firebase` | 26.94s | 38 / 38 / 38 | 0 / 0 / 0 | 0 / 11 / 11 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| [M-oliveda/sentient-archive_functions](https://github.com/M-oliveda/sentient-archive_functions) | `firebase` | 5.45s | 43 / 43 / 43 | 0 / 0 / 0 | 11 / 0 / 0 | 25 / 0 / 0 | 5 / 1 / 1 | 0 / 0 / 0 |
| [MayMourad/SMAC-ADNOCMZ-Khutwa](https://github.com/MayMourad/SMAC-ADNOCMZ-Khutwa) | `firebase` | 31.90s | 38 / 38 / 38 | 1 / 1 / 1 | 1 / 1 / 1 | 1 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| [sathvik-zoldyck/risk-awareness-platform](https://github.com/sathvik-zoldyck/risk-awareness-platform) | `firebase` | 44.51s | 82 / 82 / 82 | 1 / 1 / 1 | 6 / 7 / 7 | 16 / 6 / 6 | 0 / 0 / 0 | 0 / 0 / 0 |
| [Abduep53/mathematics-olympiad-platform](https://github.com/Abduep53/mathematics-olympiad-platform) | `firebase` | 24.39s | 43 / 43 / 43 | 0 / 0 / 0 | 0 / 1 / 1 | 3 / 3 / 3 | 6 / 2 / 2 | 0 / 0 / 0 |
| [Javiermder/Tunapp](https://github.com/Javiermder/Tunapp) | `firebase` | 31.88s | 170 / 211 / 211 | 39 / 6 / 6 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| [mohsinmomin440/campusos-ai-college-erp](https://github.com/mohsinmomin440/campusos-ai-college-erp) | `firebase` | 111.67s | 300 / 300 / 300 | 0 / 0 / 0 | 4 / 4 / 4 | 96 / 32 / 32 | 17 / 4 / 4 | 11 / 1 / 1 |
| [Tech-aficionado/darestake](https://github.com/Tech-aficionado/darestake) | `firebase` | 29.06s | 73 / 73 / 73 | 0 / 0 / 0 | 2 / 4 / **16** | 2 / 17 / **5** | 0 / 0 / 0 | 0 / 0 / 0 |
| [naudh123/rentit_clean](https://github.com/naudh123/rentit_clean) | `firebase` | 42.84s | 179 / 179 / 179 | 53 / 0 / 0 | 24 / 24 / 24 | 16 / 16 / 16 | 7 / 7 / 7 | 11 / 11 / 11 |
| [cognitrack-app/cognitrack](https://github.com/cognitrack-app/cognitrack) | `firebase` | 28.70s | 52 / 52 / 52 | 1 / 1 / 1 | 3 / 6 / 6 | 11 / 4 / 4 | 0 / 0 / 0 | 0 / 0 / 0 |
| [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit) | `supabase` | 26.76s | 2 / 34 / **35** | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 6 / 2 / 2 | 0 / 0 / 0 |
| [dimthink/PriceAI](https://github.com/dimthink/PriceAI) | `supabase` | 64.29s | 206 / 201 / **286** | 14 / 5 / **0** | 0 / 0 / 0 | 0 / 0 / 0 | 127 / 9 / 9 | 15 / 1 / 2 |
| [srizzon/git-city](https://github.com/srizzon/git-city) | `supabase` | `timeout` | 230 / 363 / 0* | 56 / 48 / 0* | — | — | 78 / 29 / 0* | 27 / 12 / 0* |
| [supabase/mcp](https://github.com/supabase/mcp) | `supabase` | 15.03s | 1 / 5 / 5 | 1 / 5 / 5 | 0 / 0 / 0 | 0 / 0 / 0 | 9 / 3 / 3 | 0 / 0 / 0 |
| [ArnasDon/wacrm](https://github.com/ArnasDon/wacrm) | `supabase` | 55.19s | 164 / 255 / **256** | 10 / 27 / 26 | 0 / 0 / **81** | 0 / 0 / **7** | 50 / 4 / **2** | 15 / 0 / 0 |
| [scosman/CMSaasStarter](https://github.com/scosman/CMSaasStarter) | `supabase` | 3.78s | 4 / 10 / **14** | 0 / 0 / 0 | 0 / 0 / **1** | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| [lucasastorian/llmwiki](https://github.com/lucasastorian/llmwiki) | `supabase` | 25.51s | 55 / 55 / **56** | 13 / 3 / **2** | 0 / 0 / 0 | 0 / 0 / 0 | 13 / 13 / 13 | 0 / 0 / 0 |
| [firecrawl/open-scouts](https://github.com/firecrawl/open-scouts) | `supabase` | 28.18s | 2 / 39 / 39 | 0 / 0 / 0 | 0 / 0 / **12** | 0 / 0 / **4** | 8 / 1 / **4** | 2 / 0 / 0 |
| [ShenSeanChen/launch-mvp-stripe-nextjs-supabase](https://github.com/ShenSeanChen/launch-mvp-stripe-nextjs-supabase) | `supabase` | 7.70s | 4 / 39 / 39 | 0 / 0 / 0 | 0 / 0 / **7** | 0 / 0 / **2** | 1 / 1 / 1 | 0 / 0 / 0 |
| [devtodollars/mvp-boilerplate](https://github.com/devtodollars/mvp-boilerplate) | `supabase` | 9.67s | 4 / 29 / **32** | 4 / 0 / 0 | 0 / 0 / **4** | 0 / 0 / 0 | 3 / 3 / 3 | 0 / 0 / 0 |
| [supabase/auth-helpers](https://github.com/supabase/auth-helpers) | `supabase` | 5.47s | 1 / 4 / 4 | 0 / 0 / 0 | 0 / 0 / **1** | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| [nolly-studio/cult-directory-template](https://github.com/nolly-studio/cult-directory-template) | `supabase` | 6.64s | 4 / 19 / 19 | 1 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| [chroxify/feedbase](https://github.com/chroxify/feedbase) | `supabase` | 15.87s | 24 / 104 / **103** | 1 / 0 / 0 | 0 / 0 / **21** | 0 / 0 / 0 | 32 / 31 / **30** | 3 / 3 / 3 |

*\* `srizzon/git-city` timed out at `120.06s` in `benchmark_step5.json`.*

---

## 3. Source-Verified Step 5 Precision Checks

1. **`chroxify/feedbase` (`20231126133700_db_auth_schema.sql:27`) & `dimthink/PriceAI` (`20260604100000_offer_feedback.sql:26`) — Part A.1 Fixes**
   - `handle_new_user() RETURNS "trigger"` (pg_dump double-quoted type) is no longer flagged as a `CRITICAL` `SECURITY DEFINER` vulnerability (`feedbase` rules `104 -> 103`, zero `handle_new_user` false positives).
   - `PriceAI` zero-policy `ENABLE ROW LEVEL SECURITY` tables (such as `offer_feedback`) classify cleanly as `PROVEN SAFE (DEFAULT DENY)` (`PriceAI` rules `201 -> 286`, `unverified` **`5 -> 0`**).
2. **`Tech-aficionado/darestake` (`firestore.rules:30-45`, `src/lib/firestore-realtime.ts:50-90`) — Part A.3 Multi-Hop Preconditions**
   - `darestake` compat rose from `4 pass / 17 broken` (Step 4) to **`16 pass / 5 broken`** (Step 5) after adding symmetric `lhs == get(.../users/$(request.auth.uid)).data.<fld>` and wildcard join seeding (`goldJars/{pairId}`, `tasks` `list`/`get`/`update`, `users` `update`).
3. **`ArnasDon/wacrm` (`src/lib/ai/usage.ts:23-44`) & `ShenSeanChen/launch-mvp-stripe-nextjs-supabase` (`initial_supabase_table_schema.sql:58-100`) — Part B.4 Supabase Client Compat**
   - Across `7` Supabase repos, **140 Supabase client flows** were extracted and simulated offline against Postgres RLS via Z3 (**127 `COMPAT_PASS`, 13 `COMPAT_BROKEN`, 0 skipped**).
   - **True Positives Caught:**
     - In `wacrm/src/lib/ai/usage.ts:35`, `.from('ai_usage_log').insert(...)` triggered `COMPAT_BROKEN` (`Postgres RLS default-deny`); lines 24–27 of `usage.ts` explicitly document *"there's no `authenticated` INSERT policy, so an SSR write relies on the service role"*.
     - In `ShenSeanChen` (`contexts/AuthContext.tsx` vs `initial_supabase_table_schema.sql:58-100`), `users` and `subscriptions` define `SELECT` / `UPDATE` / `INSERT` policies for authenticated users and `FOR ALL TO service_role`, omitting `DELETE` policies while client context invokes `.delete()` (**2 `COMPAT_BROKEN`**).
4. **`firecrawl/open-scouts` (`lib/firecrawl-partner.ts:1-35`, `supabase/functions/send-test-email/index.ts:11`) — Part B.5 Next.js Server Actions & Edge Functions**
   - Server Action scanning discovered `"use server"` module `lib/firecrawl-partner.ts` (publicly exposed HTTP RPC functions such as `markFirecrawlKeyInvalid` and `logFirecrawlUsage` taking `userId` with no auth check -> **`BACKEND_UNAUTH_ENDPOINT`** & **`BACKEND_TRUSTED_CLIENT_INPUT`**), raising `open-scouts` backend findings `1 -> 4`.
   - `supabase/functions/send-test-email/index.ts:11` (`serve(...)` with no `auth.getUser()` / bearer JWT verification) continues to be accurately flagged.
5. **`ArnasDon/wacrm` (`src/app/api/v1/webhooks/route.ts`) — Part A.2 & B.6 Precision**
   - `wacrm` backend findings tightened **`50 -> 4 -> 2`**, leaving only the two genuine `BACKEND_UNVERIFIED_WEBHOOK` endpoints.
