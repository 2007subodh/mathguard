# MathGuard Real-Repo Benchmark Baseline (Pre-Tree-Sitter AST)

- **Generated (UTC):** `2026-12-03T07:47:55Z`
- **Mode:** `--no-replay` (per-repo timeout: `120s`)
- **Corpus:** `26` pinned repositories (`firebase=13, supabase=13`)

## Aggregate Quantitative Results

| Metric | Value |
|---|---:|
| Repositories Evaluated | 26 |
| Crashes / Timeouts | 0 / 0 |
| Total Runtime / Avg per Repo | 350.04s / 13.46s |
| `total_rules_checked` | 2580 |
| `safe_count` / `approved_public_read_count` | 1864 / 22 |
| `needs_confirmation_count` | 55 |
| `critical_count` | 639 |
| `unverified_count` / `error_count` | 0 / 0 |
| `compat.total` | 239 |
| `compat.passed` | 193 |
| `compat.broken` | 46 |
| `compat.skipped` / `compat.error` | 0 / 0 |
| `backend.endpoints_scanned` | 764 |
| `backend_findings` | 26 |
| `cross_layer_findings` | 17 |

## Breakdown by Stack

| Stack | Repos | Crashes | Timeouts | Rules Checked | Critical | Unverified | Compat Total | Compat Pass | Compat Broken | Compat Skip | Backend | Cross-Layer |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `firebase` | 13 | 0 | 0 | 1252 | 423 | 0 | 120 | 82 | 38 | 0 | 11 | 12 |
| `supabase` | 13 | 0 | 0 | 1328 | 216 | 0 | 119 | 111 | 8 | 0 | 15 | 5 |

## Per-Repository Results

| Repository | Stack | Status | Time (s) | Rules | Critical | Unverif | Compat (T/P/B/S) | Backend | Cross-Layer | Notes |
|---|---|---|---:|---:|---:|---:|---|---:|---:|---|
| [vuejs/vuefire](https://github.com/vuejs/vuefire) | `firebase` | `findings` | 2.43 | 141 | 93 | 0 | 0/0/0/0 | 0 | 0 |  |
| [Flowdesktech/flowvault](https://github.com/Flowdesktech/flowvault) | `firebase` | `findings` | 17.44 | 44 | 16 | 0 | 4/1/3/0 | 2 | 0 |  |
| [t04glovern/catbox](https://github.com/t04glovern/catbox) | `firebase` | `findings` | 14.23 | 13 | 7 | 0 | 3/3/0/0 | 0 | 0 |  |
| [ArpadGBondor/Leave-Management](https://github.com/ArpadGBondor/Leave-Management) | `firebase` | `ok` | 18.42 | 38 | 0 | 0 | 11/11/0/0 | 0 | 0 |  |
| [M-oliveda/sentient-archive_functions](https://github.com/M-oliveda/sentient-archive_functions) | `firebase` | `findings` | 2.58 | 43 | 10 | 0 | 0/0/0/0 | 0 | 0 |  |
| [MayMourad/SMAC-ADNOCMZ-Khutwa](https://github.com/MayMourad/SMAC-ADNOCMZ-Khutwa) | `firebase` | `findings` | 13.86 | 39 | 6 | 0 | 1/1/0/0 | 0 | 0 |  |
| [sathvik-zoldyck/risk-awareness-platform](https://github.com/sathvik-zoldyck/risk-awareness-platform) | `firebase` | `findings` | 17.43 | 81 | 35 | 0 | 13/7/6/0 | 0 | 0 |  |
| [Abduep53/mathematics-olympiad-platform](https://github.com/Abduep53/mathematics-olympiad-platform) | `firebase` | `findings` | 16.18 | 43 | 1 | 0 | 4/2/2/0 | 0 | 0 |  |
| [Javiermder/Tunapp](https://github.com/Javiermder/Tunapp) | `firebase` | `findings` | 5.96 | 205 | 80 | 0 | 0/0/0/0 | 0 | 0 |  |
| [mohsinmomin440/campusos-ai-college-erp](https://github.com/mohsinmomin440/campusos-ai-college-erp) | `firebase` | `findings` | 24.36 | 300 | 127 | 0 | 12/4/8/0 | 2 | 1 |  |
| [Tech-aficionado/darestake](https://github.com/Tech-aficionado/darestake) | `firebase` | `findings` | 21.91 | 73 | 21 | 0 | 22/19/3/0 | 0 | 0 |  |
| [naudh123/rentit_clean](https://github.com/naudh123/rentit_clean) | `firebase` | `findings` | 27.99 | 179 | 26 | 0 | 40/24/16/0 | 7 | 11 |  |
| [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit) | `supabase` | `findings` | 11.36 | 35 | 8 | 0 | 0/0/0/0 | 1 | 0 |  |
| [dimthink/PriceAI](https://github.com/dimthink/PriceAI) | `supabase` | `findings` | 32.75 | 286 | 10 | 0 | 0/0/0/0 | 0 | 0 |  |
| [srizzon/git-city](https://github.com/srizzon/git-city) | `supabase` | `findings` | 42.19 | 452 | 58 | 0 | 1/1/0/0 | 7 | 4 |  |
| [supabase/mcp](https://github.com/supabase/mcp) | `supabase` | `ok` | 3.90 | 5 | 0 | 0 | 0/0/0/0 | 0 | 0 |  |
| [ArnasDon/wacrm](https://github.com/ArnasDon/wacrm) | `supabase` | `findings` | 18.82 | 249 | 19 | 0 | 87/81/6/0 | 2 | 0 |  |
| [scosman/CMSaasStarter](https://github.com/scosman/CMSaasStarter) | `supabase` | `findings` | 1.90 | 14 | 4 | 0 | 1/1/0/0 | 0 | 0 |  |
| [lucasastorian/llmwiki](https://github.com/lucasastorian/llmwiki) | `supabase` | `ok` | 9.15 | 56 | 0 | 0 | 0/0/0/0 | 0 | 0 |  |
| [firecrawl/open-scouts](https://github.com/firecrawl/open-scouts) | `supabase` | `findings` | 10.02 | 39 | 3 | 0 | 15/15/0/0 | 3 | 0 |  |
| [ShenSeanChen/launch-mvp-stripe-nextjs-supabase](https://github.com/ShenSeanChen/launch-mvp-stripe-nextjs-supabase) | `supabase` | `findings` | 2.57 | 36 | 3 | 0 | 9/7/2/0 | 0 | 0 |  |
| [cognitrack-app/cognitrack](https://github.com/cognitrack-app/cognitrack) | `firebase` | `findings` | 20.38 | 53 | 1 | 0 | 10/10/0/0 | 0 | 0 |  |
| [devtodollars/mvp-boilerplate](https://github.com/devtodollars/mvp-boilerplate) | `supabase` | `findings` | 3.84 | 32 | 3 | 0 | 4/4/0/0 | 1 | 0 |  |
| [supabase/auth-helpers](https://github.com/supabase/auth-helpers) | `supabase` | `ok` | 1.95 | 4 | 0 | 0 | 1/1/0/0 | 0 | 0 |  |
| [nolly-studio/cult-directory-template](https://github.com/nolly-studio/cult-directory-template) | `supabase` | `findings` | 2.43 | 19 | 9 | 0 | 0/0/0/0 | 0 | 0 |  |
| [chroxify/feedbase](https://github.com/chroxify/feedbase) | `supabase` | `findings` | 5.99 | 101 | 99 | 0 | 1/1/0/0 | 1 | 1 |  |
