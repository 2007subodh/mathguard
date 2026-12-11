# MathGuard

**MathGuard mathematically proves whether your PostgreSQL RLS policies, Firestore security rules, client app queries, and backend endpoints are both exploit-free and compatible before you deploy.**

> **Try Live in Browser (No Install):** Paste `.sql` or `firestore.rules` (or upload files) -> [Launch MathGuard Web Demo](https://huggingface.co/spaces/SubodhDalvi/mathguard)

---

## What MathGuard Proves vs. What It Does Not Cover

| What MathGuard Covers | What MathGuard Does **Not** Cover |
| :--- | :--- |
| **Database policy proofs (Z3 SMT):** Translates `.sql` (PostgreSQL / Supabase RLS & `CHECK` constraints) and `.rules` (Firestore / Cloud Storage) into first-order logic, proving safety (`UNSAT`) or generating concrete counterexample payloads (`SAT`). | **Runtime infrastructure & IAM:** Cloud IAM/VPC firewalls, Supabase/Firebase console auth settings, TLS, or secret management. |
| **Real-engine exploit replay & app compat:** Replays Z3 exploits and client flows (extracted from Dart/Flutter, TypeScript/JavaScript, and Python) against the Firebase Firestore Emulator and PostgreSQL / Z3 RLS simulation so tightening rules never silently breaks production features. | **Dynamic runtime-only logic:** Arbitrary SQL triggers/stored procedures written in PL/pgSQL outside policy expressions, or dynamically computed collection paths only known at runtime. |
| **Backend & cross-layer split-protection:** Audits Firebase Cloud Functions, Express/Fastify/Koa, Next.js App Router/Pages API/Server Actions, Supabase Edge Functions, and FastAPI/Flask for missing auth/admin checks, unverified webhooks, and client-writable DB fields that bypass backend guards. | **Full DAST / browser pentesting:** XSS, CSRF, SSRF, or dependency CVEs unrelated to auth/authorization/database policy boundaries. |

> **Zero API keys required by default:** Offline Universal Security Laws, Z3 verification, emulator replay, app compat, and backend scanning run 100% locally. Optional `GEMINI_API_KEY` or `OPENROUTER_API_KEY` (see [`.env.example`](.env.example)) is only needed for `mathguard discover` / `mathguard verify --ai`.

---

## 60-Second Quickstart

### 1. Install & Run Locally

```bash
pip install mathguard-gate

# Full pre-deploy gate (Z3 rules + emulator replay + app compat + backend/cross-layer)
mathguard check .

# Fast incremental PR/local diff check (client-only, backend-only, rule-only, or docs-only)
mathguard check . --changed-only --no-replay

# Machine-readable SARIF v2.1.0 or JSON output
mathguard check . --format sarif --output mathguard.sarif
```

`mathguard check` exits `0` only when there are zero critical rule bugs, zero `COMPAT_BROKEN` client flows, zero critical/high backend or cross-layer findings, and (if `--strict-replay` is set) no missing replay runtimes.

### 2. GitHub Action (PR & Push Gate)

Add `.github/workflows/mathguard.yml` (full example at [`examples/github-workflow-mathguard.yml`](examples/github-workflow-mathguard.yml)):

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- uses: 2007subodh/mathguard@v0.1.2
  with:
    changed-only: "true"
    base-ref: ${{ github.base_ref }}
    sarif-file: "mathguard.sarif"
```

Outputs `critical-count`, `compat-broken-count`, `sarif-file`, and writes a summary table to `$GITHUB_STEP_SUMMARY`.

### 3. Closed-Loop MCP Server (Cursor, Claude Code, Antigravity)

Add MathGuard to your MCP client config:

```json
{
  "mcpServers": {
    "mathguard": {
      "command": "mathguard",
      "args": ["mcp"]
    }
  }
}
```

| MCP Tool | Purpose |
| :--- | :--- |
| `mathguard_verify_patch` | **Closed-loop patch verification:** stages a proposed edit (full file, unified diff, or `SEARCH/REPLACE`) in an isolated temp workspace without touching disk, returns `safe_to_apply`, `before` vs `after` deltas, counterexamples, and `COMPAT_BROKEN` regressions. |
| `mathguard_check` | Run the full pre-deploy gate on a repo or file. |
| `mathguard_verify_file` | Formally verify and classify a single `.rules` or `.sql` file with Z3. |
| `mathguard_fix_plan` | Generate prioritized remediation items with syntax-valid rule/code patches. |

---

## 26-Repo Benchmark Scorecard

Evaluated across **26 pinned real-world open-source repositories** (`13` Firebase + `13` Supabase/PostgreSQL) in `mathguard check <repo> --format json --no-replay` (with source-verified precision audits):

| Metric | Measured Result |
| :--- | :--- |
| **Rules Verified** | **2,580** (`1,252` Firebase + `1,328` Supabase/Postgres) — **`0` unverified, `0` Z3 compiler errors** |
| **Backend Endpoint Scanner Precision** | **`96.2%` precision** (`764` endpoints scanned, `0.13%` corpus FP rate) |
| **Cross-Layer Call-Graph Precision** | **`100.0%` precision** (`17 / 17` verified true split-protection & exposed callable findings) |
| **SQL / Supabase Policy Precision** | **`~98.8%` rule-level precision** (`~1.2%` conservative FP rate across `1,328` rules) |
| **Client-Rule `compat` Verdict Accuracy** | **`88.7%` accuracy** across `239` extracted client flows (`193` passed, `0` skipped, `0` errors) |
| **Incremental `--changed-only --no-replay` Speed** | **1.56s – 2.86s** on 1-file client/backend/docs diffs across `git-city` (`42s` full) & `campusos` (`24s` full) |

Full per-repository metrics and progression from regex baseline to Tree-sitter AST: [`benchmarks/BENCHMARK_STEP6_FINAL.md`](benchmarks/BENCHMARK_STEP6_FINAL.md).

---

## Inline Suppressions (`mathguard-allow`) & `.mathguard.yml` Lockfile

### Inline Suppressions

Document intentional public reads, public endpoints, cross-layer exceptions, or expected client `compat` denials directly above or on the target line with `reason="..."` (>= 5 chars):

```text
// Firestore .rules / TS / JS / Dart
// mathguard-allow: public-read reason="Public product catalog, no PII fields"

-- PostgreSQL .sql
-- mathguard-allow: cross-layer reason="Table write guarded by server-side webhook"

# Python FastAPI / Flask
# mathguard-allow: public-endpoint reason="Public healthcheck endpoint"
```

Supported categories: `public-read`, `mixed-public-private`, `cross-layer`, `public-endpoint`, `compat`.

**Safety guardrails:** `mathguard-allow` refuses to suppress blind unauthenticated writes (`allow write: if true`, `WITH CHECK (true)`), broken companion writes, or admin privilege escalation fields. All applied suppressions appear in JSON (`suppressions`) and SARIF (`inSource`).

### Lockfile Workflow (`.mathguard.yml`)

```bash
# Interactively review and confirm intentional public/social reads into .mathguard.yml
mathguard review . --accept-public-reads

# Non-destructively refresh .mathguard.yml (preserves custom locks, app_flows, backend_public_endpoints)
mathguard check . --update-lockfile
```

Approved entries store a `rule_hash` of the underlying policy expression; modifying a `.rules` or `.sql` rule automatically invalidates stale approvals so drift cannot slip past CI.

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `mathguard check <target>` | Pre-deploy gate (`--changed-only`, `--base-ref`, `--strict-replay`, `--update-lockfile`, `--no-replay`, `--no-compat`, `--no-backend`) |
| `mathguard verify <target>` | Formal Z3 verification of `.sql` / `.rules` files |
| `mathguard discover <dir>` | Scan codebase, infer invariants, and generate `.mathguard.yml` |
| `mathguard review <target>` | Interactive/CI confirmation of public social reads (`--non-interactive`, `--accept-public-reads`) |
| `mathguard compat <dir>` | Standalone extracted client app-flow compatibility suite |
| `mathguard backend <dir>` | Standalone backend API/Cloud Function & cross-layer audit |
| `mathguard init <target>` | Initialize `.mathguard.yml` from schemas/rules |
| `mathguard mcp` | Start stdio JSON-RPC 2.0 MCP server |

All audit commands support `--format text|json|sarif` and `--output <path>`.

---

## Development & Tests

```bash
pip install -e ".[dev]"
python -m pytest mathguard/tests -q
```
