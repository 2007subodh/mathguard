# MathGuard 🛡️

**MathGuard** is a formal verification engine for **Postgres SQL schemas / Row-Level Security (RLS) policies** and **Firebase Cloud Firestore Security Rules (`.rules`)**. Using `sqlglot`, a dedicated Firestore rules AST parser, and Microsoft Research's `z3-solver` SMT engine, MathGuard mathematically proves whether database security policies obey safety invariants or generates concrete counterexample attack payloads when a vulnerability exists.

---

## 🚀 Key Features

- **Formal SMT Verification**: Translates SQL schemas and Firestore security rules into first-order logic formulas.
- **Postgres SQL Verification**:
  - Automatically maps session calls (e.g. `current_setting(...)`, `auth.uid()`) to symbolic variables matching schema column types.
  - Proves safety invariants against `CREATE POLICY ... USING / WITH CHECK` and table `CHECK` constraints.
- **Firebase Firestore Security Rules (`.rules`) Verification**:
  - **Nested `match` blocks & wildcards**: Tracks full document paths and binds wildcards (e.g. `{userId}`) to symbolic variables (`path_userId`).
  - **Auth state axioms**: Binds `request.auth != null` to `auth_is_authenticated` and enforces the background axiom that unauthenticated callers cannot have a valid user ID (`Implies(Not(auth_is_authenticated), auth_uid == "")`).
  - **Helper function inlining**: Automatically inlines custom functions and `let` bindings.
  - **Operation expansion & OR semantics**: Expands operations (`read` -> `get`/`list`, `write` -> `create`/`update`/`delete`) and combines overlapping allow rules with `z3.Or`.
  - **Field shorthands**: Translates `resource.data.<field>` to `doc_<field>`, `request.resource.data.<field>` to `new_<field>`, with support for invariant aliases `doc.<field>` and `new.<field>`.
- **Concrete Exploit Generation**: Produces exact counterexample variable assignments whenever a policy is flawed.
- **Rich Terminal UI**: Styled badges, syntax display, exploit inspection tables, and execution timing in milliseconds.

---

## 📁 Project Structure

```text
mathguard/
├── main.py                              # CLI entry point using Rich for terminal output
├── src/
│   ├── __init__.py
│   ├── schema_loader.py                 # Parses CREATE TABLE columns & types, extracts RLS/CHECK expressions
│   ├── z3_compiler.py                   # Compiles sqlglot AST expressions into Z3 symbolic formulas
│   ├── firebase_loader.py               # Parses Firestore Security Rules & compiles to Z3 formulas
│   └── verifier.py                      # Runs Z3 solver against negated invariants and formats counterexamples
├── examples/
│   ├── 01_buggy_tenant_leak.sql         # Postgres: Operator precedence cross-tenant leak (SAT)
│   ├── 02_safe_tenant_isolation.sql     # Postgres: Formally isolated tenant policy (UNSAT)
│   ├── 03_buggy_wallet_withdraw.sql     # Postgres: Negative amount wallet exploit (SAT)
│   ├── 04_safe_wallet_withdraw.sql      # Postgres: Formally verified transfer constraint (UNSAT)
│   ├── 05_buggy_firestore_leak.rules    # Firestore: Operator precedence auth bypass (SAT)
│   ├── 06_safe_firestore_isolation.rules# Firestore: Formally verified auth isolation (UNSAT)
│   ├── 07_buggy_firestore_wallet.rules  # Firestore: Wallet balance inflation exploit (SAT)
│   └── 08_safe_firestore_wallet.rules   # Firestore: Formally verified wallet balance rule (UNSAT)
└── tests/
    ├── test_verifier.py                 # Pytest suite for SQL schema & policy verification
    └── test_firebase_verifier.py        # Pytest suite for Firestore Security Rules verification
```

---

## 🛠️ Usage

### Run Formal Verification on All Examples
```bash
python main.py verify examples/
```

### Run Test Suite
```bash
pytest
```
