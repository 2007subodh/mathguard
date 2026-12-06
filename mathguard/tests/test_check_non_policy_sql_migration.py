"""Regression tests for directory `check` handling incremental/unparsed SQL migrations."""

from pathlib import Path

from mathguard.src.check_runner import run_check_analysis


def test_check_directory_survives_incremental_non_policy_and_quoted_policy_sql(tmp_path: Path) -> None:
    """`mathguard check <repo_dir>` must not crash on DDL-only migrations or quoted-space policy names."""
    mig_dir = tmp_path / "supabase" / "migrations"
    mig_dir.mkdir(parents=True)

    # Incremental DDL-only migration (no CREATE POLICY / ENABLE RLS / -- INVARIANT)
    (mig_dir / "001_init_extension.sql").write_text(
        "CREATE EXTENSION IF NOT EXISTS pgcrypto;\nALTER TABLE public.items ADD COLUMN note TEXT;\n",
        encoding="utf-8",
    )

    # Policy with quoted name containing spaces (parsed via sqlglot token stream AST)
    (mig_dir / "002_user_policies.sql").write_text(
        """
        CREATE TABLE public.users (id uuid PRIMARY KEY);
        ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "Can view own user data" ON public.users FOR SELECT USING (auth.uid() = id);
        """,
        encoding="utf-8",
    )

    # Normal parseable RLS migration
    (mig_dir / "003_notes_policies.sql").write_text(
        """
        CREATE TABLE notes (id uuid PRIMARY KEY, user_id uuid);
        ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
        CREATE POLICY notes_owner ON notes FOR SELECT USING (user_id = auth.uid());
        """,
        encoding="utf-8",
    )

    outcome = run_check_analysis([str(tmp_path)], replay=False, compat=False, backend=False)
    assert outcome.error_message is None
    assert len(outcome.results) >= 2
    assert any(
        r.table_name in ("public.users", "users")
        and r.policy_name == "Can view own user data"
        and r.status != "ERROR"
        and not r.status.startswith("UNVERIFIED")
        for r in outcome.results
    )
    assert not any(r.status.startswith("UNVERIFIED") and r.table_name == "002_user_policies.sql" for r in outcome.results)
    assert any(r.table_name == "notes" and r.is_safe for r in outcome.results)
