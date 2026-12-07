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


def test_create_table_without_rls_or_policies_flagged_and_later_migration_resolves(tmp_path: Path) -> None:
    """CREATE TABLE-only migrations without RLS/policies are scanned, and later ENABLE RLS resolves them."""
    mig_dir = tmp_path / "supabase" / "migrations"
    mig_dir.mkdir(parents=True)

    (mig_dir / "20240606223748_filters.sql").write_text(
        """
        CREATE TABLE public.categories (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            name text NOT NULL
        );
        CREATE TABLE public.labels (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            name text NOT NULL
        );
        CREATE TABLE public.tags (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            name text NOT NULL
        );
        """,
        encoding="utf-8",
    )

    # Later chronological migration enables RLS on `labels` only (and adds policies on `items`)
    (mig_dir / "20240607000000_enable_labels_rls.sql").write_text(
        """
        ALTER TABLE public.labels ENABLE ROW LEVEL SECURITY;
        """,
        encoding="utf-8",
    )

    outcome = run_check_analysis([str(tmp_path)], replay=False, compat=False, backend=False)
    assert outcome.error_message is None
    assert outcome.exit_code == 1

    missing_rls = {
        r.table_name
        for r in outcome.results
        if r.policy_name == "missing_rls_enforcement" and r.severity == "CRITICAL"
    }
    assert missing_rls == {"categories", "tags"}
    assert any(
        r.table_name == "labels" and r.status == "PROVEN SAFE (DEFAULT DENY)"
        for r in outcome.results
    )


def test_security_definer_search_path_and_alter_function_across_migrations(tmp_path: Path) -> None:
    """Detects unpinned SECURITY DEFINER triggers/functions and honors SET search_path via post-body or ALTER FUNCTION."""
    mig_dir = tmp_path / "supabase" / "migrations"
    mig_dir.mkdir(parents=True)

    (mig_dir / "001_functions.sql").write_text(
        """
        CREATE TABLE public.users (id uuid PRIMARY KEY);
        ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;

        -- Vulnerable: trigger SECURITY DEFINER after body without SET search_path
        CREATE OR REPLACE FUNCTION public.handle_new_user()
        RETURNS trigger AS $$
        BEGIN
            INSERT INTO public.users (id) VALUES (NEW.id);
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER;

        -- Vulnerable: non-trigger SECURITY DEFINER revoked from PUBLIC but still missing SET search_path
        CREATE OR REPLACE FUNCTION public.increment_view_count()
        RETURNS void AS $$
        BEGIN
            UPDATE public.users SET id = id;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER;
        REVOKE ALL ON FUNCTION public.increment_view_count() FROM PUBLIC;

        -- Safe: post-body SET search_path
        CREATE OR REPLACE FUNCTION public.safe_post_body_trigger()
        RETURNS trigger AS $$
        BEGIN
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

        -- Safe via 002 ALTER FUNCTION ... SET search_path + REVOKE FROM PUBLIC
        CREATE OR REPLACE FUNCTION public.deferred_harden(p_id uuid)
        RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        AS $$
        BEGIN
            UPDATE public.users SET id = p_id WHERE id = p_id;
        END;
        $$;

        -- Superseded in 002 by CREATE OR REPLACE FUNCTION ... SET search_path
        CREATE OR REPLACE FUNCTION public.replaced_later()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        AS $$
        BEGIN
            RETURN NEW;
        END;
        $$;
        """,
        encoding="utf-8",
    )

    (mig_dir / "002_harden.sql").write_text(
        """
        ALTER FUNCTION public.deferred_harden(uuid) SET search_path = public, pg_temp;
        REVOKE ALL ON FUNCTION public.deferred_harden(uuid) FROM PUBLIC;

        CREATE OR REPLACE FUNCTION public.replaced_later()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            RETURN NEW;
        END;
        $$;
        """,
        encoding="utf-8",
    )

    outcome = run_check_analysis([str(tmp_path)], replay=False, compat=False, backend=False)
    assert outcome.error_message is None
    sec_def_bugs = {
        r.table_name
        for r in outcome.results
        if r.policy_name == "security_definer_vulnerability" and r.severity == "CRITICAL"
    }
    assert sec_def_bugs == {"handle_new_user", "increment_view_count"}


def test_non_postgres_sqlite_and_bigquery_not_flagged_missing_rls(tmp_path: Path) -> None:
    """SQLite and BigQuery DDL files classify as INFO (NON_RLS_SCHEMA) rather than missing_rls_enforcement."""
    (tmp_path / "sqlite_baseline.sql").write_text(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL
        );
        """,
        encoding="utf-8",
    )
    (tmp_path / "bigquery_core.sql").write_text(
        """
        CREATE TABLE IF NOT EXISTS `proj.ds.tenants` (
            tenant_id STRING NOT NULL,
            seats INT64
        );
        """,
        encoding="utf-8",
    )

    outcome = run_check_analysis([str(tmp_path)], replay=False, compat=False, backend=False)
    assert outcome.error_message is None
    assert not any(r.policy_name == "missing_rls_enforcement" for r in outcome.results)
    assert sum(1 for r in outcome.results if r.status == "INFO (NON_RLS_SCHEMA)") == 2
