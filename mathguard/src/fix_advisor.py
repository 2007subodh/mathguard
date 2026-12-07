"""Vibecoder Auto-Fix Advisor for MathGuard.

Provides plain-English impact summaries, exact syntax-correct rule fixes,
and copy-paste prompts for AI coding tools (Cursor, Claude, Antigravity)
so vibecoders and senior developers can resolve security issues in seconds.
"""

from dataclasses import dataclass
import os
import re
from typing import List, Optional, Tuple

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from .repo_scanner import normalize_entity_name
from .verifier import VerificationResult


@dataclass
class FixAdvice:
    """Actionable remediation guidance tailored for developers and AI coding tools."""

    category: str
    impact_summary: str
    suggested_fix_code: str
    ai_prompt: str


def detect_owner_field_for_fix(result: VerificationResult) -> Tuple[str, str]:
    """Detects the appropriate owner/tenant column or field name for generating fixes."""
    corpus = f"{result.table_name} {result.policy_sql} {result.invariant_sql}".lower()
    if "author_id" in corpus or "authorid" in corpus:
        return "author_id", "authorId"
    if "creator_id" in corpus or "creatorid" in corpus:
        return "creator_id", "creatorId"
    if "owner_id" in corpus or "ownerid" in corpus:
        return "owner_id", "ownerId"
    if "org_id" in corpus or "orgid" in corpus:
        return "org_id", "orgId"
    if "tenant_id" in corpus or "tenantid" in corpus:
        return "tenant_id", "tenantId"
    return "user_id", "userId"


def generate_fix_advice(
    result: VerificationResult,
    sensitive_fields: Optional[List[str]] = None,
) -> FixAdvice:
    """Generates precise, plain-English remediation advice for a verification result."""
    entity = normalize_entity_name(result.table_name)
    is_rules = result.file_path.endswith(".rules")
    sql_owner_col, rules_owner_field = detect_owner_field_for_fix(result)

    # 1. Missing RLS on Table
    if getattr(result, "status_override", "") == "CRITICAL_MISSING_RLS" or "missing_rls" in (result.policy_name or ""):
        impact = (
            f"Table '{entity}' exists in the database but has NO Row-Level Security enabled! "
            f"Without RLS, PostgreSQL exposes every row in '{entity}' to any client query."
        )
        fix_code = (
            f"ALTER TABLE {entity} ENABLE ROW LEVEL SECURITY;\n\n"
            f"-- Restrict access to authenticated users matching their own rows\n"
            f"CREATE POLICY {entity}_owner_isolation ON {entity}\n"
            f"  FOR ALL\n"
            f"  USING ({sql_owner_col} = auth.uid())\n"
            f"  WITH CHECK ({sql_owner_col} = auth.uid());"
        )
        ai_prompt = (
            f"Enable Row-Level Security on '{entity}' in {os.path.basename(result.file_path)}: "
            f"Add 'ALTER TABLE {entity} ENABLE ROW LEVEL SECURITY;' and an owner-isolation policy "
            f"enforcing '{sql_owner_col} = auth.uid()' on both USING and WITH CHECK."
        )
        return FixAdvice(
            category="MISSING_ROW_LEVEL_SECURITY",
            impact_summary=impact,
            suggested_fix_code=fix_code,
            ai_prompt=ai_prompt,
        )

    # 2. View Security Invoker Missing
    if getattr(result, "status_override", "") == "CRITICAL_VIEW_SECURITY_INVOKER" or "view_bypasses_rls" in (result.policy_name or ""):
        impact = (
            f"View '{entity}' was created without 'security_invoker = true'. "
            f"In PostgreSQL, views execute with view-creator privileges by default, bypassing underlying table RLS!"
        )
        fix_code = (
            f"-- Recreate view with security_invoker = true\n"
            f"CREATE OR REPLACE VIEW {entity}\n"
            f"  WITH (security_invoker = true) AS\n"
            f"  SELECT ... FROM underlying_table;"
        )
        ai_prompt = (
            f"Fix view security for '{entity}' in {os.path.basename(result.file_path)}: "
            f"Add 'WITH (security_invoker = true)' so the view respects underlying table RLS policies."
        )
        return FixAdvice(
            category="VIEW_SECURITY_INVOKER_MISSING",
            impact_summary=impact,
            suggested_fix_code=fix_code,
            ai_prompt=ai_prompt,
        )

    # 2b. SECURITY DEFINER Function Vulnerability
    if getattr(result, "policy_name", "") == "security_definer_vulnerability" or getattr(result, "clause", "") == "SECURITY_DEFINER":
        impact = (
            f"Function '{entity}' uses SECURITY DEFINER without hardened search_path or access guards. "
            f"Callers can hijack object resolution via a mutable search_path and execute arbitrary code as the function owner."
        )
        fix_code = (
            f"ALTER FUNCTION public.{entity}(...) SET search_path = public, pg_temp;\n"
            f"-- Or pin search_path directly on CREATE OR REPLACE FUNCTION ... SECURITY DEFINER SET search_path = public, pg_temp"
        )
        ai_prompt = (
            f"Harden SECURITY DEFINER function '{entity}' in {os.path.basename(result.file_path)}: "
            f"Pin 'SET search_path = public, pg_temp' on the function definition (or via ALTER FUNCTION) "
            f"and restrict EXECUTE permissions if it is not intended for client RPC calls."
        )
        return FixAdvice(
            category="SECURITY_DEFINER_SEARCH_PATH",
            impact_summary=impact,
            suggested_fix_code=fix_code,
            ai_prompt=ai_prompt,
        )

    # 3. Mixed Public/Private Field Leak
    if sensitive_fields:
        fields_str = ", ".join(f"'{f}'" for f in sensitive_fields)
        impact = (
            f"Collection/table '{entity}' allows public or cross-user read, BUT code scanning "
            f"detected sensitive fields ({fields_str}) stored in the same place! "
            f"Any user or malicious scraper can harvest other users' private information."
        )
        if is_rules:
            fix_code = (
                f"// Option A: Split into Public and Private Collections (Recommended)\n"
                f"match /public_{entity}/{{docId}} {{\n"
                f"  allow read: if true;\n"
                f"  allow write: if request.auth != null && request.auth.uid == request.resource.data.{rules_owner_field};\n"
                f"}}\n"
                f"match /{entity}/{{userId}} {{\n"
                f"  allow read, write: if request.auth != null && request.auth.uid == userId;\n"
                f"}}"
            )
        else:
            fix_code = (
                f"-- Option A: Split public profile columns from private data\n"
                f"CREATE TABLE public_{entity} (\n"
                f"  {sql_owner_col} UUID PRIMARY KEY REFERENCES auth.users(id),\n"
                f"  display_name TEXT, avatar_url TEXT\n"
                f");\n"
                f"ALTER TABLE {entity} ENABLE ROW LEVEL SECURITY;\n"
                f"CREATE POLICY private_{entity}_isolation ON {entity}\n"
                f"  FOR ALL USING ({sql_owner_col} = auth.uid());"
            )

        ai_prompt = (
            f"Fix security issue on '{entity}' in {os.path.basename(result.file_path)}: "
            f"Separate sensitive fields ({fields_str}) into an owner-restricted private table/collection "
            f"requiring authentication, and only expose safe non-sensitive fields in public read endpoints."
        )

        return FixAdvice(
            category="MIXED_PUBLIC_PRIVATE_LEAK",
            impact_summary=impact,
            suggested_fix_code=fix_code,
            ai_prompt=ai_prompt,
        )

    # 4. Cross-User Mutation / Write Bug or Missing WITH CHECK
    from .policy_classifier import is_write_operation

    if is_write_operation(result):
        impact = (
            f"The rule allows User A to create, update, or delete data belonging to User B, "
            f"or permits updating rows without verifying that ownership columns remain immutable. "
            f"Attackers can overwrite records, wipe user content, or hijack accounts."
        )
        if is_rules:
            fix_code = (
                f"match /{entity}/{{docId}} {{\n"
                f"  // Lock write/delete to verified author only\n"
                f"  allow write: if request.auth != null && (\n"
                f"    request.auth.uid == docId ||\n"
                f"    request.auth.uid == request.resource.data.{rules_owner_field} ||\n"
                f"    request.auth.uid == resource.data.{rules_owner_field}\n"
                f"  );\n"
                f"}}"
            )
        else:
            fix_code = (
                f"ALTER TABLE {entity} ENABLE ROW LEVEL SECURITY;\n"
                f"CREATE POLICY owner_write_isolation ON {entity}\n"
                f"  FOR UPDATE\n"
                f"  USING ({sql_owner_col} = auth.uid())\n"
                f"  WITH CHECK ({sql_owner_col} = auth.uid());"
            )

        ai_prompt = (
            f"Fix write vulnerability on '{entity}' in {os.path.basename(result.file_path)}: "
            f"Ensure users can only write, update, or delete rows where {rules_owner_field}/{sql_owner_col} matches "
            f"their authenticated session ID (request.auth.uid or auth.uid()), and add WITH CHECK to prevent ownership reassignment."
        )

        return FixAdvice(
            category="CROSS_USER_WRITE",
            impact_summary=impact,
            suggested_fix_code=fix_code,
            ai_prompt=ai_prompt,
        )

    # 5. Financial / Wallet / Role Tampering
    from .policy_classifier import is_financial_or_admin_tampering

    if is_financial_or_admin_tampering(result):
        impact = (
            f"Financial transaction or admin privilege vulnerability detected on '{entity}'. "
            f"Users may submit arbitrary withdrawal amounts, tamper with credit balances, or self-assign admin roles."
        )
        if is_rules:
            fix_code = (
                f"match /{entity}/{{docId}} {{\n"
                f"  // Prevent client-side modification of balance or roles\n"
                f"  allow update: if request.auth != null &&\n"
                f"    !request.resource.data.diff(resource.data).affectedKeys().hasAny(['balance', 'role', 'isAdmin']);\n"
                f"}}"
            )
        else:
            fix_code = (
                f"ALTER TABLE {entity} ADD CONSTRAINT positive_balance_check\n"
                f"  CHECK (balance >= 0);\n"
                f"CREATE POLICY financial_protection ON {entity}\n"
                f"  FOR UPDATE USING ({sql_owner_col} = auth.uid() AND withdraw_amount <= balance);"
            )

        ai_prompt = (
            f"Protect financial fields on '{entity}' in {os.path.basename(result.file_path)}: "
            f"Disallow client-side modification of balance, credits, and admin roles. "
            f"Handle financial transactions strictly via trusted server-side API or Cloud Functions."
        )

        return FixAdvice(
            category="FINANCIAL_TAMPERING",
            impact_summary=impact,
            suggested_fix_code=fix_code,
            ai_prompt=ai_prompt,
        )

    # 6. Social / Content READ requiring confirmation
    impact = (
        f"Cross-user read is open on '{entity}'. While NO sensitive fields were detected, "
        f"verify whether this collection should be public to everyone (like Instagram stories or posts) "
        f"or restricted to authenticated users."
    )
    if is_rules:
        fix_code = (
            f"// Option A: If intentionally public social feed\n"
            f"// Run: python main.py review {result.file_path}\n\n"
            f"// Option B: If restricted to signed-in users only\n"
            f"match /{entity}/{{docId}} {{\n"
            f"  allow read: if request.auth != null;\n"
            f"}}"
        )
    else:
        fix_code = (
            f"-- If restricted to signed-in users\n"
            f"CREATE POLICY authenticated_read ON {entity}\n"
            f"  FOR SELECT USING (auth.uid() IS NOT NULL);"
        )

    ai_prompt = (
        f"Review read permissions on '{entity}' in {os.path.basename(result.file_path)}: "
        f"If this is a public feed (posts, stories, flashes), approve it via 'python main.py review'. "
        f"Otherwise, require user authentication before granting read access."
    )

    return FixAdvice(
        category="SOCIAL_READ_APPROVAL",
        impact_summary=impact,
        suggested_fix_code=fix_code,
        ai_prompt=ai_prompt,
    )


def render_fix_panel(advice: FixAdvice, console: Console) -> None:
    """Renders a formatted Rich panel displaying actionable remediation advice."""
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold yellow", justify="right")
    grid.add_column(style="white")

    grid.add_row("Problem Impact:", advice.impact_summary)
    grid.add_row("", "")
    grid.add_row("Suggested Fix:", advice.suggested_fix_code)
    grid.add_row("", "")
    grid.add_row("Copy-Paste AI Prompt:", f"[bright_cyan]{advice.ai_prompt}[/bright_cyan]")

    panel = Panel(
        grid,
        title=f"[bold cyan]💡 MathGuard Vibecoder Auto-Fix Advisor ({advice.category})[/bold cyan]",
        border_style="cyan",
        box=box.ROUNDED,
    )
    console.print(panel)
