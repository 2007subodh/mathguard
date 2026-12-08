#!/usr/bin/env python3
"""MathGuard - CLI Entry Point for Formal SQL & Firestore Security Rules Verification.

Uses Z3 SMT solver, sqlglot, and Firestore AST compilers to mathematically prove policy safety
or produce concrete counterexample attack vectors. Supports Universal Security Laws (zero comments),
AI Invariant Generation (Gemini / OpenRouter), and Lockfile Configuration (.mathguard.yml).
"""

import argparse
import contextlib
import glob
import importlib
import io
import logging
import os
import sys
from typing import Any, List, Optional, Tuple

# Suppress sqlglot syntax fallback warnings
logging.getLogger("sqlglot").setLevel(logging.ERROR)

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

if not __package__:
    _mathguard_pkg_dir = os.path.dirname(os.path.abspath(__file__))
    if _mathguard_pkg_dir not in sys.path:
        sys.path.insert(0, _mathguard_pkg_dir)


def _import_src_module(module_name: str):
    """Imports a mathguard.src submodule cleanly across package and script invocations."""
    if __package__:
        return importlib.import_module(f".src.{module_name}", package=__package__)
    return importlib.import_module(f"src.{module_name}")


def _load_env_fallback() -> None:
    """Loads .env file into os.environ if present, ensuring API keys are available."""
    search_paths = [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env"),
    ]
    for env_path in search_paths:
        if os.path.exists(env_path):
            try:
                with open(env_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            k, v = line.split("=", 1)
                            k, v = k.strip(), v.strip().strip("'\"")
                            if k and k not in os.environ:
                                os.environ[k] = v
            except Exception:
                pass


_load_env_fallback()

if __package__:
    from . import __version__
    from .src.verifier import VerificationResult, verify_file
    from .src.config_loader import (
        init_lockfile,
        load_lockfile,
        get_approved_patterns,
        approve_pattern_in_lockfile,
    )
    from .src.policy_classifier import (
        SEVERITY_CRITICAL,
        SEVERITY_NEEDS_CONFIRMATION,
        SEVERITY_APPROVED_PUBLIC_READ,
        SEVERITY_SAFE,
        SEVERITY_UNVERIFIED,
        SEVERITY_ERROR,
        classify_results,
        is_read_operation,
        is_write_operation,
    )
    from .src.app_profiler import profile_application, AppProfile
    from .src.fix_advisor import render_fix_panel
    from .src.schema_loader import (
        collect_sql_helper_functions,
        collect_sql_policy_tables,
        collect_sql_repo_state,
    )
    from .src.repo_scanner import (
        IGNORED_DIRS,
        classify_entity_access_type,
        extract_entities_from_targets,
        normalize_entity_name,
        scan_query_patterns_per_collection,
        scan_sensitive_fields_per_collection,
    )
else:
    try:
        from __init__ import __version__
    except ImportError:
        __version__ = "0.1.2"
    from src.verifier import VerificationResult, verify_file
    from src.config_loader import (
        init_lockfile,
        load_lockfile,
        get_approved_patterns,
        approve_pattern_in_lockfile,
    )
    from src.policy_classifier import (
        SEVERITY_CRITICAL,
        SEVERITY_NEEDS_CONFIRMATION,
        SEVERITY_APPROVED_PUBLIC_READ,
        SEVERITY_SAFE,
        SEVERITY_UNVERIFIED,
        SEVERITY_ERROR,
        classify_results,
        is_read_operation,
        is_write_operation,
    )
    from src.app_profiler import profile_application, AppProfile
    from src.fix_advisor import render_fix_panel
    from src.schema_loader import (
        collect_sql_helper_functions,
        collect_sql_policy_tables,
        collect_sql_repo_state,
    )
    from src.repo_scanner import (
        IGNORED_DIRS,
        classify_entity_access_type,
        extract_entities_from_targets,
        normalize_entity_name,
        scan_query_patterns_per_collection,
        scan_sensitive_fields_per_collection,
    )


def _build_repo_context(
    target_entities: set,
    query_patterns: dict,
    sensitive_fields: dict,
) -> dict:
    """Computes entity access classifications matching scan_repository for verify/review parity."""
    entity_classifications = {}
    for ent in target_entities:
        norm_ent = normalize_entity_name(ent)
        entity_classifications[norm_ent] = classify_entity_access_type(
            norm_ent,
            query_patterns.get(norm_ent, set()),
            sensitive_fields.get(norm_ent, set()),
        )
    return {
        "entity_classifications": entity_classifications,
        "sensitive_fields": sensitive_fields,
    }


console = Console()


def render_result_panel(result: VerificationResult) -> None:
    """Renders a formatted Rich panel for a verification result."""
    file_name = os.path.basename(result.file_path)

    if result.status == "UNVERIFIED (UNSUPPORTED_SYNTAX)" or result.severity == SEVERITY_UNVERIFIED:
        status_text = Text("  ⚠️ UNVERIFIED (UNSUPPORTED SYNTAX)  ", style="bold black on yellow")
        border_style = "yellow"
    elif result.status in ("ERROR", "UNKNOWN (UNDECIDABLE)") or result.severity == SEVERITY_ERROR:
        status_text = Text("  ⚠️ VERIFICATION ERROR (COULD NOT PROVE)  ", style="bold white on magenta")
        border_style = "magenta"
    elif result.status == "INFO (NON_RLS_SCHEMA)":
        status_text = Text("  ℹ️ INFO: Non-RLS SQL Schema  ", style="bold white on blue")
        border_style = "blue"
    elif result.severity == SEVERITY_APPROVED_PUBLIC_READ:
        status_text = Text("  ✔ APPROVED PUBLIC READ (OWNER-LOCKED WRITE)  ", style="bold white on dark_green")
        border_style = "green"
    elif result.replay_status == "BLOCKED_BY_ENGINE" or result.severity == SEVERITY_SAFE or result.is_safe:
        if result.replay_status == "BLOCKED_BY_ENGINE":
            status_text = Text("  ✔ BLOCKED BY ENGINE (Z3 FALSE ALARM OVERRIDDEN)  ", style="bold white on green")
        else:
            status_text = Text("  ✔ PROVEN SAFE (UNSAT)  ", style="bold white on green")
        border_style = "green"
    elif result.severity == SEVERITY_NEEDS_CONFIRMATION:
        status_text = Text("  ⚠️ NEEDS CONFIRMATION (UNVERIFIED SOCIAL READ)  ", style="bold black on yellow")
        border_style = "yellow"
    else:
        if result.replay_status == "CONFIRMED_EXPLOIT":
            status_text = Text("  🚨 CRITICAL BUG [VERIFIED IN REAL EMULATOR]  ", style="bold white on red")
        else:
            status_text = Text("  🚨 CRITICAL BUG FOUND (SAT)  ", style="bold white on red")
        border_style = "red"

    # Info table inside panel
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", justify="right")
    grid.add_column(style="white")

    target_label = "Target Path:" if result.file_path.endswith(".rules") else "Target Table:"
    grid.add_row("File:", f"[yellow]{file_name}[/yellow] ([dim]{result.file_path}[/dim])")
    grid.add_row(target_label, f"[bold]{result.table_name}[/bold]")
    grid.add_row("Policy Type:", f"{result.target_type} ({result.policy_name})")
    grid.add_row("Policy Rule:", f"[cyan]{result.policy_sql}[/cyan]")
    grid.add_row("Invariant Source:", f"[bold magenta]{result.source}[/bold magenta]")
    grid.add_row("House Invariant:", f"[yellow]{result.invariant_sql}[/yellow]")
    if result.description:
        grid.add_row("Rule Description:", f"[dim italic]{result.description}[/dim italic]")
    if result.classification_reason:
        grid.add_row("Severity & Reason:", f"[bold {border_style}][{result.severity}][/bold {border_style}] {result.classification_reason}")
    if result.sensitive_fields_leaked:
        grid.add_row("Sensitive Fields:", f"[bold red]{', '.join(result.sensitive_fields_leaked)}[/bold red]")
    grid.add_row("Solve Time:", f"[bold magenta]{result.solve_time_ms:.2f} ms[/bold magenta]")
    grid.add_row("Verification Status:", status_text)
    if result.replay_status:
        replay_badge_map = {
            "CONFIRMED_EXPLOIT": "[bold red][VERIFIED IN REAL EMULATOR][/bold red]",
            "BLOCKED_BY_ENGINE": "[bold green][BLOCKED BY ENGINE][/bold green]",
            "REPLAY_SKIPPED": "[bold yellow][REPLAY SKIPPED][/bold yellow]",
            "REPLAY_ERROR": "[bold magenta][REPLAY ERROR][/bold magenta]",
        }
        badge = replay_badge_map.get(result.replay_status, f"[{result.replay_status}]")
        detail_txt = f" {result.replay_details}" if result.replay_details else ""
        grid.add_row("Replay Status:", f"{badge}{detail_txt}")

    # Counterexample table if bug found (suppress when real engine blocked the attack)
    cex_table = None
    if not result.is_safe and result.severity != SEVERITY_SAFE and result.counterexample_details:
        cex_table = Table(
            title="🚨 Mathematical Counterexample Payload (Violates Safety Invariant)",
            box=box.ROUNDED,
            header_style="bold red",
            title_style="bold red",
            padding=(0, 1),
        )
        cex_table.add_column("Variable", style="cyan", justify="left")
        cex_table.add_column("Sort", style="dim magenta", justify="center")
        cex_table.add_column("Exploit Value", style="bold bright_yellow", justify="right")
        cex_table.add_column("Context / Role", style="dim", justify="left")

        for item in result.counterexample_details:
            if item.name.startswith("session_"):
                role = "Session context / client claim"
            elif item.name.startswith("auth_"):
                role = "Firebase Auth state"
            elif item.name.startswith("path_"):
                role = "Document path wildcard"
            elif item.name.startswith("doc_"):
                role = "Existing document data"
            elif item.name.startswith("new_"):
                role = "Incoming write data"
            elif item.name in ["balance", "withdraw_amount", "credits", "coins"]:
                role = "Financial / wallet transaction value"
            elif item.name in ["org_id", "status", "is_public", "is_draft", "is_shared"]:
                role = "Database row column"
            elif item.name in ["is_admin", "isAdmin", "role", "permissions"]:
                role = "Privilege / role permission"
            else:
                role = "Database / rule variable"

            cex_table.add_row(
                item.name,
                item.sort,
                item.display,
                role,
            )

    console.print()
    if cex_table:
        console.print(
            Panel(
                grid,
                title=f"[bold {border_style}]MathGuard Analysis: {file_name}[/bold {border_style}]",
                border_style=border_style,
                box=box.DOUBLE,
            )
        )
        console.print(cex_table)
    else:
        console.print(
            Panel(
                grid,
                title=f"[bold {border_style}]MathGuard Analysis: {file_name}[/bold {border_style}]",
                border_style=border_style,
                box=box.DOUBLE,
            )
        )

    if (
        result.fix_advice
        and not result.is_safe
        and result.severity not in (SEVERITY_SAFE, SEVERITY_APPROVED_PUBLIC_READ, SEVERITY_UNVERIFIED, SEVERITY_ERROR)
    ):
        render_fix_panel(result.fix_advice, console)


def _replay_counts(results: List[VerificationResult]) -> dict:
    """Computes mutually informative replay outcome counters."""
    return {
        "confirmed": sum(
            1
            for r in results
            if r.replay_status == "CONFIRMED_EXPLOIT"
            and r.severity not in (SEVERITY_APPROVED_PUBLIC_READ, SEVERITY_SAFE)
        ),
        "blocked": sum(1 for r in results if r.replay_status == "BLOCKED_BY_ENGINE"),
        "skipped": sum(1 for r in results if r.replay_status == "REPLAY_SKIPPED"),
        "errors": sum(1 for r in results if r.replay_status == "REPLAY_ERROR"),
        "any": any(r.replay_status is not None for r in results),
    }


def _print_replay_breakdown(counts: dict) -> None:
    """Prints honest replay breakdown summary line when replay ran."""
    console.print(
        f"[bold cyan]Hybrid Replay Summary:[/bold cyan] "
        f"[bold red]{counts['confirmed']} Confirmed Exploits[/bold red] | "
        f"[bold green]{counts['blocked']} Blocked by Engine (False Alarms Caught)[/bold green] | "
        f"[yellow]{counts['skipped']} Skipped[/yellow] | "
        f"[magenta]{counts['errors']} Errors[/magenta]"
    )


def _run_hybrid_replay_and_compat(
    repo_dir: str,
    target_files: List[str],
    raw_results: List[VerificationResult],
    replay: bool = False,
    compat: bool = False,
    lockfile_path: Optional[str] = None,
) -> list:
    """Executes Z3 exploit replay and/or real app-flow compatibility checks in one unified batch."""
    compat_flows: list = []
    if not replay and not compat:
        return compat_flows

    _emulator_runner = _import_src_module("emulator_runner")

    if compat:
        _app_flow_extractor = _import_src_module("app_flow_extractor")

        rules_files = [f for f in target_files if f.lower().endswith(".rules")]
        compat_flows = _app_flow_extractor.extract_app_flows(
            repo_dir,
            rules_files=rules_files or None,
            lockfile_path=lockfile_path,
        )
        if (replay and raw_results) or compat_flows:
            mode_labels = []
            if replay and raw_results:
                mode_labels.append("exploit replay")
            if compat_flows:
                mode_labels.append(f"app-flow compatibility ({len(compat_flows)} flow(s))")
            console.print(f"[cyan]Running batched real-engine {' + '.join(mode_labels)}...[/cyan]")
            _emulator_runner.run_hybrid_emulator_pass(
                verification_results=raw_results if replay else None,
                compat_flows=compat_flows,
                run_replay=bool(replay and raw_results),
                run_compat=True,
            )
        if compat_flows:
            _app_flow_extractor.apply_compat_suppressions(compat_flows, repo_dir=repo_dir)
    elif replay and raw_results:
        console.print("[cyan]Running batched hybrid exploit replay against real engine...[/cyan]")
        _emulator_runner.replay_verification_results(raw_results)

    return compat_flows


def _render_compat_report(compat_flows: list) -> int:
    """Renders COMPAT_BROKEN failure panels and the App-Flow Compatibility Report table."""
    total = len(compat_flows)
    passed = sum(1 for fl in compat_flows if getattr(fl, "replay_status", None) == "COMPAT_PASS")
    suppressed = sum(1 for fl in compat_flows if getattr(fl, "replay_status", None) == "COMPAT_SUPPRESSED")
    broken_flows = [fl for fl in compat_flows if getattr(fl, "replay_status", None) == "COMPAT_BROKEN"]
    skipped_error_flows = [
        fl
        for fl in compat_flows
        if getattr(fl, "replay_status", None) not in ("COMPAT_PASS", "COMPAT_BROKEN", "COMPAT_SUPPRESSED")
    ]

    if broken_flows:
        console.print(
            f"\n[bold red]✖ DETECTED {len(broken_flows)} BROKEN APPLICATION FLOW(S) IN REAL ENGINE:[/bold red]"
        )
        for fl in broken_flows:
            fields = ", ".join(fl.payload_keys) if getattr(fl, "payload_keys", None) else "(none)"
            if getattr(fl, "query_filters", None):
                qdesc = ", ".join(
                    f"{qf.get('field')} {qf.get('op')} {qf.get('value')}"
                    for qf in fl.query_filters
                )
            else:
                qdesc = "(none)"
            locs = f"{fl.file_path}:{fl.line_no}"
            extra_examples = [ex for ex in (getattr(fl, "examples", None) or []) if ex != locs]
            if extra_examples:
                locs += f" (+{len(extra_examples)} more: {', '.join(extra_examples[:2])})"
            body = (
                f"[bold]Matched Rule:[/bold] {fl.matched_rule_path or 'NO_MATCHING_RULE'}\n"
                f"[bold]Document Path:[/bold] {fl.doc_path_template}\n"
                f"[bold]Operation / Actor:[/bold] {fl.operation.upper()} (actor={fl.actor_scope}, expect={fl.expect})\n"
                f"[bold]Source Location:[/bold] {locs}\n"
                f"[bold]Written Fields:[/bold] {fields}\n"
                f"[bold]Query Constraints:[/bold] {qdesc}\n"
                f"[bold]Engine Verdict:[/bold] [red]{fl.replay_details or 'Denied by rules engine'}[/red]"
            )
            console.print(
                Panel(
                    body,
                    title=f"[bold red]COMPAT_BROKEN: {fl.doc_path_template} ({fl.operation})[/bold red]",
                    border_style="red",
                    box=box.ROUNDED,
                )
            )

    compat_table = Table(
        title="App-Flow Compatibility Report",
        box=box.HEAVY_EDGE,
        header_style="bold cyan",
        title_style="bold white",
    )
    compat_table.add_column("Flows Tested", justify="center")
    compat_table.add_column("Passed (ALLOW)", justify="center", style="bold green")
    compat_table.add_column("Broken (PERMISSION_DENIED)", justify="center", style="bold red")
    if suppressed > 0:
        compat_table.add_column("Suppressed", justify="center", style="cyan")
    compat_table.add_column("Skipped / Errors", justify="center", style="yellow")
    row_c = [
        str(total),
        str(passed),
        str(len(broken_flows)),
        *([str(suppressed)] if suppressed > 0 else []),
        str(len(skipped_error_flows)),
    ]
    compat_table.add_row(*row_c)
    console.print()
    console.print(compat_table)

    if skipped_error_flows:
        console.print("[yellow]Skipped / Error App Flows (not counted as passing):[/yellow]")
        for fl in skipped_error_flows[:10]:
            status = getattr(fl, "replay_status", None) or "COMPAT_SKIPPED"
            reason = getattr(fl, "replay_details", None) or "No details"
            console.print(
                f"  [dim]- [{status}] {fl.doc_path_template} ({fl.operation}, {fl.file_path}:{fl.line_no}): {reason}[/dim]"
            )
        if len(skipped_error_flows) > 10:
            console.print(f"  [dim]... and {len(skipped_error_flows) - 10} more skipped/error flow(s).[/dim]")

    return len(broken_flows)


@contextlib.contextmanager
def _suppress_terminal_for_machine_output(output_format: str):
    """Silences decorative Rich output and stdout prints while building JSON/SARIF output."""
    global console
    if output_format == "text":
        yield
        return
    prev_console = console
    console = Console(file=io.StringIO(), quiet=True)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            yield
    finally:
        console = prev_console


def _emit_machine_output(
    output_format: str,
    output_path: Optional[str],
    command: str,
    target_display: str,
    exit_code: int,
    results: Optional[List[VerificationResult]] = None,
    compat_flows: Optional[list] = None,
    backend_report: Any = None,
    replay_warning: Optional[str] = None,
    suppression_warnings: Optional[list] = None,
    extra: Optional[dict] = None,
    sarif_properties_extra: Optional[dict] = None,
) -> None:
    """Renders JSON or SARIF v2.1.0 report cleanly without terminal wrapping or ANSI colors."""
    ci_formatter = _import_src_module("ci_formatter")
    if output_format == "sarif":
        payload = ci_formatter.build_sarif_report(
            command=command,
            target=target_display,
            exit_code=exit_code,
            results=results,
            compat_flows=compat_flows,
            backend_report=backend_report,
            properties_extra=sarif_properties_extra,
        )
    else:
        payload = ci_formatter.build_json_report(
            command=command,
            target=target_display,
            exit_code=exit_code,
            results=results,
            compat_flows=compat_flows,
            backend_report=backend_report,
            replay_warning=replay_warning,
            suppression_warnings=suppression_warnings,
            extra=extra,
        )
    ci_formatter.write_or_print_machine_report(payload, output_path=output_path, emit_stdout=True)


def _print_suppression_audit_lines(
    results: Optional[List[VerificationResult]] = None,
    compat_flows: Optional[list] = None,
    backend_report: Any = None,
    suppression_warnings: Optional[list] = None,
    precomputed_count: Optional[int] = None,
) -> None:
    """Prints a crisp 1-line inline suppression summary and any invalid/refused suppression warnings."""
    if precomputed_count is not None:
        sup_count = precomputed_count
    else:
        ci_formatter = _import_src_module("ci_formatter")
        sup_count = len(
            ci_formatter.collect_applied_suppressions(
                results=results,
                compat_flows=compat_flows,
                backend_report=backend_report,
            )
        )
    if sup_count > 0:
        console.print(
            f"[dim]Inline Suppressions: {sup_count} finding(s) suppressed via `mathguard-allow` "
            f"(audited in `--format json` / `--format sarif`).[/dim]"
        )

    warnings_to_show = list(suppression_warnings or [])
    if suppression_warnings is None:
        if results:
            for r in results:
                sup = getattr(r, "suppression", None)
                if isinstance(sup, dict) and sup.get("status") == "rejected":
                    warnings_to_show.append(
                        {"message": sup.get("rejection_reason", "Inline suppression refused by safety guardrails.")}
                    )
        if backend_report is not None:
            warnings_to_show.extend(list(getattr(backend_report, "suppression_warnings", []) or []))

    for w in warnings_to_show[:8]:
        msg = w.get("message", "") if isinstance(w, dict) else str(w)
        if msg:
            console.print(f"[yellow]⚠ Suppression Warning:[/yellow] {msg}")
    if len(warnings_to_show) > 8:
        console.print(f"[yellow]  ... and {len(warnings_to_show) - 8} more suppression warning(s).[/yellow]")


def _render_backend_findings(report: Any) -> int:
    """Renders Rich panels and summary table for an existing BackendScanReport."""
    all_findings = list(report.backend_findings) + list(report.cross_layer_findings)
    if all_findings:
        console.print(
            f"\n[bold red]✖ DETECTED {len(report.backend_findings)} BACKEND & "
            f"{len(report.cross_layer_findings)} CROSS-LAYER SECURITY FINDING(S):[/bold red]"
        )
        for fd in all_findings:
            border = "red" if fd.severity == "CRITICAL" else "yellow"
            extra = ""
            if fd.client_callsites:
                extra = f"\n[bold]Client Callsites:[/bold] {', '.join(fd.client_callsites[:4])}"
            body = (
                f"[bold]Issue Type:[/bold] {fd.issue_type} ([{border}]{fd.severity}[/{border}])\n"
                f"[bold]Endpoint / Route:[/bold] {fd.endpoint_name} ({fd.framework})\n"
                f"[bold]Location:[/bold] {fd.file_path}:{fd.line_no}{extra}\n"
                f"[bold]Details:[/bold] {fd.description}\n"
                f"[bold]Impact:[/bold] {fd.impact}\n"
                f"[bold green]Fix Advice:[/bold green] {fd.fix_advice}"
            )
            console.print(
                Panel(
                    body,
                    title=f"[bold {border}]{fd.issue_type}: {fd.title}[/bold {border}]",
                    border_style=border,
                    box=box.ROUNDED,
                )
            )

    auth_guarded = sum(1 for ep in report.endpoints if ep.has_auth_check or ep.allowlisted_public)
    backend_table = Table(
        title="Full-Stack Backend & Cross-Layer Security Report",
        box=box.HEAVY_EDGE,
        header_style="bold cyan",
        title_style="bold white",
    )
    backend_table.add_column("Endpoints Scanned", justify="center")
    backend_table.add_column("Auth-Guarded", justify="center", style="bold green")
    backend_table.add_column("Backend Vulnerabilities", justify="center", style="bold red")
    backend_table.add_column("Cross-Layer Split Leaks", justify="center", style="bold red")
    backend_table.add_row(
        str(len(report.endpoints)),
        str(auth_guarded),
        str(len(report.backend_findings)),
        str(len(report.cross_layer_findings)),
    )
    console.print()
    console.print(backend_table)
    if report.skipped_public_endpoints:
        console.print(
            f"[dim]Allowlisted public endpoints (auth check waived): {', '.join(report.skipped_public_endpoints[:8])}[/dim]"
        )

    return len(all_findings)


def _run_and_collect_backend_report(
    repo_dir: str,
    target_files: List[str],
    lockfile_path: Optional[str] = None,
) -> Tuple[Any, int]:
    """Runs generic backend endpoint & cross-layer split-protection analysis and renders Rich report."""
    _backend_scanner = _import_src_module("backend_scanner")

    console.print("[cyan]Scanning backend endpoints & cross-layer rules/client protections...[/cyan]")
    report = _backend_scanner.analyze_cross_layer_security(
        repo_dir=repo_dir,
        target_files=target_files,
        lockfile_path=lockfile_path,
    )
    return report, _render_backend_findings(report)


def _run_and_render_backend_report(
    repo_dir: str,
    target_files: List[str],
    lockfile_path: Optional[str] = None,
) -> int:
    """Runs generic backend endpoint & cross-layer split-protection analysis and renders Rich report."""
    _, vuln_count = _run_and_collect_backend_report(
        repo_dir=repo_dir,
        target_files=target_files,
        lockfile_path=lockfile_path,
    )
    return vuln_count


def _collect_target_files(target_paths: List[str]) -> List[str]:
    """Collects all .sql and .rules target files, pruning ignored and hidden directories."""
    files_to_verify: List[str] = []
    for path in target_paths:
        if os.path.isdir(path):
            abs_dir = os.path.abspath(path)
            for root, dirs, files in os.walk(abs_dir):
                dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
                for fname in files:
                    ext = os.path.splitext(fname)[1].lower()
                    if ext in (".sql", ".rules"):
                        files_to_verify.append(os.path.join(root, fname))
        elif os.path.isfile(path):
            files_to_verify.append(os.path.abspath(path))
        else:
            console.print(f"[bold red]Error:[/bold red] Target path not found: {path}")
    return sorted(list(set(files_to_verify)))


def run_verification(
    target_paths: List[str],
    auto_laws: bool = True,
    use_ai: bool = False,
    lockfile_path: Optional[str] = None,
    replay: bool = False,
    compat: bool = False,
    backend: bool = False,
    output_format: str = "text",
    output_path: Optional[str] = None,
) -> int:
    """Discovers and formally verifies all target SQL and Firebase rules files."""
    files_to_verify = _collect_target_files(target_paths)
    target_display = target_paths[0] if target_paths else "."
    all_results: List[VerificationResult] = []
    compat_flows: list = []
    backend_report = None
    exit_code = 0

    with _suppress_terminal_for_machine_output(output_format):
        if not files_to_verify:
            console.print("[bold red]No .sql or .rules files found to verify.[/bold red]")
            exit_code = 1
        else:
            console.rule("[bold cyan]MathGuard: Formal SMT Verification Engine (SQL & Firestore)[/bold cyan]")
            config_desc = []
            if auto_laws:
                config_desc.append("[green]Universal Laws: ON[/green]")
            else:
                config_desc.append("[yellow]Universal Laws: OFF[/yellow]")
            if use_ai:
                config_desc.append("[cyan]AI Invariant Generator: ON[/cyan]")
            if replay:
                config_desc.append("[bold yellow]Hybrid Exploit Replay: ON[/bold yellow]")
            if compat:
                config_desc.append("[bold cyan]App-Flow Compatibility: ON[/bold cyan]")
            if backend:
                config_desc.append("[bold magenta]Full-Stack Backend Audit: ON[/bold magenta]")
            if lockfile_path:
                config_desc.append(f"[magenta]Lockfile: {lockfile_path}[/magenta]")

            console.print(
                f"[dim]Analyzing {len(files_to_verify)} target(s) with Z3 SMT solver ({', '.join(config_desc)})...[/dim]\n"
            )

            repo_dir = target_paths[0] if os.path.isdir(target_paths[0]) else os.path.dirname(os.path.abspath(target_paths[0]))
            actual_lockfile = lockfile_path or os.path.join(repo_dir, ".mathguard.yml")
            target_entities = extract_entities_from_targets(files_to_verify)
            approved_patterns = get_approved_patterns(actual_lockfile) if os.path.exists(actual_lockfile) else {}
            sensitive_fields = scan_sensitive_fields_per_collection(repo_dir, target_entities=target_entities)
            query_patterns = scan_query_patterns_per_collection(repo_dir, target_entities=target_entities)

            app_profile = profile_application(
                repo_dir=repo_dir,
                target_entities=target_entities,
                lockfile_path=actual_lockfile,
                query_patterns_by_entity=query_patterns,
            )
            console.print(f"[bold cyan]{app_profile.summary_line}[/bold cyan]\n")

            effective_lockfile = actual_lockfile if os.path.exists(actual_lockfile) else None
            repo_ctx = _build_repo_context(target_entities, query_patterns, sensitive_fields)
            sql_context_files = [p for p in files_to_verify if p.lower().endswith(".sql")]
            repo_policy_tables = collect_sql_policy_tables(sql_context_files) if sql_context_files else set()
            repo_helper_functions = collect_sql_helper_functions(sql_context_files) if sql_context_files else {}
            repo_sql_state = collect_sql_repo_state(sql_context_files) if sql_context_files else None
            all_raw_results: List[VerificationResult] = []
            for f in files_to_verify:
                try:
                    results = verify_file(
                        f,
                        auto_laws=auto_laws,
                        use_ai=use_ai,
                        lockfile_path=effective_lockfile,
                        repo_context=repo_ctx,
                        replay=False,
                        repo_policy_tables=repo_policy_tables,
                        repo_helper_functions=repo_helper_functions,
                        repo_sql_state=repo_sql_state,
                    )
                except ValueError as exc:
                    if len(files_to_verify) > 1 and f.lower().endswith(".sql") and "Missing required '-- INVARIANT:" in str(exc):
                        continue
                    raise
                all_raw_results.extend(results)

            compat_flows = _run_hybrid_replay_and_compat(
                repo_dir=repo_dir,
                target_files=files_to_verify,
                raw_results=all_raw_results,
                replay=replay,
                compat=compat,
                lockfile_path=effective_lockfile,
            )

            all_results = classify_results(
                all_raw_results,
                sensitive_fields_by_entity=sensitive_fields,
                approved_patterns=approved_patterns,
                app_mode=app_profile.mode,
                query_patterns_by_entity=query_patterns,
            )

            for r in all_results:
                render_result_panel(r)

            proven_safe_count = sum(1 for r in all_results if r.severity == SEVERITY_SAFE)
            approved_public_count = sum(1 for r in all_results if r.severity == SEVERITY_APPROVED_PUBLIC_READ)
            needs_confirm_count = sum(1 for r in all_results if r.severity == SEVERITY_NEEDS_CONFIRMATION)
            bugs_found_count = sum(1 for r in all_results if r.severity == SEVERITY_CRITICAL)
            error_unverified_count = sum(1 for r in all_results if r.severity in (SEVERITY_UNVERIFIED, SEVERITY_ERROR))
            total_time_ms = sum(r.solve_time_ms for r in all_results)
            r_counts = _replay_counts(all_results)

            summary_table = Table(
                title="Formal Verification Summary Report",
                box=box.HEAVY_EDGE,
                header_style="bold cyan",
                title_style="bold white",
            )
            summary_table.add_column("Total Checked", justify="center")
            summary_table.add_column("Proven Safe (UNSAT)", justify="center", style="bold green")
            summary_table.add_column("Approved Public", justify="center", style="bold green")
            summary_table.add_column("Needs Confirm", justify="center", style="bold yellow")
            summary_table.add_column("Critical Bugs (SAT)", justify="center", style="bold red")
            summary_table.add_column("Unverified / Errors", justify="center", style="yellow")
            if replay or r_counts["any"]:
                summary_table.add_column("False Alarms Caught by Replay", justify="center", style="bold cyan")
            summary_table.add_column("Total Solver Time", justify="right", style="bold magenta")

            row_vals = [
                str(len(all_results)),
                str(proven_safe_count),
                str(approved_public_count),
                str(needs_confirm_count),
                str(bugs_found_count),
                str(error_unverified_count),
            ]
            if replay or r_counts["any"]:
                row_vals.append(str(r_counts["blocked"]))
            row_vals.append(f"{total_time_ms:.2f} ms")
            summary_table.add_row(*row_vals)

            console.print()
            console.print(summary_table)
            if replay or r_counts["any"]:
                _print_replay_breakdown(r_counts)
            broken_compat_count = _render_compat_report(compat_flows) if compat else 0
            backend_vuln_count = 0
            if backend:
                backend_report, backend_vuln_count = _run_and_collect_backend_report(
                    repo_dir, files_to_verify, effective_lockfile
                )
            _print_suppression_audit_lines(
                results=all_results,
                compat_flows=compat_flows,
                backend_report=backend_report,
            )
            console.print()
            if broken_compat_count > 0 or backend_vuln_count > 0:
                exit_code = 1

    if output_format in ("json", "sarif"):
        _emit_machine_output(
            output_format=output_format,
            output_path=output_path,
            command="verify",
            target_display=target_display,
            exit_code=exit_code,
            results=all_results,
            compat_flows=compat_flows,
            backend_report=backend_report,
        )
    return exit_code


def run_review(
    target_paths: List[str],
    non_interactive: bool = False,
    lockfile_path: Optional[str] = None,
    replay: bool = False,
    compat: bool = False,
    backend: bool = False,
    output_format: str = "text",
    output_path: Optional[str] = None,
    accept_public_reads: bool = False,
) -> int:
    """Zero-YAML interactive review mode for confirming public social data or catching leaks."""
    files_to_verify = _collect_target_files(target_paths)
    target_display = target_paths[0] if target_paths else "."
    classified: List[VerificationResult] = []
    compat_flows: list = []
    backend_report = None
    exit_code = 0
    effective_non_interactive = bool(non_interactive or accept_public_reads or output_format in ("json", "sarif"))

    with _suppress_terminal_for_machine_output(output_format):
        if not files_to_verify:
            console.print("[bold red]No .sql or .rules files found to review.[/bold red]")
            exit_code = 1
        else:
            repo_dir = target_paths[0] if os.path.isdir(target_paths[0]) else os.path.dirname(os.path.abspath(target_paths[0]))
            actual_lockfile = lockfile_path or os.path.join(repo_dir, ".mathguard.yml")

            console.rule("[bold cyan]MathGuard: Zero-YAML Interactive Security Review[/bold cyan]")
            console.print(f"[dim]Scanning codebase context & security rules at [bold]{repo_dir}[/bold]...[/dim]\n")

            target_entities = extract_entities_from_targets(files_to_verify)
            sensitive_fields = scan_sensitive_fields_per_collection(repo_dir, target_entities=target_entities)
            query_patterns = scan_query_patterns_per_collection(repo_dir, target_entities=target_entities)
            approved_patterns = get_approved_patterns(actual_lockfile) if os.path.exists(actual_lockfile) else {}

            app_profile = profile_application(
                repo_dir=repo_dir,
                target_entities=target_entities,
                lockfile_path=actual_lockfile,
                query_patterns_by_entity=query_patterns,
            )
            console.print(f"[bold cyan]{app_profile.summary_line}[/bold cyan]\n")

            effective_lockfile = actual_lockfile if os.path.exists(actual_lockfile) else None
            repo_ctx = _build_repo_context(target_entities, query_patterns, sensitive_fields)
            sql_context_files = [p for p in files_to_verify if p.lower().endswith(".sql")]
            repo_policy_tables = collect_sql_policy_tables(sql_context_files) if sql_context_files else set()
            repo_helper_functions = collect_sql_helper_functions(sql_context_files) if sql_context_files else {}
            repo_sql_state = collect_sql_repo_state(sql_context_files) if sql_context_files else None
            all_raw_results: List[VerificationResult] = []
            for f in files_to_verify:
                try:
                    results = verify_file(
                        f,
                        auto_laws=True,
                        lockfile_path=effective_lockfile,
                        repo_context=repo_ctx,
                        replay=False,
                        repo_policy_tables=repo_policy_tables,
                        repo_helper_functions=repo_helper_functions,
                        repo_sql_state=repo_sql_state,
                    )
                except ValueError as exc:
                    if len(files_to_verify) > 1 and f.lower().endswith(".sql") and "Missing required '-- INVARIANT:" in str(exc):
                        continue
                    raise
                all_raw_results.extend(results)

            compat_flows = _run_hybrid_replay_and_compat(
                repo_dir=repo_dir,
                target_files=files_to_verify,
                raw_results=all_raw_results,
                replay=replay,
                compat=compat,
                lockfile_path=effective_lockfile,
            )

            classified = classify_results(
                all_raw_results,
                sensitive_fields_by_entity=sensitive_fields,
                approved_patterns=approved_patterns,
                app_mode=app_profile.mode,
                query_patterns_by_entity=query_patterns,
            )

            critical_items = [r for r in classified if r.severity == SEVERITY_CRITICAL]
            needs_confirm_items = [r for r in classified if r.severity == SEVERITY_NEEDS_CONFIRMATION]
            approved_items = [r for r in classified if r.severity == SEVERITY_APPROVED_PUBLIC_READ]
            safe_items = [r for r in classified if r.severity == SEVERITY_SAFE]
            unverified_error_items = [r for r in classified if r.severity in (SEVERITY_UNVERIFIED, SEVERITY_ERROR)]

            if critical_items:
                console.print(f"\n[bold red]🚨 DETECTED {len(critical_items)} CRITICAL SECURITY VULNERABILITIES:[/bold red]")
                console.print("[dim]These represent dangerous cross-user write/delete, data leaks, or tampering and CANNOT be suppressed.[/dim]\n")
                for cr in critical_items:
                    render_result_panel(cr)

            if unverified_error_items:
                console.print(f"\n[bold yellow]⚠️ {len(unverified_error_items)} TARGET(S) COULD NOT BE FULLY VERIFIED (UNSUPPORTED SYNTAX / ERROR):[/bold yellow]")
                for ur in unverified_error_items:
                    render_result_panel(ur)

            approved_entities_session: set = set()
            if needs_confirm_items:
                console.print(f"\n[bold yellow]⚠️ FOUND {len(needs_confirm_items)} TARGET(S) REQUIRING ACCESS-PATTERN REVIEW:[/bold yellow]")
                console.print("[dim]These allow public/cross-user read. MathGuard verified NO sensitive fields (email, wallet, etc.) are in these collections.[/dim]\n")

                for item in needs_confirm_items:
                    file_name = os.path.basename(item.file_path)
                    entity = normalize_entity_name(item.table_name)
                    norm_op = "read" if is_read_operation(item) else "other"
                    if (entity, norm_op) in approved_entities_session:
                        continue

                    if effective_non_interactive and not accept_public_reads:
                        console.print(
                            Panel(
                                f"[bold yellow]NEEDS CONFIRMATION:[/bold yellow] Target `{item.table_name}` ({item.policy_name}) in `{file_name}` allows cross-user READ.\n"
                                f"[dim]Code scan verified: NO sensitive fields in this collection.[/dim]\n"
                                f"[dim]To approve as intentional social data, run without --non-interactive: `python main.py review {repo_dir}`[/dim]",
                                title=f"[bold yellow]Unreviewed Social Read: {item.table_name}[/bold yellow]",
                                border_style="yellow",
                                box=box.ROUNDED,
                            )
                        )
                        continue
                    if accept_public_reads:
                        continue

                    console.print(
                        Panel(
                            f"[bold cyan]Target:[/bold cyan] [bold]{item.table_name}[/bold] ({item.policy_name})\n"
                            f"[bold cyan]File:[/bold cyan] [yellow]{file_name}[/yellow]\n"
                            f"[bold cyan]Rule:[/bold cyan] `{item.policy_sql}`\n"
                            f"[bold cyan]Security Scan:[/bold cyan] [green]✔ No sensitive fields (email, wallet, password) detected.[/green]\n\n"
                            f"[bold]Plain-English Check:[/bold] Is this intentionally public social data (e.g. stories, flashes, public profiles)?\n"
                            f"  [bold green][1][/bold green] Yes, this is public/social read. Allow READ, but mathematically lock WRITE/DELETE to the author.\n"
                            f"  [bold red][2][/bold red] No, this is a privacy leak. Mark as BUG.\n"
                            f"  [bold dim][3][/bold dim] Skip for now.",
                            title=f"[bold yellow]Social Access Pattern Review: {item.table_name}[/bold yellow]",
                            border_style="yellow",
                            box=box.ROUNDED,
                        )
                    )

                    choice = Prompt.ask("Select review decision", choices=["1", "2", "3"], default="1")

                    if choice == "1":
                        has_write_bug = any(
                            normalize_entity_name(cr.table_name) == entity and is_write_operation(cr)
                            for cr in critical_items
                        )
                        if has_write_bug:
                            console.print(
                                f"[bold red]✖ Safety Lock Triggered:[/bold red] Cannot approve public read on [bold]{item.table_name}[/bold] "
                                f"because WRITE/DELETE is NOT author-locked! Attackers could overwrite or delete content."
                            )
                        else:
                            approve_pattern_in_lockfile(
                                lockfile_path=actual_lockfile,
                                file_path=item.file_path,
                                target=item.table_name,
                                operation="read",
                                pattern_type="public_read_owner_write",
                                app_mode=app_profile.mode,
                                rule_sql=item.policy_sql,
                            )
                            approved_entities_session.add((entity, norm_op))
                            console.print(
                                f"[bold green]✔ Approved:[/bold green] Recorded [cyan]public_read_owner_write[/cyan] for "
                                f"[bold]{item.table_name}[/bold] in [magenta]{actual_lockfile}[/magenta]."
                            )
                    elif choice == "2":
                        console.print(f"[bold red]✖ Marked as BUG for '{item.table_name}'.[/bold red]")
                        if item.fix_advice:
                            render_fix_panel(item.fix_advice, console)
                    elif choice == "3":
                        console.print(f"[dim]Skipped '{item.table_name}'.[/dim]")

            if accept_public_reads and classified:
                _cfg_mod = _import_src_module("config_loader")
                updated_n = _cfg_mod.update_lockfile_non_destructive(
                    lockfile_path=actual_lockfile,
                    results=classified,
                    app_mode=app_profile.mode,
                    accept_needs_confirmation=True,
                )
                for item in needs_confirm_items:
                    if not getattr(item, "sensitive_fields_leaked", None) and not any(
                        normalize_entity_name(cr.table_name) == normalize_entity_name(item.table_name) and is_write_operation(cr)
                        for cr in critical_items
                    ):
                        item.severity = SEVERITY_APPROVED_PUBLIC_READ
                approved_items = [r for r in classified if r.severity == SEVERITY_APPROVED_PUBLIC_READ]
                needs_confirm_items = [r for r in classified if r.severity == SEVERITY_NEEDS_CONFIRMATION]
                console.print(
                    f"\n[green]✔ Non-destructively updated [bold]{actual_lockfile}[/bold] "
                    f"({updated_n} confirmed public-read rule(s)).[/green]"
                )

            if approved_items:
                console.print(f"\n[green]✔ {len(approved_items)} Target(s) Verified as APPROVED PUBLIC READ (Owner-Locked Write).[/green]")

            r_counts = _replay_counts(classified)
            summary_table = Table(
                title="MathGuard Security Review & Verification Report",
                box=box.HEAVY_EDGE,
                header_style="bold cyan",
                title_style="bold white",
            )
            summary_table.add_column("Total Checked", justify="center")
            summary_table.add_column("Proven Safe (UNSAT)", justify="center", style="bold green")
            summary_table.add_column("Approved Public", justify="center", style="bold green")
            summary_table.add_column("Needs Confirm", justify="center", style="bold yellow")
            summary_table.add_column("Critical Bugs (SAT)", justify="center", style="bold red")
            summary_table.add_column("Unverified / Errors", justify="center", style="yellow")
            if replay or r_counts["any"]:
                summary_table.add_column("False Alarms Caught by Replay", justify="center", style="bold cyan")

            row_vals = [
                str(len(classified)),
                str(len(safe_items)),
                str(len(approved_items)),
                str(len(needs_confirm_items)),
                str(len(critical_items)),
                str(len(unverified_error_items)),
            ]
            if replay or r_counts["any"]:
                row_vals.append(str(r_counts["blocked"]))
            summary_table.add_row(*row_vals)

            console.print()
            console.print(summary_table)
            if replay or r_counts["any"]:
                _print_replay_breakdown(r_counts)
            broken_compat_count = _render_compat_report(compat_flows) if compat else 0
            backend_vuln_count = 0
            if backend:
                backend_report, backend_vuln_count = _run_and_collect_backend_report(
                    repo_dir, files_to_verify, effective_lockfile
                )
            _print_suppression_audit_lines(
                results=classified,
                compat_flows=compat_flows,
                backend_report=backend_report,
            )
            console.print()

            if critical_items or broken_compat_count > 0 or backend_vuln_count > 0:
                exit_code = 1

    if output_format in ("json", "sarif"):
        _emit_machine_output(
            output_format=output_format,
            output_path=output_path,
            command="review",
            target_display=target_display,
            exit_code=exit_code,
            results=classified,
            compat_flows=compat_flows,
            backend_report=backend_report,
        )
    return exit_code


def run_init(
    target_paths: List[str],
    lockfile_path: str = ".mathguard.yml",
    use_ai: bool = True,
) -> int:
    """Scans schemas/rules, synthesizes universal/AI laws, and creates .mathguard.yml."""
    console.rule("[bold cyan]MathGuard: Initializing Rule Lockfile[/bold cyan]")
    console.print(f"[dim]Scanning targets and synthesizing universal laws to [bold]{lockfile_path}[/bold]...[/dim]\n")

    count = init_lockfile(target_paths, lockfile_path=lockfile_path, use_ai=use_ai)
    config = load_lockfile(lockfile_path)
    rules = config.get("rules", [])

    table = Table(
        title=f"Initialized Lockfile ({lockfile_path}) - {count} Rules Locked",
        box=box.ROUNDED,
        header_style="bold cyan",
    )
    table.add_column("File", style="yellow")
    table.add_column("Target", style="bold green")
    table.add_column("Operation", style="cyan")
    table.add_column("Source", style="bold magenta")
    table.add_column("Locked Invariant", style="bright_yellow")

    for r in rules:
        table.add_row(
            os.path.basename(r.get("file", "")),
            r.get("target", ""),
            r.get("operation", ""),
            r.get("source", ""),
            r.get("invariant", ""),
        )

    console.print(table)
    console.print(f"\n[green]✔ Successfully locked {count} rules in [bold]{lockfile_path}[/bold].[/green]")
    console.print("[dim]You can commit this file to Git or edit it to enable/disable specific invariant checks.[/dim]\n")
    return 0


def run_discover(
    project_folder: str,
    lockfile_path: Optional[str] = None,
    use_ai: bool = True,
    replay: bool = False,
    compat: bool = False,
    backend: Optional[bool] = None,
    output_format: str = "text",
    output_path: Optional[str] = None,
) -> int:
    """Scans entire codebase, infers AI invariants with evidence, verifies with Z3, and locks rules."""
    discover_and_verify_repository = _import_src_module("config_loader").discover_and_verify_repository
    classified_results: List[VerificationResult] = []
    compat_flows: list = []
    backend_report = None
    locked_count = 0
    exit_code = 0

    with _suppress_terminal_for_machine_output(output_format):
        console.rule("[bold cyan]MathGuard: Codebase AI Invariant Discovery & Mathematical Proofs[/bold cyan]")
        console.print(f"[dim]Scanning entire codebase at [bold]{project_folder}[/bold]...[/dim]\n")

        has_api_keys = bool(os.environ.get("GEMINI_API_KEY") or os.environ.get("OPENROUTER_API_KEY"))
        if not has_api_keys and use_ai:
            console.print(
                Panel(
                    "[yellow]Notice: No GEMINI_API_KEY or OPENROUTER_API_KEY detected in environment.[/yellow]\n"
                    "[dim]To unlock deep AI invariant discovery across code and docs, set a free Gemini or OpenRouter key:[/dim]\n"
                    "[bold cyan]  set GEMINI_API_KEY=\"your-key-here\"[/bold cyan]\n"
                    "[dim]Falling back to offline Universal Security Laws for discovery...[/dim]",
                    title="[bold yellow]Offline Discovery Mode[/bold yellow]",
                    border_style="yellow",
                    box=box.ROUNDED,
                )
            )

        results, locked_count, bundle = discover_and_verify_repository(
            project_folder,
            lockfile_path=lockfile_path,
            use_ai=use_ai,
            replay=False,
        )

        console.print(
            f"[green]✔ Discovered [bold]{len(bundle.target_files)}[/bold] security target(s) and [bold]{len(bundle.context_files)}[/bold] relevant context file(s).[/green]"
        )
        console.print(
            f"[dim]Identified database entities: {', '.join(sorted(bundle.discovered_entities)) if bundle.discovered_entities else 'None'}[/dim]"
        )

        dest_file = lockfile_path or os.path.join(bundle.repo_dir, ".mathguard.yml")
        compat_flows = _run_hybrid_replay_and_compat(
            repo_dir=bundle.repo_dir,
            target_files=bundle.target_files,
            raw_results=results,
            replay=replay,
            compat=compat,
            lockfile_path=dest_file if os.path.exists(dest_file) else None,
        )
        app_profile = profile_application(
            repo_dir=bundle.repo_dir,
            target_entities=bundle.discovered_entities,
            lockfile_path=dest_file,
            query_patterns_by_entity=bundle.query_patterns_by_entity,
        )
        console.print(f"\n[bold cyan]{app_profile.summary_line}[/bold cyan]\n")

        if not results:
            console.print("[bold red]No verifiable security rules or schemas found in repository.[/bold red]")
            exit_code = 1
        else:
            approved_patterns = get_approved_patterns(dest_file) if os.path.exists(dest_file) else {}
            classified_results = classify_results(
                results,
                sensitive_fields_by_entity=bundle.sensitive_fields_by_entity,
                approved_patterns=approved_patterns,
                app_mode=app_profile.mode,
                query_patterns_by_entity=bundle.query_patterns_by_entity,
            )

            if bundle.compatibility_warnings:
                console.print(f"\n[bold yellow]⚠️ Detected {len(bundle.compatibility_warnings)} App-Write-Blocked Compatibility Warning(s):[/bold yellow]")
                cw_table = Table(box=box.ROUNDED, header_style="bold yellow")
                cw_table.add_column("File & Line", style="cyan")
                cw_table.add_column("Entity & Field", style="bold red")
                cw_table.add_column("Reason / Impact", style="white")
                for cw in bundle.compatibility_warnings:
                    cw_table.add_row(f"{cw.file_path}:{cw.line_no}", f"{cw.entity}.{cw.field_name}", cw.reason)
                console.print(cw_table)

            discover_table = Table(
                title="MathGuard AI Discovered Invariants & Mathematical Proofs",
                box=box.HEAVY_EDGE,
                header_style="bold cyan",
                title_style="bold white",
            )
            discover_table.add_column("Target & Operation", style="yellow", justify="left")
            discover_table.add_column("Plain-English Business Rule", style="white", justify="left")
            discover_table.add_column("Formal Expression", style="cyan", justify="left")
            discover_table.add_column("Codebase Evidence", style="dim", justify="left")
            discover_table.add_column("Verdict & Tier", justify="center")

            for r in classified_results:
                plain_en = r.plain_english or r.description or "Business safety property"
                evidence = r.evidence or "Codebase context"
                if r.severity == SEVERITY_APPROVED_PUBLIC_READ:
                    verdict_text = Text("✔ APPROVED PUBLIC\n(OWNER-LOCKED WRITE)", style="bold green")
                elif r.replay_status == "BLOCKED_BY_ENGINE":
                    verdict_text = Text("✔ SAFE (REPLAY OVERRIDE)\n(BLOCKED BY ENGINE)", style="bold green")
                elif r.severity == SEVERITY_SAFE or r.is_safe:
                    verdict_text = Text("✔ PROVEN SAFE\n(UNSAT)", style="bold green")
                elif r.severity == SEVERITY_NEEDS_CONFIRMATION:
                    verdict_text = Text("⚠️ NEEDS CONFIRM\n(SOCIAL READ)", style="bold yellow")
                elif r.severity == SEVERITY_UNVERIFIED or r.status == "UNVERIFIED (UNSUPPORTED_SYNTAX)":
                    verdict_text = Text("⚠️ UNVERIFIED\n(UNSUPPORTED)", style="bold yellow")
                elif r.severity == SEVERITY_ERROR or r.status in ("ERROR", "UNKNOWN (UNDECIDABLE)"):
                    verdict_text = Text("⚠️ ERROR\n(COULD NOT PROVE)", style="bold magenta")
                else:
                    badge_suffix = "[VERIFIED IN REAL EMULATOR]" if r.replay_status == "CONFIRMED_EXPLOIT" else (
                        f"[{r.replay_status}]" if r.replay_status else "(BUG FOUND)"
                    )
                    verdict_text = Text(f"✖ {r.severity}\n{badge_suffix}", style="bold red")

                discover_table.add_row(
                    f"{r.table_name}\n({r.policy_name})",
                    plain_en,
                    r.invariant_sql,
                    evidence,
                    verdict_text,
                )

            console.print(discover_table)

            bugs = [
                r for r in classified_results
                if r.severity in (SEVERITY_CRITICAL, SEVERITY_NEEDS_CONFIRMATION) and r.counterexample_details
            ]
            if bugs:
                console.print(f"\n[bold red]🚨 Detected {len(bugs)} Mathematical Counterexample Payload(s):[/bold red]")
                for b in bugs:
                    render_result_panel(b)

            proven_safe = sum(1 for r in classified_results if r.severity == SEVERITY_SAFE)
            approved_public = sum(1 for r in classified_results if r.severity == SEVERITY_APPROVED_PUBLIC_READ)
            needs_confirm = sum(1 for r in classified_results if r.severity == SEVERITY_NEEDS_CONFIRMATION)
            bugs_caught = sum(1 for r in classified_results if r.severity == SEVERITY_CRITICAL)
            unverified_errors = sum(1 for r in classified_results if r.severity in (SEVERITY_UNVERIFIED, SEVERITY_ERROR))
            r_counts = _replay_counts(classified_results)

            summary_table = Table(
                title="Repository Discovery & Verification Summary",
                box=box.ROUNDED,
                header_style="bold cyan",
            )
            summary_table.add_column("Total Checked", justify="center")
            summary_table.add_column("Proven Safe (UNSAT)", justify="center", style="bold green")
            summary_table.add_column("Approved Public", justify="center", style="bold green")
            summary_table.add_column("Needs Confirm", justify="center", style="bold yellow")
            summary_table.add_column("Critical Bugs (SAT)", justify="center", style="bold red")
            summary_table.add_column("Unverified / Errors", justify="center", style="yellow")
            if replay or r_counts["any"]:
                summary_table.add_column("False Alarms Caught by Replay", justify="center", style="bold cyan")
            summary_table.add_column("Rules Locked in .mathguard.yml", justify="center", style="magenta")

            row_vals = [
                str(len(classified_results)),
                str(proven_safe),
                str(approved_public),
                str(needs_confirm),
                str(bugs_caught),
                str(unverified_errors),
            ]
            if replay or r_counts["any"]:
                row_vals.append(str(r_counts["blocked"]))
            row_vals.append(str(locked_count))
            summary_table.add_row(*row_vals)

            console.print()
            console.print(summary_table)
            if replay or r_counts["any"]:
                _print_replay_breakdown(r_counts)
            broken_compat_count = _render_compat_report(compat_flows) if compat else 0
            effective_backend = backend
            if effective_backend is None:
                _backend_scanner = _import_src_module("backend_scanner")
                effective_backend = _backend_scanner.has_backend_endpoint_files(bundle.repo_dir)
            backend_vuln_count = 0
            if effective_backend:
                backend_report, backend_vuln_count = _run_and_collect_backend_report(
                    bundle.repo_dir,
                    bundle.target_files,
                    dest_file if os.path.exists(dest_file) else None,
                )
            console.print(
                f"\n[green]✔ Successfully saved [bold]{locked_count}[/bold] rules to [bold]{dest_file}[/bold].[/green]"
            )
            console.print(
                "[dim]Future CI runs can now run `python main.py verify <repo>` offline with mathematical certainty.[/dim]\n"
            )
            if broken_compat_count > 0 or backend_vuln_count > 0:
                exit_code = 1

    if output_format in ("json", "sarif"):
        _emit_machine_output(
            output_format=output_format,
            output_path=output_path,
            command="discover",
            target_display=project_folder,
            exit_code=exit_code,
            results=classified_results,
            compat_flows=compat_flows,
            backend_report=backend_report,
            extra={"locked_rules_count": locked_count},
        )
    return exit_code


def run_backend(
    target_paths: List[str],
    lockfile_path: Optional[str] = None,
    output_format: str = "text",
    output_path: Optional[str] = None,
) -> int:
    """Runs standalone Full-Stack Backend Endpoints & Cross-Layer Security scan."""
    repo_dir = target_paths[0] if os.path.isdir(target_paths[0]) else os.path.dirname(os.path.abspath(target_paths[0]))
    files_to_verify = _collect_target_files([repo_dir] if os.path.isdir(target_paths[0]) else target_paths)
    actual_lockfile = lockfile_path or os.path.join(repo_dir, ".mathguard.yml")
    effective_lockfile = actual_lockfile if os.path.exists(actual_lockfile) else None
    report = None
    exit_code = 0

    with _suppress_terminal_for_machine_output(output_format):
        console.rule("[bold cyan]MathGuard: Full-Stack Backend & Cross-Layer Security Scanner[/bold cyan]")
        console.print(f"[dim]Auditing backend routes/functions and cross-layer DB rules at [bold]{repo_dir}[/bold]...[/dim]\n")

        report, vuln_count = _run_and_collect_backend_report(repo_dir, files_to_verify, effective_lockfile)
        _print_suppression_audit_lines(backend_report=report)
        console.print()
        if vuln_count > 0:
            exit_code = 1

    if output_format in ("json", "sarif"):
        _emit_machine_output(
            output_format=output_format,
            output_path=output_path,
            command="backend",
            target_display=repo_dir,
            exit_code=exit_code,
            backend_report=report,
        )
    return exit_code


def run_compat(
    target_paths: List[str],
    lockfile_path: Optional[str] = None,
    output_format: str = "text",
    output_path: Optional[str] = None,
) -> int:
    """Runs standalone real App-Flow Compatibility Suite against Firestore Emulator / DB engine."""
    files_to_verify = _collect_target_files(target_paths)
    target_display = target_paths[0] if target_paths else "."
    compat_flows: list = []
    exit_code = 0

    with _suppress_terminal_for_machine_output(output_format):
        if not files_to_verify:
            console.print("[bold red]No .sql or .rules files found to check app compatibility.[/bold red]")
            exit_code = 1
        else:
            repo_dir = target_paths[0] if os.path.isdir(target_paths[0]) else os.path.dirname(os.path.abspath(target_paths[0]))
            actual_lockfile = lockfile_path or os.path.join(repo_dir, ".mathguard.yml")
            effective_lockfile = actual_lockfile if os.path.exists(actual_lockfile) else None

            console.rule("[bold cyan]MathGuard: Real App-Flow Compatibility Suite[/bold cyan]")
            console.print(f"[dim]Extracting client read/write flows from [bold]{repo_dir}[/bold]...[/dim]\n")

            compat_flows = _run_hybrid_replay_and_compat(
                repo_dir=repo_dir,
                target_files=files_to_verify,
                raw_results=[],
                replay=False,
                compat=True,
                lockfile_path=effective_lockfile,
            )
            broken_count = _render_compat_report(compat_flows)
            _print_suppression_audit_lines(compat_flows=compat_flows)
            console.print()
            if broken_count > 0:
                exit_code = 1

    if output_format in ("json", "sarif"):
        _emit_machine_output(
            output_format=output_format,
            output_path=output_path,
            command="compat",
            target_display=target_display,
            exit_code=exit_code,
            compat_flows=compat_flows,
        )
    return exit_code


def run_check(
    target_paths: List[str],
    lockfile_path: Optional[str] = None,
    auto_laws: bool = True,
    use_ai: bool = False,
    replay: Optional[bool] = None,
    compat: Optional[bool] = None,
    backend: Optional[bool] = None,
    strict_replay: bool = False,
    output_format: str = "text",
    output_path: Optional[str] = None,
    update_lockfile: bool = False,
    changed_only: bool = False,
    base_ref: Optional[str] = None,
) -> int:
    """Runs full pre-deploy MathGuard security gate (Z3 + Replay + Compat + Backend)."""
    check_runner = _import_src_module("check_runner")
    target_display = target_paths[0] if target_paths else "."

    with _suppress_terminal_for_machine_output(output_format):
        outcome = check_runner.run_check_analysis(
            target_paths=target_paths,
            lockfile_path=lockfile_path,
            auto_laws=auto_laws,
            use_ai=use_ai,
            replay=replay,
            compat=compat,
            backend=backend,
            strict_replay=strict_replay,
            update_lockfile=update_lockfile,
            changed_only=changed_only,
            base_ref=base_ref,
        )

        if output_format not in ("json", "sarif"):
            if outcome.error_message and not outcome.results and outcome.backend_report is None:
                console.print(f"[bold red]{outcome.error_message}[/bold red]")
            elif outcome.changed_only and outcome.changed_only_mode == "no_relevant_changes":
                console.rule("[bold cyan]MathGuard: Pre-Deploy Security & Compatibility Gate[/bold cyan]")
                console.print(f"[bold green]{outcome.changed_only_summary}[/bold green]\n")
                console.print(
                    Panel(
                        "[bold]Critical Rule Bugs:[/bold] 0 | [bold]Broken App Flows:[/bold] 0 | [bold]Backend / Cross-Layer Findings:[/bold] 0",
                        title="[bold green]PRE-DEPLOY GATE: PASS[/bold green]",
                        border_style="green",
                        box=box.ROUNDED,
                    )
                )
                console.print()
            else:
                console.rule("[bold cyan]MathGuard: Pre-Deploy Security & Compatibility Gate[/bold cyan]")
                if outcome.changed_only and outcome.changed_only_summary:
                    console.print(f"[bold cyan]{outcome.changed_only_summary}[/bold cyan]")
                if outcome.app_profile is not None:
                    console.print(f"[bold cyan]{outcome.app_profile.summary_line}[/bold cyan]\n")

                for r in outcome.results:
                    render_result_panel(r)

                if outcome.results:
                    proven_safe = sum(1 for r in outcome.results if r.severity == SEVERITY_SAFE)
                    approved_public = sum(1 for r in outcome.results if r.severity == SEVERITY_APPROVED_PUBLIC_READ)
                    needs_confirm = sum(1 for r in outcome.results if r.severity == SEVERITY_NEEDS_CONFIRMATION)
                    critical_bugs = sum(1 for r in outcome.results if r.severity == SEVERITY_CRITICAL)
                    unverified_errs = sum(
                        1 for r in outcome.results if r.severity in (SEVERITY_UNVERIFIED, SEVERITY_ERROR)
                    )
                    r_counts = _replay_counts(outcome.results)

                    summary_table = Table(
                        title="MathGuard Pre-Deploy Rule Verification Summary",
                        box=box.HEAVY_EDGE,
                        header_style="bold cyan",
                        title_style="bold white",
                    )
                    summary_table.add_column("Total Checked", justify="center")
                    summary_table.add_column("Proven Safe", justify="center", style="bold green")
                    summary_table.add_column("Approved Public", justify="center", style="bold green")
                    summary_table.add_column("Needs Confirm", justify="center", style="bold yellow")
                    summary_table.add_column("Critical Bugs", justify="center", style="bold red")
                    summary_table.add_column("Unverified / Errors", justify="center", style="yellow")
                    if outcome.replay_executed or r_counts["any"]:
                        summary_table.add_column("Replay False Alarms Caught", justify="center", style="bold cyan")
                    summary_table.add_row(
                        str(len(outcome.results)),
                        str(proven_safe),
                        str(approved_public),
                        str(needs_confirm),
                        str(critical_bugs),
                        str(unverified_errs),
                        *([str(r_counts["blocked"])] if (outcome.replay_executed or r_counts["any"]) else []),
                    )
                    console.print()
                    console.print(summary_table)
                    if outcome.replay_executed or r_counts["any"]:
                        _print_replay_breakdown(r_counts)

                if outcome.compat_executed or outcome.compat_flows:
                    _render_compat_report(outcome.compat_flows)

                if outcome.backend_report is not None:
                    _render_backend_findings(outcome.backend_report)

                _print_suppression_audit_lines(
                    results=outcome.results,
                    compat_flows=outcome.compat_flows,
                    backend_report=outcome.backend_report,
                    suppression_warnings=outcome.suppression_warnings,
                    precomputed_count=outcome.suppressed_count,
                )

                if outcome.stale_approvals_count > 0:
                    console.print(
                        Panel(
                            f"[yellow]Detected {outcome.stale_approvals_count} stale lockfile approval(s) whose underlying "
                            f".rules/.sql text changed since approval.[/yellow]\n"
                            "[dim]Re-confirm with `mathguard review` or `mathguard check --update-lockfile`.[/dim]",
                            title="[bold yellow]Lockfile Rule-Hash Drift Detected[/bold yellow]",
                            border_style="yellow",
                            box=box.ROUNDED,
                        )
                    )

                if outcome.replay_warning:
                    console.print(
                        Panel(
                            f"[yellow]{outcome.replay_warning}[/yellow]\n"
                            "[dim]Pass --strict-replay to enforce emulator/Postgres replay execution in CI.[/dim]",
                            title="[bold yellow]Replay / Compatibility Runtime Notice[/bold yellow]",
                            border_style="yellow",
                            box=box.ROUNDED,
                        )
                    )

                if update_lockfile and outcome.lockfile_path:
                    console.print(
                        f"[green]✔ Lockfile updated non-destructively at [bold]{outcome.lockfile_path}[/bold] "
                        f"({outcome.lockfile_updated_count} rule(s) updated).[/green]"
                    )

                verdict_ok = outcome.exit_code == 0
                verdict_border = "green" if verdict_ok else "red"
                verdict_title = "[bold green]PRE-DEPLOY GATE: PASS[/bold green]" if verdict_ok else "[bold red]PRE-DEPLOY GATE: BLOCKED[/bold red]"
                sup_suffix = f" | [cyan]Suppressed:[/cyan] {outcome.suppressed_count}" if outcome.suppressed_count > 0 else ""
                console.print(
                    Panel(
                        f"[bold]Critical Rule Bugs:[/bold] {outcome.critical_rule_count} | "
                        f"[bold]Broken App Flows:[/bold] {outcome.broken_compat_count} | "
                        f"[bold]Backend / Cross-Layer Findings:[/bold] {outcome.backend_vuln_count}"
                        + sup_suffix
                        + (" | [bold red]Strict Replay Failed[/bold red]" if outcome.strict_replay_failed else ""),
                        title=verdict_title,
                        border_style=verdict_border,
                        box=box.ROUNDED,
                    )
                )
                console.print()

    if output_format in ("json", "sarif"):
        changed_only_extra: dict = {}
        sarif_props_extra: dict = {}
        if outcome.changed_only:
            changed_only_extra["changed_only"] = {
                "enabled": True,
                "mode": outcome.changed_only_mode,
                "base_ref": outcome.changed_only_base_ref,
                "summary": outcome.changed_only_summary,
                "changed_files": outcome.changed_files,
                "scoped_files": outcome.scoped_files,
            }
            sarif_props_extra = {
                "changedOnly": True,
                "changedOnlyMode": outcome.changed_only_mode,
                "changedOnlyBaseRef": outcome.changed_only_base_ref,
                "changedOnlySummary": outcome.changed_only_summary,
                "changedFilesCount": len(outcome.changed_files),
                "scopedFilesCount": len(outcome.scoped_files),
            }
        _emit_machine_output(
            output_format=output_format,
            output_path=output_path,
            command="check",
            target_display=target_display,
            exit_code=outcome.exit_code,
            results=outcome.results,
            compat_flows=outcome.compat_flows,
            backend_report=outcome.backend_report,
            replay_warning=outcome.replay_warning,
            suppression_warnings=outcome.suppression_warnings,
            extra={
                "critical_rule_count": outcome.critical_rule_count,
                "broken_compat_count": outcome.broken_compat_count,
                "backend_vuln_count": outcome.backend_vuln_count,
                "suppressed_count": outcome.suppressed_count,
                "stale_approvals_count": outcome.stale_approvals_count,
                "lockfile_updated_count": outcome.lockfile_updated_count,
                "strict_replay_failed": outcome.strict_replay_failed,
                **changed_only_extra,
                **({"error": outcome.error_message} if outcome.error_message else {}),
            },
            sarif_properties_extra=sarif_props_extra or None,
        )
    return outcome.exit_code


def run_mcp() -> int:
    """Starts MathGuard's stdio JSON-RPC 2.0 MCP server."""
    mcp_server = _import_src_module("mcp_server")
    return mcp_server.serve_stdio()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="MathGuard: SMT-Powered Formal Verification CLI for SQL & Firestore Rules",
        prog="mathguard",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")

    def _add_output_args(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument(
            "--format",
            choices=["text", "json", "sarif"],
            default="text",
            help="Output format: text (default), json, or sarif (SARIF v2.1.0)",
        )
        subparser.add_argument(
            "--output",
            type=str,
            default=None,
            help="Write output report to file path",
        )

    def _add_hybrid_args(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument(
            "--replay",
            action="store_true",
            help="Replay Z3 counterexamples against the real Firebase Emulator / PostgreSQL engine",
        )
        subparser.add_argument(
            "--no-replay",
            action="store_true",
            help="Disable exploit replay against external database engines",
        )
        subparser.add_argument(
            "--compat",
            action="store_true",
            help="Run extracted real app-flow compatibility checks against Firebase Emulator / DB engine",
        )
        subparser.add_argument(
            "--no-compat",
            action="store_true",
            help="Disable real app-flow compatibility checks",
        )
        subparser.add_argument(
            "--backend",
            action="store_true",
            help="Scan backend Cloud Functions / API routes and cross-layer rule protections",
        )
        subparser.add_argument(
            "--no-backend",
            action="store_true",
            help="Disable backend endpoint and cross-layer security scanning",
        )

    # check command (1-command pre-deploy gate)
    check_parser = subparsers.add_parser(
        "check",
        help="Run full pre-deploy gate (Z3 verify + emulator replay + app compat + backend/cross-layer scan)",
    )
    check_parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="Path to repository directory or .sql/.rules file(s) (default: current directory)",
    )
    check_parser.add_argument(
        "--lockfile",
        type=str,
        default=None,
        help="Path to custom .mathguard.yml rule lockfile",
    )
    check_parser.add_argument(
        "--no-universal",
        action="store_true",
        help="Disable automatic offline Universal Security Laws",
    )
    check_parser.add_argument(
        "--ai",
        action="store_true",
        help="Enable AI invariant generation",
    )
    check_parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Explicitly disable AI invariant generation",
    )
    check_parser.add_argument(
        "--strict-replay",
        action="store_true",
        help="Fail check if emulator/Postgres replay runtime is unavailable or skipped",
    )
    check_parser.add_argument(
        "--update-lockfile",
        action="store_true",
        help="Non-destructively update .mathguard.yml with confirmed public-read/app_mode entries while preserving custom locks",
    )
    check_parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Scope verification incrementally to security/DB/client/backend files changed in the PR or working tree",
    )
    check_parser.add_argument(
        "--base-ref",
        type=str,
        default=None,
        help="Git base ref for --changed-only diff (auto-detects GITHUB_BASE_REF, origin/main, HEAD~1)",
    )
    _add_hybrid_args(check_parser)
    _add_output_args(check_parser)

    # discover command
    discover_parser = subparsers.add_parser(
        "discover",
        help="Scan entire codebase, infer AI invariants with evidence, verify with Z3, and lock rules",
    )
    discover_parser.add_argument(
        "project_folder",
        nargs="?",
        default=".",
        help="Path to project directory to scan and analyze (default: current directory)",
    )
    discover_parser.add_argument(
        "--lockfile",
        type=str,
        default=None,
        help="Destination path for .mathguard.yml rulebook (default: <project_folder>/.mathguard.yml)",
    )
    discover_parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Disable AI invariant generation and rely exclusively on offline Universal Laws",
    )
    _add_hybrid_args(discover_parser)
    _add_output_args(discover_parser)

    # verify command
    verify_parser = subparsers.add_parser("verify", help="Verify SQL schema and Firestore rules files")
    verify_parser.add_argument(
        "targets",
        nargs="*",
        default=["examples"],
        help="Path to SQL/rules file(s) or directory (default: examples)",
    )
    verify_parser.add_argument(
        "--no-universal",
        action="store_true",
        help="Disable automatic offline Universal Security Laws",
    )
    verify_parser.add_argument(
        "--ai",
        action="store_true",
        help="Enable AI invariant generation using Gemini or OpenRouter",
    )
    verify_parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Explicitly disable AI invariant generation",
    )
    verify_parser.add_argument(
        "--lockfile",
        type=str,
        default=None,
        help="Path to custom .mathguard.yml rule lockfile",
    )
    _add_hybrid_args(verify_parser)
    _add_output_args(verify_parser)

    # init command
    init_parser = subparsers.add_parser("init", help="Generate .mathguard.yml rule lockfile for project")
    init_parser.add_argument(
        "targets",
        nargs="*",
        default=["examples"],
        help="Path to SQL/rules file(s) or directory (default: examples)",
    )
    init_parser.add_argument(
        "--lockfile",
        type=str,
        default=".mathguard.yml",
        help="Destination path for rule lockfile (default: .mathguard.yml)",
    )
    init_parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Do not query AI models during initialization",
    )

    # review command
    review_parser = subparsers.add_parser(
        "review",
        help="Zero-YAML interactive review mode for confirming public social data and catching leaks",
    )
    review_parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="Path to SQL/rules file(s) or project directory (default: current directory)",
    )
    review_parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Run in non-interactive CI mode (print warnings for unconfirmed social reads, fail only on CRITICAL bugs)",
    )
    review_parser.add_argument(
        "--accept-public-reads",
        action="store_true",
        help="Non-destructively approve and lock verified non-sensitive public/social reads into .mathguard.yml",
    )
    review_parser.add_argument(
        "--lockfile",
        type=str,
        default=None,
        help="Path to custom .mathguard.yml rule lockfile",
    )
    _add_hybrid_args(review_parser)
    _add_output_args(review_parser)

    # compat command
    compat_parser = subparsers.add_parser(
        "compat",
        help="Extract real client app read/write/query flows and verify they ALLOW against real database rules",
    )
    compat_parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="Path to project directory or .rules/.sql files (default: current directory)",
    )
    compat_parser.add_argument(
        "--lockfile",
        type=str,
        default=None,
        help="Path to custom .mathguard.yml rule lockfile",
    )
    _add_output_args(compat_parser)

    # backend command
    backend_parser = subparsers.add_parser(
        "backend",
        help="Audit backend Cloud Functions / API endpoints and cross-layer database protections",
    )
    backend_parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="Path to project directory or rule files (default: current directory)",
    )
    backend_parser.add_argument(
        "--lockfile",
        type=str,
        default=None,
        help="Path to custom .mathguard.yml rule lockfile",
    )
    _add_output_args(backend_parser)

    # mcp command
    subparsers.add_parser(
        "mcp",
        help="Start MathGuard stdio JSON-RPC 2.0 MCP server for AI coding agents",
    )

    args = parser.parse_args()

    def _tri_state(yes_flag: bool, no_flag: bool) -> Optional[bool]:
        if no_flag:
            return False
        if yes_flag:
            return True
        return None

    def resolve_paths(raw_targets: List[str]) -> List[str]:
        resolved = []
        script_dir = os.path.dirname(os.path.abspath(__file__))
        for t in raw_targets:
            if os.path.exists(t):
                resolved.append(t)
            else:
                candidate = os.path.join(script_dir, t)
                if os.path.exists(candidate):
                    resolved.append(candidate)
                else:
                    candidate_sub = os.path.join(script_dir, "mathguard", t)
                    if os.path.exists(candidate_sub):
                        resolved.append(candidate_sub)
                    else:
                        resolved.append(t)
        return resolved

    if args.command == "check":
        targets = resolve_paths(args.targets)
        sys.exit(
            run_check(
                targets,
                lockfile_path=args.lockfile,
                auto_laws=not args.no_universal,
                use_ai=bool(args.ai and not args.no_ai),
                replay=_tri_state(args.replay, args.no_replay),
                compat=_tri_state(args.compat, args.no_compat),
                backend=_tri_state(args.backend, args.no_backend),
                strict_replay=args.strict_replay,
                output_format=args.format,
                output_path=args.output,
                update_lockfile=args.update_lockfile,
                changed_only=args.changed_only,
                base_ref=args.base_ref,
            )
        )

    elif args.command == "mcp":
        sys.exit(run_mcp())

    elif args.command == "discover":
        project_folder = args.project_folder
        if not os.path.isabs(project_folder):
            script_dir = os.path.dirname(os.path.abspath(__file__))
            candidate = os.path.join(script_dir, project_folder)
            if os.path.exists(candidate):
                project_folder = candidate
        sys.exit(
            run_discover(
                project_folder=project_folder,
                lockfile_path=args.lockfile,
                use_ai=not args.no_ai,
                replay=bool(args.replay and not args.no_replay),
                compat=bool(args.compat and not args.no_compat),
                backend=_tri_state(args.backend, args.no_backend),
                output_format=args.format,
                output_path=args.output,
            )
        )

    elif args.command == "init":
        targets = resolve_paths(args.targets)
        sys.exit(run_init(targets, lockfile_path=args.lockfile, use_ai=not args.no_ai))

    elif args.command == "verify":
        targets = resolve_paths(args.targets)
        auto_laws = not args.no_universal
        use_ai = args.ai and not args.no_ai
        sys.exit(
            run_verification(
                targets,
                auto_laws=auto_laws,
                use_ai=use_ai,
                lockfile_path=args.lockfile,
                replay=bool(args.replay and not args.no_replay),
                compat=bool(args.compat and not args.no_compat),
                backend=bool(args.backend and not args.no_backend),
                output_format=args.format,
                output_path=args.output,
            )
        )

    elif args.command == "review":
        targets = resolve_paths(args.targets)
        sys.exit(
            run_review(
                targets,
                non_interactive=args.non_interactive,
                lockfile_path=args.lockfile,
                replay=bool(args.replay and not args.no_replay),
                compat=bool(args.compat and not args.no_compat),
                backend=bool(args.backend and not args.no_backend),
                output_format=args.format,
                output_path=args.output,
                accept_public_reads=args.accept_public_reads,
            )
        )

    elif args.command == "compat":
        targets = resolve_paths(args.targets)
        sys.exit(
            run_compat(
                targets,
                lockfile_path=args.lockfile,
                output_format=args.format,
                output_path=args.output,
            )
        )

    elif args.command == "backend":
        targets = resolve_paths(args.targets)
        sys.exit(
            run_backend(
                targets,
                lockfile_path=args.lockfile,
                output_format=args.format,
                output_path=args.output,
            )
        )
    else:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        default_dir = os.path.join(script_dir, "examples")
        sys.exit(run_verification([default_dir]))


if __name__ == "__main__":
    main()
