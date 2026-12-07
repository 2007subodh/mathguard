"""Shared Pre-Deploy Security Gate Pipeline for MathGuard CLI and MCP Server.

Runs Z3 formal verification, batched real-engine exploit replay, extracted app-flow
compatibility verification, and full-stack backend + cross-layer security scanning
with clean offline degradation unless strict replay is requested.
"""

from dataclasses import dataclass, field
import os
import re
import subprocess
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .app_flow_extractor import (
    COMPAT_BROKEN,
    COMPAT_ERROR,
    COMPAT_SKIPPED,
    apply_compat_suppressions,
    extract_app_flows,
    is_admin_sdk_file,
)
from .app_profiler import AppProfile, profile_application
from .ast_utils import is_test_or_seed_file
from .backend_scanner import (
    BackendScanReport,
    analyze_cross_layer_security,
    has_backend_endpoint_files,
    is_backend_endpoint_file,
)
from .ci_formatter import collect_applied_suppressions
from .config_loader import get_approved_patterns, update_lockfile_non_destructive
from . import emulator_runner
from .emulator_runner import REPLAY_CONFIRMED_EXPLOIT, REPLAY_ERROR, REPLAY_SKIPPED
from .policy_classifier import (
    SEVERITY_APPROVED_PUBLIC_READ,
    SEVERITY_CRITICAL,
    SEVERITY_NEEDS_CONFIRMATION,
    classify_results,
)
from .repo_scanner import (
    IGNORED_DIRS,
    classify_entity_access_type,
    extract_entities_from_targets,
    normalize_entity_name,
    scan_query_patterns_per_collection,
    scan_sensitive_fields_per_collection,
)
from .suppressions import get_suppression_index
from .verifier import VerificationResult, verify_file


@dataclass
class CheckRunOutcome:
    """Complete verification outcome for `mathguard check` and MCP tools."""

    repo_dir: str
    target_files: List[str] = field(default_factory=list)
    results: List[VerificationResult] = field(default_factory=list)
    compat_flows: List[Any] = field(default_factory=list)
    backend_report: Optional[BackendScanReport] = None
    app_profile: Optional[AppProfile] = None
    replay_warning: Optional[str] = None
    strict_replay_failed: bool = False
    critical_rule_count: int = 0
    broken_compat_count: int = 0
    backend_vuln_count: int = 0
    suppressed_count: int = 0
    suppressions: List[Dict[str, Any]] = field(default_factory=list)
    suppression_warnings: List[Dict[str, Any]] = field(default_factory=list)
    stale_approvals_count: int = 0
    lockfile_updated_count: int = 0
    lockfile_path: Optional[str] = None
    exit_code: int = 0
    error_message: Optional[str] = None
    replay_executed: bool = False
    compat_executed: bool = False
    backend_executed: bool = False
    changed_only: bool = False
    changed_only_mode: Optional[str] = None
    changed_only_summary: Optional[str] = None
    changed_only_base_ref: Optional[str] = None
    changed_files: List[str] = field(default_factory=list)
    scoped_files: List[str] = field(default_factory=list)


def collect_target_files(target_paths: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Collects unique sorted .sql and .rules target files and missing paths."""
    files_to_verify: List[str] = []
    missing_paths: List[str] = []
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
            missing_paths.append(path)
    return sorted(list(set(files_to_verify))), missing_paths


def build_repo_context(
    target_entities: set,
    query_patterns: dict,
    sensitive_fields: dict,
) -> Dict[str, Any]:
    """Computes entity access classifications shared across verifier/review/check."""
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


_STATIC_SKIP_PREFIXES = (
    "Cloud Storage rules ",
    "No Z3 counterexample payload",
    "Unsupported Firestore operation",
    "Unsupported SQL replay operation",
    "Unsupported app flow operation",
    "NO_MATCHING_RULE:",
    "Opaque non-literal payload",
)


def _is_runtime_issue(status: Optional[str], details: Optional[str], is_compat: bool = False) -> bool:
    """Returns True when replay/compat failed or skipped due to missing runtime rather than static non-target translation."""
    err_st = COMPAT_ERROR if is_compat else REPLAY_ERROR
    skip_st = COMPAT_SKIPPED if is_compat else REPLAY_SKIPPED
    if status == err_st:
        return True
    if status != skip_st:
        return False
    msg = (details or "").strip()
    if not msg:
        return True
    return not msg.startswith(_STATIC_SKIP_PREFIXES)


def _collect_skip_warning(results: Sequence[VerificationResult], compat_flows: Sequence[Any]) -> Optional[str]:
    reasons: List[str] = []
    seen = set()
    for r in results:
        if _is_runtime_issue(r.replay_status, r.replay_details, is_compat=False) and r.replay_details:
            if r.replay_details not in seen:
                seen.add(r.replay_details)
                reasons.append(r.replay_details)
    for f in compat_flows:
        st = getattr(f, "replay_status", None)
        dt = getattr(f, "replay_details", None)
        if _is_runtime_issue(st, dt, is_compat=True) and dt and dt not in seen:
            seen.add(dt)
            reasons.append(dt)
    if not reasons:
        return None
    return "; ".join(reasons[:2])


_CLIENT_CODE_EXTS = {".dart", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"}
_LOCKFILE_BASENAMES = {".mathguard.yml", ".mathguard.yaml", "firebase.json"}
_BROAD_POLICY_THRESHOLD = 5


def _run_git(cwd: str, args: Sequence[str], timeout: float = 5.0) -> Optional[subprocess.CompletedProcess]:
    try:
        return subprocess.run(
            ["git", "-C", cwd, "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception:
        return None


def _is_valid_non_zero_sha(sha: Optional[str]) -> bool:
    s = (sha or "").strip()
    return bool(s and set(s) != {"0"})


def _resolve_git_base_ref(
    git_root: str,
    explicit_base_ref: Optional[str] = None,
    has_working_tree_changes: bool = False,
) -> Tuple[Optional[str], Optional[str]]:
    """Resolves git base ref for PR (`GITHUB_BASE_REF`), branch, direct `push` (`GITHUB_EVENT_BEFORE`/`HEAD~1`), or local dirty default branch."""
    head_chk = _run_git(git_root, ["rev-parse", "--verify", "HEAD"])
    has_head = bool(head_chk and head_chk.returncode == 0)
    head_sha = head_chk.stdout.strip() if has_head else ""

    if explicit_base_ref:
        cands = [explicit_base_ref]
        if not explicit_base_ref.startswith("origin/") and not explicit_base_ref.startswith("HEAD"):
            cands.append(f"origin/{explicit_base_ref}")
        for cand in cands:
            chk = _run_git(git_root, ["rev-parse", "--verify", cand])
            if chk and chk.returncode == 0:
                return cand, None
        return None, f"Base ref '{explicit_base_ref}' not found; running full scan."

    if not has_head:
        return None, None

    # 1. Explicit GitHub PR base ref
    gh_base = (os.environ.get("GITHUB_BASE_REF") or "").strip()
    if gh_base:
        for cand in (f"origin/{gh_base}", gh_base):
            chk = _run_git(git_root, ["rev-parse", "--verify", cand])
            if chk and chk.returncode == 0:
                return cand, None

    # 2. Check default branch refs (`origin/main`, `main`, `origin/master`, `master`)
    default_ref_hit: Optional[Tuple[str, str]] = None
    for cand in ("origin/main", "main", "origin/master", "master"):
        chk = _run_git(git_root, ["rev-parse", "--verify", cand])
        if chk and chk.returncode == 0:
            cand_sha = chk.stdout.strip()
            if cand_sha != head_sha:
                return cand, None
            if default_ref_hit is None:
                default_ref_hit = (cand, cand_sha)

    # 3. On default branch (`HEAD == main`/`origin/main`) or repo without main/master:
    #    - If local working tree is dirty, scope ONLY to those local dirty changes (never pull in HEAD~1).
    if has_working_tree_changes:
        return None, None

    # 4. Clean working tree on default branch (e.g., direct CI `push` onto `main`):
    #    Use `GITHUB_EVENT_BEFORE` when non-zero & resolvable, else fall back to `HEAD~1`.
    gh_before = (os.environ.get("GITHUB_EVENT_BEFORE") or "").strip()
    if _is_valid_non_zero_sha(gh_before):
        chk_before = _run_git(git_root, ["rev-parse", "--verify", gh_before])
        if chk_before and chk_before.returncode == 0:
            return gh_before, None

    chk_prev = _run_git(git_root, ["rev-parse", "--verify", "HEAD~1"])
    if chk_prev and chk_prev.returncode == 0:
        return "HEAD~1", None

    return None, None


def detect_changed_files(
    repo_dir: str,
    base_ref: Optional[str] = None,
    lockfile_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Detects changed files via git diff and classifies them for incremental PR/push scoping."""
    abs_repo = os.path.abspath(repo_dir)
    top_proc = _run_git(abs_repo, ["rev-parse", "--show-toplevel"])
    if not top_proc or top_proc.returncode != 0 or not top_proc.stdout.strip():
        return {
            "mode": "full_fallback",
            "reason": "Not a git repository; running full scan.",
            "base_ref": None,
            "changed_files": [],
        }

    git_root = os.path.abspath(top_proc.stdout.strip())

    # Collect uncommitted working-tree, staged, and untracked changes first so local dirty default branches avoid pulling in HEAD~1.
    wt_git_paths: Set[str] = set()
    for git_args in (
        ["diff", "--name-only"],
        ["diff", "--name-only", "--cached"],
        ["ls-files", "--others", "--exclude-standard"],
    ):
        wt_proc = _run_git(git_root, git_args)
        if wt_proc and wt_proc.returncode == 0:
            wt_git_paths.update(ln.strip() for ln in wt_proc.stdout.splitlines() if ln.strip())

    resolved_base, ref_err = _resolve_git_base_ref(
        git_root,
        explicit_base_ref=base_ref,
        has_working_tree_changes=bool(wt_git_paths),
    )
    if ref_err:
        return {
            "mode": "full_fallback",
            "reason": ref_err,
            "base_ref": None,
            "changed_files": [],
        }

    raw_git_paths: Set[str] = set(wt_git_paths)
    if resolved_base:
        diff_proc = _run_git(git_root, ["diff", "--name-only", f"{resolved_base}...HEAD"])
        if not diff_proc or diff_proc.returncode != 0:
            diff_proc = _run_git(git_root, ["diff", "--name-only", f"{resolved_base}..HEAD"])
        if diff_proc and diff_proc.returncode == 0:
            raw_git_paths.update(ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip())

    if resolved_base is None and not raw_git_paths:
        return {
            "mode": "full_fallback",
            "reason": "No base git ref (GITHUB_BASE_REF/origin/main/GITHUB_EVENT_BEFORE/HEAD~1) found and working tree is clean; running full scan.",
            "base_ref": None,
            "changed_files": [],
        }

    repo_norm = os.path.normcase(abs_repo)
    rel_changed: List[str] = []
    for gp in sorted(raw_git_paths):
        abs_f = os.path.normpath(os.path.join(git_root, gp))
        try:
            if os.path.commonpath([repo_norm, os.path.normcase(abs_f)]) != repo_norm:
                continue
        except ValueError:
            continue
        rel = os.path.relpath(abs_f, abs_repo).replace("\\", "/")
        parts = [pt for pt in rel.split("/") if pt]
        if any(pt in IGNORED_DIRS or (pt.startswith(".") and pt not in (".mathguard.yml", ".mathguard.yaml")) for pt in parts[:-1]):
            continue
        rel_changed.append(rel)

    if not rel_changed:
        return {
            "mode": "no_relevant_changes",
            "reason": "changed_only: no relevant security/DB/client files modified",
            "base_ref": resolved_base,
            "changed_files": [],
            "policy_files": [],
            "client_files": [],
            "backend_files": [],
        }

    lock_names = set(_LOCKFILE_BASENAMES)
    if lockfile_path:
        lock_names.add(os.path.basename(lockfile_path).lower())

    policy_files: List[str] = []
    client_files: List[str] = []
    backend_files: List[str] = []

    for rel in rel_changed:
        low_rel = rel.lower()
        base_name = os.path.basename(low_rel)
        ext = os.path.splitext(low_rel)[1]
        abs_f = os.path.join(abs_repo, rel)

        if base_name in lock_names or low_rel.endswith("supabase/config.toml"):
            return {
                "mode": "full_fallback",
                "reason": f"Core config/lockfile '{rel}' modified; running full scan.",
                "base_ref": resolved_base,
                "changed_files": rel_changed,
            }

        if ext in (".rules", ".sql"):
            if not os.path.isfile(abs_f):
                return {
                    "mode": "full_fallback",
                    "reason": f"Policy file '{rel}' deleted or moved; running full scan.",
                    "base_ref": resolved_base,
                    "changed_files": rel_changed,
                }
            policy_files.append(rel)
            continue

        if ext in _CLIENT_CODE_EXTS and os.path.isfile(abs_f):
            try:
                with open(abs_f, "r", encoding="utf-8", errors="ignore") as fh:
                    raw = fh.read(128 * 1024)
            except OSError:
                continue
            if is_test_or_seed_file(rel, raw):
                continue
            if is_backend_endpoint_file(abs_repo, abs_f):
                backend_files.append(rel)
            elif is_admin_sdk_file(rel, raw, ext):
                # Backend/Admin helper file rather than client app code
                backend_files.append(rel)
            else:
                client_files.append(rel)

    if len(policy_files) >= _BROAD_POLICY_THRESHOLD:
        return {
            "mode": "full_fallback",
            "reason": f"{len(policy_files)} policy/schema files modified broadly; running full scan.",
            "base_ref": resolved_base,
            "changed_files": rel_changed,
        }

    if not policy_files and not client_files and not backend_files:
        return {
            "mode": "no_relevant_changes",
            "reason": "changed_only: no relevant security/DB/client files modified",
            "base_ref": resolved_base,
            "changed_files": rel_changed,
            "policy_files": [],
            "client_files": [],
            "backend_files": [],
        }

    if policy_files and not client_files and not backend_files:
        mode = "rules_scoped"
    elif client_files and not policy_files and not backend_files:
        mode = "client_scoped"
    elif backend_files and not policy_files and not client_files:
        mode = "backend_scoped"
    else:
        mode = "mixed_scoped"

    return {
        "mode": mode,
        "reason": None,
        "base_ref": resolved_base,
        "changed_files": rel_changed,
        "policy_files": policy_files,
        "client_files": client_files,
        "backend_files": backend_files,
    }


def run_check_analysis(
    target_paths: Sequence[str],
    lockfile_path: Optional[str] = None,
    auto_laws: bool = True,
    use_ai: bool = False,
    replay: Optional[bool] = None,
    compat: Optional[bool] = None,
    backend: Optional[bool] = None,
    strict_replay: bool = False,
    update_lockfile: bool = False,
    accept_public_reads: bool = False,
    changed_only: bool = False,
    base_ref: Optional[str] = None,
) -> CheckRunOutcome:
    """Executes the full MathGuard pre-deploy gate pipeline and computes exit code."""
    resolved_paths = list(target_paths) if target_paths else ["."]
    is_dir_target = any(os.path.isdir(p) for p in resolved_paths)
    first_target = resolved_paths[0]
    if not os.path.exists(first_target):
        return CheckRunOutcome(
            repo_dir=os.getcwd(),
            exit_code=1,
            error_message=f"Target path not found: {first_target}",
        )
    repo_dir = (
        os.path.abspath(first_target)
        if os.path.isdir(first_target)
        else os.path.dirname(os.path.abspath(first_target))
    )

    actual_lockfile = lockfile_path or os.path.join(repo_dir, ".mathguard.yml")
    effective_lockfile = actual_lockfile if os.path.exists(actual_lockfile) else None

    want_replay = True if replay is None else bool(replay)
    want_compat = bool(is_dir_target) if compat is None else bool(compat)

    diff_info: Optional[Dict[str, Any]] = None
    changed_mode: Optional[str] = None
    changed_summary: Optional[str] = None
    changed_base_ref: Optional[str] = None
    changed_files_list: List[str] = []
    scoped_files_list: List[str] = []

    if changed_only and is_dir_target:
        diff_info = detect_changed_files(repo_dir, base_ref=base_ref, lockfile_path=actual_lockfile)
        changed_mode = diff_info["mode"]
        changed_base_ref = diff_info.get("base_ref")
        changed_files_list = list(diff_info.get("changed_files") or [])
        if changed_mode == "no_relevant_changes":
            return CheckRunOutcome(
                repo_dir=repo_dir,
                exit_code=0,
                changed_only=True,
                changed_only_mode="no_relevant_changes",
                changed_only_summary="changed_only: no relevant security/DB/client files modified",
                changed_only_base_ref=changed_base_ref,
                changed_files=changed_files_list,
                scoped_files=[],
            )
        if changed_mode == "full_fallback":
            changed_summary = diff_info.get("reason") or "changed_only: falling back to full scan."

    all_repo_policy_files: List[str] = []
    files_to_verify: List[str] = []
    scoped_client_files: Optional[List[str]] = None
    scoped_backend_files: Optional[List[str]] = None
    scoped_entities: Optional[Set[str]] = None
    cross_layer_only = False

    if changed_mode in ("rules_scoped", "client_scoped", "backend_scoped", "mixed_scoped"):
        assert diff_info is not None
        pol_rels = list(diff_info.get("policy_files") or [])
        cli_rels = list(diff_info.get("client_files") or [])
        be_rels = list(diff_info.get("backend_files") or [])
        scoped_files_list = pol_rels + cli_rels + be_rels

        all_repo_policy_files = []
        files_to_verify = sorted([os.path.join(repo_dir, p) for p in pol_rels])

        if changed_mode == "client_scoped":
            scoped_client_files = [os.path.join(repo_dir, p) for p in cli_rels]
            want_backend = False
            if want_compat:
                all_repo_policy_files, _ = collect_target_files([repo_dir])
            changed_summary = (
                f"changed_only: scoped client compat to {len(cli_rels)} modified file(s): "
                f"{', '.join(cli_rels[:3])}"
            )
        elif changed_mode == "backend_scoped":
            scoped_backend_files = [os.path.join(repo_dir, p) for p in be_rels]
            want_compat = False
            want_backend = True if backend is not False else False
            changed_summary = (
                f"changed_only: scoped backend & cross-layer scan to {len(be_rels)} modified file(s): "
                f"{', '.join(be_rels[:3])}"
            )
        elif changed_mode == "rules_scoped":
            all_repo_policy_files, _ = collect_target_files([repo_dir])
            scoped_entities = extract_entities_from_targets(files_to_verify)
            cross_layer_only = True
            if backend is False:
                want_backend = False
            elif backend is True:
                want_backend = True
            else:
                want_backend = has_backend_endpoint_files(repo_dir)
            changed_summary = (
                f"changed_only: verified {len(pol_rels)} modified policy file(s) "
                f"({len(scoped_entities)} touched entity/entities): {', '.join(pol_rels[:3])}"
            )
        else:  # mixed_scoped
            all_repo_policy_files, _ = collect_target_files([repo_dir])
            if pol_rels:
                scoped_entities = extract_entities_from_targets(files_to_verify)
            if cli_rels:
                scoped_client_files = [os.path.join(repo_dir, p) for p in cli_rels]
            if be_rels:
                scoped_backend_files = [os.path.join(repo_dir, p) for p in be_rels]
                want_backend = True if backend is not False else False
            else:
                cross_layer_only = True
                if backend is False:
                    want_backend = False
                elif backend is True:
                    want_backend = True
                else:
                    want_backend = has_backend_endpoint_files(repo_dir)
            if not cli_rels and not pol_rels:
                want_compat = False
            changed_summary = (
                f"changed_only: scoped mixed diff ({len(pol_rels)} policy, "
                f"{len(cli_rels)} client, {len(be_rels)} backend file(s))"
            )
    else:
        files_to_verify, missing_paths = collect_target_files(resolved_paths)
        if missing_paths and not files_to_verify:
            return CheckRunOutcome(
                repo_dir=os.getcwd(),
                exit_code=1,
                error_message=f"Target path not found: {', '.join(missing_paths)}",
            )

        if backend is False:
            want_backend = False
        elif backend is True:
            want_backend = True
        else:
            want_backend = bool(is_dir_target and has_backend_endpoint_files(repo_dir))

        if not files_to_verify and not want_backend:
            return CheckRunOutcome(
                repo_dir=repo_dir,
                exit_code=1,
                error_message="No .sql, .rules, or backend endpoint files found to verify.",
            )
        all_repo_policy_files = files_to_verify

    all_raw_results: List[VerificationResult] = []
    app_profile: Optional[AppProfile] = None
    approved_patterns: Dict[str, Any] = {}
    sensitive_fields: Dict[str, Any] = {}
    query_patterns: Dict[str, Any] = {}

    if files_to_verify:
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
        repo_ctx = build_repo_context(target_entities, query_patterns, sensitive_fields)
        from .schema_loader import collect_sql_helper_functions, collect_sql_policy_tables, collect_sql_repo_state
        sql_target_files = [p for p in files_to_verify if p.lower().endswith(".sql")]
        sql_context_files = (
            [p for p in all_repo_policy_files if p.lower().endswith(".sql")]
            if sql_target_files and all_repo_policy_files
            else sql_target_files
        )
        repo_policy_tables = collect_sql_policy_tables(sql_context_files) if sql_context_files else set()
        repo_helper_functions = collect_sql_helper_functions(sql_context_files) if sql_context_files else {}
        repo_sql_state = collect_sql_repo_state(sql_context_files) if sql_context_files else None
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
                if (is_dir_target or len(files_to_verify) > 1) and f.lower().endswith(".sql") and "Missing required '-- INVARIANT:" in str(exc):
                    try:
                        with open(f, "r", encoding="utf-8", errors="ignore") as sql_fh:
                            raw_sql = sql_fh.read()
                    except OSError:
                        raw_sql = ""
                    if re.search(r"\b(?:CREATE\s+POLICY|ENABLE\s+ROW\s+LEVEL\s+SECURITY)\b", raw_sql, re.IGNORECASE):
                        all_raw_results.append(
                            VerificationResult(
                                file_path=f,
                                table_name=os.path.basename(f),
                                target_type="SQL Migration (Unparsed Policies)",
                                policy_name="unparsed_sql_policies",
                                policy_sql="-- Unparsed SQL policies in migration",
                                invariant_sql="true",
                                is_safe=False,
                                status="UNVERIFIED (UNSUPPORTED_SYNTAX)",
                                solve_time_ms=0.0,
                                error=str(exc),
                                source="PARSER",
                                severity="UNVERIFIED",
                                classification_reason=f"SQL policy extraction failed: {exc}",
                            )
                        )
                    continue
                raise
            all_raw_results.extend(results)

    compat_flows: List[Any] = []
    policy_files_for_compat = all_repo_policy_files if scoped_client_files else (files_to_verify or all_repo_policy_files)
    if want_compat and policy_files_for_compat:
        rules_files = [f for f in policy_files_for_compat if f.lower().endswith(".rules")]
        sql_compat_files = [f for f in policy_files_for_compat if f.lower().endswith(".sql")]
        if scoped_entities and scoped_client_files:
            # Mixed diff: include flows from changed client files OR matching touched policy entities
            all_flows = extract_app_flows(
                repo_dir,
                rules_files=rules_files,
                lockfile_path=effective_lockfile,
                sql_files=sql_compat_files,
            )
            scoped_cli_norm = {
                os.path.relpath(cf, repo_dir).replace("\\", "/") for cf in scoped_client_files
            }
            norm_ents = {normalize_entity_name(e) for e in scoped_entities if e}
            compat_flows = [
                fl
                for fl in all_flows
                if fl.file_path.replace("\\", "/") in scoped_cli_norm
                or normalize_entity_name(fl.matched_rule_path or fl.doc_path_template or fl.collection_path) in norm_ents
                or normalize_entity_name(fl.collection_path) in norm_ents
            ]
        else:
            compat_flows = extract_app_flows(
                repo_dir,
                rules_files=rules_files,
                lockfile_path=effective_lockfile,
                sql_files=sql_compat_files,
                client_files=scoped_client_files,
                target_entities=scoped_entities,
            )

    need_hybrid_replay = bool(want_replay and any(not r.is_safe for r in all_raw_results))
    need_hybrid_compat = bool(want_compat and compat_flows)
    if need_hybrid_replay or need_hybrid_compat:
        emulator_runner.run_hybrid_emulator_pass(
            verification_results=all_raw_results if want_replay else None,
            compat_flows=compat_flows if want_compat else None,
            run_replay=want_replay,
            run_compat=want_compat and bool(compat_flows),
        )

    classified_results = (
        classify_results(
            all_raw_results,
            sensitive_fields_by_entity=sensitive_fields,
            approved_patterns=approved_patterns,
            app_mode=app_profile.mode if app_profile else "STANDARD",
            query_patterns_by_entity=query_patterns,
        )
        if all_raw_results
        else []
    )

    for r in classified_results:
        if r.severity == SEVERITY_APPROVED_PUBLIC_READ and r.replay_status == REPLAY_CONFIRMED_EXPLOIT:
            r.replay_status = "REPLAY_APPROVED_PUBLIC"
            if r.replay_details and not r.replay_details.startswith("Approved public read"):
                r.replay_details = f"Approved public read confirmed open by engine: {r.replay_details}"

    backend_report: Optional[BackendScanReport] = None
    if want_backend:
        backend_targets = (all_repo_policy_files or None) if scoped_backend_files else (files_to_verify or all_repo_policy_files)
        backend_report = analyze_cross_layer_security(
            repo_dir=repo_dir,
            target_files=backend_targets,
            lockfile_path=effective_lockfile,
            backend_files=scoped_backend_files,
            target_entities=scoped_entities if cross_layer_only else None,
            cross_layer_only=cross_layer_only,
        )

    # Apply inline compat suppressions (`// mathguard-allow: compat reason="..."`)
    _, compat_sup_warnings = apply_compat_suppressions(compat_flows, repo_dir=repo_dir)

    # Collect auditable suppressions & warnings across rules, compat flows, and backend
    suppression_warnings: List[Dict[str, Any]] = []
    seen_warnings: set = set()

    def _add_warn(file_p: str, ln: int, cat: str, msg: str) -> None:
        norm_p = file_p.replace("\\", "/")
        key = (norm_p, int(ln or 1), msg)
        if key not in seen_warnings:
            seen_warnings.add(key)
            suppression_warnings.append(
                {
                    "file_path": norm_p,
                    "line_no": max(1, int(ln or 1)),
                    "category": cat,
                    "message": msg,
                }
            )

    sup_cache: Dict[str, Any] = {}
    for tf in files_to_verify:
        tf_idx = get_suppression_index(tf, cache=sup_cache)
        try:
            rel_tf = os.path.relpath(tf, repo_dir)
        except ValueError:
            rel_tf = tf
        for w in tf_idx.warnings:
            _add_warn(rel_tf, w.line_no, w.category, w.message)

    for r in classified_results:
        sup = getattr(r, "suppression", None)
        if isinstance(sup, dict) and sup.get("status") == "rejected":
            _add_warn(
                sup.get("file_path", r.file_path),
                sup.get("line_no", 1),
                sup.get("category", ""),
                sup.get("rejection_reason", "Inline suppression refused by safety guardrails."),
            )

    for cw in compat_sup_warnings:
        _add_warn(cw.get("file_path", ""), cw.get("line_no", 1), cw.get("category", ""), cw.get("message", ""))

    if backend_report is not None:
        for bw in getattr(backend_report, "suppression_warnings", []) or []:
            _add_warn(bw.get("file_path", ""), bw.get("line_no", 1), bw.get("category", ""), bw.get("message", ""))

    applied_suppressions = collect_applied_suppressions(
        results=classified_results,
        compat_flows=compat_flows,
        backend_report=backend_report,
    )
    stale_approvals_count = sum(1 for r in classified_results if getattr(r, "stale_approval", False))

    lockfile_updated_count = 0
    if update_lockfile and classified_results:
        lockfile_updated_count = update_lockfile_non_destructive(
            lockfile_path=actual_lockfile,
            results=classified_results,
            app_mode=app_profile.mode if app_profile else None,
            accept_needs_confirmation=accept_public_reads,
        )
        if accept_public_reads:
            for r in classified_results:
                if (
                    r.severity == SEVERITY_NEEDS_CONFIRMATION
                    and not getattr(r, "sensitive_fields_leaked", None)
                ):
                    r.severity = SEVERITY_APPROVED_PUBLIC_READ

    replay_warning = _collect_skip_warning(classified_results, compat_flows)

    critical_rule_count = sum(
        1
        for r in classified_results
        if r.severity == SEVERITY_CRITICAL and r.replay_status != "BLOCKED_BY_ENGINE"
    )
    broken_compat_count = sum(
        1 for f in compat_flows if getattr(f, "replay_status", None) == COMPAT_BROKEN
    )

    backend_critical_high = 0
    if backend_report is not None:
        all_backend_findings = list(backend_report.backend_findings) + list(
            backend_report.cross_layer_findings
        )
        backend_critical_high = sum(
            1
            for fd in all_backend_findings
            if str(getattr(fd, "severity", "HIGH")).upper() in ("CRITICAL", "HIGH")
        )

    strict_failed = False
    if strict_replay:
        has_skipped_or_error_replay = any(
            _is_runtime_issue(r.replay_status, r.replay_details, is_compat=False)
            for r in classified_results
        )
        has_skipped_or_error_compat = any(
            _is_runtime_issue(
                getattr(f, "replay_status", None),
                getattr(f, "replay_details", None),
                is_compat=True,
            )
            for f in compat_flows
        )
        strict_failed = bool(has_skipped_or_error_replay or has_skipped_or_error_compat)

    exit_code = (
        1
        if (
            critical_rule_count > 0
            or broken_compat_count > 0
            or backend_critical_high > 0
            or strict_failed
        )
        else 0
    )

    return CheckRunOutcome(
        repo_dir=repo_dir,
        target_files=files_to_verify,
        results=classified_results,
        compat_flows=compat_flows,
        backend_report=backend_report,
        app_profile=app_profile,
        replay_warning=replay_warning,
        strict_replay_failed=strict_failed,
        critical_rule_count=critical_rule_count,
        broken_compat_count=broken_compat_count,
        backend_vuln_count=backend_critical_high,
        suppressed_count=len(applied_suppressions),
        suppressions=applied_suppressions,
        suppression_warnings=suppression_warnings,
        stale_approvals_count=stale_approvals_count,
        lockfile_updated_count=lockfile_updated_count,
        lockfile_path=actual_lockfile if (update_lockfile or effective_lockfile) else None,
        exit_code=exit_code,
        replay_executed=need_hybrid_replay,
        compat_executed=need_hybrid_compat,
        backend_executed=want_backend,
        changed_only=bool(changed_only and is_dir_target),
        changed_only_mode=changed_mode,
        changed_only_summary=changed_summary,
        changed_only_base_ref=changed_base_ref,
        changed_files=changed_files_list,
        scoped_files=scoped_files_list,
    )
