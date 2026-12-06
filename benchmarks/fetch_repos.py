#!/usr/bin/env python3
"""Automated GitHub Repository Discovery & Pinned Benchmark Manifest Builder.

Discovers 24-30 real open-source Firebase and Supabase/PostgreSQL RLS repositories
via the GitHub Search API (with polite rate-limit handling), screens their file trees
via treeless partial clones (no extra API quota burn), shallow-clones accepted repos
into a gitignored directory (.benchmark_repos/), and records exact commit SHAs and
detected entry paths in benchmarks/benchmark_manifest.json.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_REPO_DIR = ROOT_DIR / ".benchmark_repos"
DEFAULT_MANIFEST_PATH = ROOT_DIR / "benchmarks" / "benchmark_manifest.json"

EXCLUDED_REPO_TOKENS = ("mathguard", "middleman")
EXCLUDED_TOOL_TOKENS = (
    "prettier-plugin",
    "eslint-plugin",
    "rules-lsp",
    "awesome-",
    "cheatsheet",
    "benchmark",
    "hello-world",
    "helloworld",
    "vscode",
    "extension",
    "minifier",
    "distributed postgresql",
    "client for supabase",
    "javascript client",
    "python client",
)
EXCLUDED_EXACT_REPOS = {
    "chflick/firecode",
    "brianneisler/firemin",
    "geldata/gel",
    "citusdata/citus",
    "supabase/supabase-js",
    "supabase/supabase-py",
}

IGNORED_PATH_PARTS = {
    "node_modules",
    ".git",
    ".dart_tool",
    "build",
    "dist",
    ".next",
    "vendor",
    "pods",
    "Pods",
    "__pycache__",
    ".venv",
    "venv",
}

FIREBASE_CLIENT_EXTS = {".dart", ".ts", ".tsx", ".js", ".jsx"}
SQL_APP_EXTS = {".ts", ".tsx", ".js", ".jsx", ".py"}

FIREBASE_QUERIES = [
    ("firebase firestore flutter fork:false archived:false", "stars"),
    ("firebase firestore functions typescript fork:false archived:false", "stars"),
    ("firebase firestore nextjs OR react fork:false archived:false", "stars"),
    ("topic:firestore topic:firebase fork:false archived:false", "stars"),
    ("firestore.rules firebase fork:false archived:false", "stars"),
    ("firebase flutter chat OR ecommerce OR social fork:false archived:false", "stars"),
]

SQL_RLS_QUERIES = [
    ("supabase nextjs fork:false archived:false", "stars"),
    ("topic:supabase migrations fork:false archived:false", "stars"),
    ("supabase flutter OR react fork:false archived:false", "stars"),
    ('supabase "row level security" fork:false archived:false', "stars"),
    ("supabase fastapi OR supabase python fork:false archived:false", "stars"),
    ("postgres rls OR \"row level security\" postgres fork:false archived:false", "stars"),
    ("supabase saas starter OR boilerplate fork:false archived:false", "updated"),
]


def _rmtree_force(path: Path) -> None:
    """Removes a directory tree on Windows/POSIX even when .git files are read-only."""
    if not path.exists():
        return

    def _on_error(func: Any, p: str, _exc_info: Any) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_on_error)
    else:
        shutil.rmtree(path, onerror=_on_error)


def _github_headers() -> Dict[str, str]:
    headers = {
        "User-Agent": "mathguard-benchmark-harness/1.0",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    return headers


def _github_get_json(url: str, max_retries: int = 3) -> Dict[str, Any]:
    """Performs a polite GitHub REST API GET with rate-limit sleep and retry."""
    for attempt in range(max_retries):
        req = urllib.request.Request(url, headers=_github_headers())
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                remaining = resp.headers.get("X-RateLimit-Remaining")
                reset_at = resp.headers.get("X-RateLimit-Reset")
                data = json.loads(resp.read().decode("utf-8"))
                if remaining is not None and remaining.isdigit() and int(remaining) <= 1 and reset_at:
                    wait_s = max(2.0, float(reset_at) - time.time() + 1.5)
                    wait_s = min(wait_s, 70.0)
                    print(f"  [rate-limit] remaining={remaining}, sleeping {wait_s:.1f}s...")
                    time.sleep(wait_s)
                return data
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                retry_after = exc.headers.get("Retry-After")
                reset_at = exc.headers.get("X-RateLimit-Reset")
                if retry_after and retry_after.isdigit():
                    wait_s = float(retry_after) + 1.5
                elif reset_at and reset_at.isdigit():
                    wait_s = max(5.0, float(reset_at) - time.time() + 2.0)
                else:
                    wait_s = 15.0 * (attempt + 1)
                wait_s = min(wait_s, 75.0)
                print(f"  [rate-limit HTTP {exc.code}] sleeping {wait_s:.1f}s before retry...")
                time.sleep(wait_s)
                continue
            raise
        except (urllib.error.URLError, TimeoutError) as exc:
            if attempt + 1 < max_retries:
                time.sleep(3.0 * (attempt + 1))
                continue
            raise RuntimeError(f"GitHub API request failed: {exc}") from exc
    raise RuntimeError(f"Exceeded retries for {url}")


def _search_repositories(query: str, sort: str = "stars", per_page: int = 40, pages: int = 1) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for page in range(1, pages + 1):
        params = urllib.parse.urlencode(
            {
                "q": query,
                "sort": sort,
                "order": "desc",
                "per_page": per_page,
                "page": page,
            }
        )
        url = f"https://api.github.com/search/repositories?{params}"
        data = _github_get_json(url)
        batch = data.get("items", []) or []
        items.extend(batch)
        if len(batch) < per_page:
            break
        time.sleep(6.5 if not (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")) else 1.5)
    return items


def _run_git(args: List[str], cwd: Optional[Path] = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


def _is_ignored_path(rel_path: str) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    return any(p in IGNORED_PATH_PARTS for p in parts[:-1])


def _is_candidate_meta_acceptable(item: Dict[str, Any]) -> bool:
    full_name = str(item.get("full_name", "")).lower()
    desc = str(item.get("description") or "").lower()
    if full_name in EXCLUDED_EXACT_REPOS:
        return False
    if any(tok in full_name for tok in EXCLUDED_REPO_TOKENS):
        return False
    if any(tok in full_name or tok in desc for tok in EXCLUDED_TOOL_TOKENS):
        return False
    if item.get("fork") or item.get("archived") or item.get("disabled"):
        return False
    size_kb = int(item.get("size") or 0)
    if size_kb < 80 or size_kb > 150000:
        return False
    return True


def _probe_repo_tree(clone_url: str, tmp_dir: Path) -> Optional[Tuple[Path, List[str]]]:
    """Performs a fast treeless partial clone (no blobs) to list repository files."""
    if tmp_dir.exists():
        _rmtree_force(tmp_dir)
    proc = _run_git(
        ["clone", "--depth", "1", "--filter=blob:none", "--no-checkout", clone_url, str(tmp_dir)],
        timeout=45,
    )
    if proc.returncode != 0:
        _rmtree_force(tmp_dir)
        return None
    tree_proc = _run_git(["ls-tree", "-r", "--name-only", "HEAD"], cwd=tmp_dir, timeout=30)
    if tree_proc.returncode != 0:
        _rmtree_force(tmp_dir)
        return None
    paths = [p.strip() for p in tree_proc.stdout.splitlines() if p.strip() and not _is_ignored_path(p.strip())]
    return tmp_dir, paths


def _read_git_blob(repo_dir: Path, rel_path: str) -> str:
    proc = _run_git(["show", f"HEAD:{rel_path}"], cwd=repo_dir, timeout=25)
    if proc.returncode != 0:
        return ""
    return proc.stdout or ""


def _screen_firebase_repo(probe_dir: Path, paths: List[str]) -> Optional[Dict[str, Any]]:
    rules_candidates = [
        p
        for p in paths
        if p.lower().endswith(".rules")
        and "storage" not in Path(p).name.lower()
        and not any(part.lower() in ("test", "tests", "fixtures", "__tests__") for part in Path(p).parts[:-1])
    ]
    if not rules_candidates:
        return None

    client_files = [
        p
        for p in paths
        if Path(p).suffix.lower() in FIREBASE_CLIENT_EXTS
        and not p.lower().endswith(".d.ts")
    ]
    if len(client_files) < 5:
        return None

    valid_rules: List[Tuple[str, int]] = []
    for rp in rules_candidates[:6]:
        content = _read_git_blob(probe_dir, rp)
        if not content:
            continue
        lines = content.splitlines()
        is_firestore = "cloud.firestore" in content or ("match /" in content and "allow " in content)
        if is_firestore and "firebase.storage" not in content and len(lines) > 40:
            valid_rules.append((rp, len(lines)))
    if not valid_rules:
        return None

    functions_dirs = sorted(
        {
            str(Path(p).parts[0])
            for p in paths
            if len(Path(p).parts) >= 2
            and ("functions" in Path(p).parts[:-1])
            and Path(p).suffix.lower() in {".ts", ".js", ".py"}
        }
    )
    # Also capture exact functions dir path e.g. firebase/functions
    exact_func_dirs = sorted(
        {
            "/".join(Path(p).parts[: idx + 1])
            for p in paths
            for idx, part in enumerate(Path(p).parts[:-1])
            if part.lower() == "functions" and Path(p).suffix.lower() in {".ts", ".js", ".py"}
        }
    )
    client_dirs = sorted({Path(p).parts[0] for p in client_files if len(Path(p).parts) >= 2})[:8]
    firebase_json = [p for p in paths if Path(p).name == "firebase.json"]

    return {
        "stack": "firebase",
        "score": len(valid_rules) * 10 + (20 if exact_func_dirs else 0) + min(len(client_files), 50),
        "entry_paths": {
            "rules_files": [r[0] for r in valid_rules],
            "rules_line_counts": {r[0]: r[1] for r in valid_rules},
            "functions_dirs": exact_func_dirs or functions_dirs,
            "client_dirs": client_dirs,
            "firebase_json": firebase_json,
            "client_file_count": len(client_files),
        },
    }


_CREATE_POLICY_RE = re.compile(r"\bCREATE\s+POLICY\b", re.IGNORECASE)
_ENABLE_RLS_RE = re.compile(r"\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b", re.IGNORECASE)
_SUPABASE_HINT_RE = re.compile(r"(?:auth\.uid\s*\(|supabase|@supabase/)", re.IGNORECASE)


def _screen_sql_rls_repo(probe_dir: Path, paths: List[str]) -> Optional[Dict[str, Any]]:
    sql_files = [
        p
        for p in paths
        if p.lower().endswith(".sql")
        and not any(part.lower() in ("regress", "fixtures", "__tests__") for part in Path(p).parts[:-1])
    ]
    if not sql_files or len(sql_files) > 250:
        return None

    app_files = [
        p
        for p in paths
        if Path(p).suffix.lower() in SQL_APP_EXTS
        and not p.lower().endswith(".d.ts")
    ]
    if len(app_files) < 5:
        return None

    # Prioritize migrations / supabase / schema files
    def _sql_priority(p: str) -> Tuple[int, str]:
        lp = p.lower()
        if "migration" in lp or "supabase" in lp or "rls" in lp or "policy" in lp:
            return (0, p)
        if "schema" in lp or "db" in lp or "sql" in lp:
            return (1, p)
        return (2, p)

    sql_files_sorted = sorted(sql_files, key=_sql_priority)

    policy_files: List[str] = []
    rls_only_files: List[str] = []
    total_policies = 0
    total_rls_enables = 0
    is_supabase = any("supabase" in p.lower() for p in paths)

    for sp in sql_files_sorted[:25]:
        content = _read_git_blob(probe_dir, sp)
        if not content:
            continue
        p_count = len(_CREATE_POLICY_RE.findall(content))
        r_count = len(_ENABLE_RLS_RE.findall(content))
        if _SUPABASE_HINT_RE.search(content):
            is_supabase = True
        if p_count > 0:
            policy_files.append(sp)
            total_policies += p_count
        elif r_count > 0:
            rls_only_files.append(sp)
        total_rls_enables += r_count

    if total_policies == 0 and total_rls_enables == 0:
        return None
    # Require at least 1 CREATE POLICY so there are real policies to verify (not just empty ALTER TABLE)
    if total_policies < 1:
        return None

    if not is_supabase:
        for pkg_name in ("package.json", "requirements.txt", "pyproject.toml"):
            for p in paths:
                if Path(p).name == pkg_name:
                    if "supabase" in _read_git_blob(probe_dir, p).lower():
                        is_supabase = True
                        break
            if is_supabase:
                break

    stack = "supabase" if is_supabase else "postgres_rls"
    supabase_dirs = sorted(
        {
            "/".join(Path(p).parts[: idx + 1])
            for p in paths
            for idx, part in enumerate(Path(p).parts[:-1])
            if part.lower() == "supabase"
        }
    )
    app_dirs = sorted({Path(p).parts[0] for p in app_files if len(Path(p).parts) >= 2})[:8]

    return {
        "stack": stack,
        "score": total_policies * 5 + total_rls_enables * 2 + min(len(app_files), 50),
        "entry_paths": {
            "sql_files": (policy_files + rls_only_files)[:20],
            "total_sql_files": len(sql_files),
            "create_policy_count": total_policies,
            "enable_rls_count": total_rls_enables,
            "supabase_dirs": supabase_dirs,
            "app_dirs": app_dirs,
            "app_file_count": len(app_files),
        },
    }


def _shallow_clone_repo(clone_url: str, dest_dir: Path) -> str:
    """Clones repo with --depth 1 and returns HEAD commit_sha."""
    if dest_dir.exists():
        _rmtree_force(dest_dir)
    proc = _run_git(["clone", "--depth", "1", clone_url, str(dest_dir)], timeout=120)
    if proc.returncode != 0:
        _rmtree_force(dest_dir)
        raise RuntimeError(f"git clone failed for {clone_url}: {proc.stderr.strip()}")
    sha_proc = _run_git(["rev-parse", "HEAD"], cwd=dest_dir, timeout=15)
    if sha_proc.returncode != 0:
        raise RuntimeError(f"git rev-parse HEAD failed for {dest_dir}: {sha_proc.stderr.strip()}")
    return sha_proc.stdout.strip()


def _safe_dir_name(full_name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "__", full_name.replace("/", "__"))


def discover_and_clone(
    repo_dir: Path,
    manifest_path: Path,
    firebase_target: int = 14,
    sql_target: int = 13,
    top_up: bool = False,
) -> Dict[str, Any]:
    repo_dir.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_probe = repo_dir / "_probe_tmp"

    selected: List[Dict[str, Any]] = []
    seen_full_names: Set[str] = set()

    if top_up and manifest_path.exists():
        existing = json.loads(manifest_path.read_text(encoding="utf-8")).get("repos", [])
        for r in existing:
            fn = r.get("name", "")
            local_d = repo_dir / (r.get("local_dir") or _safe_dir_name(fn))
            if fn.lower() in EXCLUDED_EXACT_REPOS or not local_d.exists():
                if local_d.exists():
                    print(f"[prune] removing excluded non-app repo: {fn}")
                    _rmtree_force(local_d)
                continue
            selected.append(r)
            seen_full_names.add(fn)

    fb_existing = sum(1 for r in selected if r.get("stack") == "firebase")
    sql_existing = sum(1 for r in selected if r.get("stack") in ("supabase", "postgres_rls"))
    def _gather_candidates(queries: List[Tuple[str, str]], label: str) -> List[Dict[str, Any]]:
        pool: List[Dict[str, Any]] = []
        pool_seen: Set[str] = set()
        for q, sort in queries:
            print(f"[search:{label}] {q}")
            try:
                items = _search_repositories(q, sort=sort, per_page=35, pages=1)
            except Exception as exc:
                print(f"  [warn] search failed for '{q}': {exc}")
                continue
            for it in items:
                fn = it.get("full_name")
                if not fn or fn in pool_seen or fn in seen_full_names:
                    continue
                if not _is_candidate_meta_acceptable(it):
                    continue
                pool_seen.add(fn)
                pool.append(it)
            time.sleep(6.5 if not (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")) else 1.0)
        # Prefer active, starred real projects
        pool.sort(key=lambda x: (int(x.get("stargazers_count") or 0), int(x.get("size") or 0)), reverse=True)
        return pool

    def _collect_stack(
        candidates: List[Dict[str, Any]],
        target_count: int,
        stack_kind: str,
    ) -> int:
        count = 0
        for item in candidates:
            if count >= target_count:
                break
            full_name = item["full_name"]
            if full_name in seen_full_names:
                continue
            clone_url = item["clone_url"]
            print(f"[probe:{stack_kind}] {full_name} (stars={item.get('stargazers_count')}, size={item.get('size')}KB)")
            probed = _probe_repo_tree(clone_url, tmp_probe)
            if probed is None:
                print("  -> skip (probe clone failed)")
                continue
            probe_path, paths = probed
            screened = (
                _screen_firebase_repo(probe_path, paths)
                if stack_kind == "firebase"
                else _screen_sql_rls_repo(probe_path, paths)
            )
            _rmtree_force(tmp_probe)
            if screened is None:
                print("  -> skip (missing required rules/sql + app code criteria)")
                continue

            local_name = _safe_dir_name(full_name)
            dest = repo_dir / local_name
            try:
                sha = _shallow_clone_repo(clone_url, dest)
            except Exception as exc:
                print(f"  -> skip (full shallow clone failed: {exc})")
                continue

            seen_full_names.add(full_name)
            count += 1
            entry = {
                "name": full_name,
                "local_dir": local_name,
                "url": item["html_url"],
                "clone_url": clone_url,
                "commit_sha": sha,
                "default_branch": item.get("default_branch", "main"),
                "stack": screened["stack"],
                "stars": int(item.get("stargazers_count") or 0),
                "language": item.get("language"),
                "description": item.get("description") or "",
                "entry_paths": screened["entry_paths"],
            }
            selected.append(entry)
            print(f"  -> ACCEPTED [{count}/{target_count}] stack={entry['stack']} sha={sha[:10]}")

            # Checkpoint manifest incrementally
            _write_manifest(manifest_path, repo_dir, selected)
        return count

    fb_needed = max(0, firebase_target - fb_existing)
    sql_needed = max(0, sql_target - sql_existing)
    fb_got = fb_existing
    sql_got = sql_existing

    if fb_needed > 0:
        fb_candidates = _gather_candidates(FIREBASE_QUERIES, "firebase")
        print(f"Collected {len(fb_candidates)} Firebase candidate repos (need {fb_needed}). Screening...")
        fb_got += _collect_stack(fb_candidates, fb_needed, "firebase")

    if sql_needed > 0:
        sql_candidates = _gather_candidates(SQL_RLS_QUERIES, "sql_rls")
        print(f"Collected {len(sql_candidates)} SQL/RLS candidate repos (need {sql_needed}). Screening...")
        sql_got += _collect_stack(sql_candidates, sql_needed, "sql_rls")

    if tmp_probe.exists():
        _rmtree_force(tmp_probe)

    manifest = _write_manifest(manifest_path, repo_dir, selected)
    print(f"\nDone! Selected {len(selected)} repos (firebase={fb_got}, sql_rls={sql_got}). Manifest: {manifest_path}")
    return manifest


def _write_manifest(manifest_path: Path, repo_dir: Path, repos: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for r in repos:
        counts[r["stack"]] = counts.get(r["stack"], 0) + 1
    manifest = {
        "schema_version": 1,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repo_root_relative": os.path.relpath(repo_dir, ROOT_DIR).replace("\\", "/"),
        "total_repos": len(repos),
        "stack_counts": counts,
        "repos": repos,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def clone_from_manifest(repo_dir: Path, manifest_path: Path) -> None:
    """Re-hydrates local .benchmark_repos/ from an existing benchmark_manifest.json."""
    if not manifest_path.exists():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    repos = data.get("repos", [])
    repo_dir.mkdir(parents=True, exist_ok=True)
    for idx, entry in enumerate(repos, start=1):
        local_name = entry.get("local_dir") or _safe_dir_name(entry["name"])
        dest = repo_dir / local_name
        sha = entry.get("commit_sha")
        if dest.exists() and (dest / ".git").exists():
            cur_proc = _run_git(["rev-parse", "HEAD"], cwd=dest, timeout=15)
            if cur_proc.returncode == 0 and (not sha or cur_proc.stdout.strip() == sha):
                print(f"[{idx}/{len(repos)}] already present: {entry['name']} ({sha[:10] if sha else 'HEAD'})")
                continue
        print(f"[{idx}/{len(repos)}] cloning {entry['name']} -> {dest}")
        _shallow_clone_repo(entry["clone_url"], dest)
        if sha:
            chk = _run_git(["rev-parse", "HEAD"], cwd=dest, timeout=15)
            if chk.returncode == 0 and chk.stdout.strip() != sha:
                # Attempt fetching exact SHA if upstream moved
                fetch = _run_git(["fetch", "--depth", "1", "origin", sha], cwd=dest, timeout=60)
                if fetch.returncode == 0:
                    _run_git(["checkout", sha], cwd=dest, timeout=30)


def main() -> int:
    parser = argparse.ArgumentParser(description="Discover and clone real GitHub repos for MathGuard benchmarking.")
    parser.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO_DIR, help="Target clone directory (gitignored)")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST_PATH, help="Output manifest JSON path")
    parser.add_argument("--firebase-target", type=int, default=14, help="Number of Firebase repos to select")
    parser.add_argument("--sql-target", type=int, default=13, help="Number of Supabase/Postgres RLS repos to select")
    parser.add_argument("--from-manifest", action="store_true", help="Clone repos pinned in existing manifest")
    parser.add_argument("--top-up", action="store_true", help="Prune excluded repos from manifest and top up targets")
    args = parser.parse_args()

    if args.from_manifest:
        clone_from_manifest(args.repo_dir, args.manifest)
        return 0

    discover_and_clone(
        repo_dir=args.repo_dir,
        manifest_path=args.manifest,
        firebase_target=args.firebase_target,
        sql_target=args.sql_target,
        top_up=args.top_up,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
