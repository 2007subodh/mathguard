"""Release-hygiene, PyPI packaging, Marketplace Action, and secret-safety tests (Step 8)."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile

import pytest
import yaml

ROOT_DIR = Path(__file__).resolve().parents[2]


def test_version_flag_matches_pyproject() -> None:
    pyproject_text = (ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.1.3"' in pyproject_text
    assert '"tree-sitter-language-pack>=0.6.0,<2.0.0"' in pyproject_text
    assert 'license = { text = "MIT" }' in pyproject_text

    proc = subprocess.run(
        [sys.executable, "-m", "mathguard.main", "--version"],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    assert "0.1.3" in proc.stdout

    from mathguard.src.ast_utils import get_ts_parser
    for lang in ("typescript", "tsx", "javascript", "python", "dart"):
        assert get_ts_parser(lang) is not None, f"Tree-sitter parser failed to load for {lang}"


def test_gitignore_env_example_and_benchmark_anonymization() -> None:
    gi = (ROOT_DIR / ".gitignore").read_text(encoding="utf-8")
    for required in (
        ".env",
        ".env.*",
        "!.env.example",
        "dist/",
        "build/",
        "*.egg-info/",
        "**/node_modules/",
        ".mathguard_cache/**/node_modules/",
        "*.sarif",
        "*.log",
        ".benchmark_repos/",
        "__pycache__/",
        ".pytest_cache/",
        ".venv/",
        "venv/",
    ):
        assert required in gi, f"Missing '{required}' in .gitignore"

    env_ex = (ROOT_DIR / ".env.example").read_text(encoding="utf-8")
    assert "GEMINI_API_KEY=" in env_ex
    assert "OPENROUTER_API_KEY=" in env_ex
    for ln in env_ex.splitlines():
        s = ln.strip()
        if s and not s.startswith("#") and "=" in s:
            _, val = s.split("=", 1)
            assert val.strip() == "", f".env.example must not contain non-empty key value: {s}"

    for md_path in (ROOT_DIR / "benchmarks").glob("*.md"):
        txt = md_path.read_text(encoding="utf-8")
        assert "giggle_loop" not in txt.lower(), f"Private app name leaked in {md_path.name}"
        assert "giggleloop" not in txt.lower(), f"Private app name leaked in {md_path.name}"


def test_action_yml_marketplace_branding_and_step_summary() -> None:
    action_text = (ROOT_DIR / "action.yml").read_text(encoding="utf-8")
    action_data = yaml.safe_load(action_text)
    assert action_data["branding"] == {"icon": "shield", "color": "green"}

    run_step = next(st for st in action_data["runs"]["steps"] if st.get("id") == "run_mathguard")
    assert "GITHUB_STEP_SUMMARY" in run_step["run"]
    assert "Rules Checked" in run_step["run"]
    assert "Critical Rule Bugs" in run_step["run"]


def test_find_outreach_targets_read_only_json() -> None:
    bench_json = ROOT_DIR / "benchmarks" / "benchmark_step6.json"
    if not bench_json.is_file():
        pytest.skip("benchmarks/benchmark_step6.json not present")

    proc = subprocess.run(
        [sys.executable, str(ROOT_DIR / "benchmarks" / "find_outreach_targets.py"), "--limit", "5", "--format", "json"],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    items = json.loads(proc.stdout)
    assert len(items) == 5
    for it in items:
        assert ".benchmark_repos" not in it["file_line"]
        assert it["repo"]
        assert it["title"]
        assert it["fix_advice"]


def test_built_sdist_and_wheel_exclude_secrets_and_caches(tmp_path: Path) -> None:
    """Builds wheel & sdist (or inspects build output) and verifies zero .env / node_modules / .benchmark_repos leak."""
    try:
        import build  # noqa: F401
    except ImportError:
        pytest.skip("python `build` package not installed")

    out_dir = tmp_path / "dist"
    proc = subprocess.run(
        [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(out_dir), str(ROOT_DIR)],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, f"python -m build failed:\n{proc.stderr}\n{proc.stdout}"

    wheels = list(out_dir.glob("*.whl"))
    sdists = list(out_dir.glob("*.tar.gz"))
    assert len(wheels) == 1
    assert len(sdists) == 1

    forbidden_fragments = (
        "node_modules/",
        ".benchmark_repos/",
        "__pycache__/",
        ".pytest_cache/",
        ".sarif",
    )

    def _assert_clean_member(member_name: str, archive_label: str) -> None:
        norm_n = "/" + member_name.lstrip("/")
        base = os.path.basename(norm_n)
        assert base != ".env", f"Secret .env packaged in {archive_label}: {member_name}"
        assert not (base.startswith(".env.") and base != ".env.example"), (
            f"Secret {base} packaged in {archive_label}: {member_name}"
        )
        for frag in forbidden_fragments:
            assert frag not in norm_n, f"Forbidden artifact '{frag}' packaged in {archive_label}: {member_name}"

    with zipfile.ZipFile(wheels[0], "r") as zf:
        whl_names = [n.replace("\\", "/") for n in zf.namelist()]
        assert any(n.endswith("mathguard/main.py") for n in whl_names)
        assert any(n.endswith("runner.mjs") for n in whl_names)
        for n in whl_names:
            _assert_clean_member(n, "wheel")

    with tarfile.open(sdists[0], "r:gz") as tf:
        sdist_names = [m.name.replace("\\", "/") for m in tf.getmembers()]
        assert any(n.endswith("/pyproject.toml") for n in sdist_names)
        assert any(n.endswith("/.env.example") for n in sdist_names)
        for n in sdist_names:
            _assert_clean_member(n, "sdist")
