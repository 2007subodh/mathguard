"""Integration & Unit Tests for Prompt 5: Packaging, `check`, JSON/SARIF, Action, and MCP Server."""

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest
import yaml

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MATHGUARD_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES_DIR = os.path.join(MATHGUARD_DIR, "examples")

for _p in (ROOT_DIR, MATHGUARD_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mathguard import main as cli_main
from mathguard.src import mcp_server


def _patch_dual_module(monkeypatch, suffix: str, attr: str, value: Any) -> None:
    """Patches both mathguard.src.<suffix> and src.<suffix> consistently."""
    import importlib

    for prefix in ("mathguard.src", "src"):
        try:
            mod = importlib.import_module(f"{prefix}.{suffix}")
            monkeypatch.setattr(mod, attr, value)
        except ImportError:
            pass


# ---------------------------------------------------------------------------
# 1. Packaging & CLI Entry Point Tests
# ---------------------------------------------------------------------------

def test_pyproject_toml_and_console_entrypoints(tmp_path: Path) -> None:
    pyproject_path = Path(ROOT_DIR) / "pyproject.toml"
    assert pyproject_path.exists()
    content = pyproject_path.read_text(encoding="utf-8")
    assert 'mathguard = "mathguard.main:main"' in content
    for dep in ("z3-solver", "sqlglot", "pyyaml", "rich", "google-genai", "pytest"):
        assert dep in content

    # Create a dummy `src/` package inside cwd to ensure installed `mathguard` never collides with user repo `src/`
    user_src = tmp_path / "src"
    user_src.mkdir()
    (user_src / "__init__.py").write_text("# unrelated user project package\n", encoding="utf-8")

    # Test `python -m mathguard.main --help` and `mathguard --help` from external dir
    cmd_variants = [
        [sys.executable, "-m", "mathguard.main", "--help"],
        [sys.executable, os.path.join(ROOT_DIR, "main.py"), "--help"],
        [sys.executable, os.path.join(MATHGUARD_DIR, "main.py"), "--help"],
    ]
    mathguard_exe = shutil.which("mathguard")
    if mathguard_exe:
        cmd_variants.append([mathguard_exe, "--help"])

    for cmd in cmd_variants:
        proc = subprocess.run(
            cmd,
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"Failed entrypoint {cmd}: {proc.stderr}"
        assert "check" in proc.stdout
        assert "mcp" in proc.stdout


# ---------------------------------------------------------------------------
# 2. Pre-Deploy Gate (`check`) Exit Codes & Offline Graceful Degradation
# ---------------------------------------------------------------------------

def test_check_gate_safe_vs_buggy_exit_codes(tmp_path: Path) -> None:
    safe_rules = os.path.join(EXAMPLES_DIR, "06_safe_firestore_isolation.rules")
    buggy_rules = os.path.join(EXAMPLES_DIR, "05_buggy_firestore_leak.rules")
    buggy_sql = os.path.join(EXAMPLES_DIR, "01_buggy_tenant_leak.sql")

    assert cli_main.run_check([safe_rules], replay=False, compat=False, backend=False, output_format="json", output_path=str(tmp_path / "safe.json")) == 0
    assert cli_main.run_check([buggy_rules], replay=False, compat=False, backend=False, output_format="json", output_path=str(tmp_path / "buggy_rules.json")) == 1
    assert cli_main.run_check([buggy_sql], replay=False, compat=False, backend=False, output_format="json", output_path=str(tmp_path / "buggy_sql.json")) == 1

    safe_data = json.loads((tmp_path / "safe.json").read_text(encoding="utf-8"))
    assert safe_data["exit_code"] == 0
    assert safe_data["summary"]["critical_count"] == 0

    buggy_data = json.loads((tmp_path / "buggy_rules.json").read_text(encoding="utf-8"))
    assert buggy_data["exit_code"] == 1
    assert buggy_data["summary"]["critical_count"] >= 1


def test_check_gate_offline_degradation_and_strict_replay(tmp_path: Path, monkeypatch) -> None:
    # Repo with safe rules + client write flow + no critical rule issues
    (tmp_path / "firestore.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /notes/{noteId} {
      allow read, create, update, delete: if request.auth != null && request.auth.uid == resource.data.userId;
      allow create: if request.auth != null && request.auth.uid == request.resource.data.userId;
    }
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        """
import { doc, setDoc } from 'firebase/firestore';
export async function saveNote(db: any, uid: string, noteId: string) {
  await setDoc(doc(db, 'notes', noteId), { userId: uid, title: 'hi' });
}
""",
        encoding="utf-8",
    )

    _patch_dual_module(
        monkeypatch,
        "emulator_runner",
        "ensure_firestore_harness_ready",
        lambda **kwargs: (False, "Simulated missing Java runtime for offline CI"),
    )

    # Without --strict-replay: degrades cleanly with warning, does not crash or falsely pass replay
    out_graceful = tmp_path / "graceful.json"
    ec_graceful = cli_main.run_check(
        [str(tmp_path)],
        output_format="json",
        output_path=str(out_graceful),
    )
    data_graceful = json.loads(out_graceful.read_text(encoding="utf-8"))
    assert ec_graceful == 0
    assert data_graceful["summary"]["compat"]["skipped"] >= 1
    assert data_graceful["summary"]["replay_warning"]

    # With --strict-replay: fails gate because runtime was unavailable/skipped
    out_strict = tmp_path / "strict.json"
    ec_strict = cli_main.run_check(
        [str(tmp_path)],
        strict_replay=True,
        output_format="json",
        output_path=str(out_strict),
    )
    data_strict = json.loads(out_strict.read_text(encoding="utf-8"))
    assert ec_strict == 1
    assert data_strict["strict_replay_failed"] is True


def test_check_gate_blocks_backend_vulns_and_broken_compat(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "firestore.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /orders/{orderId} {
      allow read, create, update, delete: if request.auth != null && request.auth.uid == request.resource.data.userId;
    }
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "functions").mkdir()
    (tmp_path / "functions" / "index.ts").write_text(
        """
import { onRequest } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const unauthWriteOrder = onRequest(async (req, res) => {
  await admin.firestore().collection('orders').doc(req.body.id).set({ amount: req.body.amount });
  res.json({ ok: true });
});
""",
        encoding="utf-8",
    )

    out_backend = tmp_path / "backend_fail.json"
    ec_backend = cli_main.run_check(
        [str(tmp_path)],
        replay=False,
        compat=False,
        output_format="json",
        output_path=str(out_backend),
    )
    backend_data = json.loads(out_backend.read_text(encoding="utf-8"))
    assert ec_backend == 1
    assert backend_data["summary"]["backend"]["backend_findings"] >= 1

    # Mock broken compat flow while disabling backend -> gate still exits 1
    (tmp_path / "client.ts").write_text(
        """
export async function fetchOrder(db: any, id: string) {
  return await db.collection('orders').doc(id).get();
}
""",
        encoding="utf-8",
    )

    def fake_hybrid(verification_results=None, compat_flows=None, **kwargs):
        for fl in (compat_flows or []):
            fl.replay_status = "COMPAT_BROKEN"
            fl.replay_details = "PERMISSION_DENIED on read"

    _patch_dual_module(monkeypatch, "emulator_runner", "run_hybrid_emulator_pass", fake_hybrid)
    ec_compat = cli_main.run_check(
        [str(tmp_path)],
        replay=False,
        compat=True,
        backend=False,
        output_format="json",
        output_path=str(tmp_path / "compat_fail.json"),
    )
    compat_data = json.loads((tmp_path / "compat_fail.json").read_text(encoding="utf-8"))
    assert ec_compat == 1
    assert compat_data["summary"]["compat"]["broken"] >= 1


# ---------------------------------------------------------------------------
# 3. Clean Machine Output (`--format json` / `--format sarif` / `--output`)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "subcmd_args",
    [
        ["check", os.path.join(EXAMPLES_DIR, "06_safe_firestore_isolation.rules"), "--no-replay", "--no-compat", "--no-backend"],
        ["verify", os.path.join(EXAMPLES_DIR, "06_safe_firestore_isolation.rules")],
        ["review", os.path.join(EXAMPLES_DIR, "06_safe_firestore_isolation.rules"), "--non-interactive"],
    ],
)
def test_cli_json_stdout_purity_across_commands(subcmd_args) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "mathguard.main", *subcmd_args, "--format", "json"],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "\x1b[" not in proc.stdout
    parsed = json.loads(proc.stdout)
    assert parsed["tool"] == "mathguard"
    assert "summary" in parsed
    assert isinstance(parsed["rule_findings"], list)


def test_cli_sarif_schema_and_output_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "firestore.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /wallets/{docId} {
      allow read, write: if true;
    }
  }
}
""",
        encoding="utf-8",
    )
    (repo / "api.ts").write_text(
        """
import { onRequest } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const creditWallet = onRequest(async (req, res) => {
  await admin.firestore().collection('wallets').doc(req.body.id).update({ balance: req.body.amount });
  res.send('ok');
});
""",
        encoding="utf-8",
    )

    sarif_file = tmp_path / "out" / "mathguard.sarif"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mathguard.main",
            "check",
            str(repo),
            "--no-replay",
            "--no-compat",
            "--format",
            "sarif",
            "--output",
            str(sarif_file),
        ],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 1
    assert sarif_file.exists()
    assert "\x1b[" not in proc.stdout

    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    sarif_stdout = json.loads(proc.stdout)
    assert sarif == sarif_stdout
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    run0 = sarif["runs"][0]
    assert run0["tool"]["driver"]["name"] == "MathGuard"
    driver_rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
    assert len(run0["results"]) >= 2
    for res in run0["results"]:
        assert res["ruleId"] in driver_rule_ids
        loc = res["locations"][0]["physicalLocation"]
        assert "\\" not in loc["artifactLocation"]["uri"]
        assert loc["region"]["startLine"] >= 1
    assert run0["properties"]["criticalCount"] >= 1
    assert run0["properties"]["backendVulnCount"] >= 1


def test_discover_compat_backend_json_formats(tmp_path: Path) -> None:
    repo = tmp_path / "mini"
    repo.mkdir()
    (repo / "firestore.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /items/{itemId} {
      allow read, create, update, delete: if request.auth != null && request.auth.uid == resource.data.userId;
      allow create: if request.auth != null && request.auth.uid == request.resource.data.userId;
    }
  }
}
""",
        encoding="utf-8",
    )

    for cmd_args in (
        ["discover", str(repo), "--no-ai", "--no-replay", "--no-compat", "--no-backend"],
        ["backend", str(repo)],
        ["compat", str(repo)],
    ):
        proc = subprocess.run(
            [sys.executable, "-m", "mathguard.main", *cmd_args, "--format", "json"],
            cwd=ROOT_DIR,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert "\x1b[" not in proc.stdout
        parsed = json.loads(proc.stdout)
        assert parsed["tool"] == "mathguard"


# ---------------------------------------------------------------------------
# 4. Native Stdio MCP Server (`mathguard mcp`)
# ---------------------------------------------------------------------------

def test_mcp_stdio_roundtrip_and_tools(tmp_path: Path) -> None:
    safe_rules = os.path.join(EXAMPLES_DIR, "06_safe_firestore_isolation.rules")

    # Build a synthetic repo with an unambiguous critical write vulnerability for check + fix_plan
    repo = tmp_path / "mcp_repo"
    repo.mkdir()
    (repo / "firestore.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /wallets/{docId} {
      allow read, write: if true;
    }
  }
}
""",
        encoding="utf-8",
    )

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mathguard_verify_file", "arguments": {"file_path": safe_rules, "replay": False}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "mathguard_check", "arguments": {"path": str(repo), "replay": False, "compat": False, "backend": False}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "mathguard_fix_plan", "arguments": {"path": str(repo), "include_backend": False}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "nonexistent_tool", "arguments": {}}},
    ]
    stdin_payload = "\n".join(json.dumps(req) for req in requests) + "\n"

    proc = subprocess.run(
        [sys.executable, "-m", "mathguard.main", "mcp"],
        input=stdin_payload,
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr

    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    # Notification produces NO response -> exactly 6 JSON-RPC responses for ids 1..6
    assert len(lines) == 6
    by_id: Dict[int, Dict[str, Any]] = {}
    for ln in lines:
        msg = json.loads(ln)
        by_id[msg["id"]] = msg

    assert by_id[1]["result"]["serverInfo"]["name"] == "mathguard"
    tool_names = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert tool_names == {
        "mathguard_check",
        "mathguard_verify_file",
        "mathguard_fix_plan",
        "mathguard_verify_patch",
    }

    verify_safe = by_id[3]["result"]
    assert verify_safe["isError"] is False
    assert verify_safe["structuredContent"]["summary"]["critical_count"] == 0

    check_buggy = by_id[4]["result"]
    assert check_buggy["isError"] is False
    assert check_buggy["structuredContent"]["exit_code"] == 1
    assert check_buggy["structuredContent"]["summary"]["critical_count"] >= 1

    fix_plan = by_id[5]["result"]
    assert fix_plan["isError"] is False
    assert fix_plan["structuredContent"]["total_fixes"] >= 1
    assert fix_plan["structuredContent"]["fixes"][0]["suggested_fix_code"]

    assert by_id[6]["error"]["code"] == -32602


def test_mcp_content_length_framing() -> None:
    req = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
    in_buf = io.BytesIO(f"Content-Length: {len(req)}\r\n\r\n".encode("ascii") + req)
    out_buf = io.BytesIO()
    assert mcp_server.serve_stdio(in_stream=in_buf, out_stream=out_buf) == 0
    raw_out = out_buf.getvalue().decode("utf-8")
    assert raw_out.startswith("Content-Length:")
    _, body = raw_out.split("\r\n\r\n", 1)
    assert json.loads(body) == {"jsonrpc": "2.0", "id": 99, "result": {}}


# ---------------------------------------------------------------------------
# 5. GitHub Action & Example Workflow Schema Checks
# ---------------------------------------------------------------------------

def test_github_action_and_example_workflow_valid_yaml() -> None:
    action_data = yaml.safe_load((Path(ROOT_DIR) / "action.yml").read_text(encoding="utf-8"))
    assert action_data["runs"]["using"] == "composite"
    for inp in ("target", "command", "replay", "compat", "backend", "sarif-file", "lockfile", "changed-only", "base-ref", "changed_only", "base_ref"):
        assert inp in action_data["inputs"]
    for out_k in ("critical-count", "compat-broken-count", "sarif-file"):
        assert out_k in action_data["outputs"]
    steps_uses = [str(st.get("uses", "")) for st in action_data["runs"]["steps"]]
    assert any("actions/cache" in u for u in steps_uses)

    wf_path = Path(ROOT_DIR) / "examples" / "github-workflow-mathguard.yml"
    wf_data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    steps = wf_data["jobs"]["mathguard-gate"]["steps"]
    assert any("upload-sarif" in str(st.get("uses", "")) for st in steps)
    mg_step = next(st for st in steps if st.get("id") == "mathguard")
    assert "changed-only" in mg_step["with"]
    assert "base-ref" in mg_step["with"]


# ---------------------------------------------------------------------------
# 6. Stabilization Regression Tests: Nested .rules Line Numbers & Replay Metrics
# ---------------------------------------------------------------------------

def test_infer_result_line_no_nested_rules_beyond_15_lines(tmp_path: Path) -> None:
    from mathguard.src.ci_formatter import infer_result_line_no
    from mathguard.src.verifier import VerificationResult

    rules_file = tmp_path / "firestore.rules"
    lines = [
        "rules_version = '2';",
        "service cloud.firestore {",
        "  match /databases/{database}/documents {",
        "    match /accounts/{uid} {",
        "      allow read: if request.auth != null;",
        "      allow create: if request.auth != null && request.auth.uid == uid;",
        "      allow update: if request.auth != null && request.auth.uid == uid;",
        "    }",
        "    match /catalogs/{catId} {",
        "      function hasSafePayload(d) {",
        "        return d.get('nested', {}) == {};",
        "      }",
        *[f"      // spacing comment line {i}" for i in range(18)],
        "      allow create: if request.auth != null && hasSafePayload(request.resource.data);",
        "      allow update: if request.auth != null;",
        "      match /items/{itemId} {",
        "        allow read: if true;",
        *[f"        // child padding line {j}" for j in range(16)],
        "        allow create: if request.auth != null && request.resource.data.get('isPinned', false) == false;",
        "        allow delete: if request.auth != null;",
        "      }",
        "    }",
        "  }",
        "}",
    ]
    rules_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Find exact 1-based line numbers from source
    line_catalog_create = next(i for i, l in enumerate(lines, 1) if "hasSafePayload(request.resource.data)" in l)
    line_catalog_update = next(i for i, l in enumerate(lines, 1) if l.strip() == "allow update: if request.auth != null;")
    line_item_create = next(i for i, l in enumerate(lines, 1) if "get('isPinned', false) == false" in l)
    line_item_delete = next(i for i, l in enumerate(lines, 1) if l.strip() == "allow delete: if request.auth != null;")

    def _mk(table: str, op: str) -> VerificationResult:
        return VerificationResult(
            file_path=str(rules_file),
            table_name=table,
            target_type="Firestore Rule",
            policy_name=f"allow {op}",
            policy_sql="true",
            invariant_sql="true",
            is_safe=True,
            status="PROVEN SAFE (UNSAT)",
            solve_time_ms=1.0,
            operation=op,
        )

    cache: Dict[str, Any] = {}
    assert infer_result_line_no(_mk("/accounts/{uid}", "create"), cache) == 6
    assert infer_result_line_no(_mk("/catalogs/{catId}", "create"), cache) == line_catalog_create
    assert infer_result_line_no(_mk("/catalogs/{catId}", "update"), cache) == line_catalog_update
    assert infer_result_line_no(_mk("/catalogs/{catId}/items/{itemId}", "create"), cache) == line_item_create
    assert infer_result_line_no(_mk("/catalogs/{catId}/items/{itemId}", "delete"), cache) == line_item_delete


def test_replay_metrics_exclude_approved_public_read_in_json_and_check(tmp_path: Path, monkeypatch) -> None:
    from mathguard.src.check_runner import run_check_analysis
    from mathguard.src.ci_formatter import build_json_report
    from mathguard.src.policy_classifier import SEVERITY_APPROVED_PUBLIC_READ, SEVERITY_CRITICAL
    from mathguard.src.verifier import VerificationResult

    # 1. Direct build_json_report excludes SEVERITY_APPROVED_PUBLIC_READ from confirmed_exploit
    direct_results = [
        VerificationResult(
            file_path=str(tmp_path / "firestore.rules"),
            table_name="/feeds/{id}",
            target_type="Firestore Rule",
            policy_name="allow read",
            policy_sql="true",
            invariant_sql="request.auth != null",
            is_safe=False,
            status="BUG FOUND (SAT)",
            solve_time_ms=1.0,
            severity=SEVERITY_APPROVED_PUBLIC_READ,
            operation="read",
            replay_status="CONFIRMED_EXPLOIT",
        ),
        VerificationResult(
            file_path=str(tmp_path / "firestore.rules"),
            table_name="/secrets/{id}",
            target_type="Firestore Rule",
            policy_name="allow read",
            policy_sql="true",
            invariant_sql="request.auth != null",
            is_safe=False,
            status="BUG FOUND (SAT)",
            solve_time_ms=1.0,
            severity=SEVERITY_CRITICAL,
            operation="read",
            replay_status="CONFIRMED_EXPLOIT",
        ),
    ]
    report = build_json_report(command="check", target=str(tmp_path), exit_code=1, results=direct_results)
    assert report["summary"]["replay"]["confirmed_exploit"] == 1
    assert report["summary"]["replay"]["approved_public_replayed"] == 1

    # 2. End-to-end check_runner downgrades replay status on approved public reads after classify_results
    rules = tmp_path / "firestore.rules"
    rules.write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /catalog_tags/{tagId} {
      allow read: if true;
      allow write: if false;
    }
    match /open_vault/{docId} {
      allow read, write: if true;
    }
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / ".mathguard.yml").write_text(
        """version: '1.0'
rules:
- file: firestore.rules
  target: /catalog_tags/{tagId}
  operation: read
  approved: true
  access_pattern: public_read_owner_write
""",
        encoding="utf-8",
    )

    def fake_hybrid(verification_results=None, compat_flows=None, **kwargs):
        for r in (verification_results or []):
            if not r.is_safe:
                r.replay_status = "CONFIRMED_EXPLOIT"
                r.replay_details = "Allowed in emulator"

    _patch_dual_module(monkeypatch, "emulator_runner", "run_hybrid_emulator_pass", fake_hybrid)
    outcome = run_check_analysis([str(tmp_path)], replay=True, compat=False, backend=False)
    approved = [r for r in outcome.results if r.severity == SEVERITY_APPROVED_PUBLIC_READ]
    critical = [r for r in outcome.results if r.severity == SEVERITY_CRITICAL]
    assert approved and all(r.replay_status == "REPLAY_APPROVED_PUBLIC" for r in approved)
    assert critical and all(r.replay_status == "CONFIRMED_EXPLOIT" for r in critical)

    json_payload = build_json_report(
        command="check",
        target=str(tmp_path),
        exit_code=outcome.exit_code,
        results=outcome.results,
    )
    assert json_payload["summary"]["replay"]["confirmed_exploit"] == len(critical)
    assert json_payload["summary"]["replay"]["approved_public_replayed"] == len(approved)

