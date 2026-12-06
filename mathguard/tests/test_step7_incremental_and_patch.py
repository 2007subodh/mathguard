"""Tests for Step 7: Incremental `--changed-only` PR mode and closed-loop `mathguard_verify_patch` MCP tool."""

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from mathguard import main as cli_main
from mathguard.src.check_runner import run_check_analysis
from mathguard.src.emulator_runner import ensure_firestore_harness_ready
from mathguard.src.mcp_server import handle_jsonrpc_message


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}\n{proc.stdout}"
    return proc


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@mathguard.local")
    _git(repo, "config", "user.name", "MathGuard Test")


def _build_multi_layer_repo(repo: Path) -> None:
    """Creates a realistic multi-file repo with rules, two client files, and two backend files."""
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "firestore.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /notes/{noteId} {
      allow read, update, delete: if request.auth != null && request.auth.uid == resource.data.userId;
      allow create: if request.auth != null && request.auth.uid == request.resource.data.userId;
    }
    match /wallets/{walletId} {
      allow read: if request.auth != null && request.auth.uid == resource.data.userId;
      allow create: if request.auth != null && request.auth.uid == request.resource.data.userId;
      allow update: if request.auth != null && request.auth.uid == resource.data.userId
                    && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['balance']);
    }
  }
}
""",
        encoding="utf-8",
    )
    (repo / "client_notes.ts").write_text(
        """import { doc, setDoc } from 'firebase/firestore';
export async function createNote(db: any, uid: string, noteId: string) {
  await setDoc(doc(db, 'notes', noteId), { userId: uid, title: 'hello' });
}
""",
        encoding="utf-8",
    )
    (repo / "client_wallets.ts").write_text(
        """import { doc, getDoc } from 'firebase/firestore';
export async function readWallet(db: any, walletId: string) {
  return await getDoc(doc(db, 'wallets', walletId));
}
""",
        encoding="utf-8",
    )
    (repo / "functions").mkdir(exist_ok=True)
    (repo / "functions" / "safe_ep.ts").write_text(
        """import { onCall } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const updateBio = onCall(async (req) => {
  if (!req.auth) throw new Error('unauth');
  await admin.firestore().collection('notes').doc(req.auth.uid).update({ bio: req.data.bio });
  return { ok: true };
});
""",
        encoding="utf-8",
    )
    (repo / "functions" / "admin_wallet.ts").write_text(
        """import { onCall } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const creditWallet = onCall(async (req) => {
  if (!req.auth) throw new Error('unauth');
  await admin.firestore().collection('wallets').doc(req.auth.uid).update({ balance: 100 });
  return { ok: true };
});
""",
        encoding="utf-8",
    )
    (repo / "README.md").write_text("# Demo App\n", encoding="utf-8")


def test_changed_only_docs_and_css_noop_text_json_sarif(tmp_path: Path) -> None:
    repo = tmp_path / "docs_repo"
    _build_multi_layer_repo(repo)
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Branch with only docs & CSS changes
    _git(repo, "checkout", "-b", "pr-docs-only")
    (repo / "README.md").write_text("# Demo App\n\nUpdated docs.\n", encoding="utf-8")
    (repo / "styles.css").write_text("body { color: #111; }\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "docs and css only")

    t0 = time.perf_counter()
    proc_json = subprocess.run(
        [sys.executable, "-m", "mathguard.main", "check", str(repo), "--changed-only", "--base-ref", "main", "--format", "json"],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=30,
    )
    elapsed_json = time.perf_counter() - t0
    assert proc_json.returncode == 0, proc_json.stderr
    assert elapsed_json < 10.0  # includes python startup; check_runner itself is <50ms
    j_data = json.loads(proc_json.stdout)
    assert j_data["exit_code"] == 0
    assert j_data["summary"]["changed_only_summary"] == "changed_only: no relevant security/DB/client files modified"
    assert j_data["changed_only"]["mode"] == "no_relevant_changes"
    assert set(j_data["changed_only"]["changed_files"]) == {"README.md", "styles.css"}

    proc_sarif = subprocess.run(
        [sys.executable, "-m", "mathguard.main", "check", str(repo), "--changed-only", "--base-ref", "main", "--format", "sarif"],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc_sarif.returncode == 0, proc_sarif.stderr
    s_data = json.loads(proc_sarif.stdout)
    assert s_data["runs"][0]["results"] == []
    assert s_data["runs"][0]["properties"]["changedOnly"] is True
    assert s_data["runs"][0]["properties"]["changedOnlySummary"] == "changed_only: no relevant security/DB/client files modified"

    proc_text = subprocess.run(
        [sys.executable, "-m", "mathguard.main", "check", str(repo), "--changed-only", "--base-ref", "main"],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc_text.returncode == 0, proc_text.stderr
    assert "changed_only: no relevant security/DB/client files modified" in proc_text.stdout

    # In-process check must complete in well under 1s
    t_in = time.perf_counter()
    outcome = run_check_analysis([str(repo)], changed_only=True, base_ref="main")
    assert (time.perf_counter() - t_in) < 1.0
    assert outcome.exit_code == 0
    assert outcome.changed_only_summary == "changed_only: no relevant security/DB/client files modified"


def test_changed_only_client_only_scoping(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "client_repo"
    _build_multi_layer_repo(repo)
    # Introduce an untouched vulnerable backend endpoint AND an untouched broken rule to prove client-only doesn't re-verify untouched files
    (repo / "untouched.rules").write_text(
        """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /secrets/{id} {
      allow read, write: if true;
    }
  }
}
""",
        encoding="utf-8",
    )
    (repo / "functions" / "untouched_unauth.ts").write_text(
        """import { onRequest } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const leak = onRequest(async (req, res) => {
  await admin.firestore().collection('secrets').doc('x').set({ a: 1 });
  res.send('ok');
});
""",
        encoding="utf-8",
    )
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    _git(repo, "checkout", "-b", "pr-client-edit")
    (repo / "client_notes.ts").write_text(
        """import { doc, setDoc } from 'firebase/firestore';
export async function createNote(db: any, uid: string, noteId: string) {
  await setDoc(doc(db, 'notes', noteId), { userId: uid, title: 'updated' });
}
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "edit client_notes.ts")

    # Auto-detect GITHUB_BASE_REF
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    captured_flows: List[str] = []

    def fake_hybrid(verification_results=None, compat_flows=None, **kwargs):
        for fl in (compat_flows or []):
            captured_flows.append(fl.file_path.replace("\\", "/"))
            fl.replay_status = "COMPAT_PASS"
            fl.replay_details = "Allowed in mock emulator"

    import importlib
    for prefix in ("mathguard.src", "src"):
        try:
            mod = importlib.import_module(f"{prefix}.emulator_runner")
            monkeypatch.setattr(mod, "run_hybrid_emulator_pass", fake_hybrid)
        except ImportError:
            pass

    outcome = run_check_analysis([str(repo)], changed_only=True)
    assert outcome.changed_only is True
    assert outcome.changed_only_mode == "client_scoped"
    assert outcome.changed_only_base_ref == "main"
    assert outcome.results == []  # untouched rules NOT re-verified
    assert outcome.backend_report is None  # untouched backend NOT scanned
    assert captured_flows == ["client_notes.ts"]  # ONLY changed client file extracted
    assert outcome.exit_code == 0


def test_changed_only_backend_only_scoping(tmp_path: Path) -> None:
    repo = tmp_path / "backend_repo"
    _build_multi_layer_repo(repo)
    # Add an untouched vulnerable backend file and an untouched broken rule
    (repo / "functions" / "untouched_bad.ts").write_text(
        """import { onRequest } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const badEp = onRequest(async (req, res) => {
  await admin.firestore().collection('notes').doc('1').set({ x: 1 });
  res.send('ok');
});
""",
        encoding="utf-8",
    )
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Edit only functions/admin_wallet.ts to introduce a cross-layer or unauth bug
    _git(repo, "checkout", "-b", "pr-backend-edit")
    (repo / "functions" / "admin_wallet.ts").write_text(
        """import { onRequest } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const creditWalletOpen = onRequest(async (req, res) => {
  await admin.firestore().collection('wallets').doc(req.body.uid).update({ balance: req.body.amount });
  res.send('ok');
});
""",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "edit admin_wallet.ts")

    outcome = run_check_analysis([str(repo)], changed_only=True, base_ref="main", replay=False)
    assert outcome.changed_only is True
    assert outcome.changed_only_mode == "backend_scoped"
    assert outcome.results == []
    assert outcome.compat_flows == []
    assert outcome.backend_report is not None
    scanned_ep_files = {ep.file_path.replace("\\", "/") for ep in outcome.backend_report.endpoints}
    assert scanned_ep_files == {"functions/admin_wallet.ts"}
    assert "functions/untouched_bad.ts" not in scanned_ep_files
    assert outcome.backend_vuln_count >= 1
    assert outcome.exit_code == 1


def test_changed_only_rule_only_scoping_and_fallbacks(tmp_path: Path) -> None:
    repo = tmp_path / "rule_repo"
    _build_multi_layer_repo(repo)
    (repo / "extra_untouched.sql").write_text(
        """CREATE TABLE untouched_tbl (id uuid, user_id uuid);
ALTER TABLE untouched_tbl ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_open ON untouched_tbl FOR SELECT USING (true);
""",
        encoding="utf-8",
    )
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Add a new SQL migration with a vulnerable policy -> rule-only scope verifies only that file + affected compat/cross-layer
    _git(repo, "checkout", "-b", "pr-rule-edit")
    (repo / "002_orders.sql").write_text(
        """CREATE TABLE orders (id uuid PRIMARY KEY, user_id uuid, amount int);
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY orders_open ON orders FOR ALL USING (true);
""",
        encoding="utf-8",
    )
    _git(repo, "add", "002_orders.sql")
    _git(repo, "commit", "-m", "add buggy orders policy")

    outcome = run_check_analysis([str(repo)], changed_only=True, base_ref="main", replay=False)
    assert outcome.changed_only is True
    assert outcome.changed_only_mode == "rules_scoped"
    verified_files = {os.path.basename(r.file_path) for r in outcome.results}
    assert verified_files == {"002_orders.sql"}
    assert "extra_untouched.sql" not in verified_files
    assert outcome.critical_rule_count >= 1
    assert outcome.exit_code == 1

    # Fallback 1: lockfile change triggers full_fallback
    (repo / ".mathguard.yml").write_text("version: '1.0'\nrules: []\n", encoding="utf-8")
    _git(repo, "add", ".mathguard.yml")
    _git(repo, "commit", "-m", "update lockfile")
    fb_lock = run_check_analysis([str(repo)], changed_only=True, base_ref="main", replay=False, compat=False, backend=False)
    assert fb_lock.changed_only_mode == "full_fallback"
    assert {os.path.basename(r.file_path) for r in fb_lock.results} >= {"002_orders.sql", "extra_untouched.sql", "firestore.rules"}

    # Fallback 2: non-git directory falls back cleanly to full scan
    non_git = tmp_path / "plain_dir"
    non_git.mkdir()
    (non_git / "firestore.rules").write_text((repo / "firestore.rules").read_text(encoding="utf-8"), encoding="utf-8")
    fb_nongit = run_check_analysis([str(non_git)], changed_only=True, replay=False, compat=False, backend=False)
    assert fb_nongit.changed_only_mode == "full_fallback"
    assert len(fb_nongit.results) >= 1


def _sha256_tree(root: Path) -> Dict[str, str]:
    digests: Dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(root)).replace("\\", "/")
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


def test_mcp_live_verify_patch_roundtrip_safe_compat_broken_and_still_vulnerable(tmp_path: Path) -> None:
    """Live `mathguard mcp` stdio JSON-RPC round-trip covering safe, COMPAT_BROKEN, and still-vulnerable patches."""
    # 1. SQL/Supabase repo for deterministic live Z3 + compat round-trip (works even without external Firebase Emulator)
    sql_repo = tmp_path / "sql_app"
    sql_repo.mkdir()
    policy_file = sql_repo / "001_notes.sql"
    orig_sql = """CREATE TABLE notes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  is_verified boolean DEFAULT false,
  title text
);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_open ON notes FOR ALL TO authenticated USING (true) WITH CHECK (true);
"""
    policy_file.write_text(orig_sql, encoding="utf-8")
    (sql_repo / "notes_client.ts").write_text(
        """import { createClient } from '@supabase/supabase-js';
const supabase = createClient('https://x.supabase.co', 'anon');
export async function addNote(uid: string) {
  await supabase.from('notes').insert({ user_id: uid, is_verified: false, title: 'hello' });
}
""",
        encoding="utf-8",
    )

    before_hashes = _sha256_tree(sql_repo)

    safe_sql_patch = """CREATE TABLE notes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  is_verified boolean DEFAULT false,
  title text
);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_owner ON notes FOR ALL TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);
"""

    too_strict_sql_patch = """CREATE TABLE notes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  is_verified boolean DEFAULT false,
  title text
);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_too_strict ON notes FOR ALL TO authenticated
  USING (auth.uid() = user_id AND is_verified = true)
  WITH CHECK (auth.uid() = user_id AND is_verified = true);
"""

    still_vuln_sql_patch = """CREATE TABLE notes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  is_verified boolean DEFAULT false,
  title text
);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_still_open ON notes FOR ALL TO authenticated
  USING (auth.uid() IS NOT NULL)
  WITH CHECK (true);
"""

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "mathguard_verify_patch",
                "arguments": {
                    "target_path": str(sql_repo),
                    "file_path": "001_notes.sql",
                    "patched_content": safe_sql_patch,
                    "replay": True,
                    "compat": True,
                    "backend": False,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "mathguard_verify_patch",
                "arguments": {
                    "target_path": str(sql_repo),
                    "file_path": "001_notes.sql",
                    "patched_content": too_strict_sql_patch,
                    "replay": True,
                    "compat": True,
                    "backend": False,
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "mathguard_verify_patch",
                "arguments": {
                    "target_path": str(sql_repo),
                    "file_path": "001_notes.sql",
                    "patched_content": still_vuln_sql_patch,
                    "replay": True,
                    "compat": True,
                    "backend": False,
                },
            },
        },
    ]
    stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"

    proc = subprocess.run(
        [sys.executable, "-m", "mathguard.main", "mcp"],
        input=stdin_payload,
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert proc.returncode == 0, proc.stderr

    responses = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
    by_id = {msg["id"]: msg for msg in responses}
    assert set(by_id.keys()) == {1, 2, 3, 4, 5}

    tool_names = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert "mathguard_verify_patch" in tool_names

    # (a) Genuinely safe patch
    res_safe = by_id[3]["result"]
    assert res_safe["isError"] is False
    safe_sc = res_safe["structuredContent"]
    assert safe_sc["safe_to_apply"] is True
    assert safe_sc["disk_mutated"] is False
    assert safe_sc["after"]["exit_code"] == 0
    assert len(safe_sc["fixed_findings"]) >= 1
    assert safe_sc["remaining_findings"] == []
    assert safe_sc["newly_introduced_regressions"] == []

    # (b) Too-strict patch that breaks client app flow -> COMPAT_BROKEN regression
    res_strict = by_id[4]["result"]
    assert res_strict["isError"] is False
    strict_sc = res_strict["structuredContent"]
    assert strict_sc["safe_to_apply"] is False
    assert strict_sc["after"]["broken_compat_count"] >= 1
    compat_regs = [r for r in strict_sc["newly_introduced_regressions"] if r["layer"] == "compat"]
    assert len(compat_regs) >= 1
    assert compat_regs[0]["replay_status"] == "COMPAT_BROKEN"
    assert compat_regs[0]["replay_details"]

    # (c) Still-vulnerable patch -> counterexample details returned
    res_vuln = by_id[5]["result"]
    assert res_vuln["isError"] is False
    vuln_sc = res_vuln["structuredContent"]
    assert vuln_sc["safe_to_apply"] is False
    assert vuln_sc["after"]["critical_rule_count"] >= 1
    crit_entries = vuln_sc["remaining_findings"] + vuln_sc["newly_introduced_regressions"]
    assert any(e.get("counterexample") or e.get("counterexample_details") for e in crit_entries)

    # Zero disk mutation on original repo
    assert _sha256_tree(sql_repo) == before_hashes
    assert policy_file.read_text(encoding="utf-8") == orig_sql


def test_verify_patch_unified_diff_and_firestore_compat_regression(tmp_path: Path, monkeypatch) -> None:
    """Verifies unified diff application and Firestore COMPAT_BROKEN detection in mathguard_verify_patch."""
    fb_repo = tmp_path / "fb_app"
    fb_repo.mkdir()
    rules_path = fb_repo / "firestore.rules"
    orig_rules = """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /notes/{noteId} {
      allow read: if request.auth != null && request.auth.uid == resource.data.userId;
      allow create, update, delete: if true;
    }
  }
}
"""
    rules_path.write_text(orig_rules, encoding="utf-8")
    (fb_repo / "app.ts").write_text(
        """import { doc, setDoc } from 'firebase/firestore';
export async function saveNote(db: any, uid: string, noteId: string) {
  await setDoc(doc(db, 'notes', noteId), { userId: uid, title: 'hi' });
}
""",
        encoding="utf-8",
    )

    # Mock emulator pass deterministically if testing in-process: if rule denies create (`false`), mark COMPAT_BROKEN
    def fake_hybrid(verification_results=None, compat_flows=None, **kwargs):
        for r in (verification_results or []):
            if not r.is_safe:
                r.replay_status = "CONFIRMED_EXPLOIT"
        for fl in (compat_flows or []):
            rfile = getattr(fl, "rules_file", None)
            txt = Path(rfile).read_text(encoding="utf-8") if rfile and os.path.exists(rfile) else ""
            if "allow create: if false;" in txt and fl.operation == "create":
                fl.replay_status = "COMPAT_BROKEN"
                fl.replay_details = "PERMISSION_DENIED on create notes/doc"
            else:
                fl.replay_status = "COMPAT_PASS"
                fl.replay_details = "Allowed"

    import importlib
    for prefix in ("mathguard.src", "src"):
        try:
            mod = importlib.import_module(f"{prefix}.emulator_runner")
            monkeypatch.setattr(mod, "run_hybrid_emulator_pass", fake_hybrid)
        except ImportError:
            pass

    unified_patch = """--- a/firestore.rules
+++ b/firestore.rules
@@ -3,5 +3,7 @@
   match /databases/{database}/documents {
     match /notes/{noteId} {
       allow read: if request.auth != null && request.auth.uid == resource.data.userId;
-      allow create, update, delete: if true;
+      allow create: if false;
+      allow update, delete: if request.auth != null && request.auth.uid == resource.data.userId;
     }
   }
 }
"""
    resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "mathguard_verify_patch",
                "arguments": {
                    "target_path": str(fb_repo),
                    "file_path": "firestore.rules",
                    "patched_content": unified_patch,
                    "replay": True,
                    "compat": True,
                    "backend": False,
                },
            },
        }
    )
    assert resp is not None
    sc = resp["result"]["structuredContent"]
    assert sc["safe_to_apply"] is False
    assert any(r["layer"] == "compat" and r["replay_status"] == "COMPAT_BROKEN" for r in sc["newly_introduced_regressions"])
    assert rules_path.read_text(encoding="utf-8") == orig_rules


def test_action_yml_hyphenated_aliases_setuptools_and_workflow() -> None:
    import yaml

    action_text = (Path(ROOT_DIR) / "action.yml").read_text(encoding="utf-8")
    action_data = yaml.safe_load(action_text)
    inputs = action_data["inputs"]

    assert inputs["changed-only"]["default"] == "false"
    assert inputs["base-ref"]["default"] == ""
    assert "changed_only" in inputs and inputs["changed_only"]["default"] == ""
    assert "base_ref" in inputs and inputs["base_ref"]["default"] == ""

    install_step = next(st for st in action_data["runs"]["steps"] if st.get("name") == "Install MathGuard")
    assert "setuptools" in install_step["run"]
    assert "pip install --upgrade pip wheel setuptools" in install_step["run"]

    run_step = next(st for st in action_data["runs"]["steps"] if st.get("id") == "run_mathguard")
    assert "inputs.changed-only" in run_step["run"]
    assert "inputs.changed_only" in run_step["run"]
    assert "inputs.base-ref || inputs.base_ref" in run_step["run"]
    assert run_step["env"]["GITHUB_EVENT_BEFORE"] == "${{ github.event.before }}"

    wf_data = yaml.safe_load((Path(ROOT_DIR) / "examples" / "github-workflow-mathguard.yml").read_text(encoding="utf-8"))
    mg_step = next(st for st in wf_data["jobs"]["mathguard-gate"]["steps"] if st.get("id") == "mathguard")
    assert "changed-only" in mg_step["with"]
    assert "push" in str(mg_step["with"]["changed-only"])
    assert "pull_request" in str(mg_step["with"]["changed-only"])
    assert "base-ref" in mg_step["with"]


def test_changed_only_direct_push_to_main_vs_dirty_local_main(tmp_path: Path, monkeypatch) -> None:
    from mathguard.src.check_runner import detect_changed_files

    repo = tmp_path / "push_repo"
    _build_multi_layer_repo(repo)
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "c1 initial")
    sha_c1 = _git(repo, "rev-parse", "HEAD").stdout.strip()

    # Commit 2 on main: modify functions/admin_wallet.ts
    (repo / "functions" / "admin_wallet.ts").write_text(
        """import { onRequest } from 'firebase-functions/v2/https';
import * as admin from 'firebase-admin';
export const creditWalletOpen = onRequest(async (req, res) => {
  await admin.firestore().collection('wallets').doc(req.body.uid).update({ balance: req.body.amount });
  res.send('ok');
});
""",
        encoding="utf-8",
    )
    _git(repo, "add", "functions/admin_wallet.ts")
    _git(repo, "commit", "-m", "c2 backend change on main")
    sha_c2 = _git(repo, "rev-parse", "HEAD").stdout.strip()

    # Commit 3 on main: modify README.md only
    (repo / "README.md").write_text("# Updated on main\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "c3 docs change on main")

    # Simulate origin/main == HEAD (direct push onto main)
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    monkeypatch.delenv("GITHUB_BASE_REF", raising=False)

    # 1. Clean working tree on main with GITHUB_EVENT_BEFORE = c1 (multi-commit push c1..c3)
    monkeypatch.setenv("GITHUB_EVENT_BEFORE", sha_c1)
    diff_before = detect_changed_files(str(repo))
    assert diff_before["base_ref"] == sha_c1
    assert set(diff_before["changed_files"]) == {"README.md", "functions/admin_wallet.ts"}
    assert diff_before["mode"] == "backend_scoped"

    # 2. Clean working tree on main with all-zeros GITHUB_EVENT_BEFORE -> falls back to HEAD~1 (only README.md in c3)
    monkeypatch.setenv("GITHUB_EVENT_BEFORE", "0" * 40)
    diff_head1 = detect_changed_files(str(repo))
    assert diff_head1["base_ref"] == "HEAD~1"
    assert diff_head1["changed_files"] == ["README.md"]
    assert diff_head1["mode"] == "no_relevant_changes"

    # 3. Clean working tree on main with unset GITHUB_EVENT_BEFORE -> falls back to HEAD~1
    monkeypatch.delenv("GITHUB_EVENT_BEFORE", raising=False)
    diff_unset = detect_changed_files(str(repo))
    assert diff_unset["base_ref"] == "HEAD~1"
    assert diff_unset["mode"] == "no_relevant_changes"

    # 4. Dirty local main (uncommitted client_notes.ts edit) -> must scope ONLY to dirty working-tree file, NOT pull in HEAD~1!
    monkeypatch.setenv("GITHUB_EVENT_BEFORE", sha_c1)
    (repo / "client_notes.ts").write_text(
        """import { doc, setDoc } from 'firebase/firestore';
export async function createNote(db: any, uid: string, noteId: string) {
  await setDoc(doc(db, 'notes', noteId), { userId: uid, title: 'dirty local edit' });
}
""",
        encoding="utf-8",
    )
    diff_dirty = detect_changed_files(str(repo))
    assert diff_dirty["base_ref"] is None
    assert diff_dirty["changed_files"] == ["client_notes.ts"]
    assert diff_dirty["mode"] == "client_scoped"
    assert sha_c2 != sha_c1
