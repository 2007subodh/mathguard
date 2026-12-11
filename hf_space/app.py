"""Hugging Face Spaces web pastebox & file uploader for MathGuard."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, List, Optional, Tuple

try:
    import spaces
except ImportError:  # Local testing without Hugging Face `spaces` package

    class _SpacesStub:
        @staticmethod
        def GPU(fn=None, **_kwargs):
            return fn if fn is not None else (lambda f: f)

    spaces = _SpacesStub()


@spaces.GPU
def _zerogpu_healthcheck() -> str:
    """Registers a @spaces.GPU symbol for Hugging Face ZeroGPU startup; Z3 runs on CPU."""
    return "ok"


MAX_TOTAL_BYTES = 150_000  # 150 KB cap for free-tier safety
SCAN_TIMEOUT_SEC = 25

EXAMPLE_FIRESTORE_OVERLAP = """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read: if request.auth != null && request.auth.uid == userId;
      allow update: if request.auth != null
        && request.auth.uid == userId
        && !request.resource.data.diff(resource.data).affectedKeys().hasAny(['subscriptionPlan']);
    }

    // Broad overlapping wildcard rule silently bypasses the stricter /users/{userId} rule!
    match /{document=**} {
      allow write: if true;
    }
  }
}
"""

EXAMPLE_SUPABASE_BUGGY = """CREATE TABLE public.orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  total_cents int NOT NULL
);

ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

-- Bug: USING (true) lets any user read everyone's orders
CREATE POLICY orders_select ON public.orders
  FOR SELECT USING (true);

-- Bug: SECURITY DEFINER without SET search_path
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  RETURN NEW;
END;
$$;
"""

EXAMPLE_SUPABASE_SAFE = """CREATE TABLE public.notes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  body text NOT NULL
);

ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY notes_owner_select ON public.notes
  FOR SELECT USING (auth.uid() = user_id);

CREATE POLICY notes_owner_insert ON public.notes
  FOR INSERT WITH CHECK (auth.uid() = user_id);

CREATE POLICY notes_owner_update ON public.notes
  FOR UPDATE USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

CREATE POLICY notes_owner_delete ON public.notes
  FOR DELETE USING (auth.uid() = user_id);
"""


def _detect_extension(code: str, mode: str) -> str:
    if mode == "Firestore (.rules)":
        return ".rules"
    if mode == "Supabase / PostgreSQL (.sql)":
        return ".sql"
    low = code.lower()
    if "service cloud.firestore" in low or "rules_version" in low or "match /databases/" in low:
        return ".rules"
    return ".sql"


def _format_markdown(data: dict[str, Any], tmp_dir: str) -> str:
    summary = data.get("summary") or {}
    total = summary.get("total_rules_checked", 0)
    safe = summary.get("safe_count", 0)
    critical = summary.get("critical_count", 0)
    unverified = summary.get("unverified_count", 0)
    errors = summary.get("error_count", 0)

    if critical > 0:
        header = f"## 🚨 PRE-DEPLOY GATE: BLOCKED ({critical} critical issue{'s' if critical != 1 else ''} found)"
    elif total == 0:
        header = "## ⚠️ No SQL/Firestore rules detected in input"
    elif unverified > 0 or errors > 0:
        header = f"## ⚠️ Completed with {unverified} unverified / {errors} errors"
    else:
        header = f"## ✅ PROVEN SAFE ({safe}/{total} rules mathematically proven safe by Z3)"

    lines = [
        header,
        "",
        "| Total Checked | Proven Safe | Critical Bugs | Unverified | Errors |",
        "|---:|---:|---:|---:|---:|",
        f"| {total} | {safe} | {critical} | {unverified} | {errors} |",
        "",
    ]

    findings = data.get("rule_findings") or []
    for idx, f in enumerate(findings, 1):
        fname = os.path.basename(f.get("file_path") or "input")
        table = f.get("table_name") or "-"
        op = f.get("operation") or "-"
        status = f.get("status") or "-"
        sev = f.get("severity") or "INFO"
        icon = "🚨" if sev == "CRITICAL" else ("⚠️" if sev in ("WARNING", "MEDIUM") else "✅")

        lines.append(f"### {idx}. {icon} `{table}` ({op}) — **{status}**")
        lines.append(f"- **File:** `{fname}` (line {f.get('line_no', '-')}) | **Solve time:** {f.get('solve_time_ms', 0):.1f} ms")
        if f.get("policy_sql"):
            lines.append(f"- **Rule:** `{f['policy_sql']}`")
        if f.get("classification_reason"):
            lines.append(f"- **Reason:** {f['classification_reason']}")
        if f.get("counterexample"):
            ce_json = json.dumps(f["counterexample"], indent=2)
            lines.append(f"- **Z3 Counterexample (Exploit Witness):**\n```json\n{ce_json}\n```")
        advice = f.get("fix_advice") or {}
        if advice.get("suggested_fix_code"):
            lines.append(f"- **Suggested Fix:**\n```\n{advice['suggested_fix_code']}\n```")
        lines.append("")

    if not findings and total == 0:
        lines.append("Tip: Paste a `CREATE TABLE` / `CREATE POLICY` SQL snippet or a `service cloud.firestore` `.rules` file, or upload `.sql` / `.rules` files.")

    return "\n".join(lines).replace(tmp_dir, ".")


def run_mathguard_scan(
    pasted_code: str,
    uploaded_files: Optional[List[Any]],
    mode: str = "Auto-detect",
) -> Tuple[str, str]:
    """Run mathguard check --no-replay --format json in an isolated temp dir."""
    pasted = (pasted_code or "").strip()
    files = uploaded_files or []

    if not pasted and not files:
        return "Please paste `.sql` / `.rules` code or upload at least one `.sql` / `.rules` file.", "{}"

    total_bytes = len(pasted.encode("utf-8"))
    if total_bytes > MAX_TOTAL_BYTES:
        return f"Input too large ({total_bytes} bytes). Max allowed in web demo is {MAX_TOTAL_BYTES} bytes.", "{}"

    with tempfile.TemporaryDirectory(prefix="mathguard_web_") as tmp_dir:
        tmp_path = Path(tmp_dir)

        if pasted:
            ext = _detect_extension(pasted, mode)
            target_name = "firestore.rules" if ext == ".rules" else "001_pasted.sql"
            (tmp_path / target_name).write_text(pasted, encoding="utf-8")

        for idx, file_obj in enumerate(files):
            src_path = Path(getattr(file_obj, "name", str(file_obj)))
            if not src_path.exists():
                continue
            size = src_path.stat().st_size
            total_bytes += size
            if total_bytes > MAX_TOTAL_BYTES:
                return f"Total uploaded size exceeds {MAX_TOTAL_BYTES} bytes limit.", "{}"
            safe_name = Path(src_path.name).name
            if not (safe_name.endswith(".sql") or safe_name.endswith(".rules")):
                return f"Unsupported file `{safe_name}`. Only `.sql` and `.rules` files are supported.", "{}"
            dest = tmp_path / safe_name
            if dest.exists():
                dest = tmp_path / f"{idx}_{safe_name}"
            shutil.copy2(src_path, dest)

        try:
            proc = subprocess.run(
                ["mathguard", "check", str(tmp_path), "--no-replay", "--format", "json"],
                capture_output=True,
                text=True,
                timeout=SCAN_TIMEOUT_SEC,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return f"Verification timed out after {SCAN_TIMEOUT_SEC}s. Run `pip install mathguard-gate` locally for large repos.", "{}"

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()

        if not stdout:
            return f"MathGuard returned no output (exit {proc.returncode}).\n\n```\n{stderr}\n```", "{}"

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return f"Could not parse JSON output (exit {proc.returncode}):\n\n```\n{stdout}\n{stderr}\n```", stdout

        md = _format_markdown(data, str(tmp_path))
        clean_json = json.dumps(data, indent=2).replace(str(tmp_path), ".").replace(tmp_path.as_posix(), ".")
        return md, clean_json


def build_demo():
    import gradio as gr

    with gr.Blocks(title="MathGuard — Z3 Security Gate for Supabase RLS & Firestore") as demo:
        gr.Markdown(
            """
# 🛡️ MathGuard — Z3 Pre-Deploy Security Gate
Paste **Supabase / PostgreSQL `.sql` migrations** or **`firestore.rules`** — or upload multiple `.sql` / `.rules` files — to mathematically verify them with **Z3 SMT** (`--no-replay`, 0 API keys).

Run full app-flow replay & backend scanning locally: `pip install mathguard-gate && mathguard check .` · [GitHub](https://github.com/2007subodh/mathguard)
            """.strip()
        )

        with gr.Row():
            btn_ex_fs = gr.Button("Example: Buggy Firestore Overlap", size="sm")
            btn_ex_sb_bad = gr.Button("Example: Buggy Supabase RLS", size="sm")
            btn_ex_sb_ok = gr.Button("Example: Safe Supabase RLS", size="sm")

        with gr.Row():
            with gr.Column(scale=1):
                mode = gr.Radio(
                    choices=["Auto-detect", "Supabase / PostgreSQL (.sql)", "Firestore (.rules)"],
                    value="Auto-detect",
                    label="Input Type (for pasted code)",
                )
                code_input = gr.Code(
                    label="Paste .sql or firestore.rules",
                    lines=16,
                    value=EXAMPLE_FIRESTORE_OVERLAP,
                )
                file_input = gr.File(
                    label="Or upload .sql / .rules file(s) (multiple migrations supported)",
                    file_count="multiple",
                    file_types=[".sql", ".rules"],
                )
                run_btn = gr.Button("Verify with Z3", variant="primary")

            with gr.Column(scale=1):
                result_md = gr.Markdown(label="Verification Result")
                with gr.Accordion("Raw JSON Output", open=False):
                    result_json = gr.Code(language="json", label="JSON")

        btn_ex_fs.click(
            lambda: (EXAMPLE_FIRESTORE_OVERLAP, "Firestore (.rules)"),
            outputs=[code_input, mode],
        )
        btn_ex_sb_bad.click(
            lambda: (EXAMPLE_SUPABASE_BUGGY, "Supabase / PostgreSQL (.sql)"),
            outputs=[code_input, mode],
        )
        btn_ex_sb_ok.click(
            lambda: (EXAMPLE_SUPABASE_SAFE, "Supabase / PostgreSQL (.sql)"),
            outputs=[code_input, mode],
        )

        run_btn.click(
            fn=run_mathguard_scan,
            inputs=[code_input, file_input, mode],
            outputs=[result_md, result_json],
        )

    return demo


if __name__ == "__main__":
    app = build_demo()
    app.launch()
