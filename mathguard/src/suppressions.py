"""Auditable Inline Suppression Parser & Guardrails (`mathguard-allow`).

Parses `mathguard-allow: <category> reason="<why>"` comments on the same line
or immediately preceding line across Firestore `.rules`, Postgres `.sql`,
Dart, TypeScript/JavaScript, and Python files. Enforces strict reason requirements
and tracks all warnings and applied suppressions for CI JSON/SARIF audit logs.
"""

from dataclasses import dataclass, field
import os
import re
from typing import Dict, List, Optional, Sequence, Tuple, Union


MIN_REASON_LENGTH = 5

ALLOWED_SUPPRESSION_CATEGORIES = frozenset({
    "public-read",
    "mixed-public-private",
    "cross-layer",
    "public-endpoint",
    "compat",
})

_DIRECTIVE_RE = re.compile(
    r"\bmathguard-allow\b\s*:?\s*([a-zA-Z0-9_-]*)(.*)$",
    re.IGNORECASE,
)
_REASON_DQ_RE = re.compile(r'\breason\s*=\s*"((?:[^"\\]|\\.)*)"', re.IGNORECASE)
_REASON_SQ_RE = re.compile(r"\breason\s*=\s*'((?:[^'\\]|\\.)*)'", re.IGNORECASE)


@dataclass
class InlineSuppression:
    """Validated inline suppression annotation parsed from source comments."""

    file_path: str
    line_no: int
    category: str
    reason: str
    raw_line: str = ""
    comment_style: str = "slash"


@dataclass
class SuppressionWarning:
    """Audit warning when an inline suppression is malformed, missing a reason, or refused."""

    file_path: str
    line_no: int
    category: str
    message: str
    raw_line: str = ""


@dataclass
class FileSuppressionIndex:
    """Per-file map of valid inline suppressions and audit warnings."""

    file_path: str
    by_line: Dict[int, List[InlineSuppression]] = field(default_factory=dict)
    warnings: List[SuppressionWarning] = field(default_factory=list)
    directive_lines: set = field(default_factory=set)


def _extract_comment_segments(line: str, ext: str, in_block_comment: bool) -> Tuple[List[Tuple[str, str]], bool]:
    """Extracts comment texts from a source line outside quoted strings cleanly."""
    segments: List[Tuple[str, str]] = []
    n = len(line)
    i = 0
    in_quote: Optional[str] = None
    ext_l = ext.lower()
    use_hash = ext_l == ".py"
    use_dash = ext_l == ".sql"
    use_slash = ext_l != ".py" and ext_l != ".sql"

    if in_block_comment:
        end_idx = line.find("*/")
        if end_idx == -1:
            return [("block", line)], True
        segments.append(("block", line[:end_idx]))
        i = end_idx + 2
        in_block_comment = False

    while i < n:
        c = line[i]
        if in_quote:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == in_quote:
                in_quote = None
            i += 1
            continue

        if c in ("'", '"') or (c == "`" and use_slash):
            in_quote = c
            i += 1
            continue

        if use_hash and c == "#":
            segments.append(("hash", line[i + 1 :]))
            break
        if use_dash and line[i : i + 2] == "--":
            segments.append(("dash", line[i + 2 :]))
            break
        if (use_slash or use_dash) and line[i : i + 2] == "/*":
            end_idx = line.find("*/", i + 2)
            if end_idx == -1:
                segments.append(("block", line[i + 2 :]))
                in_block_comment = True
                break
            segments.append(("block", line[i + 2 : end_idx]))
            i = end_idx + 2
            continue
        if use_slash and line[i : i + 2] == "//":
            segments.append(("slash", line[i + 2 :]))
            break
        i += 1

    return segments, in_block_comment


def _extract_reason(tail: str) -> str:
    m_dq = _REASON_DQ_RE.search(tail)
    if m_dq:
        return m_dq.group(1).replace('\\"', '"').strip()
    m_sq = _REASON_SQ_RE.search(tail)
    if m_sq:
        return m_sq.group(1).replace("\\'", "'").strip()
    return ""


def parse_file_suppressions(
    file_path: str,
    lines: Optional[List[str]] = None,
) -> FileSuppressionIndex:
    """Parses all `mathguard-allow` directives and audit warnings in a source file."""
    index = FileSuppressionIndex(file_path=file_path)
    if lines is None:
        if not file_path or not os.path.isfile(file_path):
            return index
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                raw_text = f.read()
        except OSError:
            return index
        if "mathguard-allow" not in raw_text.lower():
            return index
        lines = raw_text.splitlines()
    elif not any("mathguard-allow" in ln.lower() for ln in lines):
        return index

    ext = os.path.splitext(file_path)[1].lower()
    in_block = False

    for ln_no, line in enumerate(lines, start=1):
        segs, in_block = _extract_comment_segments(line, ext, in_block)
        for style, comment_body in segs:
            dm = _DIRECTIVE_RE.search(comment_body)
            if not dm:
                continue
            index.directive_lines.add(ln_no)
            category = dm.group(1).strip().lower()
            tail = dm.group(2) or ""

            if not category or category not in ALLOWED_SUPPRESSION_CATEGORIES:
                index.warnings.append(
                    SuppressionWarning(
                        file_path=file_path,
                        line_no=ln_no,
                        category=category or "unknown",
                        message=(
                            f"Ignored `mathguard-allow` at {os.path.basename(file_path)}:{ln_no}: "
                            f"unsupported category '{category or ''}'. Supported: {', '.join(sorted(ALLOWED_SUPPRESSION_CATEGORIES))}."
                        ),
                        raw_line=line.strip(),
                    )
                )
                continue

            reason = _extract_reason(tail)
            if len(reason) < MIN_REASON_LENGTH:
                index.warnings.append(
                    SuppressionWarning(
                        file_path=file_path,
                        line_no=ln_no,
                        category=category,
                        message=(
                            f"Ignored `mathguard-allow: {category}` at {os.path.basename(file_path)}:{ln_no}: "
                            f"missing or too-short reason=\"...\" (minimum {MIN_REASON_LENGTH} characters required)."
                        ),
                        raw_line=line.strip(),
                    )
                )
                continue

            sup = InlineSuppression(
                file_path=file_path,
                line_no=ln_no,
                category=category,
                reason=reason,
                raw_line=line.strip(),
                comment_style=style,
            )
            index.by_line.setdefault(ln_no, []).append(sup)

    return index


def get_suppression_index(
    file_path: str,
    cache: Optional[Dict[str, FileSuppressionIndex]] = None,
) -> FileSuppressionIndex:
    """Cached wrapper around `parse_file_suppressions`."""
    norm = os.path.abspath(file_path) if file_path else ""
    if cache is not None and norm in cache:
        return cache[norm]
    idx = parse_file_suppressions(file_path)
    if cache is not None and norm:
        cache[norm] = idx
    return idx


def find_suppression_for_lines(
    index: FileSuppressionIndex,
    target_lines: Sequence[int],
    categories: Union[str, Sequence[str]],
) -> Optional[InlineSuppression]:
    """Finds a matching suppression on any target line or immediately preceding directive lines."""
    if isinstance(categories, str):
        cat_set = {categories.lower()}
    else:
        cat_set = {c.lower() for c in categories}

    candidate_lines: List[int] = []
    seen = set()
    for base_ln in target_lines:
        if not isinstance(base_ln, int) or base_ln < 1:
            continue
        if base_ln not in seen:
            seen.add(base_ln)
            candidate_lines.append(base_ln)
        prev = base_ln - 1
        # Check immediately preceding line and contiguous preceding mathguard-allow comment lines
        steps = 0
        while prev >= 1 and steps < 4:
            if prev not in seen:
                seen.add(prev)
                candidate_lines.append(prev)
            if prev not in index.directive_lines:
                break
            prev -= 1
            steps += 1

    for cln in candidate_lines:
        for sup in index.by_line.get(cln, []):
            if sup.category in cat_set:
                return sup
    return None
