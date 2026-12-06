"""Shared Tree-sitter AST Parsing, Module Graph, and Symbol Resolution Utilities.

Provides unified Tree-sitter parser caching across TypeScript, TSX, JavaScript,
Python, and Dart, along with cross-file import/export resolution, transitive Admin SDK
taint propagation, test/seed file-role filtering, constant/enum resolution, and
cross-file backend call-graph tracing.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import hashlib
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:
    from tree_sitter_language_pack import get_parser as _ts_get_parser
except ImportError:  # pragma: no cover
    _ts_get_parser = None


_EXT_TO_LANG: Dict[str, str] = {
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".py": "python",
    ".dart": "dart",
    ".sql": "sql",
}

_PARSER_CACHE: Dict[str, Any] = {}

_TEST_DIR_SEGMENTS = {
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "e2e",
    "firestore-tests",
    "fixtures",
    "__mocks__",
}

_TEST_FILE_RE = re.compile(
    r"(?:\.(?:test|spec)|_test)\.[a-z0-9]+$|^test_[^/]+\.py$",
    re.IGNORECASE,
)

_SEED_FILE_RE = re.compile(
    r"(?:^|/)(?:scripts/[^/]*seed[^/]*|[^/]*seed[-_.]?(?:emulator|emulators|firestore|db|data)[^/]*|seed\.(?:ts|js|mjs|py))$",
    re.IGNORECASE,
)

_ADMIN_MODULE_RE = re.compile(
    r"^firebase-admin(?:/.*)?$|^firebase_admin(?:\..*)?$|^google\.cloud\.firestore$",
    re.IGNORECASE,
)

_ADMIN_CALL_SIGNAL_RE = re.compile(
    r"\badmin\.initializeApp\s*\(|\badmin\.firestore\s*\(|\bfirebase_admin\b|"
    r"\binitializeTestEnvironment\b|\bwithSecurityRulesDisabled\b",
    re.IGNORECASE,
)

_RESOLVE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".dart")


def lang_for_ext(ext_or_lang: str) -> Optional[str]:
    """Maps a file extension or language name to a Tree-sitter language identifier."""
    low = (ext_or_lang or "").lower().strip()
    if low in _EXT_TO_LANG:
        return _EXT_TO_LANG[low]
    if low in _EXT_TO_LANG.values():
        return low
    return None


def get_ts_parser(ext_or_lang: str) -> Any:
    """Returns a cached Tree-sitter Parser for the given extension or language."""
    lang = lang_for_ext(ext_or_lang)
    if not lang or _ts_get_parser is None:
        return None
    if lang not in _PARSER_CACHE:
        try:
            _PARSER_CACHE[lang] = _ts_get_parser(lang)
        except Exception:
            _PARSER_CACHE[lang] = None
    return _PARSER_CACHE[lang]


def parse_ast(source: str, ext_or_lang: str) -> Tuple[Any, bytes]:
    """Parses source string into `(root_node, source_bytes)` via Tree-sitter."""
    parser = get_ts_parser(ext_or_lang)
    src_bytes = source.encode("utf-8", errors="replace")
    if parser is None:
        return None, src_bytes
    try:
        tree = parser.parse(src_bytes)
        return tree.root_node, src_bytes
    except Exception:
        return None, src_bytes


def node_text(node: Any, src_bytes: bytes) -> str:
    """Extracts UTF-8 source slice for a Tree-sitter node."""
    if node is None:
        return ""
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def walk_tree(root: Any) -> Iterable[Any]:
    """Iterative pre-order DFS traversal over a Tree-sitter AST."""
    if root is None:
        return
    stack = [root]
    while stack:
        cur = stack.pop()
        yield cur
        children = cur.children
        if children:
            stack.extend(reversed(children))


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`"):
        return s[1:-1]
    return s


def is_test_or_seed_file(rel_path: str, content: str = "") -> bool:
    """True for unit test files, rule test suites, and emulator seed scripts."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    parts = [p.lower() for p in norm.split("/") if p]
    if any(seg in _TEST_DIR_SEGMENTS for seg in parts[:-1]):
        return True
    if parts and _TEST_FILE_RE.search(parts[-1]):
        return True
    if _SEED_FILE_RE.search(norm):
        return True
    if content and (
        "@firebase/rules-unit-testing" in content
        or "initializeTestEnvironment" in content
        or "withSecurityRulesDisabled" in content
    ):
        return True
    return False


@dataclass
class FunctionNodeInfo:
    """AST metadata for a function/method declaration in a repo source file."""

    name: str
    rel_path: str
    start_byte: int
    end_byte: int
    start_line: int  # 1-based
    params: List[str]
    body_text: str
    called_names: Set[str] = field(default_factory=set)


@dataclass
class ModuleASTInfo:
    """Extracted AST summary for a single source file."""

    rel_path: str
    ext: str
    imports: List[Tuple[str, Set[str], bool]] = field(default_factory=list)  # (module_spec, imported_symbols, is_type_only)
    exports: Set[str] = field(default_factory=set)
    functions: Dict[str, FunctionNodeInfo] = field(default_factory=dict)
    constants: Dict[str, str] = field(default_factory=dict)
    constant_maps: Dict[str, Dict[str, str]] = field(default_factory=dict)
    direct_admin_sdk: bool = False
    has_client_firebase_sdk: bool = False
    class_to_map_fields: Dict[str, Dict[str, str]] = field(default_factory=dict)


@dataclass
class RepoASTIndex:
    """Repository-wide AST symbol, import, constant, and Admin SDK graph."""

    repo_dir: str
    modules: Dict[str, ModuleASTInfo] = field(default_factory=dict)
    admin_tainted_files: Set[str] = field(default_factory=set)
    path_aliases: List[Tuple[str, List[str]]] = field(default_factory=list)
    resolved_imports: Dict[str, Dict[str, str]] = field(default_factory=dict)  # rel_path -> {local_sym: target_rel_path}
    resolved_file_deps: Dict[str, List[str]] = field(default_factory=dict)  # rel_path -> [target_rel_path]
    all_fn_names: Set[str] = field(default_factory=set)
    sym_resolution_cache: Dict[Tuple[str, str], Optional[str]] = field(default_factory=dict)

    def is_admin_file(self, rel_path: str) -> bool:
        norm = rel_path.replace("\\", "/")
        return norm in self.admin_tainted_files


def _load_tsconfig_aliases(repo_dir: str) -> List[Tuple[str, List[str]]]:
    """Loads TypeScript/JS path aliases (e.g., `@/*` -> `src/*`) from root and monorepo tsconfig/jsconfig."""
    aliases: List[Tuple[str, List[str]]] = []
    search_roots = [repo_dir]
    for sub in ("apps", "packages", "services", "web", "frontend", "backend", "api", "app"):
        sub_dir = os.path.join(repo_dir, sub)
        if not os.path.isdir(sub_dir):
            continue
        search_roots.append(sub_dir)
        if sub in ("apps", "packages", "services"):
            try:
                for entry in os.listdir(sub_dir):
                    cand = os.path.join(sub_dir, entry)
                    if os.path.isdir(cand):
                        search_roots.append(cand)
            except OSError:
                pass
    for root_dir in search_roots:
        rel_prefix = os.path.relpath(root_dir, repo_dir).replace("\\", "/")
        if rel_prefix == ".":
            rel_prefix = ""
        for cfg_name in ("tsconfig.json", "jsconfig.json"):
            cfg_path = os.path.join(root_dir, cfg_name)
            if not os.path.isfile(cfg_path):
                continue
            try:
                raw = open(cfg_path, "r", encoding="utf-8", errors="ignore").read()
                # Strip // and /* */ comments safely before JSON parse
                raw_no_comments = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", raw)
                raw_no_trailing = re.sub(r",\s*([}\]])", r"\1", raw_no_comments)
                data = json.loads(raw_no_trailing)
            except Exception:
                continue
            comp = data.get("compilerOptions") or {}
            base_url = str(comp.get("baseUrl") or ".").strip()
            paths = comp.get("paths") or {}
            if isinstance(paths, dict):
                for pat, targets in paths.items():
                    if not isinstance(targets, list):
                        continue
                    norm_targets = []
                    for t in targets:
                        joined = os.path.normpath(os.path.join(rel_prefix, base_url, str(t)) if rel_prefix else os.path.join(base_url, str(t))).replace("\\", "/")
                        if joined.startswith("./"):
                            joined = joined[2:]
                        norm_targets.append(joined)
                    aliases.append((str(pat), norm_targets))
    # Always include conventional Next.js fallback `@/*` -> `src/*` and `*` if not already defined
    if not any(pat.startswith("@/") for pat, _ in aliases):
        aliases.append(("@/*", ["src/*", "*"]))
    return aliases


def _extract_js_ts_module_info(rel_path: str, content: str, ext: str) -> ModuleASTInfo:
    info = ModuleASTInfo(rel_path=rel_path, ext=ext)
    root, src = parse_ast(content, ext)
    if root is None:
        return info

    def _collect_string_props(obj_node: Any) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for ch in obj_node.children:
            if ch.type == "pair":
                key_node = ch.child_by_field_name("key")
                val_node = ch.child_by_field_name("value")
                if key_node and val_node and val_node.type in ("string", "template_string"):
                    k = _unquote(node_text(key_node, src))
                    v = _unquote(node_text(val_node, src))
                    if k and v and "${" not in v:
                        out[k] = v
        return out

    def _record_fn(name: str, fn_node: Any, params_node: Any, start_node: Any = None) -> None:
        if not name:
            return
        sn = start_node or fn_node
        body_node = fn_node.child_by_field_name("body") or fn_node
        info.functions[name] = FunctionNodeInfo(
            name=name,
            rel_path=rel_path,
            start_byte=sn.start_byte,
            end_byte=sn.end_byte,
            start_line=sn.start_point[0] + 1,
            params=_extract_params(params_node),
            body_text=node_text(body_node, src),
        )

    def _extract_params(params_node: Any) -> List[str]:
        if params_node is None:
            return []
        params: List[str] = []
        for ch in walk_tree(params_node):
            if ch.type == "identifier" and ch.parent and ch.parent.type in (
                "formal_parameters",
                "required_parameter",
                "optional_parameter",
                "rest_pattern",
            ):
                params.append(node_text(ch, src))
        return params

    for node in walk_tree(root):
        ntype = node.type

        if ntype == "import_statement":
            raw_stmt = node_text(node, src).lstrip()
            is_type_only = raw_stmt.startswith("import type ")
            src_node = node.child_by_field_name("source")
            spec = _unquote(node_text(src_node, src)) if src_node else ""
            if not spec:
                continue
            syms: Set[str] = set()
            for ch in walk_tree(node):
                if ch.type == "import_specifier":
                    name_n = ch.child_by_field_name("name")
                    alias_n = ch.child_by_field_name("alias")
                    if alias_n:
                        syms.add(node_text(alias_n, src))
                    elif name_n:
                        syms.add(node_text(name_n, src))
                elif ch.type == "identifier" and ch.parent and ch.parent.type == "import_clause":
                    syms.add(node_text(ch, src))
                elif ch.type == "namespace_import":
                    for sub in ch.children:
                        if sub.type == "identifier":
                            syms.add(node_text(sub, src))
            info.imports.append((spec, syms, is_type_only))
            if not is_type_only and _ADMIN_MODULE_RE.match(spec):
                info.direct_admin_sdk = True
            elif not is_type_only and spec.startswith("firebase/"):
                info.has_client_firebase_sdk = True

        elif ntype == "export_statement":
            raw_stmt = node_text(node, src).lstrip()
            is_type_only = raw_stmt.startswith("export type ")
            src_node = node.child_by_field_name("source")
            spec = _unquote(node_text(src_node, src)) if src_node else ""
            if spec:
                syms: Set[str] = set()
                for ch in walk_tree(node):
                    if ch.type == "export_specifier":
                        name_n = ch.child_by_field_name("name")
                        alias_n = ch.child_by_field_name("alias")
                        if alias_n:
                            syms.add(node_text(alias_n, src))
                            info.exports.add(node_text(alias_n, src))
                        if name_n:
                            syms.add(node_text(name_n, src))
                            info.exports.add(node_text(name_n, src))
                info.imports.append((spec, syms, is_type_only))
                if not is_type_only and _ADMIN_MODULE_RE.match(spec):
                    info.direct_admin_sdk = True

        elif ntype == "call_expression":
            fn_node = node.child_by_field_name("function")
            fn_txt = node_text(fn_node, src).strip()
            if fn_txt == "require":
                args_n = node.child_by_field_name("arguments")
                if args_n:
                    for ch in args_n.children:
                        if ch.type == "string":
                            spec = _unquote(node_text(ch, src))
                            syms: Set[str] = set()
                            p = node.parent
                            if p and p.type == "variable_declarator":
                                nm_n = p.child_by_field_name("name")
                                if nm_n:
                                    if nm_n.type == "identifier":
                                        syms.add(node_text(nm_n, src))
                                    else:
                                        for sub in walk_tree(nm_n):
                                            if sub.type == "shorthand_property_identifier_pattern" or sub.type == "identifier":
                                                syms.add(node_text(sub, src))
                            info.imports.append((spec, syms, False))
                            if _ADMIN_MODULE_RE.match(spec):
                                info.direct_admin_sdk = True
                            elif spec.startswith("firebase/"):
                                info.has_client_firebase_sdk = True

        elif ntype == "function_declaration":
            name_n = node.child_by_field_name("name")
            if name_n:
                fn_name = node_text(name_n, src)
                _record_fn(fn_name, node, node.child_by_field_name("parameters"))
                if node.parent and node.parent.type == "export_statement":
                    info.exports.add(fn_name)

        elif ntype == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            while val_n is not None and val_n.type in (
                "as_expression",
                "satisfies_expression",
                "type_assertion",
                "parenthesized_expression",
            ):
                val_n = val_n.child_by_field_name("expression") or (val_n.children[0] if val_n.children else None)
            if name_n and name_n.type == "identifier" and val_n is not None:
                vname = node_text(name_n, src)
                if val_n.type in ("arrow_function", "function_expression", "function"):
                    _record_fn(vname, val_n, val_n.child_by_field_name("parameters"), start_node=node)
                elif val_n.type == "call_expression":
                    _record_fn(vname, val_n, None, start_node=node)
                elif val_n.type in ("string", "template_string"):
                    val_str = _unquote(node_text(val_n, src))
                    if "${" not in val_str:
                        info.constants[vname] = val_str
                elif val_n.type == "object":
                    cmap = _collect_string_props(val_n)
                    if cmap:
                        info.constant_maps[vname] = cmap
                if node.parent and node.parent.parent and node.parent.parent.type == "export_statement":
                    info.exports.add(vname)

        elif ntype == "enum_declaration":
            name_n = node.child_by_field_name("name")
            body_n = node.child_by_field_name("body")
            if name_n and body_n:
                ename = node_text(name_n, src)
                emap: Dict[str, str] = {}
                for ch in body_n.children:
                    if ch.type == "enum_assignment":
                        mname = ch.child_by_field_name("name")
                        mval = ch.child_by_field_name("value")
                        if mname and mval and mval.type in ("string", "template_string"):
                            emap[node_text(mname, src)] = _unquote(node_text(mval, src))
                if emap:
                    info.constant_maps[ename] = emap
                if node.parent and node.parent.type == "export_statement":
                    info.exports.add(ename)

    if _ADMIN_CALL_SIGNAL_RE.search(content):
        info.direct_admin_sdk = True
    if "db.getAll(" in content and ("firebase-functions" in content or rel_path.lower().startswith("functions/")):
        info.direct_admin_sdk = True
    return info


def _extract_py_module_info(rel_path: str, content: str) -> ModuleASTInfo:
    info = ModuleASTInfo(rel_path=rel_path, ext=".py")
    root, src = parse_ast(content, ".py")
    if root is None:
        return info

    def _calls_in_py(fn_node: Any) -> Set[str]:
        calls: Set[str] = set()
        for sub in walk_tree(fn_node):
            if sub.type == "call":
                f_n = sub.child_by_field_name("function")
                if f_n is not None:
                    ft = node_text(f_n, src).strip()
                    calls.add(ft.split(".")[-1] if "." in ft else ft)
        return calls

    for node in walk_tree(root):
        ntype = node.type
        if ntype == "import_statement":
            txt = node_text(node, src)
            for mod_m in re.finditer(r"\bimport\s+([a-zA-Z0-9_.]+)", txt):
                spec = mod_m.group(1)
                info.imports.append((spec, set(), False))
                if _ADMIN_MODULE_RE.match(spec):
                    info.direct_admin_sdk = True
        elif ntype == "import_from_statement":
            mod_n = node.child_by_field_name("module_name")
            spec = node_text(mod_n, src).strip() if mod_n else ""
            syms: Set[str] = set()
            for ch in node.children:
                if ch.type == "dotted_name" and ch is not mod_n:
                    syms.add(node_text(ch, src))
                elif ch.type == "aliased_import":
                    al = ch.child_by_field_name("alias") or ch.child_by_field_name("name")
                    if al:
                        syms.add(node_text(al, src))
            if spec:
                info.imports.append((spec, syms, False))
                if _ADMIN_MODULE_RE.match(spec):
                    info.direct_admin_sdk = True
        elif ntype == "function_definition":
            name_n = node.child_by_field_name("name")
            if name_n:
                fn_name = node_text(name_n, src)
                params_n = node.child_by_field_name("parameters")
                params = [
                    node_text(ch, src)
                    for ch in (walk_tree(params_n) if params_n else [])
                    if ch.type == "identifier" and ch.parent and ch.parent.type in ("parameters", "typed_parameter", "default_parameter", "typed_default_parameter")
                ]
                body_n = node.child_by_field_name("body") or node
                info.functions[fn_name] = FunctionNodeInfo(
                    name=fn_name,
                    rel_path=rel_path,
                    start_byte=node.start_byte,
                    end_byte=node.end_byte,
                    start_line=node.start_point[0] + 1,
                    params=params,
                    body_text=node_text(body_n, src),
                )
                info.exports.add(fn_name)
        elif ntype == "assignment" and node.parent and node.parent.type == "expression_statement" and node.parent.parent and node.parent.parent.type == "module":
            left_n = node.child_by_field_name("left")
            right_n = node.child_by_field_name("right")
            if left_n and left_n.type == "identifier" and right_n and right_n.type == "string":
                info.constants[node_text(left_n, src)] = _unquote(node_text(right_n, src))
    return info


def _extract_dart_module_info(rel_path: str, content: str) -> ModuleASTInfo:
    info = ModuleASTInfo(rel_path=rel_path, ext=".dart")
    root, src = parse_ast(content, ".dart")
    if root is None:
        return info

    # Extract class static consts + class toMap() fields using Dart AST
    for node in walk_tree(root):
        if node.type == "class_definition":
            cname_n = node.child_by_field_name("name")
            cname = node_text(cname_n, src) if cname_n else ""
            if not cname:
                continue
            cmap: Dict[str, str] = {}
            to_map_fields: Dict[str, str] = {}
            for sub in walk_tree(node):
                if sub.type == "initialized_identifier":
                    id_n = None
                    val_n = None
                    for ch in sub.children:
                        if ch.type == "identifier" and id_n is None:
                            id_n = ch
                        elif ch.type == "string_literal":
                            val_n = ch
                    if id_n and val_n:
                        cmap[node_text(id_n, src)] = _unquote(node_text(val_n, src))
                elif sub.type == "method_signature":
                    sig_txt = node_text(sub, src)
                    if "toMap" in sig_txt or "toJson" in sig_txt:
                        parent = sub.parent
                        if parent:
                            p_txt = node_text(parent, src)
                            for km in re.finditer(r"['\"]([a-zA-Z0-9_]+)['\"]\s*:\s*([^,\n}]+)", p_txt):
                                to_map_fields[km.group(1)] = km.group(2).strip()
            if cmap:
                info.constant_maps[cname] = cmap
            if to_map_fields:
                info.class_to_map_fields[cname] = to_map_fields
        elif node.type == "import_or_export":
            for ch in walk_tree(node):
                if ch.type == "string_literal":
                    spec = _unquote(node_text(ch, src))
                    if spec:
                        info.imports.append((spec, set(), False))
                    break
    return info


def _resolve_import_target(
    from_rel: str,
    spec: str,
    all_rel_paths: Set[str],
    path_aliases: List[Tuple[str, List[str]]],
) -> Optional[str]:
    """Resolves a relative, tsconfig-aliased, or Python module specifier to a repo file path."""
    if not spec:
        return None
    norm_from = from_rel.replace("\\", "/")
    base_dir = os.path.dirname(norm_from)

    def _probe_candidates(base_no_ext: str) -> Optional[str]:
        b = base_no_ext.replace("\\", "/").lstrip("./")
        if b in all_rel_paths:
            return b
        stem, existing_ext = os.path.splitext(b)
        if existing_ext in (".js", ".jsx", ".mjs", ".cjs"):
            for ts_ext in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx"):
                if f"{stem}{ts_ext}" in all_rel_paths:
                    return f"{stem}{ts_ext}"
        for ext in _RESOLVE_EXTS:
            if f"{b}{ext}" in all_rel_paths:
                return f"{b}{ext}"
        for ext in (".ts", ".tsx", ".js", ".jsx", ".py"):
            idx_name = "__init__.py" if ext == ".py" else f"index{ext}"
            cand = f"{b}/{idx_name}".lstrip("/")
            if cand in all_rel_paths:
                return cand
        return None

    if spec.startswith("."):
        joined = os.path.normpath(os.path.join(base_dir, spec)).replace("\\", "/")
        return _probe_candidates(joined)

    # Check tsconfig/jsconfig path aliases (e.g. @/lib/auth -> src/lib/auth or apps/web/lib/auth)
    for pat, targets in path_aliases:
        if pat.endswith("/*") and spec.startswith(pat[:-1]):
            suffix = spec[len(pat) - 1 :]
            for tgt in targets:
                cand_base = (tgt[:-1] + suffix) if tgt.endswith("/*") else (tgt + "/" + suffix)
                hit = _probe_candidates(cand_base)
                if hit:
                    return hit
        elif spec == pat:
            for tgt in targets:
                hit = _probe_candidates(tgt)
                if hit:
                    return hit

    # Ancestor sub-app fallback for `@/*` in monorepos (e.g. `apps/web/app/...` importing `@/lib/auth`)
    if spec.startswith("@/"):
        suffix = spec[2:]
        cur_dir = base_dir
        while cur_dir:
            for root_cand in (f"{cur_dir}/src/{suffix}", f"{cur_dir}/{suffix}"):
                hit = _probe_candidates(root_cand)
                if hit:
                    return hit
            if "/" not in cur_dir:
                break
            cur_dir = cur_dir.rsplit("/", 1)[0]

    # Dart package: imports (e.g. package:my_app/models/post.dart -> lib/models/post.dart)
    if norm_from.endswith(".dart") and spec.startswith("package:") and "/" in spec:
        pkg_rest = spec.split("/", 1)[1]
        hit = _probe_candidates(f"lib/{pkg_rest}")
        if hit:
            return hit

    # Python module imports (e.g. app.auth.deps -> app/auth/deps.py or local ancestor deps -> api/deps.py)
    if "." in spec and "/" not in spec:
        py_cand = _probe_candidates(spec.replace(".", "/"))
        if py_cand:
            return py_cand
    if "/" not in spec and norm_from.endswith(".py"):
        spec_rel = spec.replace(".", "/")
        cur_dir = base_dir
        while True:
            cand = f"{cur_dir}/{spec_rel}" if cur_dir else spec_rel
            hit = _probe_candidates(cand)
            if hit:
                return hit
            if not cur_dir:
                break
            cur_dir = cur_dir.rsplit("/", 1)[0] if "/" in cur_dir else ""
    return None


_AST_INDEX_CACHE: Dict[Tuple[str, bytes], RepoASTIndex] = {}
_MODULE_INFO_CACHE: Dict[Tuple[str, bytes], ModuleASTInfo] = {}


def build_repo_ast_index(repo_dir: str, files_content: Dict[str, str]) -> RepoASTIndex:
    """Builds a cached cross-file Tree-sitter AST index for Admin SDK taint, constants, and auth helpers."""
    norm_files: Dict[str, str] = {rp.replace("\\", "/"): txt for rp, txt in files_content.items()}
    h = hashlib.blake2b(digest_size=16)
    for rp in sorted(norm_files.keys()):
        h.update(rp.encode("utf-8", errors="replace"))
        h.update(b"\0")
        h.update(norm_files[rp].encode("utf-8", errors="replace"))
        h.update(b"\0")
    cache_key = (os.path.abspath(repo_dir), h.digest())
    cached = _AST_INDEX_CACHE.get(cache_key)
    if cached is not None:
        return cached

    all_rel_paths = set(norm_files.keys())
    aliases = _load_tsconfig_aliases(repo_dir)
    index = RepoASTIndex(repo_dir=repo_dir, path_aliases=aliases)

    for rel_path, content in norm_files.items():
        ext = os.path.splitext(rel_path)[1].lower()
        mod_digest = hashlib.blake2b(content.encode("utf-8", errors="replace"), digest_size=16).digest()
        mod_key = (rel_path, mod_digest)
        mod = _MODULE_INFO_CACHE.get(mod_key)
        if mod is None:
            if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
                mod = _extract_js_ts_module_info(rel_path, content, ext)
            elif ext == ".py":
                mod = _extract_py_module_info(rel_path, content)
            elif ext == ".dart":
                mod = _extract_dart_module_info(rel_path, content)
            else:
                mod = ModuleASTInfo(rel_path=rel_path, ext=ext)
            if len(_MODULE_INFO_CACHE) >= 4096:
                _MODULE_INFO_CACHE.clear()
            _MODULE_INFO_CACHE[mod_key] = mod
        index.modules[rel_path] = mod
        index.all_fn_names.update(mod.functions.keys())
        if mod.direct_admin_sdk:
            index.admin_tainted_files.add(rel_path)

    # Resolve imports to concrete repo files
    for rel_path, mod in index.modules.items():
        sym_map: Dict[str, str] = {}
        deps: List[str] = []
        for spec, syms, is_type in mod.imports:
            if is_type:
                continue
            target = _resolve_import_target(rel_path, spec, all_rel_paths, aliases)
            if target:
                deps.append(target)
                for s in syms:
                    sym_map[s] = target
        index.resolved_imports[rel_path] = sym_map
        index.resolved_file_deps[rel_path] = deps

    # Transitive Admin SDK propagation across module imports
    changed = True
    while changed:
        changed = False
        for rel_path, deps in index.resolved_file_deps.items():
            if rel_path in index.admin_tainted_files:
                continue
            mod = index.modules[rel_path]
            if mod.has_client_firebase_sdk:
                continue
            if any(dep in index.admin_tainted_files for dep in deps):
                index.admin_tainted_files.add(rel_path)
                changed = True

    if len(_AST_INDEX_CACHE) >= 32:
        _AST_INDEX_CACHE.clear()
    _AST_INDEX_CACHE[cache_key] = index
    return index


def collect_file_constants(
    ast_index: Optional[RepoASTIndex],
    rel_path: str,
) -> Tuple[Dict[str, str], Dict[str, Dict[str, str]], Dict[str, Dict[str, str]]]:
    """Returns `(scalar_constants, map_constants, class_to_map_fields)` visible in `rel_path`."""
    scalars: Dict[str, str] = {}
    maps: Dict[str, Dict[str, str]] = {}
    class_maps: Dict[str, Dict[str, str]] = {}
    if ast_index is None:
        return scalars, maps, class_maps

    norm = rel_path.replace("\\", "/")
    mod = ast_index.modules.get(norm)
    if mod is None:
        return scalars, maps, class_maps

    # Imported constants first, then local constants override
    for dep in ast_index.resolved_file_deps.get(norm, []):
        dmod = ast_index.modules.get(dep)
        if dmod:
            scalars.update(dmod.constants)
            for mk, mv in dmod.constant_maps.items():
                maps.setdefault(mk, {}).update(mv)
            class_maps.update(dmod.class_to_map_fields)

    # Also include repo-wide Dart static const maps (same package) when Dart file imports package:
    if mod.ext == ".dart":
        for other_mod in ast_index.modules.values():
            if other_mod.ext == ".dart":
                for mk, mv in other_mod.constant_maps.items():
                    maps.setdefault(mk, {}).update(mv)
                class_maps.update(other_mod.class_to_map_fields)

    scalars.update(mod.constants)
    for mk, mv in mod.constant_maps.items():
        maps.setdefault(mk, {}).update(mv)
    class_maps.update(mod.class_to_map_fields)
    return scalars, maps, class_maps


def resolve_call_graph_body(
    ast_index: Optional[RepoASTIndex],
    rel_path: str,
    body_text: str,
    max_depth: int = 6,
) -> str:
    """Collects transitive callee function bodies (local and imported) invoked from `body_text`."""
    if ast_index is None or not body_text:
        return body_text

    norm = rel_path.replace("\\", "/")
    collected: List[str] = [body_text]
    visited: Set[Tuple[str, str]] = set()
    enqueued: Set[Tuple[str, str]] = set()
    queue: deque[Tuple[str, str, int]] = deque()

    def _resolve_sym_file(start_file: str, sym: str, hops: int = 0, seen_files: Optional[Set[str]] = None) -> Optional[str]:
        if sym not in ast_index.all_fn_names:
            return None
        ckey = (start_file, sym)
        if hops == 0 and ckey in ast_index.sym_resolution_cache:
            return ast_index.sym_resolution_cache[ckey]
        if hops > 4:
            return None
        seen = seen_files if seen_files is not None else set()
        if start_file in seen:
            return None
        seen.add(start_file)
        smod = ast_index.modules.get(start_file)
        res: Optional[str] = None
        if smod and sym in smod.functions:
            res = start_file
        else:
            sym_imports = ast_index.resolved_imports.get(start_file, {})
            if sym in sym_imports:
                res = _resolve_sym_file(sym_imports[sym], sym, hops + 1, seen)
            else:
                for df in ast_index.resolved_file_deps.get(start_file, []):
                    hit = _resolve_sym_file(df, sym, hops + 1, seen)
                    if hit:
                        res = hit
                        break
        if hops == 0:
            ast_index.sym_resolution_cache[ckey] = res
        return res

    def _enqueue_calls(cur_file: str, txt: str, depth: int) -> None:
        if depth >= max_depth:
            return
        cur_mod = ast_index.modules.get(cur_file)
        sym_imports = ast_index.resolved_imports.get(cur_file, {})
        seen_cnames: Set[str] = set()
        for m in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^;()>{}]{1,80}>\s*)?\(", txt):
            cname = m.group(1)
            if cname in seen_cnames or cname not in ast_index.all_fn_names:
                continue
            seen_cnames.add(cname)
            target_file = _resolve_sym_file(cur_file, cname)
            if target_file:
                k = (target_file, cname)
                if k not in enqueued and k not in visited:
                    enqueued.add(k)
                    queue.append((target_file, cname, depth + 1))
        # Also resolve middleware/callback identifiers passed by reference (e.g., router.post('/x', requireAdmin, handler))
        for m in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]{2,})\b", txt):
            cname = m.group(1)
            if cname in seen_cnames or cname not in ast_index.all_fn_names:
                continue
            if (cur_mod and cname in cur_mod.functions) or cname in sym_imports:
                seen_cnames.add(cname)
                target_file = _resolve_sym_file(cur_file, cname)
                if target_file:
                    k = (target_file, cname)
                    if k not in enqueued and k not in visited:
                        enqueued.add(k)
                        queue.append((target_file, cname, depth + 1))

    _enqueue_calls(norm, body_text, 0)
    while queue:
        f_path, fn_name, depth = queue.popleft()
        key = (f_path, fn_name)
        if key in visited:
            continue
        visited.add(key)
        mod = ast_index.modules.get(f_path)
        if not mod or fn_name not in mod.functions:
            continue
        fn_info = mod.functions[fn_name]
        collected.append(f"/* helper {f_path}:{fn_name} */\n{fn_info.body_text}")
        _enqueue_calls(f_path, fn_info.body_text, depth)

    return "\n".join(collected)


_SCOPED_IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "dist",
    ".next",
    ".pytest_cache",
    ".idea",
    ".vscode",
    ".cache",
    "coverage",
    ".gemini",
    ".dart_tool",
    ".gradle",
    "Pods",
}


def collect_scoped_files_content(
    repo_dir: str,
    seed_rel_paths: Iterable[str],
    max_depth: int = 6,
    max_file_bytes: int = 450 * 1024,
) -> Dict[str, str]:
    """Reads only `seed_rel_paths` and their transitive local imports up to `max_depth` hops."""
    abs_repo = os.path.abspath(repo_dir)
    all_rel_paths: Set[str] = set()
    for root, dirs, files in os.walk(abs_repo):
        dirs[:] = [d for d in dirs if d not in _SCOPED_IGNORED_DIRS and not d.startswith(".")]
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            if ext not in _RESOLVE_EXTS:
                continue
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, abs_repo).replace("\\", "/")
            all_rel_paths.add(rel)

    aliases = _load_tsconfig_aliases(abs_repo)
    files_content: Dict[str, str] = {}
    queue: deque[Tuple[str, int]] = deque()
    seen: Set[str] = set()

    for raw_seed in seed_rel_paths:
        s_str = str(raw_seed or "")
        if s_str and os.path.isabs(s_str):
            try:
                s_str = os.path.relpath(s_str, abs_repo)
            except ValueError:
                continue
        norm_seed = s_str.replace("\\", "/").lstrip("./")
        if norm_seed and norm_seed not in seen:
            seen.add(norm_seed)
            queue.append((norm_seed, 0))

    while queue:
        rel_path, depth = queue.popleft()
        fpath = os.path.join(abs_repo, rel_path)
        if not os.path.isfile(fpath):
            continue
        try:
            if os.path.getsize(fpath) > max_file_bytes:
                continue
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read()
        except OSError:
            continue

        files_content[rel_path] = raw
        if depth >= max_depth:
            continue

        ext = os.path.splitext(rel_path)[1].lower()
        mod_digest = hashlib.blake2b(raw.encode("utf-8", errors="replace"), digest_size=16).digest()
        mod_key = (rel_path, mod_digest)
        mod = _MODULE_INFO_CACHE.get(mod_key)
        if mod is None:
            if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
                mod = _extract_js_ts_module_info(rel_path, raw, ext)
            elif ext == ".py":
                mod = _extract_py_module_info(rel_path, raw)
            elif ext == ".dart":
                mod = _extract_dart_module_info(rel_path, raw)
            else:
                mod = ModuleASTInfo(rel_path=rel_path, ext=ext)
            if len(_MODULE_INFO_CACHE) >= 4096:
                _MODULE_INFO_CACHE.clear()
            _MODULE_INFO_CACHE[mod_key] = mod

        for spec, _, is_type in mod.imports:
            if is_type:
                continue
            target = _resolve_import_target(rel_path, spec, all_rel_paths, aliases)
            if target and target not in seen:
                seen.add(target)
                queue.append((target, depth + 1))

    return files_content
