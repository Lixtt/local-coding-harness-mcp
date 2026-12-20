"""AST & Multi-Language Structural Code Outline / RepoMap Extractor (`code_outline`)."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from .config import LIMITS
from .encoding import decode_text_bytes
from .notebook import parse_ipynb_bytes, render_ipynb_view

EXT_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".ipynb": "jupyter",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".vue": "vue",
    ".svelte": "svelte",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".scala": "scala",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c-header",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp-header",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".dart": "dart",
    ".sql": "sql",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".md": "markdown",
}

# Config/data formats supported for single-file outlines and explicit `include_glob`
# (kept separate from `EXT_LANGUAGE_MAP` so directory RepoMaps stay focused on code).
EXT_CONFIG_LANGUAGE_MAP: dict[str, str] = {
    ".json": "json",
    ".toml": "toml",
    ".yaml": "yaml",
    ".yml": "yaml",
}

_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "sizeof",
        "alignof",
        "decltype",
        "static_assert",
        "delete",
        "new",
        "case",
        "do",
        "typeof",
        "with",
        "try",
        "finally",
        "throw",
        "yield",
        "await",
    }
)
_NON_FUNC_LINE_PREFIXES: frozenset[str] = frozenset(
    {"return", "else", "case", "throw", "yield", "await", "if", "for", "while", "switch", "catch", "typedef", "using", "new", "delete", "goto"}
)

REGEX_SYMBOL_PATTERNS: dict[str, list[tuple[str, re.Pattern[str]]]] = {
    "typescript": [
        ("class", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
        ("interface", re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)")),
        ("type", re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=")),
        ("enum", re.compile(r"^\s*(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)")),
        (
            "function",
            re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\("),
        ),
        (
            "const-fn",
            re.compile(
                r"^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:<[^>]*>\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"
            ),
        ),
        (
            "method",
            re.compile(
                r"^\s*(?:(?:public|private|protected|static|readonly|override|abstract|async)\s+)+(?:get\s+|set\s+|\*\s*)?([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::[^{;]+)?\{\s*$"
            ),
        ),
        (
            "method",
            re.compile(
                r"^(?: {2,}|\t+)(?:async\s+)?(?:get\s+|set\s+|\*\s*)?([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::[^{;]+)?\{\s*$"
            ),
        ),
    ],
    "go": [
        ("type", re.compile(r"^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b")),
        ("method", re.compile(r"^\s*func\s*\(([^)]+)\)\s*([A-Za-z_]\w*)\s*\(")),
        ("func", re.compile(r"^\s*func\s+([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(")),
    ],
    "rust": [
        ("struct", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_]\w*)")),
        ("enum", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_]\w*)")),
        ("trait", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Za-z_]\w*)")),
        ("impl", re.compile(r"^\s*impl(?:<[^>]*>)?\s+([^{]+?)\s*\{?\s*$")),
        ("fn", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)")),
        ("mod", re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)")),
    ],
    "cpp": [
        ("namespace", re.compile(r"^\s*namespace\s+([A-Za-z_][\w:]*)")),
        ("class", re.compile(r"^\s*(?:template\s*<[^>]+>\s*)?(?:class|struct)\s+([A-Za-z_]\w*)")),
        (
            "func",
            re.compile(
                r"^(?:\s*)(?:[A-Za-z_][\w:<>,\s*&~]+)\s+([A-Za-z_~][\w:]*)\s*\([^;]*\)\s*(?:const\s*)?(?:override\s*)?(?:final\s*)?(?:noexcept\s*)?\{?\s*$"
            ),
        ),
    ],
    "java": [
        (
            "class",
            re.compile(
                r"^\s*(?:public|protected|private|abstract|final|static|sealed|\s)*\b(?:class|interface|enum|record)\s+([A-Za-z_]\w*)"
            ),
        ),
        (
            "method",
            re.compile(
                r"^\s*(?:public|protected|private|static|final|synchronized|abstract|\s)+[\w<>\[\], ?]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws\s+[\w,\s]+)?\{?\s*$"
            ),
        ),
    ],
    "ruby": [
        ("module", re.compile(r"^\s*module\s+([A-Za-z_][\w:]*)")),
        ("class", re.compile(r"^\s*class\s+([A-Za-z_][\w:]*)")),
        ("def", re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?=]?)")),
    ],
    "php": [
        ("class", re.compile(r"^\s*(?:abstract\s+|final\s+|readonly\s+)*(?:class|interface|trait|enum)\s+([A-Za-z_]\w*)")),
        ("function", re.compile(r"^\s*(?:(?:public|protected|private|static|final|abstract)\s+)*function\s+&?\s*([A-Za-z_]\w*)\s*\(")),
    ],
    "swift": [
        ("class", re.compile(r"^\s*(?:(?:public|private|internal|fileprivate|open|final)\s+)*(?:class|struct|enum|protocol|actor)\s+([A-Za-z_]\w*)")),
        ("func", re.compile(r"^\s*(?:(?:public|private|internal|fileprivate|open|static|class|override|mutating)\s+)*func\s+([A-Za-z_]\w*)")),
    ],
    "dart": [
        ("class", re.compile(r"^\s*(?:abstract\s+|base\s+|sealed\s+|final\s+)?(?:class|mixin|enum|extension)\s+([A-Za-z_]\w*)")),
        ("func", re.compile(r"^\s*(?:static\s+)?(?:Future<[^>]+>|Stream<[^>]+>|[A-Za-z_][\w<>?]*)\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:async\s*)?\{")),
    ],
    "scala": [
        ("class", re.compile(r"^\s*(?:sealed\s+|abstract\s+|final\s+|case\s+)*(?:class|trait|object|enum)\s+([A-Za-z_]\w*)")),
        ("def", re.compile(r"^\s*(?:override\s+|private\s+|protected\s+|inline\s+)*def\s+([A-Za-z_]\w*)")),
    ],
    "sql": [
        (
            "ddl",
            re.compile(
                r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+)?(?:TABLE|VIEW|MATERIALIZED\s+VIEW|FUNCTION|PROCEDURE|TRIGGER|INDEX)\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z_\"`][\w.\"`]*)",
                re.IGNORECASE,
            ),
        ),
    ],
    "powershell": [
        ("function", re.compile(r"^\s*(?:function|filter)\s+([A-Za-z_][\w-]*)", re.IGNORECASE)),
    ],
    "shell": [
        ("function", re.compile(r"^\s*(?:function\s+([A-Za-z_][\w-]*)|([A-Za-z_][\w-]*)\s*\(\s*\))")),
    ],
    "python_fallback": [
        ("class", re.compile(r"^(\s*)class\s+([A-Za-z_]\w*)")),
        ("def", re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)")),
    ],
}
REGEX_SYMBOL_PATTERNS["javascript"] = REGEX_SYMBOL_PATTERNS["typescript"]
REGEX_SYMBOL_PATTERNS["c"] = REGEX_SYMBOL_PATTERNS["cpp"]
REGEX_SYMBOL_PATTERNS["c-header"] = REGEX_SYMBOL_PATTERNS["cpp"]
REGEX_SYMBOL_PATTERNS["cpp-header"] = REGEX_SYMBOL_PATTERNS["cpp"]
REGEX_SYMBOL_PATTERNS["csharp"] = REGEX_SYMBOL_PATTERNS["java"]
REGEX_SYMBOL_PATTERNS["kotlin"] = [
    ("class", re.compile(r"^\s*(?:data\s+|sealed\s+|open\s+|abstract\s+)?(?:class|interface|object)\s+([A-Za-z_]\w*)")),
    ("fun", re.compile(r"^\s*(?:suspend\s+|private\s+|public\s+|internal\s+|override\s+)*fun\s+([A-Za-z_]\w*)")),
]


def _short_unparse(node: ast.AST | None, max_len: int = 36) -> str:
    if node is None:
        return ""
    try:
        s = ast.unparse(node)
    except Exception:
        return "..."
    if len(s) <= max_len:
        return s
    if isinstance(node, ast.Subscript):
        try:
            base = ast.unparse(node.value)
            slc = (
                s[len(base) + 1 : -1]
                if s.startswith(f"{base}[") and s.endswith("]")
                else ast.unparse(node.slice)
            )
            overhead = len(base) + 5  # base + "[" + "...]"
            if overhead < max_len:
                keep = max_len - overhead
                trimmed = slc[:keep].rstrip(", ")
                if trimmed.count("'") % 2 == 1:
                    trimmed = trimmed[: trimmed.rfind("'")].rstrip(", ")
                if trimmed.count('"') % 2 == 1:
                    trimmed = trimmed[: trimmed.rfind('"')].rstrip(", ")
                open_sq = trimmed.count("[") - trimmed.count("]")
                if open_sq > 0:
                    trimmed = trimmed[: trimmed.find("[")].rstrip(", ")
                return f"{base}[{trimmed}...]" if trimmed else f"{base}[...]"
        except Exception:
            pass
    return s[: max_len - 3] + "..."


def _format_py_decorator(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        callee = _short_unparse(node.func, 38)
        has_args = bool(node.args or node.keywords)
        return f"@{callee}({'...' if has_args else ''})"
    return f"@{_short_unparse(node, 44)}"


def _format_py_args(args: ast.arguments) -> str:
    parts: list[str] = []
    pos_args = list(args.posonlyargs) + list(args.args)
    num_defaults = len(args.defaults)
    default_start = len(pos_args) - num_defaults

    for idx, arg in enumerate(pos_args):
        piece = arg.arg
        if arg.annotation is not None:
            piece += f": {_short_unparse(arg.annotation, 32)}"
        if idx >= default_start:
            d_node = args.defaults[idx - default_start]
            piece += f" = {_short_unparse(d_node, 18)}"
        parts.append(piece)
        if args.posonlyargs and idx == len(args.posonlyargs) - 1:
            parts.append("/")

    if args.vararg is not None:
        va = f"*{args.vararg.arg}"
        if args.vararg.annotation is not None:
            va += f": {_short_unparse(args.vararg.annotation, 24)}"
        parts.append(va)
    elif args.kwonlyargs:
        parts.append("*")

    for kw_arg, kw_def in zip(args.kwonlyargs, args.kw_defaults):
        piece = kw_arg.arg
        if kw_arg.annotation is not None:
            piece += f": {_short_unparse(kw_arg.annotation, 32)}"
        if kw_def is not None:
            piece += f" = {_short_unparse(kw_def, 18)}"
        parts.append(piece)

    if args.kwarg is not None:
        ka = f"**{args.kwarg.arg}"
        if args.kwarg.annotation is not None:
            ka += f": {_short_unparse(args.kwarg.annotation, 24)}"
        parts.append(ka)

    joined = ", ".join(parts)
    if len(joined) > 110:
        return joined[:107] + "..."
    return joined


def _extract_python_ast_symbols(
    text_lf: str,
    *,
    max_depth: int,
    include_private: bool,
) -> tuple[list[dict[str, Any]], str | None]:
    try:
        tree = ast.parse(text_lf)
    except SyntaxError as exc:
        syms = _extract_regex_symbols(text_lf, "python_fallback", include_private=include_private)
        return syms, f"SyntaxError at line {exc.lineno}: fell back to regex scanner"

    def visit_body(body: list[ast.stmt], depth: int, in_class: bool = False) -> list[dict[str, Any]]:
        if depth > max_depth:
            return []
        items: list[dict[str, Any]] = []
        for node in body:
            if isinstance(node, ast.ClassDef):
                if not include_private and node.name.startswith("_") and not node.name.startswith("__"):
                    continue
                bases = ", ".join(_short_unparse(b, 28) for b in node.bases)
                sig = f"class {node.name}({bases})" if bases else f"class {node.name}"
                doc = ast.get_docstring(node)
                doc_first = doc.strip().splitlines()[0][:90] if doc and doc.strip() else None
                children = visit_body(node.body, depth + 1, in_class=True)
                items.append(
                    {
                        "kind": "class",
                        "name": node.name,
                        "signature": sig,
                        "line": node.lineno,
                        "end_line": getattr(node, "end_lineno", node.lineno),
                        "doc": doc_first,
                        "children": children,
                    }
                )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                is_dunder = node.name.startswith("__") and node.name.endswith("__")
                if not include_private and node.name.startswith("_") and not is_dunder:
                    continue
                prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                arg_str = _format_py_args(node.args)
                ret = f" -> {_short_unparse(node.returns, 32)}" if node.returns is not None else ""
                decos = [
                    _format_py_decorator(d) for d in node.decorator_list[:2]
                ]
                deco_prefix = (" ".join(decos) + " ") if decos else ""
                sig = f"{deco_prefix}{prefix} {node.name}({arg_str}){ret}"
                doc = ast.get_docstring(node)
                doc_first = doc.strip().splitlines()[0][:90] if doc and doc.strip() else None
                children = visit_body(node.body, depth + 1, in_class=False) if depth < max_depth else []
                items.append(
                    {
                        "kind": "method" if in_class else "function",
                        "name": node.name,
                        "signature": sig,
                        "line": node.lineno,
                        "end_line": getattr(node, "end_lineno", node.lineno),
                        "doc": doc_first,
                        "children": children,
                    }
                )
        return items

    return visit_body(tree.body, depth=1, in_class=False), None


def _extract_markdown_headings(text_lf: str, max_depth: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    heading_re = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
    in_fence = False
    for idx, line in enumerate(text_lf.splitlines(), start=1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = heading_re.match(line)
        if m:
            level = len(m.group(1))
            if level <= max(3, max_depth + 1):
                items.append(
                    {
                        "kind": f"h{level}",
                        "name": m.group(2),
                        "signature": line.strip()[:120],
                        "line": idx,
                        "end_line": idx,
                        "doc": None,
                        "children": [],
                    }
                )
    return items


def _extract_regex_symbols(
    text_lf: str,
    language: str,
    *,
    include_private: bool = True,
) -> list[dict[str, Any]]:
    patterns = REGEX_SYMBOL_PATTERNS.get(language, [])
    if not patterns:
        return []
    items: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(text_lf.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*", "--")):
            continue
        first_tok = stripped.split("(", 1)[0].split()[0] if stripped.split() else ""
        for kind, pat in patterns:
            m = pat.match(raw_line)
            if not m:
                continue
            groups = [g for g in m.groups() if g is not None]
            name = groups[-1].strip() if groups else stripped[:40]
            # Guard against control-flow false positives (e.g. `else if (...) {`, `return foo(...)`)
            if kind in ("func", "method"):
                leaf_name = name.split("::")[-1].lstrip("~")
                if leaf_name in _CONTROL_KEYWORDS or first_tok in _NON_FUNC_LINE_PREFIXES:
                    continue
            if not include_private and name.startswith("_"):
                break
            sig = stripped.rstrip("{").strip()
            if len(sig) > 120:
                sig = sig[:117] + "..."
            items.append(
                {
                    "kind": kind,
                    "name": name,
                    "signature": sig,
                    "line": idx,
                    "end_line": idx,
                    "doc": None,
                    "children": [],
                }
            )
            break
    return items


def _extract_sfc_script_symbols(
    text_lf: str,
    *,
    include_private: bool = True,
) -> list[dict[str, Any]]:
    """Extract TypeScript/JS symbols from `<script>` blocks inside Vue/Svelte single-file components."""
    items: list[dict[str, Any]] = []
    for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", text_lf, re.DOTALL | re.IGNORECASE):
        body = m.group(1)
        start_offset = text_lf[: m.start(1)].count("\n")
        syms = _extract_regex_symbols(body, "typescript", include_private=include_private)
        _offset_symbol_lines(syms, start_offset)
        items.extend(syms)
    return items


def _extract_toml_outline(text_lf: str, max_depth: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    sec_re = re.compile(r"^\s*(\[\[?[^\]]+\]\]?)\s*(?:#.*)?$")
    key_re = re.compile(r"^\s*([A-Za-z0-9_.\"-]+)\s*=")
    in_section = False
    for idx, line in enumerate(text_lf.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        sm = sec_re.match(line)
        if sm:
            in_section = True
            header = sm.group(1).strip()
            name = header.strip("[]").strip()
            items.append(
                {
                    "kind": "section",
                    "name": name,
                    "signature": header[:120],
                    "line": idx,
                    "end_line": idx,
                    "doc": None,
                    "children": [],
                }
            )
        elif not in_section or max_depth >= 3:
            km = key_re.match(line)
            if km:
                kname = km.group(1).strip('"')
                items.append(
                    {
                        "kind": "key",
                        "name": kname,
                        "signature": stripped[:120],
                        "line": idx,
                        "end_line": idx,
                        "doc": None,
                        "children": [],
                    }
                )
    return items[:200]


def _extract_json_outline(text_lf: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(text_lf)
    except ValueError:
        return []
    if not isinstance(parsed, dict):
        return []
    lines = text_lf.splitlines()
    # Estimate top-level key indentation (first line with `"key":`)
    top_indent: int | None = None
    key_line_map: dict[str, int] = {}
    key_pat = re.compile(r'^(\s*)"((?:[^"\\]|\\.)+)"\s*:')
    for idx, ln in enumerate(lines, start=1):
        m = key_pat.match(ln)
        if not m:
            continue
        ind = len(m.group(1))
        if top_indent is None:
            top_indent = ind
        if ind == top_indent:
            k_raw = m.group(2)
            key_line_map.setdefault(k_raw, idx)
    items: list[dict[str, Any]] = []
    for k, val in list(parsed.items())[:200]:
        ln = key_line_map.get(str(k), 1)
        if isinstance(val, dict):
            v_desc = f"object ({len(val)} keys)"
        elif isinstance(val, list):
            v_desc = f"array ({len(val)} items)"
        else:
            v_desc = type(val).__name__
        items.append(
            {
                "kind": "key",
                "name": str(k),
                "signature": f'"{k}": {v_desc}',
                "line": ln,
                "end_line": ln,
                "doc": None,
                "children": [],
            }
        )
    return items


def _extract_yaml_outline(text_lf: str, max_depth: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    key_re = re.compile(r"^(\s*)([A-Za-z0-9_.\"/$-]+)\s*:(?:\s+(.*))?$")
    for idx, line in enumerate(text_lf.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        m = key_re.match(line)
        if not m:
            continue
        indent = len(m.group(1))
        if indent == 0:
            k = m.group(2).strip('"')
            items.append(
                {
                    "kind": "key",
                    "name": k,
                    "signature": stripped[:120],
                    "line": idx,
                    "end_line": idx,
                    "doc": None,
                    "children": [],
                }
            )
        elif max_depth >= 2 and indent == 2 and items:
            k = m.group(2).strip('"')
            items[-1]["children"].append(
                {
                    "kind": "key",
                    "name": k,
                    "signature": stripped[:120],
                    "line": idx,
                    "end_line": idx,
                    "doc": None,
                    "children": [],
                }
            )
    return items[:200]


def count_symbols(symbols: list[dict[str, Any]]) -> int:
    total = 0
    for s in symbols:
        total += 1 + count_symbols(s.get("children") or [])
    return total


def format_symbol_lines(symbols: list[dict[str, Any]], indent: int = 0) -> list[str]:
    lines: list[str] = []
    pad = "  " * indent
    for sym in symbols:
        s_line = sym["line"]
        e_line = sym.get("end_line") or s_line
        span = f"L{s_line}-L{e_line}" if e_line > s_line else f"L{s_line}"
        lines.append(f"{pad}{span:<11} {sym['signature']}")
        for child_line in format_symbol_lines(sym.get("children") or [], indent + 1):
            lines.append(child_line)
    return lines


def _offset_symbol_lines(symbols: list[dict[str, Any]], line_offset: int) -> None:
    for sym in symbols:
        sym["line"] = int(sym["line"]) + line_offset
        sym["end_line"] = int(sym.get("end_line") or sym["line"]) + line_offset
        if sym.get("children"):
            _offset_symbol_lines(sym["children"], line_offset)


def flatten_matching_symbols(
    symbols: list[dict[str, Any]],
    query: str,
    *,
    rel_path: str,
    text_lines: list[str],
    parent_chain: str = "",
) -> list[dict[str, Any]]:
    """Recursively match `query` (exact, case-insensitive, or qualified `Class.method` / substring) across symbols."""
    q = query.strip()
    q_low = q.lower()
    hits: list[dict[str, Any]] = []
    for sym in symbols:
        name = str(sym.get("name") or "")
        qualified = f"{parent_chain}.{name}" if parent_chain else name
        qual_low = qualified.lower()
        name_low = name.lower()

        score: int | None = None
        if name == q or qualified == q:
            score = 0
        elif name_low == q_low or qual_low == q_low:
            score = 1
        elif ("." in q and q_low in qual_low) or ("." not in q and q_low in name_low):
            score = 2

        if score is not None:
            s_ln = max(1, int(sym.get("line") or 1))
            e_ln = max(s_ln, int(sym.get("end_line") or s_ln))
            p_end = min(len(text_lines), e_ln, s_ln + 4)
            preview = "\n".join(
                f"  {ln_no:>4} | {text_lines[ln_no - 1][:140]}"
                for ln_no in range(s_ln, p_end + 1)
                if 1 <= ln_no <= len(text_lines)
            )
            hits.append(
                {
                    "score": score,
                    "path": rel_path,
                    "kind": sym.get("kind", "symbol"),
                    "name": name,
                    "qualified_name": qualified,
                    "signature": sym.get("signature", name),
                    "line": s_ln,
                    "end_line": e_ln,
                    "doc": sym.get("doc"),
                    "preview": preview,
                }
            )

        children = sym.get("children") or []
        if children:
            hits.extend(
                flatten_matching_symbols(
                    children,
                    query,
                    rel_path=rel_path,
                    text_lines=text_lines,
                    parent_chain=qualified,
                )
            )
    return hits


def extract_file_outline(
    path: Path,
    rel_path: str,
    *,
    max_depth: int = 2,
    include_private: bool = True,
    raw_bytes: bytes | None = None,
    max_file_bytes: int = LIMITS.max_scan_source_bytes,
) -> dict[str, Any]:
    if raw_bytes is None:
        st_size = path.stat().st_size
        if st_size > max_file_bytes:
            return {
                "path": rel_path,
                "language": "oversized",
                "total_lines": 0,
                "symbol_count": 0,
                "symbols": [],
                "rendered": f"[Skipped AST outline: {st_size / (1024 * 1024):.1f} MB exceeds 2.0 MB outline cap]",
                "_text_lines": [],
            }
        raw = path.read_bytes()
    else:
        raw = raw_bytes
    ext = Path(rel_path).suffix.lower() if raw_bytes is not None else path.suffix.lower()
    if ext == ".ipynb":
        nb = parse_ipynb_bytes(raw)
        if nb is not None:
            nb_view = render_ipynb_view(nb)
            rendered_lines = nb_view["rendered_text"].splitlines()
            nb_symbols: list[dict[str, Any]] = []
            k_lang = nb_view["kernel_language"]
            for cspan in nb_view["cell_spans"]:
                c_idx = cspan["cell_index"]
                ctype = cspan["cell_type"]
                c_src = cspan["source"]
                offset = int(cspan["code_start_line"]) - 1
                if ctype == "markdown":
                    md_syms = _extract_markdown_headings(c_src, max_depth=max_depth)
                    _offset_symbol_lines(md_syms, offset)
                    for s_item in md_syms:
                        s_item["signature"] = f"[Cell {c_idx}] {s_item['signature']}"
                    nb_symbols.extend(md_syms)
                elif ctype == "code" and c_src.strip():
                    if k_lang in ("python", "py", "ipython"):
                        c_syms, _ = _extract_python_ast_symbols(
                            c_src, max_depth=max_depth, include_private=include_private
                        )
                    elif k_lang in REGEX_SYMBOL_PATTERNS:
                        c_syms = _extract_regex_symbols(c_src, k_lang, include_private=include_private)
                    else:
                        c_syms = []
                    _offset_symbol_lines(c_syms, offset)
                    for s_item in c_syms:
                        s_item["signature"] = f"[Cell {c_idx}] {s_item['signature']}"
                    nb_symbols.extend(c_syms)
            return {
                "path": rel_path,
                "language": f"jupyter ({k_lang})",
                "total_lines": len(rendered_lines),
                "cell_count": nb_view["cell_count"],
                "symbol_count": count_symbols(nb_symbols),
                "symbols": nb_symbols,
                "rendered": "\n".join(format_symbol_lines(nb_symbols)),
                "_text_lines": rendered_lines,
            }

    dec = decode_text_bytes(raw)
    if dec is None:
        return {
            "path": rel_path,
            "language": "binary",
            "total_lines": 0,
            "symbol_count": 0,
            "symbols": [],
        }

    text_lf = dec.text.replace("\r\n", "\n")
    text_lines = text_lf.splitlines()
    total_lines = len(text_lines)
    lang = EXT_LANGUAGE_MAP.get(ext) or EXT_CONFIG_LANGUAGE_MAP.get(ext, "text")
    warning: str | None = None

    if lang == "python":
        symbols, warning = _extract_python_ast_symbols(
            text_lf,
            max_depth=max_depth,
            include_private=include_private,
        )
    elif lang == "markdown":
        symbols = _extract_markdown_headings(text_lf, max_depth=max_depth)
    elif lang in ("vue", "svelte"):
        symbols = _extract_sfc_script_symbols(text_lf, include_private=include_private)
    elif lang == "toml":
        symbols = _extract_toml_outline(text_lf, max_depth=max_depth)
    elif lang == "json":
        symbols = _extract_json_outline(text_lf)
    elif lang == "yaml":
        symbols = _extract_yaml_outline(text_lf, max_depth=max_depth)
    elif lang in REGEX_SYMBOL_PATTERNS:
        symbols = _extract_regex_symbols(text_lf, lang, include_private=include_private)
    else:
        symbols = []

    res: dict[str, Any] = {
        "path": rel_path,
        "language": lang,
        "total_lines": total_lines,
        "symbol_count": count_symbols(symbols),
        "symbols": symbols,
        "rendered": "\n".join(format_symbol_lines(symbols)),
        "_text_lines": text_lines,
    }
    if warning:
        res["parse_warning"] = warning
    return res
