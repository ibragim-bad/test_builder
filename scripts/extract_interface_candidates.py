#!/usr/bin/env python3
"""
Tree-sitter assisted interface-candidate extraction from unified diffs.

It keeps the downstream interface-candidate contract:

  patch      -> interfaces_candidates / interfaces_candidates_text
  test_patch -> referenced names
             -> intersection -> interfaces_tree_sitter_output

Extraction is strict Tree-sitter-only. If no Tree-sitter backend or grammar is
available, the script fails instead of using heuristic text extraction.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


EMPTY_INTERFACE = "No new interfaces are introduced."


LANG_BY_EXTENSION = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".cs": "c_sharp",
    ".php": "php",
    ".rb": "ruby",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".swift": "swift",
    ".scala": "scala",
    ".sc": "scala",
    ".dart": "dart",
    ".erl": "erlang",
    ".lua": "lua",
    ".cgi": "perl",
    ".ex": "elixir",
    ".exs": "elixir",
    ".pl": "perl",
    ".pm": "perl",
    ".psgi": "perl",
    ".t": "perl",
    ".clj": "clojure",
    ".cljs": "clojure",
    ".cljc": "clojure",
    ".ml": "ocaml",
    ".mli": "ocaml",
    ".jl": "julia",
    ".r": "r",
    ".R": "r",
}


LANG_IMPORT_ALIASES = {
    "c_sharp": ("c_sharp", "csharp"),
    "cpp": ("cpp", "c_plus_plus"),
    "tsx": ("tsx", "typescript"),
}


IDENTIFIER_NODE_TYPES = {
    "identifier",
    "field_identifier",
    "property_identifier",
    "type_identifier",
    "constant",
    "simple_identifier",
    "method_identifier",
    "name",
}

FUNCTION_NODE_TYPES = {
    "function_definition",
    "function_declaration",
    "generator_function_declaration",
    "method_declaration",
    "method_definition",
    "function_item",
    "function_statement",
    "function",
    "method",
    "singleton_method",
    "constructor_declaration",
}


CLASS_NODE_TYPES = {
    "class_definition",
    "class_declaration",
    "interface_declaration",
    "trait_declaration",
    "trait_definition",
    "struct_declaration",
    "struct_item",
    "struct_specifier",
    "class_specifier",
    "enum_declaration",
    "enum_item",
    "type_declaration",
    "object_declaration",
    "object_definition",
    "protocol_declaration",
}


PARAMETER_NODE_TYPES = {
    "parameters",
    "formal_parameters",
    "formal_parameter_list",
    "parameter_list",
    "parameters_and_return_type",
}


VARIABLE_FUNCTION_NODE_TYPES = {
    "variable_declarator",
    "lexical_declaration",
    "assignment_statement",
    "assignment_expression",
    "const_declaration",
}


FUNCTION_VALUE_NODE_TYPES = {
    "arrow_function",
    "function_expression",
    "lambda_expression",
    "anonymous_function",
}


CONSTANT_NODE_TYPES = {
    "const_declaration",
    "constant_declaration",
    "lexical_declaration",
    "variable_declaration",
    "field_declaration",
    "field_definition",
    "public_field_definition",
    "property_signature",
    "pair",
    "pair_pattern",
    "enum_member",
    "enum_constant",
}


COMMON_KEYWORDS = frozenset(
    """
    abstract alias and as assert async await begin bool boolean break case catch
    class const continue def defer do else elsif enum except export extends false
    final finally fn for from func function get global go if impl import in
    inline interface internal is lambda let match module mut namespace new nil
    none null object open or override package private protected pub public raise
    return self set static struct super switch this throw throws trait true try
    type typeof union unsafe use using val var virtual void when where while with
    yield
    """.split()
)


CONTROL_WORDS = frozenset(
    "if for while switch catch return throw assert await new sizeof typeof".split()
)


ELIXIR_PUBLIC_DEFINITION_MACROS = frozenset(
    {
        "def",
        "defdelegate",
        "defguard",
        "defmacro",
    }
)

ELIXIR_PRIVATE_DEFINITION_MACROS = frozenset({"defguardp", "defmacrop", "defp"})

ELIXIR_MODULE_DEFINITION_MACROS = frozenset({"defimpl", "defmodule", "defprotocol"})

ELIXIR_IDENTIFIER_RE = r"[A-Za-z_][A-Za-z0-9_!?=]*"
ELIXIR_MODULE_RE = r"[A-Z][A-Za-z0-9_]*(?:\.[A-Z][A-Za-z0-9_]*)*"

CLOJURE_PUBLIC_FUNCTION_DEFINITION_MACROS = frozenset(
    {
        "defmethod",
        "defmacro",
        "defmulti",
        "defn",
    }
)

CLOJURE_PRIVATE_FUNCTION_DEFINITION_MACROS = frozenset({"defmacro-", "defn-"})

CLOJURE_CLASS_DEFINITION_MACROS = frozenset(
    {
        "definterface",
        "defprotocol",
        "defrecord",
        "deftype",
    }
)

CLOJURE_CONSTANT_DEFINITION_MACROS = frozenset({"def", "defonce"})

CLOJURE_DEFINITION_MACROS = (
    CLOJURE_PUBLIC_FUNCTION_DEFINITION_MACROS
    | CLOJURE_PRIVATE_FUNCTION_DEFINITION_MACROS
    | CLOJURE_CLASS_DEFINITION_MACROS
    | CLOJURE_CONSTANT_DEFINITION_MACROS
)

CLOJURE_SPECIAL_FORMS = frozenset(
    """
    . .. -> ->> as-> binding case catch comment cond cond-> cond->> condp declare
    defmacro defmacro- defmethod defmulti defn defn- defonce defprotocol defrecord
    deftest deftype do doseq dotimes doto extend-protocol extend-type fn for if
    if-let if-not import in-ns is let letfn loop macroexpand macroexpand-1 ns or
    proxy quote recur require set! testing the-ns throw try use var when when-first
    when-let when-not while with-open with-redefs
    """.split()
)

CLOJURE_SYMBOL_RE = re.compile(
    r"(?<![A-Za-z0-9_./$%&*+\-!?<>=])"
    r"[A-Za-z_$%&*+\-!?<>=][A-Za-z0-9_./$%&*+\-!?<>=]*"
)

PERL_FUNCTION_DEFINITION_NODE_TYPES = frozenset(
    {
        "subroutine_declaration_statement",
    }
)

PERL_REFERENCE_NODE_TYPES = frozenset(
    {
        "bareword",
        "function",
        "method",
        "package",
    }
)

PERL_NAME_RE = re.compile(r"&?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*")

@dataclass(frozen=True)
class DiffFile:
    path: str
    added_lines: tuple[str, ...]


@dataclass(frozen=True)
class Candidate:
    name: str
    type: str
    path: str
    args: tuple[str, ...] = ()
    bases: tuple[str, ...] = ()
    language: str = "unknown"
    signature: str = ""
    extraction_mode: str = "tree_sitter"
    visibility: str = "public_or_referenced"
    qualifier: str = ""

    def display_name(self) -> str:
        if self.qualifier and self.type == "Constant":
            return f"{self.qualifier}.{self.name}"
        return self.name

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "display_name": self.display_name(),
            "type": self.type,
            "path": self.path,
            "args": list(self.args),
            "bases": list(self.bases),
            "language": self.language,
            "signature": self.signature,
            "extraction_mode": self.extraction_mode,
            "visibility": self.visibility,
            "qualifier": self.qualifier,
        }


class TreeSitterRegistry:
    """Lazy loader for either common Python Tree-sitter language package."""

    def __init__(self, cache_dir: str | None = None) -> None:
        self._parser_cache = {}
        self._parser_errors: dict[str, list[str]] = {}
        self._loaded_languages: set[str] = set()
        self._language_pack = None
        self._language_pack_configure = None
        self._language_pack_config_cls = None
        self._language_pack_cache_dir = cache_dir
        self._languages = None
        self._parser_cls = None

        try:
            import tree_sitter_language_pack as language_pack  # type: ignore

            self._language_pack = language_pack
            configure = getattr(language_pack, "configure", None)
            pack_config = getattr(language_pack, "PackConfig", None)
            self._language_pack_configure = configure
            self._language_pack_config_cls = pack_config
            if cache_dir:
                # Do not eagerly configure the cache. Some cached grammars can
                # fail in a way that leaves the package unable to fall back to
                # its installed defaults in the same process.
                pass
        except Exception:
            self._language_pack = None

        try:
            import tree_sitter_languages as languages  # type: ignore

            self._languages = languages
        except Exception:
            self._languages = None

        try:
            from tree_sitter import Parser  # type: ignore

            self._parser_cls = Parser
        except Exception:
            self._parser_cls = None

    @property
    def has_backend(self) -> bool:
        return bool(self._language_pack or self._languages)

    @property
    def has_loaded_parser(self) -> bool:
        return bool(self._loaded_languages)

    @property
    def loaded_languages(self) -> tuple[str, ...]:
        return tuple(sorted(self._loaded_languages))

    @property
    def parser_errors(self) -> dict[str, list[str]]:
        return dict(self._parser_errors)

    def get_parser(self, language: str):
        if language in self._parser_cache:
            return self._parser_cache[language]

        parser = None
        errors = []
        for alias in language_aliases(language):
            parser = self._get_parser_for_alias(alias, errors)
            if parser is not None:
                break

        if parser is not None:
            self._loaded_languages.add(language)
        elif errors:
            self._parser_errors[language] = errors[-3:]
        self._parser_cache[language] = parser
        return parser

    def _get_parser_for_alias(self, alias: str, errors: list[str]):
        if self._language_pack is not None:
            get_parser = getattr(self._language_pack, "get_parser", None)
            if get_parser is not None:
                try:
                    return get_parser(alias)
                except Exception as exc:
                    errors.append(f"tree_sitter_language_pack.get_parser({alias}): {exc}")

            get_language = getattr(self._language_pack, "get_language", None)
            if get_language is not None:
                try:
                    language_obj = get_language(alias)
                    return self._parser_from_language(language_obj)
                except Exception as exc:
                    errors.append(f"tree_sitter_language_pack.get_language({alias}): {exc}")

            parser = self._get_language_pack_parser_with_cache(alias, errors)
            if parser is not None:
                return parser

        if self._languages is not None:
            get_parser = getattr(self._languages, "get_parser", None)
            if get_parser is not None:
                try:
                    return get_parser(alias)
                except Exception as exc:
                    errors.append(f"tree_sitter_languages.get_parser({alias}): {exc}")

            get_language = getattr(self._languages, "get_language", None)
            if get_language is not None:
                try:
                    language_obj = get_language(alias)
                    return self._parser_from_language(language_obj)
                except Exception as exc:
                    errors.append(f"tree_sitter_languages.get_language({alias}): {exc}")

        return None

    def _get_language_pack_parser_with_cache(self, alias: str, errors: list[str]):
        if (
            self._language_pack is None
            or not self._language_pack_cache_dir
            or self._language_pack_configure is None
            or self._language_pack_config_cls is None
        ):
            return None

        try:
            self._language_pack_configure(
                self._language_pack_config_cls(cache_dir=self._language_pack_cache_dir)
            )
        except Exception as exc:
            errors.append(f"tree_sitter_language_pack.configure(cache_dir): {exc}")
            return None

        get_parser = getattr(self._language_pack, "get_parser", None)
        if get_parser is not None:
            try:
                return get_parser(alias)
            except Exception as exc:
                errors.append(f"tree_sitter_language_pack.get_parser({alias}, cache_dir): {exc}")

        get_language = getattr(self._language_pack, "get_language", None)
        if get_language is not None:
            try:
                language_obj = get_language(alias)
                return self._parser_from_language(language_obj)
            except Exception as exc:
                errors.append(f"tree_sitter_language_pack.get_language({alias}, cache_dir): {exc}")
        return None

    def _parser_from_language(self, language_obj):
        if self._parser_cls is None:
            return None
        parser = self._parser_cls()
        try:
            parser.language = language_obj
        except Exception:
            parser.set_language(language_obj)
        return parser


def language_aliases(language: str) -> tuple[str, ...]:
    aliases = LANG_IMPORT_ALIASES.get(language, ())
    return (language, *aliases)


def detect_language(path: str) -> str:
    suffix = Path(path).suffix
    return LANG_BY_EXTENSION.get(suffix, "unknown")


def load_records(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("["):
        payload = json.loads(text)
        if isinstance(payload, list):
            return payload
        raise TypeError(f"Unsupported JSON root in {path}: {type(payload).__name__}")
    if stripped.startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            return [payload]

    records = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for lineno, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at {path}:{lineno}: {exc}") from exc
    return records


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def current_file_from_line(line: str) -> str | None:
    if line.startswith("+++ b/"):
        return line[6:].strip()
    if line.startswith("+++ "):
        path = line[4:].strip()
        if path == "/dev/null":
            return None
        if path.startswith("b/"):
            return path[2:]
        return path
    return None


def changed_files_from_diff(diff: str, marker: str) -> list[DiffFile]:
    files: list[DiffFile] = []
    current_path: str | None = None
    current_lines: list[str] = []

    def flush() -> None:
        nonlocal current_path, current_lines
        if current_path is not None:
            files.append(DiffFile(current_path, tuple(current_lines)))
        current_path = None
        current_lines = []

    for line in diff.splitlines():
        maybe_path = current_file_from_line(line)
        if line.startswith("+++ "):
            flush()
            current_path = maybe_path
            current_lines = []
            continue
        if line.startswith("diff --git "):
            continue
        if current_path is None:
            continue
        if marker == "+" and line.startswith("+") and not line.startswith("+++"):
            current_lines.append(line[1:])
        elif marker == "-" and line.startswith("-") and not line.startswith("---"):
            current_lines.append(line[1:])

    flush()
    return files


def added_files_from_diff(diff: str) -> list[DiffFile]:
    return changed_files_from_diff(diff, "+")


def removed_files_from_diff(diff: str) -> list[DiffFile]:
    return changed_files_from_diff(diff, "-")


def value_or_call(obj, name: str, default=None):
    value = getattr(obj, name, default)
    if callable(value):
        try:
            return value()
        except TypeError:
            return default
    return value


def node_kind(node) -> str:
    node_type = value_or_call(node, "type", None)
    if isinstance(node_type, str):
        return node_type
    kind = value_or_call(node, "kind", "")
    return kind if isinstance(kind, str) else ""


def node_start_byte(node) -> int:
    value = value_or_call(node, "start_byte", 0)
    return value if isinstance(value, int) else 0


def node_end_byte(node) -> int:
    value = value_or_call(node, "end_byte", 0)
    return value if isinstance(value, int) else 0


def tree_root_node(tree):
    return value_or_call(tree, "root_node", None)


def node_parent(node):
    return value_or_call(node, "parent", None)


def node_text(node, source_bytes: bytes) -> str:
    return source_bytes[node_start_byte(node) : node_end_byte(node)].decode(
        "utf-8", errors="replace"
    )


def child_by_field(node, field_name: str):
    try:
        return node.child_by_field_name(field_name)
    except Exception:
        return None


def node_children(node) -> Iterable:
    children = value_or_call(node, "children", None)
    if children is not None:
        return children

    named_child_count = value_or_call(node, "named_child_count", None)
    named_child = getattr(node, "named_child", None)
    if isinstance(named_child_count, int) and callable(named_child):
        return tuple(named_child(idx) for idx in range(named_child_count))

    child_count = value_or_call(node, "child_count", None)
    child = getattr(node, "child", None)
    if isinstance(child_count, int) and callable(child):
        return tuple(child(idx) for idx in range(child_count))

    return ()


def walk_tree(node) -> Iterable:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        children = list(node_children(current))
        stack.extend(reversed(children))


def is_identifier_node(node) -> bool:
    node_type = node_kind(node)
    return node_type in IDENTIFIER_NODE_TYPES or node_type.endswith("identifier")


def first_identifier_text(node, source_bytes: bytes) -> str:
    queue = [node]
    while queue:
        current = queue.pop(0)
        if is_identifier_node(current):
            value = node_text(current, source_bytes).strip()
            if is_valid_identifier(value):
                return value
        queue.extend(node_children(current))
    return ""


def extract_name(node, source_bytes: bytes) -> str:
    for field_name in ("name", "declarator"):
        child = child_by_field(node, field_name)
        if child is None:
            continue
        if is_identifier_node(child):
            value = node_text(child, source_bytes).strip()
            if is_valid_identifier(value):
                return value
        value = first_identifier_text(child, source_bytes)
        if value:
            return value

    # Go type_declaration and similar wrappers often contain a type_spec child.
    for child in node_children(node):
        if node_kind(child) in {"type_spec", "type_definition", "type_identifier"}:
            value = extract_name(child, source_bytes)
            if value:
                return value

    return first_identifier_text(node, source_bytes)


def extract_constant_name(node, source_bytes: bytes) -> str:
    for field_name in ("key", "name", "declarator"):
        child = child_by_field(node, field_name)
        if child is None:
            continue
        if is_identifier_node(child):
            value = node_text(child, source_bytes).strip()
            if is_valid_identifier(value):
                return value
        value = first_identifier_text(child, source_bytes)
        if value:
            return value
    return first_identifier_text(node, source_bytes)


def is_valid_identifier(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*[!?=]?", value))


def include_tree_sitter_constant_candidate(
    language: str,
    node_type: str,
    name: str,
    signature: str,
) -> bool:
    """Keep Tree-sitter constants from becoming every object/map key.

    TypeScript interface/config fields can appear as `pair`/`pair_pattern` when
    parsing isolated added diff lines, but the same node types also cover normal
    object literals. Restrict that loose form to declaration-like TS signatures.
    """

    if node_type in {"pair", "pair_pattern"}:
        if language not in {"typescript", "tsx"}:
            return False
        compact = re.sub(r"\s+", " ", signature).strip()
        return bool(
            re.fullmatch(
                rf"{re.escape(name)}\??\s*:\s*[^,{{}}=]+;?",
                compact,
            )
        )
    if language in {"javascript", "typescript", "tsx"} and node_type in {
        "const_declaration",
        "lexical_declaration",
        "variable_declaration",
    }:
        return bool(
            re.match(r"export\s+(?:const|let|var)\b", signature)
            or re.match(r"(?:const|let|var)\s+[A-Z][A-Z0-9_]*\b", signature)
        )
    return True


def find_parameter_node(node):
    child = child_by_field(node, "parameters")
    if child is not None:
        return child
    for child in node_children(node):
        if node_kind(child) in PARAMETER_NODE_TYPES:
            return child
    for child in walk_tree(node):
        if child is node:
            continue
        if node_kind(child) in PARAMETER_NODE_TYPES:
            return child
    return None


def split_top_level_commas(text: str) -> list[str]:
    parts = []
    start = 0
    depth = 0
    quote = ""
    escaped = False
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
    closers = set(pairs.values())
    for idx, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in {"'", '"', "`"}:
            quote = char
            continue
        if char in pairs:
            depth += 1
            continue
        if char in closers and depth > 0:
            depth -= 1
            continue
        if char == "," and depth == 0:
            part = text[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def clean_parameter_text(text: str) -> str:
    text = text.strip()
    if text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    return re.sub(r"\s+", " ", text)


def extract_args(node, source_bytes: bytes) -> tuple[str, ...]:
    param_node = find_parameter_node(node)
    if param_node is None:
        return ()
    text = clean_parameter_text(node_text(param_node, source_bytes))
    return tuple(split_top_level_commas(text))


def extract_bases(node, source_bytes: bytes) -> tuple[str, ...]:
    for field_name in ("superclasses", "superclass", "interfaces", "bases"):
        child = child_by_field(node, field_name)
        if child is not None:
            return tuple(
                value
                for value in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", node_text(child, source_bytes))
                if value not in COMMON_KEYWORDS
            )
    return ()


def compact_signature(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    line = raw.splitlines()[0].strip()
    if "{" in line:
        line = line.split("{", 1)[0].strip()
    if len(line) > 300:
        line = line[:297].rstrip() + "..."
    return re.sub(r"\s+", " ", line)


def compact_elixir_signature(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    line = raw.splitlines()[0].strip()
    if len(line) > 300:
        line = line[:297].rstrip() + "..."
    return re.sub(r"\s+", " ", line)


def contains_function_value(node) -> bool:
    for child in walk_tree(node):
        if node_kind(child) in FUNCTION_VALUE_NODE_TYPES:
            return True
    return False


def nearest_class_qualifier(node, source_bytes: bytes) -> str:
    parent = node_parent(node)
    while parent is not None:
        if node_kind(parent) in CLASS_NODE_TYPES:
            return extract_name(parent, source_bytes)
        parent = node_parent(parent)
    return ""


def visibility_for(language: str, name: str, signature: str) -> str:
    first_line = signature.lower()
    if name.startswith("_"):
        return "private_name"
    if language == "go":
        return "public" if name[:1].isupper() else "package_private"
    if language == "rust":
        return "public" if re.search(r"\bpub(?:\([^)]*\))?\b", first_line) else "private_or_module"
    if language in {"java", "c_sharp", "php", "swift"}:
        if re.search(r"\bprivate\b|\bprotected\b", first_line):
            return "private_or_protected"
        if re.search(r"\bpublic\b|\bopen\b", first_line):
            return "public"
        return "default_public_or_package"
    if language in {"c", "cpp"} and re.search(r"\bstatic\b", first_line):
        return "file_static"
    if language in {"javascript", "typescript", "tsx"} and re.search(r"\bexport\b", first_line):
        return "exported"
    return "public_or_referenced"


def include_candidate(language: str, name: str, signature: str) -> bool:
    if not name or name in COMMON_KEYWORDS or name in CONTROL_WORDS:
        return False
    if name.startswith("_"):
        return False
    visibility = visibility_for(language, name, signature)
    if visibility in {"private_name", "private_or_protected", "file_static"}:
        return False
    if language == "go" and visibility == "package_private":
        return False
    if language == "rust" and visibility == "private_or_module":
        return False
    return True


def first_child_identifier(node, source_bytes: bytes) -> str:
    for child in node_children(node):
        if is_identifier_node(child):
            return node_text(child, source_bytes).strip()
    return ""


def balanced_parenthetical_prefix(text: str) -> str:
    text = text.lstrip()
    if not text.startswith("("):
        return ""
    depth = 0
    quote = ""
    escaped = False
    for idx, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char == "(":
            depth += 1
            continue
        if char == ")":
            depth -= 1
            if depth == 0:
                return text[1:idx]
    return ""


def parse_elixir_module_name(signature: str, macro: str) -> str:
    match = re.match(
        rf"\s*{re.escape(macro)}\s+(?P<name>{ELIXIR_MODULE_RE})\b",
        signature,
    )
    return match.group("name") if match else ""


def parse_elixir_function_signature(signature: str, macro: str) -> tuple[str, tuple[str, ...]]:
    match = re.match(
        rf"\s*{re.escape(macro)}\s+(?P<name>{ELIXIR_IDENTIFIER_RE})(?P<rest>.*)",
        signature,
        flags=re.DOTALL,
    )
    if not match:
        return "", ()
    name = match.group("name")
    args_text = balanced_parenthetical_prefix(match.group("rest"))
    args = tuple(split_top_level_commas(args_text)) if args_text else ()
    return name, args


def elixir_module_qualifier(node, source_bytes: bytes) -> str:
    parent = node_parent(node)
    while parent is not None:
        if node_kind(parent) == "call":
            macro = first_child_identifier(parent, source_bytes)
            if macro in ELIXIR_MODULE_DEFINITION_MACROS:
                name = parse_elixir_module_name(compact_elixir_signature(node_text(parent, source_bytes)), macro)
                if name:
                    return name
        parent = node_parent(parent)
    return ""


def compact_clojure_signature(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    line = raw.splitlines()[0].strip()
    if len(line) > 300:
        line = line[:297].rstrip() + "..."
    return re.sub(r"\s+", " ", line)


def split_top_level_whitespace(text: str) -> list[str]:
    parts = []
    start = 0
    depth = 0
    quote = ""
    escaped = False
    pairs = {"(": ")", "[": "]", "{": "}"}
    closers = set(pairs.values())
    for idx, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char == '"':
            quote = char
            continue
        if char in pairs:
            depth += 1
            continue
        if char in closers and depth > 0:
            depth -= 1
            continue
        if char.isspace() and depth == 0:
            part = text[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def clojure_form_values(node) -> list:
    punctuation = {"(", ")", "[", "]", "{", "}", "^", "'", "`", "~", "@", "#"}
    return [child for child in node_children(node) if node_kind(child) not in punctuation]


def clojure_symbol_name_from_node(node, source_bytes: bytes) -> str:
    if node_kind(node) == "sym_name":
        return node_text(node, source_bytes).strip()
    for child in walk_tree(node):
        if child is node:
            continue
        if node_kind(child) == "sym_name":
            return node_text(child, source_bytes).strip()
    return ""


def clojure_macro_name(symbol: str) -> str:
    symbol = symbol.strip()
    if "/" in symbol:
        symbol = symbol.rsplit("/", 1)[-1]
    return symbol


def is_valid_clojure_symbol(value: str) -> bool:
    if not value or "/" in value or value.startswith(":"):
        return False
    if value in {"nil", "true", "false"}:
        return False
    return bool(re.fullmatch(r"[A-Za-z_$%&*+\-!?<>=.][A-Za-z0-9_$%&*+\-!?<>=.]*", value))


def clojure_name_child(
    form_values: list,
    source_bytes: bytes,
    start_index: int = 1,
) -> tuple[str, object | None, int]:
    skip_kinds = {"map_lit", "kwd_lit", "meta_lit", "reader_lit", "uneval_lit"}
    for idx, child in enumerate(form_values[start_index:], start_index):
        if node_kind(child) in skip_kinds:
            continue
        name = clojure_symbol_name_from_node(child, source_bytes)
        if is_valid_clojure_symbol(name):
            return name, child, idx
    return "", None, -1


def clojure_args_from_vector(vector_node, source_bytes: bytes) -> tuple[str, ...]:
    text = node_text(vector_node, source_bytes).strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if not text:
        return ()
    return tuple(split_top_level_whitespace(text))


def clojure_args_after_name(form_values: list, name_idx: int, source_bytes: bytes) -> tuple[str, ...]:
    for child in form_values[name_idx + 1 :]:
        kind = node_kind(child)
        if kind == "str_lit":
            continue
        if kind == "vec_lit":
            return clojure_args_from_vector(child, source_bytes)
        if kind == "list_lit":
            child_values = clojure_form_values(child)
            if child_values and node_kind(child_values[0]) == "vec_lit":
                return clojure_args_from_vector(child_values[0], source_bytes)
    return ()


def clojure_signature_is_private(macro: str, signature: str) -> bool:
    return macro in CLOJURE_PRIVATE_FUNCTION_DEFINITION_MACROS or bool(
        re.search(r"\^:private\b|:private\s+true\b", signature)
    )


def include_clojure_candidate(macro: str, name: str, signature: str) -> bool:
    if not is_valid_clojure_symbol(name):
        return False
    if name in CLOJURE_SPECIAL_FORMS or name.lower() in COMMON_KEYWORDS:
        return False
    return not clojure_signature_is_private(macro, signature)


def clojure_reference_names(source: str) -> set[str]:
    refs: set[str] = set()
    for match in CLOJURE_SYMBOL_RE.finditer(source):
        if match.start() > 0 and source[match.start() - 1] == ":":
            continue
        symbol = match.group(0).strip()
        base = symbol.rsplit("/", 1)[-1]
        if (
            not is_valid_clojure_symbol(base)
            or base in CLOJURE_SPECIAL_FORMS
            or base.lower() in COMMON_KEYWORDS
        ):
            continue
        refs.add(symbol)
        refs.add(base)
    return refs


def tree_sitter_clojure_definitions_for_file(
    diff_file: DiffFile,
    root,
    source_bytes: bytes,
) -> list[Candidate]:
    candidates: list[Candidate] = []
    for node in walk_tree(root):
        if node_kind(node) != "list_lit":
            continue
        form_values = clojure_form_values(node)
        if not form_values:
            continue

        macro_symbol = clojure_symbol_name_from_node(form_values[0], source_bytes)
        macro = clojure_macro_name(macro_symbol)
        if macro not in CLOJURE_DEFINITION_MACROS:
            continue

        raw = node_text(node, source_bytes)
        signature = compact_clojure_signature(raw)
        name, _name_node, name_idx = clojure_name_child(form_values, source_bytes)
        if not include_clojure_candidate(macro, name, signature):
            continue

        if macro in CLOJURE_CLASS_DEFINITION_MACROS:
            candidate_type = "Class"
            args: tuple[str, ...] = ()
        elif macro in CLOJURE_CONSTANT_DEFINITION_MACROS:
            candidate_type = "Constant"
            args = ()
        else:
            candidate_type = "Function"
            args = clojure_args_after_name(form_values, name_idx, source_bytes)

        candidates.append(
            Candidate(
                name=name,
                type=candidate_type,
                path=diff_file.path,
                args=args,
                bases=(),
                language="clojure",
                signature=signature,
                extraction_mode="tree_sitter",
                visibility="public",
                qualifier="",
            )
        )
    return candidates


def tree_sitter_elixir_definitions_for_file(
    diff_file: DiffFile,
    root,
    source_bytes: bytes,
) -> list[Candidate]:
    candidates: list[Candidate] = []
    for node in walk_tree(root):
        if node_kind(node) != "call":
            continue
        macro = first_child_identifier(node, source_bytes)
        if macro in ELIXIR_PRIVATE_DEFINITION_MACROS:
            continue

        raw = node_text(node, source_bytes)
        signature = compact_elixir_signature(raw)
        if macro in ELIXIR_MODULE_DEFINITION_MACROS:
            name = parse_elixir_module_name(signature, macro)
            candidate_type = "Class"
            args: tuple[str, ...] = ()
            qualifier = ""
        elif macro in ELIXIR_PUBLIC_DEFINITION_MACROS:
            name, args = parse_elixir_function_signature(raw, macro)
            candidate_type = "Function"
            qualifier = elixir_module_qualifier(node, source_bytes)
        else:
            continue

        if not include_candidate("elixir", name, signature):
            continue
        candidates.append(
            Candidate(
                name=name,
                type=candidate_type,
                path=diff_file.path,
                args=args,
                bases=(),
                language="elixir",
                signature=signature,
                extraction_mode="tree_sitter",
                visibility="public",
                qualifier=qualifier,
            )
        )
    return candidates


def tree_sitter_erlang_definitions_for_file(
    diff_file: DiffFile,
    root,
    source_bytes: bytes,
) -> list[Candidate]:
    """Extract Erlang function declarations from the tree-sitter Erlang grammar."""
    candidates: list[Candidate] = []
    for node in walk_tree(root):
        if node_kind(node) != "fun_decl":
            continue
        clause = next(
            (child for child in node_children(node) if node_kind(child) == "function_clause"),
            None,
        )
        if clause is None:
            continue
        name_node = next(
            (child for child in node_children(clause) if node_kind(child) == "atom"),
            None,
        )
        if name_node is None:
            continue
        name = node_text(name_node, source_bytes).strip()
        signature = compact_signature(node_text(node, source_bytes))
        if not include_candidate("erlang", name, signature):
            continue
        args_node = next(
            (child for child in node_children(clause) if node_kind(child) == "expr_args"),
            None,
        )
        args = clean_parameter_text(node_text(args_node, source_bytes)) if args_node else ""
        candidates.append(
            Candidate(
                name=name,
                type="Function",
                path=diff_file.path,
                args=tuple(split_top_level_commas(args)) if args else (),
                bases=(),
                language="erlang",
                signature=signature,
                extraction_mode="tree_sitter",
                visibility="public_or_referenced",
                qualifier="",
            )
        )
    return candidates


def clean_perl_name(value: str) -> str:
    value = value.strip()
    if value.startswith("&"):
        value = value[1:]
    return value


def is_valid_perl_name(value: str) -> bool:
    return bool(PERL_NAME_RE.fullmatch(value))


def perl_name_is_private(value: str) -> bool:
    return clean_perl_name(value).rsplit("::", 1)[-1].startswith("_")


def perl_reference_variants(value: str) -> set[str]:
    name = clean_perl_name(value)
    if not is_valid_perl_name(name):
        return set()
    refs = {name}
    if "::" in name:
        refs.add(name.rsplit("::", 1)[-1])
    return refs


def perl_definition_name(node, source_bytes: bytes, wanted_node_types: set[str]) -> str:
    for child in node_children(node):
        if node_kind(child) in wanted_node_types:
            name = clean_perl_name(node_text(child, source_bytes))
            if is_valid_perl_name(name):
                return name
    return ""


def extract_perl_args(raw: str) -> tuple[str, ...]:
    match = re.search(r"\bmy\s*\((?P<args>[^)]*)\)\s*=\s*@_", raw)
    if match:
        return tuple(split_top_level_commas(match.group("args")))
    shift_args = re.findall(r"\bmy\s+(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*shift\b", raw)
    return tuple(shift_args)


def compact_perl_signature(raw: str) -> str:
    signature = compact_signature(raw)
    if signature.endswith("{"):
        signature = signature[:-1].rstrip()
    return signature


def tree_sitter_perl_definitions_for_file(
    diff_file: DiffFile,
    root,
    source_bytes: bytes,
) -> list[Candidate]:
    candidates: list[Candidate] = []
    for node in walk_tree(root):
        node_type = node_kind(node)
        if node_type in PERL_FUNCTION_DEFINITION_NODE_TYPES:
            name = perl_definition_name(node, source_bytes, {"bareword", "function"})
            if not name or perl_name_is_private(name):
                continue
            raw = node_text(node, source_bytes)
            signature = compact_perl_signature(raw)
            candidates.append(
                Candidate(
                    name=name,
                    type="Function",
                    path=diff_file.path,
                    args=extract_perl_args(raw),
                    bases=(),
                    language="perl",
                    signature=signature,
                    extraction_mode="tree_sitter",
                    visibility="public_or_referenced",
                    qualifier="",
                )
            )
        elif node_type == "package_statement":
            name = perl_definition_name(node, source_bytes, {"package"})
            if not name:
                continue
            signature = compact_perl_signature(node_text(node, source_bytes))
            candidates.append(
                Candidate(
                    name=name,
                    type="Class",
                    path=diff_file.path,
                    args=(),
                    bases=(),
                    language="perl",
                    signature=signature,
                    extraction_mode="tree_sitter",
                    visibility="public",
                    qualifier="",
                )
            )
    return candidates


def perl_reference_names_from_tree(root, source_bytes: bytes) -> set[str]:
    refs: set[str] = set()
    for node in walk_tree(root):
        node_type = node_kind(node)
        if node_type in PERL_REFERENCE_NODE_TYPES:
            refs.update(perl_reference_variants(node_text(node, source_bytes)))
            continue

        # `qw(foo bar)` import lists are represented as a single string_content
        # node, but each imported symbol can be referenced from tests.
        if node_type == "string_content" and node_kind(node_parent(node)) == "quoted_word_list":
            for value in node_text(node, source_bytes).split():
                refs.update(perl_reference_variants(value))
    return refs


def tree_sitter_definitions_for_file(
    diff_file: DiffFile,
    registry: TreeSitterRegistry,
) -> list[Candidate]:
    language = detect_language(diff_file.path)
    if language == "unknown":
        return []
    if language == "r":
        # The R grammar exposes function parameters in places that are easy to
        # confuse with assigned function names, so keep it disabled until a
        # Tree-sitter-specific extractor is added.
        return []
    parser = registry.get_parser(language)
    if parser is None:
        return []

    source = "\n".join(diff_file.added_lines)
    source_bytes = source.encode("utf-8", errors="replace")
    try:
        tree = parse_with_parser(parser, source, source_bytes)
    except Exception:
        return []
    root = tree_root_node(tree)
    if root is None:
        return []
    if language == "clojure":
        return tree_sitter_clojure_definitions_for_file(diff_file, root, source_bytes)
    if language == "elixir":
        return tree_sitter_elixir_definitions_for_file(diff_file, root, source_bytes)
    if language == "erlang":
        return tree_sitter_erlang_definitions_for_file(diff_file, root, source_bytes)
    if language == "perl":
        return tree_sitter_perl_definitions_for_file(diff_file, root, source_bytes)

    candidates = []
    for node in walk_tree(root):
        node_type = node_kind(node)
        candidate_type = ""
        if node_type in FUNCTION_NODE_TYPES:
            candidate_type = "Function"
        elif node_type in CLASS_NODE_TYPES:
            candidate_type = "Class"
        elif node_type in VARIABLE_FUNCTION_NODE_TYPES and contains_function_value(node):
            candidate_type = "Function"
        elif node_type in CONSTANT_NODE_TYPES:
            candidate_type = "Constant"
        else:
            continue

        name = (
            extract_constant_name(node, source_bytes)
            if candidate_type == "Constant"
            else extract_name(node, source_bytes)
        )
        raw = node_text(node, source_bytes)
        signature = compact_signature(raw)
        if not include_candidate(language, name, signature):
            continue
        if candidate_type == "Constant" and not include_tree_sitter_constant_candidate(
            language,
            node_type,
            name,
            signature,
        ):
            continue
        qualifier = nearest_class_qualifier(node, source_bytes)
        candidates.append(
            Candidate(
                name=name,
                type=candidate_type,
                path=diff_file.path,
                args=extract_args(node, source_bytes) if candidate_type == "Function" else (),
                bases=extract_bases(node, source_bytes) if candidate_type == "Class" else (),
                language=language,
                signature=signature,
                extraction_mode="tree_sitter",
                visibility=visibility_for(language, name, signature),
                qualifier=qualifier,
            )
        )
    return candidates


def merge_candidates(candidates: list[Candidate]) -> list[Candidate]:
    by_key: dict[tuple[str, str, str], Candidate] = {}
    for candidate in candidates:
        key = (candidate.path, candidate.type, candidate.name)
        if key not in by_key:
            by_key[key] = candidate
    deduped = list(by_key.values())
    class_keys = {(candidate.path, candidate.name) for candidate in deduped if candidate.type == "Class"}
    deduped = [
        candidate
        for candidate in deduped
        if not (candidate.type == "Function" and (candidate.path, candidate.name) in class_keys)
    ]
    return sorted(deduped, key=lambda c: (c.path, c.type, c.qualifier, c.name))


def candidate_identity(candidate: Candidate) -> tuple[str, str, str, str]:
    return (candidate.path, candidate.type, candidate.qualifier, candidate.name)


def normalized_interface_signature(candidate: Candidate) -> tuple:
    signature = re.sub(r"\s+", " ", candidate.signature).strip()
    return (
        candidate.type,
        candidate.qualifier,
        tuple(re.sub(r"\s+", " ", arg).strip() for arg in candidate.args),
        tuple(candidate.bases),
        signature,
    )


def is_changed_interface(candidate: Candidate, removed_by_identity: dict[tuple[str, str, str, str], list[Candidate]]) -> bool:
    removed_candidates = removed_by_identity.get(candidate_identity(candidate), [])
    if not removed_candidates:
        return True
    candidate_signature = normalized_interface_signature(candidate)
    return all(
        normalized_interface_signature(removed_candidate) != candidate_signature
        for removed_candidate in removed_candidates
    )


def definitions_from_patch(
    patch: str,
    registry: TreeSitterRegistry,
) -> list[Candidate]:
    all_candidates = []
    for diff_file in added_files_from_diff(patch):
        ts_candidates = tree_sitter_definitions_for_file(diff_file, registry)
        all_candidates.extend(merge_candidates(ts_candidates))
    removed_candidates = []
    for diff_file in removed_files_from_diff(patch):
        ts_candidates = tree_sitter_definitions_for_file(diff_file, registry)
        removed_candidates.extend(merge_candidates(ts_candidates))

    removed_by_identity: dict[tuple[str, str, str, str], list[Candidate]] = {}
    for candidate in removed_candidates:
        removed_by_identity.setdefault(candidate_identity(candidate), []).append(candidate)

    changed_or_new_candidates = [
        candidate
        for candidate in all_candidates
        if is_changed_interface(candidate, removed_by_identity)
    ]
    return merge_candidates(changed_or_new_candidates)


def references_from_test_patch(
    test_patch: str,
    registry: TreeSitterRegistry,
) -> set[str]:
    refs: set[str] = set()
    for diff_file in added_files_from_diff(test_patch):
        source = "\n".join(diff_file.added_lines)
        language = detect_language(diff_file.path)
        if language == "clojure":
            refs.update(clojure_reference_names(source))
            continue
        parser = registry.get_parser(language) if language != "unknown" else None
        if parser is None:
            continue
        source_bytes = source.encode("utf-8", errors="replace")
        try:
            tree = parse_with_parser(parser, source, source_bytes)
        except Exception:
            continue
        root = tree_root_node(tree)
        if root is None:
            continue
        if language == "perl":
            refs.update(perl_reference_names_from_tree(root, source_bytes))
            continue
        if language == "erlang":
            for node in walk_tree(root):
                if node_kind(node) != "atom":
                    continue
                value = node_text(node, source_bytes).strip()
                if is_valid_identifier(value):
                    refs.add(value)
            continue
        for node in walk_tree(root):
            if is_identifier_node(node):
                value = node_text(node, source_bytes).strip()
                if is_valid_identifier(value):
                    refs.add(value)
    return {ref for ref in refs if ref.lower() not in COMMON_KEYWORDS and ref not in CONTROL_WORDS}


def parse_with_parser(parser, source: str, source_bytes: bytes):
    parse_bytes = getattr(parser, "parse_bytes", None)
    if callable(parse_bytes):
        return parse_bytes(source_bytes)
    try:
        return parser.parse(source_bytes)
    except TypeError:
        return parser.parse(source)


def find_interface_candidates(
    patch: str,
    test_patch: str,
    registry: TreeSitterRegistry,
) -> list[Candidate]:
    definitions = definitions_from_patch(patch, registry)
    references = references_from_test_patch(test_patch, registry)
    candidates = []
    for definition in definitions:
        if not is_public_interface_path(definition.path):
            continue
        names = {definition.name}
        if definition.qualifier:
            names.add(f"{definition.qualifier}.{definition.name}")
        if names.intersection(references):
            candidates.append(definition)
    return dedupe_semantic_candidates(candidates)


def is_public_interface_path(path: str) -> bool:
    name = Path(path).name
    if name.startswith("."):
        return False
    lowered = path.lower()
    if lowered.startswith("docs/") or "/docs/" in lowered:
        return False
    return True


def candidate_preference(candidate: Candidate) -> tuple[int, str]:
    score = 0
    if not is_public_interface_path(candidate.path):
        score += 100
    if candidate.type == "Function":
        score -= 8
    elif candidate.type == "Class":
        score -= 6
    elif ":" in candidate.signature and "=" not in candidate.signature:
        score -= 3
    if "=" in candidate.signature and candidate.type == "Constant":
        score += 2
    return (score, candidate.path)


def dedupe_semantic_candidates(candidates: list[Candidate]) -> list[Candidate]:
    """Collapse duplicate public names from changed helper/config locations.

    The downstream prompt wants the interface shape, not every internal site where
    the same option or renamed method appears in a patch.
    """

    by_name: dict[str, Candidate] = {}
    for candidate in candidates:
        existing = by_name.get(candidate.name)
        if existing is None or candidate_preference(candidate) < candidate_preference(existing):
            by_name[candidate.name] = candidate
    return sorted(by_name.values(), key=lambda c: (c.path, c.type, c.qualifier, c.name))


def format_output(candidates: list[Candidate]) -> str:
    if not candidates:
        return EMPTY_INTERFACE

    blocks = []
    for candidate in candidates:
        if candidate.type == "Function":
            args = ", ".join(candidate.args) if candidate.args else "(none)"
            blocks.append(
                "\n".join(
                    [
                        "Type: Function",
                        f"Name: {candidate.name}",
                        f"Path: {candidate.path}",
                        f"Input: {args}",
                        "Output: (not statically determinable)",
                        "Description: (requires LLM or manual review)",
                    ]
                )
            )
        elif candidate.type == "Class":
            api = "constructor and public methods"
            if candidate.bases:
                api = f"inherits {', '.join(candidate.bases)}; {api}"
            blocks.append(
                "\n".join(
                    [
                        "Type: Class",
                        f"Name: {candidate.name}",
                        f"Path: {candidate.path}",
                        f"Public API: {api}",
                        "Description: (requires LLM or manual review)",
                    ]
                )
            )
        else:
            blocks.append(
                "\n".join(
                    [
                        "Type: Constant",
                        f"Name: {candidate.display_name()}",
                        f"Path: {candidate.path}",
                        f"Value/Type: {candidate.signature or '(not statically determinable)'}",
                        "Description: (requires LLM or manual review)",
                    ]
                )
            )
    return "\n\n".join(blocks)


def format_candidates_for_prompt(candidates: list[Candidate]) -> str:
    if not candidates:
        return "(none - output exactly: No new interfaces are introduced.)"
    lines = []
    for candidate in candidates:
        suffix = f" [{candidate.language}, {candidate.extraction_mode}]"
        if candidate.type == "Function":
            args = ", ".join(candidate.args)
            lines.append(
                f"- Function `{candidate.name}` in `{candidate.path}`{suffix} "
                f"args: ({args})"
            )
        elif candidate.type == "Class":
            bases = f" bases: ({', '.join(candidate.bases)})" if candidate.bases else ""
            lines.append(f"- Class `{candidate.name}` in `{candidate.path}`{suffix}{bases}")
        else:
            kind = "Field" if candidate.qualifier else "Constant"
            lines.append(
                f"- {kind} `{candidate.display_name()}` in `{candidate.path}`{suffix} "
                f"signature/value: {candidate.signature}"
            )
    return "\n".join(lines)


def parse_gt_names(gt: str) -> set[str]:
    if gt.strip() == EMPTY_INTERFACE:
        return set()
    names = set()
    for match in re.finditer(r"(?:^|\n)Name:\s*`?([A-Za-z_$][A-Za-z0-9_$]*)`?", gt):
        names.add(match.group(1))
    return names


def score_record(gt: str, output: str) -> tuple[int, dict]:
    gt = gt.strip()
    output = output.strip()
    gt_empty = gt == EMPTY_INTERFACE
    output_empty = output == EMPTY_INTERFACE
    gt_names = parse_gt_names(gt)
    output_names = parse_gt_names(output)
    matched = gt_names & output_names
    missed = gt_names - output_names
    extra = output_names - gt_names
    metrics = {"matched": sorted(matched), "missed": sorted(missed), "extra": sorted(extra)}
    if gt_empty and output_empty:
        return 4, metrics
    if gt_empty and not output_empty:
        return 1, metrics
    if not gt_empty and output_empty:
        return 0, metrics
    if not missed and not extra:
        return 4, metrics
    if matched and not extra:
        return 3, metrics
    if matched and extra:
        return 2, metrics
    return 1, metrics


def process_records(
    records: list[dict],
    registry: TreeSitterRegistry,
) -> list[dict]:
    processed = []
    for record in records:
        candidates = find_interface_candidates(
            patch=record.get("patch", ""),
            test_patch=record.get("test_patch", ""),
            registry=registry,
        )
        output = format_output(candidates)
        candidates_text = format_candidates_for_prompt(candidates)
        item = dict(record)
        if not item.get("language") and item.get("source_language"):
            item["language"] = str(item["source_language"]).lower()
        candidate_dicts = [candidate.to_dict() for candidate in candidates]
        item["interfaces_candidates"] = candidate_dicts
        item["interfaces_candidates_text"] = candidates_text
        item["interfaces_tree_sitter_candidates"] = candidate_dicts
        item["interfaces_tree_sitter_output"] = output
        item["interfaces_tree_sitter_stats"] = {
            "tree_sitter_package_available": registry.has_backend,
            "tree_sitter_parser_available": registry.has_loaded_parser,
            "tree_sitter_loaded_languages": list(registry.loaded_languages),
            "candidate_count": len(candidates),
            "languages": sorted({candidate.language for candidate in candidates}),
            "tree_sitter_candidate_count": sum(
                1 for candidate in candidates if candidate.extraction_mode == "tree_sitter"
            ),
        }
        processed.append(item)
    return processed


def compare_and_report(records: list[dict]) -> None:
    total = 0
    maximum = 0
    for record in records:
        gt = str(record.get("interface", "")).strip()
        if not gt:
            continue
        output = str(record.get("interfaces_tree_sitter_output", "")).strip()
        score, metrics = score_record(gt, output)
        total += score
        maximum += 4
        print(f"\n--- {record.get('instance_id', '')[:80]}")
        print(f"Score: {score}/4")
        print(f"Matched: {metrics['matched']}")
        print(f"Missed: {metrics['missed']}")
        print(f"Extra: {metrics['extra']}")
    if maximum:
        print(f"\nTOTAL: {total}/{maximum} ({100 * total / maximum:.0f}%)")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract test-referenced interface candidates with Tree-sitter."
    )
    parser.add_argument("--input", required=True, help="Input JSON or JSONL task file.")
    parser.add_argument("--output", required=True, help="Output JSON file.")
    parser.add_argument(
        "--compare",
        action="store_true",
        help="Print a simple score against an existing 'interface' field.",
    )
    parser.add_argument(
        "--tree-sitter-cache-dir",
        default="",
        help=(
            "Optional cache directory for tree_sitter_language_pack grammars. "
            "Useful when grammars are pre-downloaded in a batch environment."
        ),
    )
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Input not found: {input_path}", file=sys.stderr)
        return 1

    registry = TreeSitterRegistry(cache_dir=args.tree_sitter_cache_dir or None)
    if not registry.has_backend:
        print(
            "error: Tree-sitter extraction requires tree-sitter-language-pack "
            "or tree-sitter-languages.",
            file=sys.stderr,
        )
        return 1

    records = load_records(input_path)
    processed = process_records(records, registry)
    write_json(Path(args.output), processed)

    total_candidates = sum(
        item.get("interfaces_tree_sitter_stats", {}).get("candidate_count", 0)
        for item in processed
    )
    print(
        f"Wrote {len(processed)} records to {args.output}; "
        f"candidates={total_candidates}; "
        f"tree_sitter_package={registry.has_backend}; "
        f"tree_sitter_parsers={list(registry.loaded_languages)}",
        file=sys.stderr,
    )
    if registry.has_backend and not registry.has_loaded_parser:
        print(
            "error: Tree-sitter package is installed but no grammar parser was loaded.",
            file=sys.stderr,
        )
        return 1
    if args.compare:
        compare_and_report(processed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
