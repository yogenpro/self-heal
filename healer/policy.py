"""Fail-closed policy enforcement, path/AST guards, incident classification, and review validation."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from healer.schema_validate import load_schema, validate_json

DEFAULT_MAX_FILES = 6
DEFAULT_MAX_FILE_BYTES = 128 * 1024
DEFAULT_MAX_PROPOSAL_BYTES = 512 * 1024

# Always forbidden regardless of per-repo allowed_paths.
HARD_FORBIDDEN_PATTERNS: tuple[str, ...] = (
    ".git/**",
    ".github/workflows/**",
    ".github/self-heal/**",
    "**/Dockerfile",
    "**/Dockerfile.*",
    "Dockerfile",
    "Dockerfile.*",
    "docker-compose*.yml",
    "docker-compose*.yaml",
    "compose*.yml",
    "compose*.yaml",
    "**/docker-compose*.yml",
    "**/docker-compose*.yaml",
    "**/compose*.yml",
    "**/compose*.yaml",
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "*.pem",
    "*.key",
    "requirements*.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "go.sum",
    "*.tf",
    "**/*.tf",
    "*.tfvars",
    "**/*.tfvars",
    ".terraform.lock.hcl",
    "**/.terraform.lock.hcl",
)

DEFAULT_PURE_IMPORTS: frozenset[str] = frozenset({
    "re", "json", "csv", "decimal", "datetime", "html", "unicodedata", "math",
})

FORBIDDEN_NAMES: frozenset[str] = frozenset({
    "os", "sys", "subprocess", "socket", "requests", "urllib", "http", "builtins",
    "open", "eval", "exec", "compile", "__import__", "globals", "locals", "vars",
    "getattr", "setattr", "delattr", "input", "breakpoint", "exit", "quit",
    "pathlib", "Path", "importlib", "inspect", "ctypes", "shutil", "tempfile",
    "pickle", "marshal", "shelve", "pty", "fcntl",
})

FORBIDDEN_PARSER_EXTRA_NAMES: frozenset[str] = frozenset({
    "print", "fetch_text", "fetch_bytes", "parse_or_archive",
    "vertex_catalog", "Collection", "collect", "encode_payload",
})

FORBIDDEN_ATTRIBUTES: frozenset[str] = frozenset({
    "open", "read", "write", "read_text", "write_text", "read_bytes", "write_bytes",
    "unlink", "remove", "rmdir", "mkdir", "chmod", "chown", "rename", "replace_file",
    "system", "popen", "request", "urlopen", "connect", "send", "environ", "getenv",
    "collect", "fetch_text", "fetch_bytes", "f_globals", "f_locals", "f_builtins",
    "f_back", "tb_frame", "gi_frame", "cr_frame", "mro",
})

REFLECTION_STR_RE = re.compile(r"__(?:class|dict|globals|builtins|subclasses|import|bases|mro)__")


class PolicyError(ValueError):
    """Raised when a proposal, incident, policy, or review violates security boundaries."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PolicyError(message)


def identifier(value: Any, label: str = "run ID") -> str:
    require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value) is not None, f"Invalid {label}")
    return value


def commit_sha(value: Any) -> str:
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None, "Invalid commit SHA")
    return value


def canonical_digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def normalize_rel_path(path: str) -> str:
    """Validate and return a strict relative POSIX path (no traversal, backslashes, or escapes)."""
    require(isinstance(path, str) and len(path) > 0, "Path must be a non-empty string")
    require("\\" not in path and "\x00" not in path, f"Unsafe path characters: {path!r}")
    require(not path.startswith("/") and not path.startswith("~"), f"Absolute/home path prohibited: {path!r}")
    pure = PurePosixPath(path)
    require(str(pure) == path, f"Non-normalized path prohibited: {path!r}")
    require(".." not in pure.parts and "." not in pure.parts, f"Path traversal prohibited: {path!r}")
    return path


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a POSIX glob pattern supporting `*`, `?`, and `**` into a fullmatch regex."""
    i = 0
    n = len(pattern)
    out = ["^"]
    while i < n:
        c = pattern[i]
        if c == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def path_matches_any(path: str, patterns: tuple[str, ...] | list[str]) -> bool:
    return any(_glob_to_regex(pat).fullmatch(path) is not None for pat in patterns)


def load_policy(path: str | Path) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    validate_policy(raw)
    return raw


def validate_policy(policy: dict[str, Any]) -> None:
    validate_json(policy, load_schema("policy"))
    for item in policy.get("non_code_error_patterns", ()):
        try:
            re.compile(item["pattern"])
        except re.error as exc:
            raise PolicyError(f"Invalid regex in non_code_error_patterns[{item['name']!r}]: {exc}") from exc


def classify_incident(
    policy: Mapping[str, Any],
    summary: str = "",
    traceback_text: str = "",
    error_class: str = "",
) -> dict[str, Any]:
    """Classify an incident before invoking AI repair.

    Returns `{"eligible": False, "category": "non_code", "matched_rule": ..., "reason": ...}`
    if any configured `non_code_error_patterns` matches; otherwise `{"eligible": True, ...}`.
    """
    haystack = "\n".join(part for part in (error_class, summary, traceback_text) if part)
    for rule in policy.get("non_code_error_patterns", ()):
        if re.search(rule["pattern"], haystack, re.IGNORECASE):
            return {
                "eligible": False,
                "category": "non_code",
                "matched_rule": rule["name"],
                "reason": rule["reason"],
            }
    return {
        "eligible": True,
        "category": "code_candidate",
        "matched_rule": None,
        "reason": "No non-code short-circuit pattern matched.",
    }


def _ast_shape(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def validate_safe_python_ast(source: str, *, allow_test_paths: bool = False) -> None:
    """Defense-in-depth AST check blocking shell, network, env, filesystem mutation, and reflection."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise PolicyError(f"Proposed Python has a syntax error: {exc}") from exc

    allowed_names = {"print", "Path", "pathlib"} if allow_test_paths else set()
    allowed_attrs = {"read_text", "read_bytes"} if allow_test_paths else set()

    for node in ast.walk(tree):
        require(
            not isinstance(node, (ast.Global, ast.Nonlocal)),
            "Global/nonlocal mutation is prohibited",
        )
        if isinstance(node, ast.Name):
            if allow_test_paths and node.id in ("__file__", "__name__"):
                continue
            require(
                node.id not in (FORBIDDEN_NAMES - allowed_names) and not node.id.startswith("__"),
                f"Unsafe Python reference: {node.id}",
            )
        if isinstance(node, ast.Attribute):
            require(
                node.attr not in ((FORBIDDEN_ATTRIBUTES | FORBIDDEN_NAMES) - allowed_attrs)
                and not node.attr.startswith("_"),
                f"Unsafe Python attribute: {node.attr}",
            )
            if allow_test_paths and isinstance(node.ctx, (ast.Store, ast.Del)):
                require(
                    isinstance(node.value, ast.Name) and node.value.id == "self",
                    "Regression tests must not monkeypatch modules or test machinery",
                )
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            require(
                REFLECTION_STR_RE.search(node.value) is None,
                "Reflection strings are prohibited",
            )


def validate_pure_parser_ast(
    before: str,
    after: str,
    *,
    editable_functions: tuple[str, ...] = ("parse",),
    helper_prefix: str = "_recovery_",
    allowed_added_imports: frozenset[str] = DEFAULT_PURE_IMPORTS,
    protected_calls: frozenset[str] = frozenset({"require_models", "unique_records", "snapshot"}),
    preserve_raises: bool = True,
) -> None:
    """Generalized version of token3's strict pure-parser AST guard."""
    try:
        old, new = ast.parse(before), ast.parse(after)
    except SyntaxError as exc:
        raise PolicyError(f"Parser Python syntax error: {exc}") from exc

    old_fixed = [_ast_shape(n) for n in old.body if not isinstance(n, (ast.Import, ast.ImportFrom, ast.FunctionDef))]
    new_fixed = [_ast_shape(n) for n in new.body if not isinstance(n, (ast.Import, ast.ImportFrom, ast.FunctionDef))]
    require(old_fixed == new_fixed, "Parser constants, classes and module-level behavior must not change")

    old_imports = {_ast_shape(n) for n in old.body if isinstance(n, (ast.Import, ast.ImportFrom))}
    new_imports = {_ast_shape(n) for n in new.body if isinstance(n, (ast.Import, ast.ImportFrom))}
    require(old_imports <= new_imports, "Existing imports must not change")

    protected = {
        name.id
        for n in old.body
        if isinstance(n, ast.Assign)
        for target in n.targets
        for name in ast.walk(target)
        if isinstance(name, ast.Name)
    }
    bindings = set(protected)
    for n in old.body:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            bindings.update(a.asname or a.name.split(".")[0] for a in n.names)
        elif isinstance(n, (ast.FunctionDef, ast.ClassDef)):
            bindings.add(n.name)

    for n in new.body:
        if isinstance(n, (ast.Import, ast.ImportFrom)) and _ast_shape(n) not in old_imports:
            modules = (
                [a.name.split(".")[0] for a in n.names]
                if isinstance(n, ast.Import)
                else [n.module.split(".")[0] if n.module else ""]
            )
            require(
                all(m in allowed_added_imports for m in modules) and not getattr(n, "level", 0),
                "Only pure standard-library imports may be added",
            )
            require(
                all(a.name != "*" and (a.asname or a.name.split(".")[0]) not in bindings for a in n.names),
                "New imports must not shadow existing bindings",
            )

    old_functions = {n.name: n for n in old.body if isinstance(n, ast.FunctionDef)}
    new_functions = {n.name: n for n in new.body if isinstance(n, ast.FunctionDef)}
    require(
        len(new_functions) == sum(isinstance(n, ast.FunctionDef) for n in new.body),
        "Duplicate function definitions are prohibited",
    )
    editable_set = set(editable_functions)
    require(editable_set <= old_functions.keys() and old_functions.keys() <= new_functions.keys(),
            "Existing parser functions must remain")

    for name, fn in old_functions.items():
        if name not in editable_set:
            require(_ast_shape(fn) == _ast_shape(new_functions[name]),
                    f"Only {sorted(editable_set)} may change; protected function: {name}")

    for name in editable_set:
        old_fn, new_fn = old_functions[name], new_functions[name]
        require(
            _ast_shape(old_fn.args) == _ast_shape(new_fn.args)
            and [_ast_shape(n) for n in old_fn.decorator_list] == [_ast_shape(n) for n in new_fn.decorator_list]
            and (_ast_shape(old_fn.returns) if old_fn.returns else None)
            == (_ast_shape(new_fn.returns) if new_fn.returns else None),
            f"Function signature must remain unchanged: {name}",
        )

    helpers = new_functions.keys() - old_functions.keys()
    require(all(name.startswith(helper_prefix) for name in helpers),
            f"New helpers must use the {helper_prefix!r} prefix")
    require(
        all(
            not new_functions[name].decorator_list
            and not new_functions[name].args.defaults
            and not any(new_functions[name].args.kw_defaults)
            and new_functions[name].returns is None
            and all(n.annotation is None for n in ast.walk(new_functions[name].args) if isinstance(n, ast.arg))
            for name in helpers
        ),
        "New helpers must not execute decorators/defaults/annotations at import time",
    )

    forbidden_all = FORBIDDEN_NAMES | FORBIDDEN_PARSER_EXTRA_NAMES
    for name in editable_set | helpers:
        for node in ast.walk(new_functions[name]):
            require(
                not isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.AsyncFunctionDef, ast.ClassDef)),
                "Dynamic imports, global mutation and nested classes are prohibited",
            )
            if isinstance(node, ast.Name):
                require(node.id not in forbidden_all and not node.id.startswith("__"),
                        f"Unsafe parser reference: {node.id}")
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    require(node.id not in bindings, f"Parser must not shadow module bindings: {node.id}")
            if isinstance(node, ast.Attribute):
                require(
                    node.attr not in (FORBIDDEN_ATTRIBUTES | forbidden_all) and not node.attr.startswith("_"),
                    f"Unsafe parser attribute: {node.attr}",
                )
            if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)) and isinstance(node.value, ast.Name):
                require(node.value.id not in protected, "Parser must not mutate module registries")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                require(
                    not (
                        node.func.value.id in protected
                        and node.func.attr in {
                            "clear", "update", "pop", "popitem", "setdefault",
                            "append", "extend", "add", "remove", "discard",
                        }
                    ),
                    "Parser must not mutate module registries",
                )
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                require(REFLECTION_STR_RE.search(node.value) is None, "Reflection strings are prohibited")

    for name in editable_set:
        if protected_calls:
            old_calls = {
                _ast_shape(n)
                for n in ast.walk(old_functions[name])
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in protected_calls
            }
            new_calls = {_ast_shape(n) for n in ast.walk(new_functions[name]) if isinstance(n, ast.Call)}
            require(old_calls <= new_calls, "Existing completeness, duplicate and snapshot checks must remain unchanged")
        if preserve_raises:
            old_raises = [_ast_shape(n) for n in ast.walk(old_functions[name]) if isinstance(n, ast.Raise)]
            new_raises = [_ast_shape(n) for n in ast.walk(new_functions[name]) if isinstance(n, ast.Raise)]
            require(
                all(new_raises.count(r) >= old_raises.count(r) for r in set(old_raises)),
                "Existing parser validation errors must remain",
            )


def validate_proposal(
    proposal: dict[str, Any],
    policy: Mapping[str, Any],
    base_files: Mapping[str, str],
) -> dict[str, str]:
    """Validate an untrusted AI proposal deterministically against `policy` and `base_files`."""
    validate_json(proposal, load_schema("proposal"))

    max_files = int(policy.get("max_files", DEFAULT_MAX_FILES))
    max_file_bytes = int(policy.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES))
    max_proposal_bytes = int(policy.get("max_proposal_bytes", DEFAULT_MAX_PROPOSAL_BYTES))

    raw_bytes = len(json.dumps(proposal, ensure_ascii=False).encode("utf-8"))
    require(raw_bytes <= max_proposal_bytes, f"Proposal size {raw_bytes} exceeds limit {max_proposal_bytes}")

    files = proposal["files"]
    require(1 <= len(files) <= max_files, f"Proposal must contain between 1 and {max_files} files")

    allowed_patterns = list(policy["allowed_paths"])
    forbidden_patterns = list(HARD_FORBIDDEN_PATTERNS) + list(policy.get("forbidden_paths", ()))
    immutable_existing = list(policy.get("immutable_existing_patterns", ()))
    require_new_tests = list(policy.get("require_new_test_patterns", ()))

    contents: dict[str, str] = {}
    for entry in files:
        path = normalize_rel_path(entry["path"])
        content = entry["content"]
        require(path not in contents, f"Duplicate proposed path: {path}")
        require(not path_matches_any(path, forbidden_patterns), f"Path is forbidden by policy: {path}")
        require(path_matches_any(path, allowed_patterns), f"Path is outside allowed_paths: {path}")
        require(isinstance(content, str) and "\x00" not in content, f"Binary/NUL content prohibited: {path}")
        size = len(content.encode("utf-8"))
        require(0 < size <= max_file_bytes, f"File {path} size {size} outside (0, {max_file_bytes}]")
        if path in base_files and path_matches_any(path, immutable_existing):
            raise PolicyError(f"Existing file is immutable under policy: {path}")
        contents[path] = content

    # Ensure at least one actual file change occurs.
    changed_paths = [p for p, c in contents.items() if base_files.get(p) != c]
    require(len(changed_paths) > 0, "Proposal contains no effective file changes")

    if require_new_tests:
        new_test_paths = [
            p for p in contents if p not in base_files and path_matches_any(p, require_new_tests)
        ]
        require(len(new_test_paths) > 0, "Proposal must include a new regression test matching policy")

    # Apply optional AST guards.
    ast_cfg = policy.get("ast_guards") or {}
    ast_mode = ast_cfg.get("mode", "none")
    if ast_mode != "none":
        target_pats = list(ast_cfg.get("target_paths", ()))
        allowed_test_imports = set(ast_cfg.get("allowed_test_imports", ()))
        for path, after in contents.items():
            if not path.endswith(".py"):
                continue
            is_new_test = bool(require_new_tests) and path not in base_files and path_matches_any(path, require_new_tests)
            if is_new_test:
                validate_safe_python_ast(after, allow_test_paths=True)
                tree = ast.parse(after)
                require(
                    any(isinstance(n, ast.FunctionDef) and n.name.startswith("test_") for n in ast.walk(tree)),
                    f"Regression test {path} defines no test_* functions",
                )
                if allowed_test_imports:
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.Import, ast.ImportFrom)):
                            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                            require(
                                all(name in allowed_test_imports for name in names)
                                and not getattr(node, "level", 0)
                                and all(a.name != "*" for a in node.names),
                                f"Unapproved import in regression test {path}: {names}",
                            )
            elif ast_mode == "pure_parser" and (not target_pats or path_matches_any(path, target_pats)):
                require(path in base_files, f"pure_parser guard requires an existing baseline file for {path}")
                validate_pure_parser_ast(
                    base_files[path],
                    after,
                    editable_functions=tuple(ast_cfg.get("editable_functions", ("parse",))),
                    helper_prefix=str(ast_cfg.get("helper_prefix", "_recovery_")),
                    allowed_added_imports=frozenset(ast_cfg.get("allowed_added_imports", DEFAULT_PURE_IMPORTS)),
                    protected_calls=frozenset(ast_cfg.get("protected_calls", ("require_models", "unique_records", "snapshot"))),
                    preserve_raises=bool(ast_cfg.get("preserve_raises", True)),
                )
            elif ast_mode == "safe_python" and (not target_pats or path_matches_any(path, target_pats)):
                validate_safe_python_ast(after, allow_test_paths=False)

    return contents


def validate_review(review: dict[str, Any], candidate: Mapping[str, Any]) -> bool:
    """Verify an independent AI review approves the exact tested head_sha and ci_run_id with zero risks."""
    validate_json(review, load_schema("review"))
    require(
        review["head_sha"] == candidate["head_sha"] and review["ci_run_id"] == str(candidate["ci_run_id"]),
        "Review is not bound to this tested commit and CI run",
    )
    require(
        type(review["approved"]) is bool and review["approved"] is True and len(review["risks"]) == 0,
        "Independent reviewer did not approve without unresolved risks",
    )
    return True
