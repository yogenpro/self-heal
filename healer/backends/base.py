"""Base backend protocol, error taxonomy, credential isolation, and read-only repo tools."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Protocol

from healer.policy import HARD_FORBIDDEN_PATTERNS, normalize_rel_path, path_matches_any
from healer.redaction import collect_env_secrets, redact_text
from healer.schema_validate import SchemaValidationError, validate_json

MAX_TOOL_FILE_BYTES = 64 * 1024
MAX_TOOL_LIST_ENTRIES = 200
MAX_TOOL_GREP_HITS = 50
MAX_TOOL_TURNS = 14

READ_ONLY_DENIED_PREFIXES = (
    ".git",
    "node_modules",
    ".venv",
    "__pycache__",
)


class BackendError(RuntimeError):
    """Base error for AI backend execution."""


class RetryableFallbackError(BackendError):
    """Transient/quota/auth/missing-credential failure that triggers fallback to the next backend."""


class SchemaInvalidError(BackendError):
    """Backend produced non-JSON or schema-violating JSON."""


class HardFailError(BackendError):
    """Non-recoverable configuration failure or all backends in chain exhausted."""


@dataclass(frozen=True)
class BackendSpec:
    provider: str
    model: str = ""
    effort: str = ""

    @classmethod
    def parse(cls, raw: str) -> "BackendSpec":
        text = raw.strip()
        if not text:
            raise HardFailError("Empty backend spec")
        parts = [p.strip() for p in text.split(":")]
        if len(parts) == 1:
            return cls(provider=parts[0].lower())
        if len(parts) == 2:
            return cls(provider=parts[0].lower(), model=parts[1])
        if len(parts) == 3:
            return cls(provider=parts[0].lower(), model=parts[1], effort=parts[2].lower())
        raise HardFailError(f"Invalid backend spec (expected provider[:model[:effort]]): {raw!r}")

    def label(self) -> str:
        out = self.provider
        if self.model:
            out += f":{self.model}"
        if self.effort:
            out += f":{self.effort}"
        return out


@dataclass
class BackendResult:
    provider: str
    model: str
    output: dict[str, Any]
    duration_seconds: float
    usage: dict[str, Any] = field(default_factory=dict)
    attempts: list[dict[str, Any]] = field(default_factory=list)


class BackendAdapter(Protocol):
    name: str

    def run(
        self,
        *,
        spec: BackendSpec,
        repo_root: Path,
        prompt: str,
        schema: dict[str, Any],
        timeout_seconds: int = 300,
        env: Mapping[str, str] | None = None,
    ) -> BackendResult:
        ...


def clean_subprocess_env(
    env: Mapping[str, str] | None = None,
    allow_keys: tuple[str, ...] = (),
) -> dict[str, str]:
    """Return a minimal subprocess environment exposing ONLY explicitly allowed keys."""
    source = os.environ if env is None else env
    base_keys = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "TERM", "SSL_CERT_FILE", "SSL_CERT_DIR")
    out: dict[str, str] = {}
    for key in base_keys + tuple(allow_keys):
        if key in source and source[key] != "":
            out[key] = source[key]
    return out


def extract_json_object(raw: str) -> dict[str, Any]:
    """Parse a JSON object from raw model text, stripping optional fenced code blocks."""
    text = raw.strip()
    if not text:
        raise SchemaInvalidError("Backend returned empty response")
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == "```":
            text = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        # Attempt single outermost JSON object extraction without executing anything.
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end <= start:
            raise SchemaInvalidError("Response did not contain a valid JSON object")
        try:
            parsed = json.loads(text[start : end + 1])
        except json.JSONDecodeError as exc:
            raise SchemaInvalidError(f"Malformed JSON object in response: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SchemaInvalidError(f"Expected top-level JSON object, got {type(parsed).__name__}")
    return parsed


def parse_and_validate_output(raw: str | dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    obj = raw if isinstance(raw, dict) else extract_json_object(raw)
    try:
        validate_json(obj, schema)
    except SchemaValidationError as exc:
        raise SchemaInvalidError(str(exc)) from exc
    return obj


class ReadOnlyRepoTools:
    """Strictly confined, symlink-blocking, secret-filtering read-only tools for LLM tool loops."""

    def __init__(self, repo_root: Path, *, max_file_bytes: int = MAX_TOOL_FILE_BYTES) -> None:
        self.repo_root = repo_root.resolve()
        self.max_file_bytes = max_file_bytes

    def _is_blocked_rel(self, rel: str) -> bool:
        parts = PurePosixPath(rel).parts
        if not parts:
            return False
        if parts[0] in READ_ONLY_DENIED_PREFIXES:
            return True
        # Never expose .env files or private keys to LLM tool calls.
        for pat in (".env", ".env.*", "**/.env", "**/.env.*", "*.pem", "**/*.pem", "*.key", "**/*.key"):
            if path_matches_any(rel, (pat,)):
                return True
        return False

    def _resolve_safe_path(self, rel_path: str) -> Path:
        if rel_path in ("", "."):
            return self.repo_root
        clean = normalize_rel_path(rel_path)
        if self._is_blocked_rel(clean):
            raise ValueError(f"Access denied to path: {clean}")
        # Walk every path component without following symlinks.
        cur = self.repo_root
        for part in PurePosixPath(clean).parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink traversal blocked: {clean}")
        resolved = cur.resolve()
        if resolved != self.repo_root and self.repo_root not in resolved.parents:
            raise ValueError(f"Path escapes repository root: {clean}")
        return resolved

    def list_files(self, directory: str = ".", max_entries: int = MAX_TOOL_LIST_ENTRIES) -> dict[str, Any]:
        target = self._resolve_safe_path(directory)
        if not target.is_dir():
            return {"error": f"Not a directory: {directory}"}
        results: list[str] = []
        truncated = False
        cap = max(1, min(int(max_entries), MAX_TOOL_LIST_ENTRIES))
        for root, dirs, files in os.walk(target, followlinks=False):
            root_path = Path(root)
            rel_root = root_path.relative_to(self.repo_root)
            # Prune blocked / symlinked subdirectories in-place.
            kept_dirs = []
            for d in sorted(dirs):
                d_path = root_path / d
                if d_path.is_symlink():
                    continue
                rel_d = (rel_root / d).as_posix() if rel_root != Path(".") else d
                if self._is_blocked_rel(rel_d):
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs

            for f in sorted(files):
                f_path = root_path / f
                if f_path.is_symlink():
                    continue
                rel_f = (rel_root / f).as_posix() if rel_root != Path(".") else f
                if self._is_blocked_rel(rel_f):
                    continue
                results.append(rel_f)
                if len(results) >= cap:
                    truncated = True
                    return {"files": results, "truncated": truncated}
        return {"files": results, "truncated": truncated}

    def read_file(self, path: str, start_line: int = 1, end_line: int = 250) -> dict[str, Any]:
        target = self._resolve_safe_path(path)
        if not target.is_file():
            return {"error": f"File not found: {path}"}
        size = target.stat().st_size
        if size > self.max_file_bytes * 8:
            # Avoid reading massive binary/data files into memory.
            return {"error": f"File exceeds safe read cap ({size} bytes): {path}"}
        raw = target.read_bytes()
        if b"\x00" in raw[:4096]:
            return {"error": f"Binary file cannot be read as text: {path}"}
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        s = max(1, int(start_line))
        e = max(s, min(len(lines), int(end_line)))
        chunk = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(s, e + 1))
        chunk = redact_text(chunk, collect_env_secrets(), max_bytes=self.max_file_bytes)
        return {
            "path": path,
            "total_lines": len(lines),
            "start_line": s,
            "end_line": e,
            "content": chunk,
        }

    def grep(self, pattern: str, path: str = ".", max_hits: int = MAX_TOOL_GREP_HITS) -> dict[str, Any]:
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return {"error": f"Invalid regex: {exc}"}
        target = self._resolve_safe_path(path)
        cap = max(1, min(int(max_hits), MAX_TOOL_GREP_HITS))
        hits: list[dict[str, Any]] = []

        def scan_file(f_path: Path) -> None:
            if f_path.is_symlink() or not f_path.is_file():
                return
            rel_f = f_path.relative_to(self.repo_root).as_posix()
            if self._is_blocked_rel(rel_f):
                return
            if f_path.stat().st_size > self.max_file_bytes * 4:
                return
            raw = f_path.read_bytes()
            if b"\x00" in raw[:2048]:
                return
            for lineno, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
                if rx.search(line):
                    hits.append({
                        "path": rel_f,
                        "line": lineno,
                        "text": redact_text(line[:300], collect_env_secrets()),
                    })
                    if len(hits) >= cap:
                        return

        if target.is_file():
            scan_file(target)
        elif target.is_dir():
            for root, dirs, files in os.walk(target, followlinks=False):
                root_path = Path(root)
                rel_root = root_path.relative_to(self.repo_root)
                dirs[:] = [
                    d for d in sorted(dirs)
                    if not (root_path / d).is_symlink()
                    and not self._is_blocked_rel((rel_root / d).as_posix() if rel_root != Path(".") else d)
                ]
                for f in sorted(files):
                    scan_file(root_path / f)
                    if len(hits) >= cap:
                        return {"hits": hits, "truncated": True}
        return {"hits": hits, "truncated": False}

    def dispatch(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        try:
            if name == "list_files":
                return self.list_files(
                    directory=str(arguments.get("directory", ".")),
                    max_entries=int(arguments.get("max_entries", MAX_TOOL_LIST_ENTRIES)),
                )
            if name == "read_file":
                return self.read_file(
                    path=str(arguments.get("path", "")),
                    start_line=int(arguments.get("start_line", 1)),
                    end_line=int(arguments.get("end_line", 250)),
                )
            if name == "grep":
                return self.grep(
                    pattern=str(arguments.get("pattern", "")),
                    path=str(arguments.get("path", ".")),
                    max_hits=int(arguments.get("max_hits", MAX_TOOL_GREP_HITS)),
                )
            return {"error": f"Unknown tool: {name}"}
        except Exception as exc:
            return {"error": redact_text(str(exc), collect_env_secrets(), max_bytes=512)}


TOOL_DEFINITIONS_OPENAI: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files inside the read-only repository workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "directory": {"type": "string", "description": "Relative directory path (default '.')"},
                    "max_entries": {"type": "integer", "description": "Max entries to return (<= 200)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a UTF-8 line range from a file inside the read-only repository workspace.",
            "parameters": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Relative file path inside repo"},
                    "start_line": {"type": "integer", "description": "1-based start line (default 1)"},
                    "end_line": {"type": "integer", "description": "1-based inclusive end line (default 250)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "grep",
            "description": "Search for a Python regex across files inside the read-only repository workspace.",
            "parameters": {
                "type": "object",
                "required": ["pattern"],
                "properties": {
                    "pattern": {"type": "string", "description": "Regex pattern to search for"},
                    "path": {"type": "string", "description": "Optional relative file or directory (default '.')"},
                    "max_hits": {"type": "integer", "description": "Max hits to return (<= 50)"},
                },
            },
        },
    },
]
