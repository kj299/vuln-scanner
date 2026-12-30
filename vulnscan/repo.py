"""Read-only, sandboxed view of the repository being scanned.

Everything an agent can do to the target goes through this module. It never
writes or executes, and it never resolves a path outside the repository root.
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    "vulnscan-out",
}
# File contents are sent to the model API, so likely secret stores are withheld.
SECRET_GLOBS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*",
    ".netrc", ".npmrc", ".pypirc", "*.tfstate", "credentials*.json",
)
MAX_FILE_BYTES = 1_000_000
MAX_READ_LINES = 400
MAX_LINE_CHARS = 500
MAX_LIST = 500
MAX_MATCHES = 100


def _tool(name: str, description: str, properties: dict) -> dict:
    return {
        "name": name,
        "description": description,
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        },
    }


TOOLS = [
    _tool(
        "list_files",
        "List repository files whose relative path matches a glob. Use '*' for all files.",
        {"glob": {"type": "string"}},
    ),
    _tool(
        "read_file",
        f"Read a file with line numbers, at most {MAX_READ_LINES} lines starting at start_line.",
        {"path": {"type": "string"}, "start_line": {"type": "integer"}},
    ),
    _tool(
        "search",
        "Search file contents with a Python regular expression. glob limits which files are searched.",
        {"pattern": {"type": "string"}, "glob": {"type": "string"}},
    ),
]


class Repo:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise NotADirectoryError(f"not a directory: {root}")
        self.files = sorted(self._walk())

    def _walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
            for name in filenames:
                path = Path(dirpath, name)
                if self._readable(path):
                    yield path.relative_to(self.root).as_posix()

    def _readable(self, path: Path) -> bool:
        try:
            real = path.resolve()
            if not real.is_relative_to(self.root) or not real.is_file():
                return False
            # Check the link target too, so a symlink cannot alias a secret file.
            if any(fnmatch.fnmatch(n, g) for n in (path.name, real.name) for g in SECRET_GLOBS):
                return False
            if real.stat().st_size > MAX_FILE_BYTES:
                return False
            with real.open("rb") as fh:
                return b"\0" not in fh.read(4096)
        except OSError:
            return False

    def _lines(self, rel: str) -> list[str]:
        return (self.root / rel).read_text(encoding="utf-8", errors="replace").splitlines()

    def list_files(self, glob: str) -> str:
        hits = [f for f in self.files if fnmatch.fnmatch(f, glob)]
        out = "\n".join(hits[:MAX_LIST]) or "(no files match)"
        if len(hits) > MAX_LIST:
            out += f"\n... {len(hits) - MAX_LIST} more; narrow the glob"
        return out

    def read_file(self, path: str, start_line: int) -> str:
        # Membership in the pre-filtered index is the access check.
        if path not in self.files:
            raise ValueError(f"not a readable repository file: {path}")
        lines = self._lines(path)
        start = max(start_line, 1)
        chunk = lines[start - 1 : start - 1 + MAX_READ_LINES]
        out = "\n".join(f"{n}\t{line[:MAX_LINE_CHARS]}" for n, line in enumerate(chunk, start))
        remaining = len(lines) - (start - 1 + len(chunk))
        if remaining > 0:
            out += f"\n... {remaining} more lines"
        return out or "(no lines in range)"

    def search(self, pattern: str, glob: str) -> str:
        regex = re.compile(pattern)
        hits: list[str] = []
        for rel in self.files:
            if not fnmatch.fnmatch(rel, glob):
                continue
            for number, line in enumerate(self._lines(rel), 1):
                line = line[:MAX_LINE_CHARS]
                if regex.search(line):
                    hits.append(f"{rel}:{number}: {line.strip()}")
                    if len(hits) >= MAX_MATCHES:
                        return "\n".join(hits) + "\n... more matches; narrow the search"
        return "\n".join(hits) or "(no matches)"

    def run_tool(self, name: str, args: dict) -> str:
        handlers = {"list_files": self.list_files, "read_file": self.read_file, "search": self.search}
        if name not in handlers:
            raise ValueError(f"unknown tool: {name}")
        return handlers[name](**args)
