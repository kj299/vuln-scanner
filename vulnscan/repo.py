"""Read-only, sandboxed view of the repository being scanned.

Everything an agent can do to the target goes through this module. It never
writes or executes, and it never resolves a path outside the repository root.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    "vulnscan-out",
}
# File contents are sent to the model API, so likely secret stores are withheld.
SECRET_GLOBS = (
    "*.env", ".env.*", ".envrc", "*.tfstate.*", "kubeconfig", "*service-account*.json",
    "*service_account*.json", "secrets.yml", "secrets.yaml", "*.pem", "*.key", "*.p12",
    "*.pfx", "id_rsa*", "id_ed25519*",
    ".netrc", ".npmrc", ".pypirc", "*.tfstate", "credentials*.json", "credentials",
    ".git-credentials", ".htpasswd", "id_dsa*", "id_ecdsa*", "*.jks", "*.keystore",
)
MAX_FILE_BYTES = 1_000_000
MAX_READ_LINES = 400
MAX_LINE_CHARS = 500
MAX_LIST = 500
MAX_MATCHES = 100
SEARCH_TIMEOUT = 20

# Patterns come from a model that reads untrusted code, and Python's regex engine
# can backtrack for hours while holding the GIL. So matching happens in a child
# process that can be killed.
SEARCH_WORKER = """
import json, pathlib, re, sys
job = json.load(sys.stdin)
regex, hits = re.compile(job["pattern"]), []
for rel in job["files"]:
    text = pathlib.Path(job["root"], rel).read_text(encoding="utf-8", errors="replace")
    for number, line in enumerate(text.splitlines(), 1):
        line = line[: job["width"]]
        if regex.search(line):
            hits.append(f"{rel}:{number}: {line.strip()}")
        if len(hits) > job["limit"]:
            break
    if len(hits) > job["limit"]:
        break
json.dump(hits, sys.stdout)
"""


def _skipped(directory: str) -> bool:
    return directory in SKIP_DIRS or directory.endswith(".egg-info")


# Skipped without a mention: version control and caches hold no source to review.
QUIET_DIRS = {".git", ".hg", ".svn", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
              "vulnscan-out"}


def _matches(path: str, glob: str) -> bool:
    # fnmatch needs a slash for "**/", which would miss files at the root.
    return fnmatch.fnmatch(path, glob) or (
        "**/" in glob and fnmatch.fnmatch(path, glob.replace("**/", "")))


def _secret(name: str) -> bool:
    return any(fnmatch.fnmatchcase(name.lower(), glob) for glob in SECRET_GLOBS)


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
    def __init__(self, root: str | Path, exclude: tuple[str | Path, ...] = ()):
        self.root = Path(root).resolve()
        self.exclude = {Path(p).resolve() for p in exclude} - {self.root}
        if not self.root.is_dir():
            raise NotADirectoryError(f"not a directory: {root}")
        self.skipped: list[str] = []  # reported, so a gap in coverage is visible
        self.files = sorted(self._walk())
        self.skipped.sort()
        self.lines_read: dict[str, set[int]] = {}  # what agents opened, for the coverage report
        self._reading = threading.Lock()

    def _walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            keep = []
            for name in dirnames:
                path = Path(dirpath, name)
                if path in self.exclude:
                    continue
                if path.is_symlink() and not path.resolve().is_relative_to(self.root):
                    self._skip(path, "link to outside the repository", "/")
                elif not _skipped(name):
                    keep.append(name)
                elif name not in QUIET_DIRS and not name.endswith(".egg-info"):
                    self._skip(path, "dependency or build directory", "/")
            dirnames[:] = keep
            for name in filenames:
                path = Path(dirpath, name)
                if reason := self._unreadable(path):
                    self._skip(path, reason)
                else:
                    yield path.relative_to(self.root).as_posix()

    def _skip(self, path: Path, reason: str, suffix: str = "") -> None:
        name = path.relative_to(self.root).as_posix()
        name = name.encode("utf-8", "backslashreplace").decode("utf-8")
        self.skipped.append(f"{name}{suffix} ({reason})")

    def _unreadable(self, path: Path) -> str | None:
        """Why a file is withheld from the agents, or None if they may read it."""
        try:
            real = path.resolve()
            if not real.is_relative_to(self.root):
                return "link to outside the repository"
            if not real.is_file():
                return "not a regular file"
            # Check the link target too, so a symlink cannot alias a withheld file.
            if _secret(path.name) or _secret(real.name):
                return "may hold secrets"
            if any(_skipped(part) for part in real.relative_to(self.root).parts[:-1]):
                return "link into a skipped directory"
            # A name that is not valid UTF-8 cannot be sent to the API.
            str(path).encode("utf-8")
            if real.stat().st_size > MAX_FILE_BYTES:
                return "too large"
            with real.open("rb") as fh:
                return "binary" if b"\0" in fh.read(4096) else None
        except UnicodeError:
            return "file name is not valid UTF-8"
        except OSError:
            return "unreadable"

    def lines(self, rel: str) -> list[str]:
        return (self.root / rel).read_text(encoding="utf-8", errors="replace").splitlines()

    def list_files(self, glob: str) -> str:
        hits = [f for f in self.files if _matches(f, glob)]
        out = "\n".join(hits[:MAX_LIST]) or "(no files match)"
        if len(hits) > MAX_LIST:
            out += f"\n... {len(hits) - MAX_LIST} more; narrow the glob"
        return out

    def read_file(self, path: str, start_line: int) -> str:
        # Membership in the pre-filtered index is the access check.
        if path not in self.files:
            raise ValueError(f"not a readable repository file: {path}")
        lines = self.lines(path)
        start = max(start_line, 1)
        chunk = lines[start - 1 : start - 1 + MAX_READ_LINES]
        with self._reading:
            self.lines_read.setdefault(path, set()).update(range(start, start + len(chunk)))
        out = "\n".join(f"{n}\t{line[:MAX_LINE_CHARS]}" for n, line in enumerate(chunk, start))
        remaining = len(lines) - (start - 1 + len(chunk))
        if remaining > 0:
            out += f"\n... {remaining} more lines"
        return out or "(no lines in range)"

    def search(self, pattern: str, glob: str) -> str:
        re.compile(pattern)  # report a syntax error without starting a process
        job = {
            "root": str(self.root), "pattern": pattern, "width": MAX_LINE_CHARS,
            "limit": MAX_MATCHES, "files": [f for f in self.files if _matches(f, glob)],
        }
        try:
            done = subprocess.run(
                [sys.executable, "-I", "-X", "utf8", "-c", SEARCH_WORKER], input=json.dumps(job),
                capture_output=True, text=True, encoding="utf-8", timeout=SEARCH_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise ValueError("search timed out; use a simpler pattern") from None
        if done.returncode != 0:
            raise ValueError(f"search failed: {done.stderr.strip()[-300:]}")
        hits = json.loads(done.stdout)
        out = "\n".join(hits[:MAX_MATCHES]) or "(no matches)"
        if len(hits) > MAX_MATCHES:
            out += "\n... more matches; narrow the search"
        return out

    def run_tool(self, name: str, args: dict) -> str:
        handlers = {"list_files": self.list_files, "read_file": self.read_file, "search": self.search}
        if name not in handlers:
            raise ValueError(f"unknown tool: {name}")
        return handlers[name](**args)
