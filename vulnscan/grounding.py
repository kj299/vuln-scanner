"""Check, without a model, that a candidate points at code that exists.

Models sometimes cite a path that is slightly off, a line number that drifted, or
code that is not there at all. The first two are repaired so later stages and
reports use the right location; the last is dropped before it costs a validator.
"""

from __future__ import annotations

import re

from .models import Candidate
from .repo import MAX_LINE_CHARS, Repo

NEAR = 3  # a cited line this close to the quoted code is left alone


def _normal(line: str) -> str:
    return " ".join(line[:MAX_LINE_CHARS].split())


def _quoted(evidence: str) -> set[str]:
    """Lines of quoted code that are long enough to identify a place in a file."""
    out = set()
    for line in evidence.splitlines():
        line = re.sub(r"^\s*\d+\s*[:|\t]\s?", "", line)  # a copied line-number gutter
        line = _normal(line)
        if len(line) >= 10 and not line.startswith(("```", "~~~")) and re.search(r"\w", line):
            out.add(line)
    return out


def ground(repo: Repo, candidate: Candidate) -> str | None:
    """Repair the candidate's location in place. Returns why it cannot be trusted, else None."""
    path = candidate.file
    if path not in repo.files:
        matches = [f for f in repo.files if f.endswith("/" + path) or path.endswith("/" + f)]
        if len(matches) != 1:
            return f"it cites {path}, which is not a file the scan could read"
        candidate.file = matches[0]
    lines = repo.lines(candidate.file)
    quoted = _quoted(candidate.evidence)
    found = [number for number, line in enumerate(lines, 1) if _normal(line) in quoted]
    if found:
        nearest = min(found, key=lambda number: abs(number - candidate.line))
        if abs(nearest - candidate.line) > NEAR:
            candidate.line = nearest
        return None
    if not 1 <= candidate.line <= len(lines):
        return (f"it cites line {candidate.line} of {candidate.file}, which has {len(lines)} "
                "lines, and quotes no code found there")
    return None
