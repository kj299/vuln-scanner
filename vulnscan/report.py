"""Render a scan result as JSON (complete), Markdown (for people) and SARIF (for tools)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import quote

from . import weaknesses
from .models import SEVERITY_ORDER, Finding, ScanResult

REACH_ORDER = {"yes": 0, "unknown": 1, "no": 2}
MAX_LISTED = 50
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub reads this number to label an alert critical, high, medium or low.
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0", "info": "0.1"}


def _clean(text: str) -> str:
    """One kind of line ending, and no control characters or terminal escapes."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", text)


def _fenced(text: str) -> str:
    # A fence longer than any backtick run inside, so scanned text cannot break out.
    text = _clean(text)
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


def _inert(text: str) -> str:
    """Stop model-written text from becoming HTML, links or remote images.

    The model read untrusted code, and a viewer that fetches an image URL could
    leak data. A zero-width space breaks the syntax without changing what shows.
    """
    text = re.sub(r"<(?=[A-Za-z/!?])", "<\u200b", _clean(text))
    return re.sub(r"\](?=[(\[:])", "]\u200b", text)


def _inline(text: str) -> str:
    return _inert(" ".join(text.split()))


def _prose(text: str) -> str:
    """Multi-line text that cannot open headings or code fences of its own."""
    start_of_line = r"(?m)^((?:[ \t>]|[-*+] |\d{1,9}[.)] )*)"
    block_syntax = r"(?=#|```|~~~|=+[ \t]*$|-+[ \t]*$)"
    return re.sub(start_of_line + block_syntax, "\\1\u200b", _inert(text))


def _location(c) -> str:
    return f"`{_inline(c.file).replace('`', '')}:{c.line}`"


def _reproduced(f: Finding) -> bool:
    return bool(f.reproduction and f.reproduction.status == "reproduced")


def _unique(result: ScanResult, verdict: str) -> list[Finding]:
    hits = [f for f in result.findings
            if f.duplicate_of is None and f.verdict and f.verdict.verdict == verdict]
    return sorted(hits, key=lambda f: (
        not _reproduced(f),
        REACH_ORDER[f.trace.reachable if f.trace else "unknown"],
        SEVERITY_ORDER[f.severity],
        -_exploited(f),  # among equals, the classes attackers use most come first
    ))


def _exploited(f: Finding) -> int:
    known = weaknesses.find(f.candidate.cwe) or weaknesses.find(f.candidate.attack_class)
    return known.kev if known else 0


def _section(f: Finding, result: ScanResult) -> list[str]:
    c = f.candidate
    reach = f.trace.reachable if f.trace else "not traced"
    out = [
        f"### {f.id} [{f.severity}] {_inline(c.title)}",
        f"{_location(c)} · {_inline(' · '.join(filter(None, [c.attack_class, c.cwe])))}"
        f" · reachable from outside: **{reach}**",
        "", _prose(c.description), "",
        "**Evidence**", _fenced(c.evidence),
        "**Proposed trigger**", _fenced(c.proof_of_concept),
        f"**Validator:** {_prose(f.verdict.reason)}",
    ]
    if p := f.reproduction:
        out += ["", f"**Sandbox reproduction:** {p.status.replace('_', ' ')}. {_prose(p.reason)}"]
        if p.script:
            out += [f"`{p.interpreter}` script:", _fenced(p.script), "Output:", _fenced(p.output)]
    if f.trace and f.trace.path:
        out.append("**Path:** " + " → ".join(map(_inline, f.trace.path)))
    if f.trace and f.trace.preconditions:
        out.append(f"**Preconditions:** {_prose(f.trace.preconditions)}")
    others = dict.fromkeys(_location(d.candidate) for d in result.findings if d.duplicate_of == f.id)
    others.pop(_location(c), None)
    if others:
        out.append("**Also at:** " + ", ".join(others))
    out.append(f"**Remediation:** {_prose(c.remediation)}")
    if count := _exploited(f):
        out.append(f"**Exploited in the wild:** {count} vulnerabilities of this class joined "
                   f"CISA's known-exploited list in the 12 months to {weaknesses.KEV_AS_OF}.")
    out.append("")
    return out


def to_markdown(result: ScanResult) -> str:
    confirmed, uncertain = _unique(result, "confirmed"), _unique(result, "uncertain")
    rejected = sum(1 for f in result.findings if f.verdict and f.verdict.verdict == "rejected")
    discarded = [f for f in result.findings if f.discarded]
    unvalidated = [f for f in result.findings
                   if f.verdict is None and f.duplicate_of is None and not f.discarded]
    out = [f"# Vulnerability scan: {_inline(result.repository)}", ""]
    if not result.complete:
        out += ["> **Incomplete scan.** It stopped before finishing.", ""]
    out += [
        f"{len(confirmed)} confirmed, {len(uncertain)} need review, {rejected} rejected, "
        f"{len(unvalidated)} not validated.",
        f"{sum(map(_reproduced, confirmed))} of the confirmed findings were reproduced in a sandbox.",
    ]
    if discarded:
        out.append(f"{len(discarded)} claims were discarded unchecked because the code they cite "
                   "was not found.")
    out += ["", "## Confirmed", ""]
    for f in confirmed:
        out += _section(f, result)
    if not confirmed:
        out += ["None. This does not show that the code is free of vulnerabilities.", ""]
    if result.chains:
        out += ["## Attack chains", ""]
        for chain in result.chains:
            out += [f"### [{chain.severity}] {_inline(chain.title)}",
                    " → ".join(chain.finding_ids), "", _prose(chain.narrative), ""]
    if uncertain:
        out += ["## Needs review", ""]
        for f in uncertain:
            out += _section(f, result)
    if unvalidated:
        out += ["## Not validated", ""]
        out += [f"- {_location(f.candidate)} {_inline(f.candidate.title)}" for f in unvalidated]
        out.append("")
    if result.failures or result.unscanned_tasks:
        out += ["## Coverage gaps", ""]
        out += [f"- failed: {_inline(x)}" for x in result.failures]
        out += [f"- not scanned: {_inline(f'{t.attack_class} @ {t.scope}')}"
                for t in result.unscanned_tasks[:MAX_LISTED]]
        if len(result.unscanned_tasks) > MAX_LISTED:
            out.append(f"- and {len(result.unscanned_tasks) - MAX_LISTED} more tasks not scanned "
                       "(see report.json); raise --max-tasks to reach them")
        out.append("")
    if discarded:
        out += ["## Discarded", ""]
        out += [f"- {_location(f.candidate)} {_inline(f.candidate.title)}: {_inline(f.discarded)}"
                for f in discarded]
        out.append("")
    if cover := result.coverage:
        share = f" ({cover.lines_read / cover.lines:.0%} of lines)" if cover.lines else ""
        out += ["## Coverage", "",
                f"{len(result.scanned_tasks)} hunt tasks ran. "
                f"Agents opened {cover.opened} of {cover.code_files} code files{share}. "
                "Code nobody opened was not reviewed."]
        if cover.leads:
            out.append("Pattern-scan leads given to the agents: " + ", ".join(
                f"{_inline(name)} {count}" for name, count in cover.leads.items()) + ".")
        rest = [f for f in cover.unopened if f not in cover.unopened_with_leads]
        groups = (("Not opened, although the pattern scan matched them", cover.unopened_with_leads),
                  ("Not opened", rest))
        for title, files in groups:
            if files:
                out += ["", f"{title}:"] + [f"- {_inline(x)}" for x in files[:MAX_LISTED]]
                if len(files) > MAX_LISTED:
                    out.append(f"- and {len(files) - MAX_LISTED} more (see report.json)")
        out.append("")
    if result.skipped:
        out += ["## Files not scanned", ""]
        out += [f"- {_inline(x)}" for x in result.skipped[:200]]
        if len(result.skipped) > 200:
            out.append(f"- and {len(result.skipped) - 200} more (see report.json)")
        out.append("")
    out += ["## Token usage", ""]
    out += [f"- {k}: {v:,}" for k, v in result.usage.items()]
    if result.settings:
        out += ["", "Run with " + ", ".join(
            f"{_inline(str(k))} {_inline(str(v))}" for k, v in result.settings.items()) + "."]
    return "\n".join(out) + "\n"


def to_sarif(result: ScanResult) -> dict:
    """Confirmed findings as SARIF 2.1.0, which code-scanning dashboards and CI gates read."""
    rules: dict[str, dict] = {}
    results = []
    for f in _unique(result, "confirmed"):
        c = f.candidate
        known = weaknesses.find(c.cwe) or weaknesses.find(c.attack_class)
        name = known.name if known else _clean(" ".join(c.attack_class.split()))[:80]
        rule_id = c.cwe or "vulnscan/" + (re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "finding")
        rule = rules.setdefault(rule_id, {
            "id": rule_id, "name": name, "shortDescription": {"text": name},
            "properties": {"tags": ["security"], "security-severity": "0.0"},
        })
        if c.cwe:
            number = c.cwe.removeprefix("CWE-")
            rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{number}.html"
            rule["properties"]["tags"] = ["security", f"external/cwe/cwe-{number}"]
        rule["properties"]["security-severity"] = max(
            rule["properties"]["security-severity"], SARIF_SCORE[f.severity], key=float)
        fingerprint = hashlib.sha256(f"{rule_id}\0{c.file}\0{c.title}".encode()).hexdigest()[:32]
        results.append({
            "ruleId": rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": _clean(f"{c.title}\n\n{c.description}\n\nRemediation: {c.remediation}")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(c.file), "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(c.line, 1)},
            }}],
            "partialFingerprints": {"vulnscan/v1": fingerprint},
            "properties": {
                "id": f.id, "severity": f.severity,
                "reachable": f.trace.reachable if f.trace else "not traced",
                "reproduced": _reproduced(f), "exploitedInTheWild": _exploited(f),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "vulnscan", "rules": list(rules.values())}},
            "results": results,
            "invocations": [{"executionSuccessful": result.complete}],
        }],
    }


def write_text(path: Path, text: str) -> None:
    """Write without following a symlink, which a scanned repository could plant."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o644), "w", encoding="utf-8", errors="replace") as fh:
        fh.write(text)


def write(result: ScanResult, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    write_text(out_dir / "report.json", result.model_dump_json(indent=2))
    write_text(out_dir / "report.md", to_markdown(result))
    write_text(out_dir / "report.sarif", json.dumps(to_sarif(result), indent=2))
