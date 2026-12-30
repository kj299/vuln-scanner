"""Render a scan result as JSON (complete) and Markdown (for people)."""

from __future__ import annotations

from pathlib import Path

from .models import SEVERITY_ORDER, Finding, ScanResult

REACH_ORDER = {"yes": 0, "unknown": 1, "no": 2}


def _reproduced(f: Finding) -> bool:
    return bool(f.reproduction and f.reproduction.status == "reproduced")


def _unique(result: ScanResult, verdict: str) -> list[Finding]:
    hits = [f for f in result.findings
            if f.duplicate_of is None and f.verdict and f.verdict.verdict == verdict]
    return sorted(hits, key=lambda f: (
        not _reproduced(f), REACH_ORDER[f.trace.reachable if f.trace else "unknown"], SEVERITY_ORDER[f.severity]))


def _fenced(text: str) -> str:
    # A fence longer than any backtick run inside, so scanned text cannot break out.
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


def _section(f: Finding, result: ScanResult) -> list[str]:
    c = f.candidate
    reach = f.trace.reachable if f.trace else "not traced"
    out = [
        f"### {f.id} [{f.severity}] {c.title}",
        f"`{c.file}:{c.line}` · {c.attack_class} · reachable from outside: **{reach}**",
        "", c.description, "",
        "**Evidence**", _fenced(c.evidence),
        "**Proposed trigger**", _fenced(c.proof_of_concept),
        f"**Validator:** {f.verdict.reason}",
    ]
    if p := f.reproduction:
        out += ["", f"**Sandbox reproduction:** {p.status.replace('_', ' ')}. {p.reason}"]
        if p.script:
            out += [f"`{p.interpreter}` script:", _fenced(p.script), "Output:", _fenced(p.output)]
    if f.trace and f.trace.path:
        out.append("**Path:** " + " → ".join(f.trace.path))
    if f.trace and f.trace.preconditions:
        out.append(f"**Preconditions:** {f.trace.preconditions}")
    dupes = [d for d in result.findings if d.duplicate_of == f.id]
    if dupes:
        out.append("**Also at:** " + ", ".join(
            f"`{d.candidate.file}:{d.candidate.line}`" for d in dupes))
    out += [f"**Remediation:** {c.remediation}", ""]
    return out


def to_markdown(result: ScanResult) -> str:
    confirmed, uncertain = _unique(result, "confirmed"), _unique(result, "uncertain")
    rejected = sum(1 for f in result.findings if f.verdict and f.verdict.verdict == "rejected")
    unvalidated = [f for f in result.findings if f.verdict is None]
    out = [f"# Vulnerability scan: {result.repository}", ""]
    if not result.complete:
        out += ["> **Incomplete scan.** It stopped before finishing.", ""]
    out += [
        f"{len(confirmed)} confirmed, {len(uncertain)} need review, {rejected} rejected, "
        f"{len(unvalidated)} not validated.",
        f"{sum(map(_reproduced, confirmed))} of the confirmed findings were reproduced in a sandbox.",
        "", "## Confirmed", "",
    ]
    for f in confirmed:
        out += _section(f, result)
    if not confirmed:
        out += ["None. This does not show that the code is free of vulnerabilities.", ""]
    if result.chains:
        out += ["## Attack chains", ""]
        for chain in result.chains:
            out += [f"### [{chain.severity}] {chain.title}",
                    " → ".join(chain.finding_ids), "", chain.narrative, ""]
    if uncertain:
        out += ["## Needs review", ""]
        for f in uncertain:
            out += _section(f, result)
    if unvalidated:
        out += ["## Not validated", ""]
        out += [f"- `{f.candidate.file}:{f.candidate.line}` {f.candidate.title}" for f in unvalidated]
        out.append("")
    if result.failures or result.unscanned_tasks:
        out += ["## Coverage gaps", ""]
        out += [f"- failed: {x}" for x in result.failures]
        out += [f"- not scanned: {t.attack_class} @ {t.scope}" for t in result.unscanned_tasks]
        out.append("")
    out += ["## Token usage", ""]
    out += [f"- {k}: {v:,}" for k, v in result.usage.items()]
    return "\n".join(out) + "\n"


def write(result: ScanResult, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    (out_dir / "report.md").write_text(to_markdown(result), encoding="utf-8")
