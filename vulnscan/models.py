"""Schemas for what each agent returns and what the scan records.

The agent output models have no defaults: structured outputs require every field.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class HuntTask(BaseModel):
    attack_class: str
    scope: str
    rationale: str


class Recon(BaseModel):
    summary: str
    build_commands: list[str]
    trust_boundaries: list[str]
    entry_points: list[str]
    tasks: list[HuntTask]


class Candidate(BaseModel):
    title: str
    attack_class: str
    cwe: str  # e.g. CWE-78
    file: str
    line: int
    severity: Severity
    confidence: Literal["high", "medium", "low"]
    description: str
    evidence: str
    proof_of_concept: str
    remediation: str


class HuntResult(BaseModel):
    findings: list[Candidate]
    uncovered: list[HuntTask]


class Verdict(BaseModel):
    verdict: Literal["confirmed", "rejected", "uncertain"]
    reason: str
    severity: Severity


class DuplicateGroups(BaseModel):
    groups: list[list[str]]


class Trace(BaseModel):
    reachable: Literal["yes", "no", "unknown"]
    path: list[str]
    preconditions: str


class PocReport(BaseModel):
    status: Literal["reproduced", "not_reproduced", "not_attempted"]
    interpreter: Literal["python3", "sh"]
    script: str
    explanation: str


class Judgement(BaseModel):
    genuine: bool
    reason: str


class Reproduction(BaseModel):
    """What the harness itself observed, not what the agent reported."""

    status: Literal["reproduced", "not_reproduced", "flaky", "failed_control", "inconclusive",
                    "rejected_by_judge"]
    interpreter: str = ""
    script: str = ""
    output: str = ""
    reason: str = ""


class Chain(BaseModel):
    title: str
    finding_ids: list[str]
    severity: Severity
    narrative: str


class Chains(BaseModel):
    chains: list[Chain]


class Finding(BaseModel):
    """A candidate plus everything later stages learned about it."""

    id: str
    candidate: Candidate
    verdict: Verdict | None = None
    trace: Trace | None = None
    reproduction: Reproduction | None = None
    duplicate_of: str | None = None
    discarded: str | None = None  # why it was dropped before validation

    @property
    def severity(self) -> str:
        return self.verdict.severity if self.verdict else self.candidate.severity


class Coverage(BaseModel):
    """How much of the code the agents actually opened."""

    code_files: int = 0
    opened: int = 0
    lines: int = 0
    lines_read: int = 0
    unopened: list[str] = Field(default_factory=list)
    unopened_with_leads: list[str] = Field(default_factory=list)  # pattern-scan hits nobody read
    leads: dict[str, int] = Field(default_factory=dict)  # pattern-scan hits per weakness class


class ScanResult(BaseModel):
    repository: str
    complete: bool = False
    recon: Recon | None = None
    findings: list[Finding] = Field(default_factory=list)
    chains: list[Chain] = Field(default_factory=list)
    failures: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)  # files the agents never saw
    scanned_tasks: list[HuntTask] = Field(default_factory=list)
    unscanned_tasks: list[HuntTask] = Field(default_factory=list)
    settings: dict[str, str | int] = Field(default_factory=dict)  # what the scan was run with
    coverage: Coverage | None = None
    usage: dict[str, int] = Field(default_factory=dict)
