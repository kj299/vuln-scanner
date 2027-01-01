import asyncio
from collections import Counter

from vulnscan import prompts, report
from vulnscan.llm import AgentError
from vulnscan.models import (
    Candidate, Chain, Chains, DuplicateGroups, HuntResult, HuntTask, Recon, Trace, Verdict,
)
from vulnscan.pipeline import Config, Scanner
from vulnscan.repo import Repo


def candidate(line, title):
    return Candidate(title=title, attack_class="command injection", cwe="CWE-78", file="app.py", line=line,
                     severity="high", confidence="high", description="d", evidence="```\ncode",
                     proof_of_concept="p", remediation="r")


class FakeLLM:
    def __init__(self, repo, failing=()):
        self.repo, self.failing, self.usage = repo, failing, Counter()
        self.calls = []

    async def run(self, *, model, system, prompt, output, label="agent", extra_tools=None):
        self.systems = system
        role = system[-1]
        self.calls.append((role, prompt))
        if role in self.failing:
            raise AgentError("boom")
        if role == prompts.RECON:
            task = HuntTask(attack_class="command injection", scope="app.py", rationale="r")
            return Recon(summary="s", build_commands=[], trust_boundaries=[], entry_points=[], tasks=[task])
        if role == prompts.HUNT:
            if "variants of" in prompt:
                return HuntResult(findings=[candidate(1, "repeat")], uncovered=[])
            return HuntResult(
                findings=[candidate(1, "one"), candidate(2, "same root"), candidate(3, "bogus")],
                uncovered=[])
        if role == prompts.VALIDATE:
            verdict = "rejected" if "bogus" in prompt else "confirmed"
            return Verdict(verdict=verdict, reason="why", severity="high")
        if role == prompts.DEDUPE:
            return DuplicateGroups(groups=[["F001", "F002", "F999"]])
        if role == prompts.CHAIN:
            ids = ["F001", "F004"]
            return Chains(chains=[Chain(title="c", finding_ids=ids, severity="critical", narrative="n"),
                                  Chain(title="bad", finding_ids=["F001", "F999"], severity="low",
                                        narrative="n")])
        return Trace(reachable="yes", path=["app.py:1"], preconditions="")


def scan(tmp_path, **kwargs):
    (tmp_path / "app.py").write_text("x\n" * 5)
    llm = FakeLLM(Repo(tmp_path), **kwargs)
    return llm, asyncio.run(Scanner(llm, Config()).scan())


def test_full_pipeline(tmp_path):
    llm, result = scan(tmp_path)
    assert result.complete
    assert [f.verdict and f.verdict.verdict for f in result.findings] == [
        "confirmed", "confirmed", "rejected", None]
    assert result.findings[3].duplicate_of == "F001"  # the variant hunter's repeat is kept
    assert result.findings[1].duplicate_of == "F001"
    roles = Counter(role for role, _ in llm.calls)
    assert roles[prompts.TRACE] == 1  # only the unique confirmed finding
    assert roles[prompts.HUNT] == 2  # recon task, then the variant task
    assert roles[prompts.VALIDATE] == 3  # the variant's exact repeat is not revalidated
    text = report.to_markdown(result)
    assert "1 confirmed, 0 need review, 1 rejected" in text
    assert "````\n```\ncode\n````" in text
    assert "Also at:** `app.py:2`\n" in text and "Not validated" not in text


def test_failed_validator_is_reported_not_dropped(tmp_path):
    _, result = scan(tmp_path, failing=(prompts.VALIDATE,))
    assert len(result.failures) == 3
    text = report.to_markdown(result)
    assert "3 not validated" in text and "Coverage gaps" in text


def test_task_cap_is_reported(tmp_path):
    (tmp_path / "app.py").write_text("x\n" * 5)
    llm = FakeLLM(Repo(tmp_path))
    result = asyncio.run(Scanner(llm, Config(max_tasks=1)).scan())
    assert [t.scope[:8] for t in result.unscanned_tasks] == ["variants"]


def test_chains_keep_only_known_findings_and_notes_reach_agents(tmp_path):
    class TwoBugs(FakeLLM):
        async def run(self, **kwargs):
            if kwargs["system"][-1] == prompts.DEDUPE:
                self.systems = kwargs["system"]
                return DuplicateGroups(groups=[])
            return await super().run(**kwargs)

    (tmp_path / "app.py").write_text("x\n" * 5)
    llm = TwoBugs(Repo(tmp_path))
    result = asyncio.run(Scanner(llm, Config(notes="internal only", rounds=1)).scan())
    assert [c.title for c in result.chains] == []  # F004 does not exist after one round
    assert any("internal only" in block for block in llm.systems)
    assert "Attack chains" not in report.to_markdown(result)

    llm = TwoBugs(Repo(tmp_path))
    result = asyncio.run(Scanner(llm, Config(rounds=1)).scan())
    result.chains = [Chain(title="c", finding_ids=["F001", "F002"], severity="high", narrative="n")]
    assert "F001 → F002" in report.to_markdown(result)
