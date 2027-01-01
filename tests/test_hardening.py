"""Regressions for problems found in review."""

import ast
import asyncio
import json
import time
from pathlib import Path

import pytest

from vulnscan import cli, prompts, report
from vulnscan import repo as repo_module
from vulnscan.models import Candidate, Finding, HuntResult, HuntTask, Recon, ScanResult, Verdict
from vulnscan.pipeline import Config, Scanner, _repo_path
from vulnscan.repo import Repo

from .test_pipeline import FakeLLM, candidate

EVALS = Path(__file__).parent.parent / "evals"


def test_runaway_regex_times_out(tmp_path, monkeypatch):
    monkeypatch.setattr(repo_module, "SEARCH_TIMEOUT", 2)
    (tmp_path / "a.txt").write_text("a" * 40 + "!")
    started = time.monotonic()
    with pytest.raises(ValueError, match="timed out"):
        Repo(tmp_path).search(r"(a+)+$", "*")
    assert time.monotonic() - started < 10


def test_search_handles_non_ascii_and_caps_matches(tmp_path):
    (tmp_path / "é.py").write_text("x = 'ü'\n" * 150, encoding="utf-8")
    out = Repo(tmp_path).search("ü", "*")
    assert out.startswith("é.py:1: x = 'ü'") and out.endswith("narrow the search")
    assert len(out.splitlines()) == 101


def test_withheld_files_stay_withheld(tmp_path):
    for name in (".git/config", ".aws/credentials", ".git-credentials", "ID_RSA", ".ENV",
                 "out/report.md", "a.py"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("x")
    (tmp_path / "alias.txt").symlink_to(tmp_path / ".git" / "config")
    with open(bytes(tmp_path) + b"/bad\xff.py", "w") as fh:
        fh.write("x")
    assert Repo(tmp_path, exclude=(tmp_path / "out",)).files == ["a.py"]


def test_report_neutralises_model_markup():
    evil = "![x](http://e.example/?d=1) <img src=//e.example/i> [r]: http://e.example\n```\n## Fake"
    candidate = Candidate(
        title="t\n## Confirmed", attack_class="a", cwe="", file="a.py", line=1, severity="low",
        confidence="low", description=evil, evidence="<b>kept</b>", proof_of_concept="p",
        remediation=evil)
    finding = Finding(id="F001", candidate=candidate,
                      verdict=Verdict(verdict="confirmed", reason=evil, severity="low"))
    text = report.to_markdown(ScanResult(repository="r", findings=[finding], failures=[evil]))
    for live in ("](http", "<img", "[r]:", "\n## Fake", "\n## Confirmed\n`"):
        assert live not in text
    assert "<b>kept</b>" in text  # fenced evidence is shown exactly


def test_file_names_are_normalised():
    assert {_repo_path(p) for p in ("app.py", "./app.py", "/src/app.py", " app.py ")} == {"app.py"}


def test_unexpected_error_cancels_the_other_agents(tmp_path):
    finished = []

    class Explodes(FakeLLM):
        async def run(self, **kwargs):
            if kwargs["system"][-1] == prompts.VALIDATE:
                if "one" in kwargs["prompt"]:
                    raise RuntimeError("bug")
                await asyncio.sleep(0.2)
                finished.append(1)
            return await super().run(**kwargs)

    (tmp_path / "app.py").write_text("x\n")

    async def go():
        with pytest.raises(RuntimeError):
            await Scanner(Explodes(Repo(tmp_path)), Config()).scan()
        await asyncio.sleep(0.4)

    asyncio.run(go())
    assert not finished


def test_unwritable_out_fails_before_any_api_call(tmp_path, capsys):
    (tmp_path / "a.py").write_text("x")
    blocker = tmp_path / "file"
    blocker.write_text("x")
    assert cli.main([str(tmp_path), "-o", str(blocker)]) == 2
    assert "cannot write to --out" in capsys.readouterr().err


def test_eval_line_ranges_match_the_app():
    tree = ast.parse((EVALS / "vulnshop" / "app.py").read_text())
    spans = {n.name: [n.lineno, n.end_lineno] for n in tree.body if isinstance(n, ast.FunctionDef)}
    expected = json.loads((EVALS / "expected.json").read_text())
    planted = [e["lines"] for e in expected["vulnerable"] + expected["safe"]]
    assert sorted(planted) == sorted(spans.values())


def test_more_likely_secrets_and_every_skip_is_reported(tmp_path):
    for name in ("prod.env", ".envrc", "terraform.tfstate.backup", "kubeconfig",
                 "service-account.json", "secrets.yaml", "vendor/lib.py", "a.py"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("x")
    (tmp_path / "nul.php").write_bytes(b"<?php /* \0 */ system($_GET[1]);")
    repo = Repo(tmp_path)
    assert repo.files == ["a.py"]
    assert len(repo.skipped) == 8
    assert "nul.php (binary)" in repo.skipped
    assert "vendor/ (dependency or build directory)" in repo.skipped
    assert "nul.php" in report.to_markdown(ScanResult(repository="r", skipped=repo.skipped))


def test_double_star_glob_includes_the_root(tmp_path):
    (tmp_path / "src").mkdir()
    for name in ("app.py", "src/x.py"):
        (tmp_path / name).write_text("needle")
    repo = Repo(tmp_path)
    assert repo.list_files("**/*.py") == "app.py\nsrc/x.py"
    assert len(repo.search("needle", "**/*.py").splitlines()) == 2
    assert repo.list_files("src/**/*.py") == "src/x.py"


def test_report_drops_control_characters_and_other_heading_forms(tmp_path):
    evil = "a\r## One\nTitle\n===\n- ## Two\n\x1b]0;pwn\x07"
    result = ScanResult(repository="r", failures=[evil])
    candidate = Candidate(title="t", attack_class="a", cwe="", file="a.py", line=1,
                          severity="low", confidence="low", description=evil, evidence=evil,
                          proof_of_concept="p", remediation="r")
    result.findings = [Finding(id="F001", candidate=candidate,
                               verdict=Verdict(verdict="confirmed", reason="r", severity="low"))]
    text = report.to_markdown(result)
    assert "\x1b" not in text and "\r" not in text
    description = text.split("**not traced**\n\n")[1].split("**Evidence**")[0]
    for live in ("\n## One", "\n===", "\n- ## Two"):
        assert live not in "\n" + description


@pytest.mark.parametrize("planted", ["report.md", "sessions", ""])
def test_refuses_to_write_through_links_the_repository_ships(tmp_path, planted, capsys):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "report.md").write_text("precious")
    target = tmp_path / "repo"
    target.mkdir()
    (target / "a.py").write_text("x")
    if planted:
        (target / "vulnscan-out").mkdir()
        link = target / "vulnscan-out" / planted
        link.symlink_to(victim / planted if planted == "report.md" else victim)
    else:
        (target / "vulnscan-out").symlink_to(victim)
    assert cli.main([str(target), "-o", str(target / "vulnscan-out")]) == 2
    assert "symlink" in capsys.readouterr().err
    assert (victim / "report.md").read_text() == "precious"


def test_report_writer_never_follows_a_link(tmp_path):
    (tmp_path / "victim").write_text("precious")
    (tmp_path / "report.md").symlink_to(tmp_path / "victim")
    with pytest.raises(OSError):
        report.write_text(tmp_path / "report.md", "x")
    assert (tmp_path / "victim").read_text() == "precious"


@pytest.mark.parametrize("error", [RuntimeError("bug"), TypeError("bug"), KeyError("bug")])
def test_crash_exits_2_not_1(tmp_path, monkeypatch, capsys, error):
    (tmp_path / "a.py").write_text("x")

    async def boom(self):
        raise error

    monkeypatch.setattr(Scanner, "scan", boom)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "stub")
    assert cli.main([str(tmp_path), "-o", str(tmp_path / "out")]) == 2
    assert type(error).__name__ in capsys.readouterr().err


def test_unsaved_report_exits_2(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text("x")

    async def fine(self):
        self.result.recon = Recon(summary="s", build_commands=[], trust_boundaries=[],
                                  entry_points=[], tasks=[])

    def full_disk(*args):
        raise OSError("no space left")

    monkeypatch.setattr(Scanner, "scan", fine)
    monkeypatch.setattr(report, "write", full_disk)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "stub")
    assert cli.main([str(tmp_path), "-o", str(tmp_path / "out")]) == 2


def test_linked_directory_leaving_the_repository_is_reported(tmp_path):
    (tmp_path / "outside").mkdir()
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "lib").symlink_to(tmp_path / "outside")
    assert Repo(tmp_path / "repo").skipped == ["lib/ (link to outside the repository)"]


def test_claim_at_a_rejected_location_is_validated_again(tmp_path):
    class SecondTry(FakeLLM):
        async def run(self, **kwargs):
            if kwargs["system"][-1] == prompts.HUNT:
                first = "variants of" not in kwargs["prompt"]
                return HuntResult(findings=[candidate(1, "weak" if first else "strong")],
                                  uncovered=[HuntTask(attack_class="x", scope="variants of y",
                                                      rationale="r")] if first else [])
            if kwargs["system"][-1] == prompts.VALIDATE:
                verdict = "confirmed" if "strong" in kwargs["prompt"] else "rejected"
                return Verdict(verdict=verdict, reason="r", severity="low")
            return await super().run(**kwargs)

    (tmp_path / "app.py").write_text("x\n")
    result = asyncio.run(Scanner(SecondTry(Repo(tmp_path)), Config()).scan())
    assert [f.verdict.verdict for f in result.findings] == ["rejected", "confirmed"]
