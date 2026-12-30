"""Sandbox behaviour against real containers, and the checks built on top of it."""

import asyncio
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from vulnscan import prompts, report
from vulnscan.models import Judgement, PocReport
from vulnscan.pipeline import Config, Scanner
from vulnscan.repo import Repo
from vulnscan.sandbox import DEFAULT_IMAGE, Sandbox, SandboxError

from .test_pipeline import FakeLLM

VULNSHOP = Path(__file__).parent.parent / "evals" / "vulnshop"

docker_ready = bool(shutil.which("docker")) and subprocess.run(
    ["docker", "image", "inspect", DEFAULT_IMAGE], capture_output=True).returncode == 0
needs_docker = pytest.mark.skipif(not docker_ready, reason=f"needs docker and {DEFAULT_IMAGE}")

INJECTION = """
import os, sys
sys.path.insert(0, "/src")
import app
marker = os.environ["VULNSCAN_MARKER"]
out = app.ping("127.0.0.1; echo " + marker).decode()
assert marker in out
print(out)
"""
FAKE = 'echo "$VULNSCAN_MARKER"'


def run(repo_dir, script, interpreter="python3", hide=None, **options):
    async def go():
        with Sandbox(Repo(repo_dir), **options) as sandbox:
            return await sandbox.run(interpreter, script, hide=hide)

    return asyncio.run(go())


@needs_docker
def test_real_bug_reproduces_and_fails_the_control():
    assert run(VULNSHOP, INJECTION).succeeded
    assert not run(VULNSHOP, INJECTION, hide="app.py").succeeded


@needs_docker
def test_container_is_isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("HOST_SECRET", "do-not-leak")
    (tmp_path / "a.py").write_text("x\n")
    (tmp_path / ".env").write_text("TOKEN=abc")
    result = run(tmp_path, """
import os, socket
print("uid", os.getuid())
print("files", sorted(os.listdir("/src")))
print("host", os.environ.get("HOST_SECRET"))
for label, action in [("network", lambda: socket.create_connection(("1.1.1.1", 53), 2)),
                      ("write-src", lambda: open("/src/a.py", "w")),
                      ("write-root", lambda: open("/x", "w"))]:
    try:
        action()
        print(label, "ALLOWED")
    except OSError:
        print(label, "blocked")
""")
    for expected in ("uid 65534", "files ['a.py']", "host None", "network blocked",
                     "write-src blocked", "write-root blocked"):
        assert expected in result.output


@needs_docker
def test_timeout_and_output_flood_are_bounded(tmp_path):
    (tmp_path / "a.py").write_text("x\n")
    slow = run(tmp_path, "sleep 60", "sh", timeout=3)
    assert slow.timed_out and not slow.succeeded
    loud = run(tmp_path, 'head -c 5000000 /dev/zero | tr "\\0" a; echo "$VULNSCAN_MARKER"', "sh")
    assert loud.succeeded and len(loud.output) <= 8000
    left = subprocess.run(["docker", "ps", "-aq", "--filter", "name=vulnscan-"],
                          capture_output=True, text=True)
    assert left.stdout == ""


def test_missing_docker_is_reported_before_scanning(tmp_path):
    (tmp_path / "a.py").write_text("x\n")
    with pytest.raises(SandboxError):
        Sandbox(Repo(tmp_path), docker="no-such-docker").check()


class Prover(FakeLLM):
    """Scripted agents around a real sandbox."""

    def __init__(self, repo, script, genuine=True):
        super().__init__(repo)
        self.script, self.genuine = script, genuine

    async def run(self, **kwargs):
        role = kwargs["system"][-1]
        if role == prompts.REPRODUCE:
            _, run_poc = kwargs["extra_tools"]["run_poc"]
            await run_poc("python3", self.script)
            return PocReport(status="reproduced", interpreter="python3", script=self.script,
                             explanation="")
        if role == prompts.JUDGE:
            return Judgement(genuine=self.genuine, reason="judged")
        return await super().run(**kwargs)


@needs_docker
@pytest.mark.parametrize("script, genuine, expected", [
    (INJECTION, True, "reproduced"),
    (INJECTION, False, "rejected_by_judge"),
    ("import os; print(os.environ['VULNSCAN_MARKER'])", True, "failed_control"),
    ("raise SystemExit(1)", True, "not_reproduced"),
])
def test_pipeline_only_trusts_what_it_observes(script, genuine, expected):
    async def go():
        llm = Prover(Repo(VULNSHOP), script, genuine)
        with Sandbox(llm.repo) as sandbox:
            return await Scanner(llm, Config(rounds=1), sandbox=sandbox).scan()

    result = asyncio.run(go())
    assert result.findings[0].reproduction.status == expected
    count = 1 if expected == "reproduced" else 0
    assert f"{count} of the confirmed findings were reproduced" in report.to_markdown(result)


def test_broken_sandbox_is_a_failure_not_a_negative_result():
    class Broken:
        async def run(self, *args, **kwargs):
            raise SandboxError("daemon gone")

    class GivesUp(FakeLLM):
        async def run(self, **kwargs):
            if kwargs["system"][-1] == prompts.REPRODUCE:
                _, run_poc = kwargs["extra_tools"]["run_poc"]
                with pytest.raises(SandboxError):
                    await run_poc("sh", "true")
                return PocReport(status="not_attempted", interpreter="sh", script="",
                                 explanation="could not run")
            return await super().run(**kwargs)

    scanner = Scanner(GivesUp(Repo(VULNSHOP)), Config(rounds=1), sandbox=Broken())
    result = asyncio.run(scanner.scan())
    assert result.findings[0].reproduction is None
    assert "reproduce F001: daemon gone" in result.failures
