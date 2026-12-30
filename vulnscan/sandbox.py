"""Run untrusted proof-of-concept scripts in throwaway containers.

A script here was written by a model that read untrusted code, and it runs that
code, so both are treated as hostile: no network, no capabilities, an unprivileged
user, a read-only filesystem, bounded memory, processes, time and output, and
nothing from the host environment. A container shares the host kernel; pass a
runtime such as gVisor's `runsc` for a stronger boundary.
"""

from __future__ import annotations

import asyncio
import secrets
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .repo import Repo

DEFAULT_IMAGE = "python:3.13-slim"
INTERPRETERS = {"python3": "poc.py", "sh": "poc.sh"}
MARKER_ENV = "VULNSCAN_MARKER"
STARTED_ENV = "VULNSCAN_STARTED"
# Printed by the harness inside the container before the script starts. Without it
# the run says nothing about the script: docker or the mounts failed.
LAUNCH = f'echo "${STARTED_ENV}"; exec "$0" "$1"'
# Docker's client config can inject the host's proxies, credentials included.
PROXY_VARS = tuple(name for base in ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY")
                   for name in (base, base.lower()))
KEEP_OUTPUT = 4000  # characters kept from each end of a run's output
MAX_SCRIPT_CHARS = 50_000


class SandboxError(Exception):
    """The sandbox itself failed, which says nothing about the finding."""


@dataclass
class Run:
    exit_code: int
    output: str
    marker_printed: bool
    timed_out: bool = False

    @property
    def killed(self) -> bool:
        """Stopped by the time or memory limit rather than finishing."""
        return self.timed_out or self.exit_code == 137

    @property
    def succeeded(self) -> bool:
        return self.exit_code == 0 and self.marker_printed and not self.timed_out

    def describe(self) -> str:
        state = "timed out" if self.timed_out else f"exit code {self.exit_code}"
        marker = "printed" if self.marker_printed else "not printed"
        return f"{state}; marker {marker}\n{self.output}"


class Sandbox:
    def __init__(self, repo: Repo, image: str = DEFAULT_IMAGE, runtime: str | None = None,
                 timeout: float = 60, concurrency: int = 4, docker: str = "docker"):
        self.repo = repo
        self.image = image
        self.runtime = runtime
        self.timeout = timeout
        self.docker = docker
        self._limit = asyncio.Semaphore(concurrency)
        self._stage: tempfile.TemporaryDirectory | None = None

    def check(self) -> None:
        """Fail before any money is spent if containers cannot be run.

        Runs one real container with the same limits as a proof of concept, so an
        unknown runtime or an unsupported flag shows up now.
        """
        try:
            done = subprocess.run([self.docker, "image", "inspect", self.image],
                                  capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxError(f"cannot run {self.docker}: {exc}") from exc
        if done.returncode != 0:
            raise SandboxError(
                f"sandbox image {self.image} is not available ({done.stderr.strip()}); "
                f"build it or run: {self.docker} pull {self.image}")

        async def trial() -> Run:
            with self:
                return await self.run("sh", f'echo "${MARKER_ENV}"')

        result = asyncio.run(trial())
        if not result.succeeded:
            raise SandboxError(f"trial container failed: {result.describe().strip()}")

    def __enter__(self) -> "Sandbox":
        # Only indexed files are copied, so withheld secrets never enter a
        # container whose output is sent back to the model.
        self._stage = tempfile.TemporaryDirectory(prefix="vulnscan-src-")
        root = Path(self._stage.name)
        root.chmod(0o755)
        for rel in self.repo.files:
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            source = self.repo.root / rel
            shutil.copyfile(source, target)
            target.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)
        for directory in root.rglob("*"):
            if directory.is_dir():
                directory.chmod(0o755)
        return self

    def __exit__(self, *exc) -> None:
        if self._stage:
            self._stage.cleanup()
            self._stage = None

    def command(self, name: str, poc_dir: Path, interpreter: str, marker: str, started: str,
                hide: str | None) -> list[str]:
        src = self._stage.name
        args = [
            self.docker, "run", "--rm", "--name", name, "--pull", "never",
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", "65534:65534",
            "--pids-limit", "128", "--memory", "512m", "--memory-swap", "512m",
            "--cpus", "1", "--log-driver", "none", "--init",
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=64m,mode=1777",
            "--mount", f"type=bind,source={src},target=/src,readonly",
            "--mount", f"type=bind,source={poc_dir},target=/poc,readonly",
            "--workdir", "/tmp", "--env", "HOME=/tmp",
            "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", f"{MARKER_ENV}={marker}",
            "--env", f"{STARTED_ENV}={started}",
        ]
        for variable in PROXY_VARS:
            args += ["--env", f"{variable}="]
        if hide:  # control run: the named source file is replaced by an empty one
            args += ["--mount", f"type=bind,source={poc_dir}/empty,target=/src/{hide},readonly"]
        if self.runtime:
            args += ["--runtime", self.runtime]
        return args + ["--entrypoint", "sh", self.image, "-c", LAUNCH,
                       interpreter, f"/poc/{INTERPRETERS[interpreter]}"]

    async def run(self, interpreter: str, script: str, hide: str | None = None) -> Run:
        if self._stage is None:
            raise SandboxError("sandbox used outside its context")
        if interpreter not in INTERPRETERS:
            raise ValueError(f"interpreter must be one of {sorted(INTERPRETERS)}")
        if len(script) > MAX_SCRIPT_CHARS:
            raise ValueError("script is too long")
        # These characters would change the meaning of the --mount argument.
        if hide is not None and (hide not in self.repo.files or set(hide) & set(',"\r\n')):
            raise SandboxError(f"cannot hide {hide!r} for a control run")
        name = f"vulnscan-{secrets.token_hex(8)}"
        marker = f"VULNSCAN-{secrets.token_hex(8)}"
        started = f"VULNSCAN-START-{secrets.token_hex(8)}"
        async with self._limit:
            with tempfile.TemporaryDirectory(prefix="vulnscan-poc-") as tmp:
                poc_dir = Path(tmp)
                poc_dir.chmod(0o755)
                poc = poc_dir / INTERPRETERS[interpreter]
                poc.write_text(script, encoding="utf-8")
                poc.chmod(0o644)
                (poc_dir / "empty").touch()
                (poc_dir / "empty").chmod(0o644)
                command = self.command(name, poc_dir, interpreter, marker, started, hide)
                return await self._execute(name, command, marker, started)

    async def _execute(self, name: str, command: list[str], marker: str, started: str) -> Run:
        try:
            process = await asyncio.create_subprocess_exec(
                *command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT)
        except OSError as exc:
            raise SandboxError(f"cannot run {self.docker}: {exc}") from exc

        head, tail, seen_marker, recent = bytearray(), bytearray(), False, b""

        async def drain() -> None:
            nonlocal seen_marker, recent
            while chunk := await process.stdout.read(65536):
                seen_marker = seen_marker or marker.encode() in recent + chunk
                recent = (recent + chunk)[-len(marker):]
                room = KEEP_OUTPUT - len(head)
                head.extend(chunk[:room])
                tail.extend(chunk[room:])
                del tail[:-KEEP_OUTPUT]
            await process.wait()

        timed_out = False
        try:
            await asyncio.wait_for(drain(), self.timeout)
        except TimeoutError:
            timed_out = True
        finally:
            if process.returncode is None:  # timeout or cancellation
                await self._kill(name, process)
        output = (head + tail).decode(errors="replace")
        if started not in output:
            raise SandboxError(f"the container did not start the script: {output.strip()[:500]}")
        output = output.replace(f"{started}\n", "", 1)
        return Run(process.returncode, output, seen_marker, timed_out)

    async def _kill(self, name: str, process) -> None:
        async def discard() -> None:
            # Unread output fills the pipe, and then `docker kill` never returns.
            while await process.stdout.read(65536):
                pass

        reader = asyncio.create_task(discard())
        killer = await asyncio.create_subprocess_exec(
            self.docker, "kill", name, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            await asyncio.wait_for(killer.wait(), 30)
        except TimeoutError:
            killer.kill()
        if process.returncode is None:
            process.kill()
        await process.wait()
        await reader
