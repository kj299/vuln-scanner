"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import sys
from pathlib import Path

import anthropic

from . import report
from .llm import LLM, AgentError
from .pipeline import DEFAULT_MODEL, Config, Scanner
from .repo import Repo
from .sandbox import DEFAULT_IMAGE, Sandbox, SandboxError


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnscan", description="Scan a repository for vulnerabilities.")
    p.add_argument("repo", help="path to the repository to scan")
    p.add_argument("-o", "--out", default="vulnscan-out", help="report directory (default: %(default)s)")
    p.add_argument("--model", default=DEFAULT_MODEL, help="default: %(default)s")
    p.add_argument("--validator-model", help="model for the validator (default: same as --model)")
    p.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--concurrency", type=_positive, default=8, help="agents at once (default: %(default)s)")
    p.add_argument("--rounds", type=_positive, default=2, help="hunt rounds (default: %(default)s)")
    p.add_argument("--max-tasks", type=_positive, default=30, help="hunt task cap (default: %(default)s)")
    p.add_argument("--max-turns", type=_positive, default=30, help="turns per agent (default: %(default)s)")
    p.add_argument("--sandbox", action="store_true",
                   help="reproduce confirmed findings by running code in offline containers")
    p.add_argument("--sandbox-image", default=DEFAULT_IMAGE,
                   help="image holding the target's dependencies (default: %(default)s)")
    p.add_argument("--sandbox-runtime", help="container runtime, e.g. runsc for gVisor")
    p.add_argument("--sandbox-timeout", type=_positive, default=60,
                   help="seconds per run (default: %(default)s)")
    p.add_argument("--replays", type=_positive, default=3,
                   help="runs a proof must pass (default: %(default)s)")
    p.add_argument("--context", type=Path, metavar="FILE",
                   help="notes for the agents: deployment, past bugs, areas to focus on")
    p.add_argument("--no-sessions", action="store_true", help="do not save agent transcripts")
    p.add_argument("--dry-run", action="store_true", help="list the files that would be scanned and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        repo = Repo(args.repo)
    except NotADirectoryError as exc:
        print(f"vulnscan: {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        print("\n".join(repo.files))
        print(f"{len(repo.files)} files", file=sys.stderr)
        return 0
    if not repo.files:
        print("vulnscan: no readable source files", file=sys.stderr)
        return 2

    try:
        notes = args.context.read_text(encoding="utf-8") if args.context else ""
    except (OSError, UnicodeDecodeError) as exc:
        print(f"vulnscan: cannot read --context: {exc}", file=sys.stderr)
        return 2
    sessions = None if args.no_sessions else Path(args.out, "sessions")

    sandbox = None
    if args.sandbox:
        sandbox = Sandbox(repo, args.sandbox_image, args.sandbox_runtime, args.sandbox_timeout)
        try:
            sandbox.check()
        except SandboxError as exc:
            print(f"vulnscan: {exc}", file=sys.stderr)
            return 2

    def log(message: str) -> None:
        print(message, file=sys.stderr)

    config = Config(
        model=args.model, validator_model=args.validator_model or args.model,
        concurrency=args.concurrency, rounds=args.rounds, max_tasks=args.max_tasks,
        notes=notes, replays=args.replays,
    )
    scanner = None

    async def run():
        nonlocal scanner
        with sandbox or contextlib.nullcontext():
            async with anthropic.AsyncAnthropic(max_retries=5) as client:
                llm = LLM(client, repo, args.effort, args.max_turns, sessions)
                scanner = Scanner(llm, config, log, sandbox)
                await scanner.scan()

    status = 0
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        status = 130
    except (AgentError, anthropic.AnthropicError, TypeError) as exc:
        # The SDK raises TypeError when it finds no credentials.
        if isinstance(exc, TypeError) and "authentication" not in str(exc):
            raise
        print(f"vulnscan: {exc}", file=sys.stderr)
        status = 2
    finally:
        # Keep whatever was found (and paid for), even if the scan stopped early.
        if scanner and scanner.result.recon:
            report.write(scanner.result, Path(args.out))
            log(f"report written to {args.out}/")
    if status:
        return status
    result = scanner.result
    # 1 = confirmed findings, 3 = none found but some agents failed, 0 = clean run.
    if any(f.verdict and f.verdict.verdict == "confirmed" for f in result.findings):
        return 1
    return 3 if result.failures else 0


if __name__ == "__main__":
    sys.exit(main())
