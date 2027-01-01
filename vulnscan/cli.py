"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import re
import secrets
import sys
import tempfile
import time
import traceback
from pathlib import Path

import anthropic
import openai

from . import inventory, report, weaknesses
from .llm import LLM, AgentError, FatalError
from .openai_llm import OpenAILLM
from .pipeline import DEFAULT_MODEL, Config, Scanner
from .repo import Repo
from .sandbox import DEFAULT_IMAGE, Sandbox, SandboxError

DEFAULT_MODELS = {"anthropic": DEFAULT_MODEL, "openai": "gpt-6.3-astra"}
FOREIGN_PREFIX = {"anthropic": "gpt-", "openai": "claude-"}


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _printable(text: str) -> str:
    """File names and model output may carry terminal escape sequences."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "?", text)


def _planted_link(out: str, root: Path) -> Path | None:
    """A symlink, shipped by the scanned repository, that reports would be written through."""
    path = Path(os.path.abspath(out))
    for part in (path, *path.parents):
        if part.is_symlink() and part.parent.resolve().is_relative_to(root):
            return part
    for name in ("report.json", "report.md", "report.sarif", "sessions"):
        if (path / name).is_symlink():
            return path / name
    return None


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnscan", description="Scan a repository for vulnerabilities.")
    p.add_argument("repo", help="path to the repository to scan")
    p.add_argument("-o", "--out", default="vulnscan-out", help="report directory (default: %(default)s)")
    p.add_argument("--provider", default="anthropic", choices=list(DEFAULT_MODELS),
                   help="whose models run the agents (default: %(default)s)")
    p.add_argument("--model", help="default: " + ", ".join(
        f"{model} for {name}" for name, model in DEFAULT_MODELS.items()))
    p.add_argument("--validator-model", help="model for the validator (default: same as --model)")
    p.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--safety-identifier", metavar="ID",
                   help="OpenAI only: opaque id for the person running the scan")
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
    p.add_argument("--dry-run", action="store_true",
                   help="list the files that would be scanned and the pattern-scan leads, then exit")
    return p


def main(argv: list[str] | None = None) -> int:
    # Redirected output on Windows cannot encode every file name; escape what it cannot.
    sys.stdout.reconfigure(errors="backslashreplace")
    args = parser().parse_args(argv)
    args.model = args.model or DEFAULT_MODELS[args.provider]
    for model in (args.model, args.validator_model or ""):
        if model.startswith(FOREIGN_PREFIX[args.provider]):
            print(f"vulnscan: {model} is not an {args.provider} model; see --provider",
                  file=sys.stderr)
            return 2
    if args.safety_identifier and args.provider != "openai":
        print("vulnscan: --safety-identifier needs --provider openai", file=sys.stderr)
        return 2
    if not args.dry_run and (link := _planted_link(args.out, Path(args.repo).resolve())):
        print(_printable(f"vulnscan: refusing to write through the symlink {link}"), file=sys.stderr)
        return 2
    try:
        # Reports and transcripts from an earlier run are not part of the target.
        repo = Repo(args.repo, exclude=(args.out,))
    except NotADirectoryError as exc:
        print(f"vulnscan: {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        print(_printable("\n".join(repo.files)))
        print(f"{len(repo.files)} files", file=sys.stderr)
        for entry in repo.skipped:
            print(_printable(f"not scanned: {entry}"), file=sys.stderr)
        # The pattern scan runs locally and costs nothing, so show what it would hand the agents.
        leads = inventory.build(repo.root, repo.files)
        order = [w.name for w in weaknesses.applicable({Path(f).suffix.lower() for f in repo.files})]
        if summary := leads.summary(order):
            print(_printable("pattern-scan leads, as file (matching lines):\n" + summary), file=sys.stderr)
        if leads.error:
            print(_printable(leads.error), file=sys.stderr)
        return 0
    if not repo.files:
        print("vulnscan: no readable source files", file=sys.stderr)
        return 2

    try:
        notes = args.context.read_text(encoding="utf-8") if args.context else ""
    except (OSError, UnicodeDecodeError) as exc:
        print(f"vulnscan: cannot read --context: {exc}", file=sys.stderr)
        return 2
    try:  # find out now, not after paying for a scan whose report cannot be saved
        Path(args.out).mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=args.out):
            pass
    except OSError as exc:
        print(f"vulnscan: cannot write to --out: {exc}", file=sys.stderr)
        return 2
    run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
    sessions = None if args.no_sessions else Path(args.out, "sessions", run_id)

    sandbox = None
    if args.sandbox:
        sandbox = Sandbox(repo, args.sandbox_image, args.sandbox_runtime, args.sandbox_timeout)
        try:
            sandbox.check()
        except SandboxError as exc:
            print(f"vulnscan: {exc}", file=sys.stderr)
            return 2

    def log(message: str) -> None:
        print(_printable(message), file=sys.stderr)

    config = Config(
        model=args.model, validator_model=args.validator_model or args.model,
        concurrency=args.concurrency, rounds=args.rounds, max_tasks=args.max_tasks,
        notes=notes, replays=args.replays,
    )
    scanner = None

    def agents(client):
        if args.provider == "openai":
            return OpenAILLM(client, repo, args.effort, args.max_turns, sessions,
                             args.safety_identifier)
        return LLM(client, repo, args.effort, args.max_turns, sessions)

    async def run():
        nonlocal scanner
        connect = openai.AsyncOpenAI if args.provider == "openai" else anthropic.AsyncAnthropic
        with sandbox or contextlib.nullcontext():
            async with connect(max_retries=5) as client:
                scanner = Scanner(agents(client), config, log, sandbox)
                await scanner.scan()

    status = 0
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        status = 130
    except (AgentError, FatalError, anthropic.AnthropicError, openai.OpenAIError) as exc:
        print(_printable(f"vulnscan: {exc}"), file=sys.stderr)
        status = 2
    except Exception as exc:  # a crash must not exit 1, which means "confirmed findings"
        # The SDK raises TypeError when it finds no credentials.
        if isinstance(exc, TypeError) and "authentication" in str(exc):
            print(f"vulnscan: {exc}", file=sys.stderr)
        else:
            traceback.print_exc()
        status = 2
    finally:
        # Keep whatever was found (and paid for), even if the scan stopped early.
        if scanner and scanner.result.recon:
            try:
                report.write(scanner.result, Path(args.out))
                log(f"report written to {args.out}/")
            except OSError as exc:
                log(f"vulnscan: could not write the report: {exc}")
                status = 2
    if status:
        return status
    result = scanner.result
    # 1 = confirmed findings, 3 = none found but some agents failed, 0 = clean run.
    if any(f.verdict and f.verdict.verdict == "confirmed" for f in result.findings):
        return 1
    return 3 if result.failures else 0


if __name__ == "__main__":
    sys.exit(main())
