"""One agent = one tool-use loop that ends in schema-validated JSON.

`BaseLLM` holds what every provider shares. `LLM` talks to Claude; `openai_llm` to OpenAI.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Awaitable, Callable, TypeVar

import anthropic
from pydantic import BaseModel, ValidationError

from .report import write_text
from .repo import TOOLS, Repo

T = TypeVar("T", bound=BaseModel)

FALLBACK_BETA = "server-side-fallback-2026-07-01"
USAGE_FIELDS = (
    "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens",
)


def _replayable(content: list) -> tuple[list, bool]:
    """Drop what the API says not to act on or echo after a mid-reply fallback."""
    switches = [i for i, block in enumerate(content) if block.type == "fallback"]
    if not switches:
        return content, False
    internal = {"thinking", "redacted_thinking", "tool_use", "server_tool_use"}
    return [b for i, b in enumerate(content) if i > switches[-1] or b.type not in internal], True


def _parse(content: list, switched: bool, output: type[T]) -> T:
    texts = [block.text for block in content if block.type == "text"]
    attempts = texts[-1:]
    if switched:  # the second model may have continued the first one's JSON
        attempts.append("".join(texts))
    error = None
    for text in attempts or [""]:
        try:
            return output.model_validate_json(text)
        except ValidationError as exc:
            error = exc
    raise AgentError(f"output did not match {output.__name__}: {error}")


def _jsonable(value):
    return value.model_dump(mode="json") if hasattr(value, "model_dump") else vars(value)


SCHEMA_RETRIES = 2  # times one agent may resend a request whose reply did not fit the schema


class AgentError(Exception):
    """One agent failed to produce a result; the scan can continue without it."""


class FatalError(Exception):
    """Every later call would fail the same way, or should not be made. Stop the scan."""


class BaseLLM:
    def __init__(self, repo: Repo, effort: str = "high", max_turns: int = 30,
                 sessions: Path | None = None):
        self.repo = repo
        self.effort = effort
        self.max_turns = max_turns
        self.usage: Counter[str] = Counter()
        self.sessions = sessions  # directory for per-agent transcripts
        self._session_numbers = itertools.count(1)

    async def run(self, *, model: str, system: list[str], prompt: str, output: type[T],
                  label: str = "agent",
                  extra_tools: dict[str, tuple[dict, Callable[..., Awaitable[str]]]] | None = None,
                  ) -> T:
        """Run one agent. `system` blocks are ordered shared-first so they cache across agents."""
        messages: list[dict] = [{"role": "user", "content": prompt}]
        try:
            return await self._loop(model, system, messages, output, extra_tools or {})
        finally:
            self._save(label, model, system, messages)

    def _save(self, label: str, model: str, system: list[str], messages: list[dict]) -> None:
        """Write a transcript so a person can review why an agent concluded what it did."""
        if self.sessions is None:
            return
        slug = re.sub(r"[^A-Za-z0-9]+", "-", label).strip("-")[:60]
        path = self.sessions / f"{next(self._session_numbers):04d}-{slug}.json"
        record = {"label": label, "model": model, "system": system, "messages": messages}
        try:  # a transcript is a convenience; losing one must not lose the result
            self.sessions.mkdir(parents=True, exist_ok=True)
            write_text(path, json.dumps(record, indent=2, default=_jsonable))
        except OSError as exc:
            print(f"vulnscan: could not save transcript: {exc}", file=sys.stderr)

    async def _loop(self, model: str, system: list[str], messages: list[dict],
                    output: type[T], extra: dict) -> T:
        """Drive the model until it answers. `messages` becomes the transcript."""
        raise NotImplementedError

    async def _run_tool(self, name: str, args: dict, extra: dict) -> tuple[str, bool]:
        """Result text and whether it is an error."""
        try:
            if name in extra:
                return await extra[name][1](**args), False
            return await asyncio.to_thread(self.repo.run_tool, name, args), False
        except Exception as exc:  # report bad arguments back to the model
            return f"{type(exc).__name__}: {exc}", True


class LLM(BaseLLM):
    """Claude."""

    def __init__(self, client: anthropic.AsyncAnthropic, repo: Repo,
                 effort: str = "high", max_turns: int = 30,
                 sessions: Path | None = None):
        super().__init__(repo, effort, max_turns, sessions)
        self.client = client

    async def _loop(self, model: str, system: list[str], messages: list[dict],
                    output: type[T], extra: dict) -> T:
        blocks = [{"type": "text", "text": text} for text in system]
        # Cache breakpoint after the shared blocks, before the role-specific one.
        if len(blocks) > 1:
            blocks[-2]["cache_control"] = {"type": "ephemeral"}
        tool_choice = {"type": "auto"}
        unfit = 0

        for turn in range(1, self.max_turns + 1):
            request = dict(
                model=model,
                max_tokens=64000,
                system=blocks,
                messages=messages,
                tools=[*TOOLS, *(definition for definition, _ in extra.values())],
                tool_choice=tool_choice,
                thinking={"type": "adaptive"},
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", "schema": anthropic.transform_schema(output)},
                },
                cache_control={"type": "ephemeral"},
                betas=[FALLBACK_BETA],
                fallbacks="default",
            )
            try:
                async with self.client.beta.messages.stream(**request) as stream:
                    response = await stream.get_final_message()
            except ValueError as exc:  # the SDK could not parse what the model streamed
                raise AgentError(f"unreadable response: {exc}") from exc

            self._count(response.usage)
            if response.stop_reason == "schema_enforcement_failed" and unfit < SCHEMA_RETRIES:
                # The reply could not be made to fit the schema, so none of it is usable.
                # The same request often succeeds when sent again.
                unfit += 1
                continue
            content, switched = _replayable(response.content)
            reply = {"role": "assistant", "content": content}

            if response.stop_reason == "end_turn":
                messages.append(reply)
                return _parse(content, switched, output)

            if response.stop_reason != "tool_use":
                detail = ""
                if response.stop_reason == "refusal" and response.stop_details:
                    detail = f" (category: {response.stop_details.category})"
                raise AgentError(f"stopped early: {response.stop_reason}{detail}")

            messages.append(reply)
            results: list[dict] = []
            for block in content:
                if block.type == "tool_use":
                    results.append(await self._call(block, extra))
            if not results:
                raise AgentError("stopped for tool use without a usable tool call")
            if turn == self.max_turns - 1:
                results.append({
                    "type": "text",
                    "text": "Tool budget exhausted. Give your final answer now.",
                })
                tool_choice = {"type": "none"}
            messages.append({"role": "user", "content": results})

        raise AgentError(f"no final answer within {self.max_turns} turns")

    def _count(self, usage) -> None:
        # With a fallback, the top-level numbers cover only the attempt that
        # answered; `iterations` has every attempt.
        for attempt in getattr(usage, "iterations", None) or [usage]:
            for name in USAGE_FIELDS:
                self.usage[name] += getattr(attempt, name, 0) or 0

    async def _call(self, block, extra: dict) -> dict:
        result = {"type": "tool_result", "tool_use_id": block.id}
        result["content"], failed = await self._run_tool(block.name, block.input, extra)
        if failed:
            result["is_error"] = True
        return result
