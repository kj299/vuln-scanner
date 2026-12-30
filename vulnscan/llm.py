"""One agent = one Claude tool-use loop that ends in schema-validated JSON."""

from __future__ import annotations

import asyncio
import itertools
import json
import re
from collections import Counter
from pathlib import Path
from typing import Awaitable, Callable, TypeVar

import anthropic
from pydantic import BaseModel, ValidationError

from .repo import TOOLS, Repo

T = TypeVar("T", bound=BaseModel)

FALLBACK_BETA = "server-side-fallback-2026-07-01"
USAGE_FIELDS = (
    "input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens",
)


def _jsonable(value):
    return value.model_dump(mode="json") if hasattr(value, "model_dump") else vars(value)


class AgentError(Exception):
    """One agent failed to produce a result; the scan can continue without it."""


class LLM:
    def __init__(self, client: anthropic.AsyncAnthropic, repo: Repo,
                 effort: str = "high", max_turns: int = 30,
                 sessions: Path | None = None):
        self.client = client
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
        self.sessions.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^A-Za-z0-9]+", "-", label).strip("-")[:60]
        path = self.sessions / f"{next(self._session_numbers):04d}-{slug}.json"
        record = {"label": label, "model": model, "system": system, "messages": messages}
        path.write_text(json.dumps(record, indent=2, default=_jsonable), encoding="utf-8")

    async def _loop(self, model: str, system: list[str], messages: list[dict],
                    output: type[T], extra: dict) -> T:
        blocks = [{"type": "text", "text": text} for text in system]
        # Cache breakpoint after the shared blocks, before the role-specific one.
        if len(blocks) > 1:
            blocks[-2]["cache_control"] = {"type": "ephemeral"}
        tool_choice = {"type": "auto"}

        for turn in range(1, self.max_turns + 1):
            async with self.client.beta.messages.stream(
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
            ) as stream:
                response = await stream.get_final_message()

            for name in USAGE_FIELDS:
                self.usage[name] += getattr(response.usage, name, 0) or 0
            reply = {"role": "assistant", "content": response.content}

            if response.stop_reason == "end_turn":
                messages.append(reply)
                text = next((b.text for b in reversed(response.content) if b.type == "text"), "")
                try:
                    return output.model_validate_json(text)
                except ValidationError as exc:
                    raise AgentError(f"output did not match {output.__name__}: {exc}") from exc

            if response.stop_reason != "tool_use":
                detail = ""
                if response.stop_reason == "refusal" and response.stop_details:
                    detail = f" (category: {response.stop_details.category})"
                raise AgentError(f"stopped early: {response.stop_reason}{detail}")

            messages.append(reply)
            results: list[dict] = []
            for block in response.content:
                if block.type == "tool_use":
                    results.append(await self._call(block, extra))
            if turn == self.max_turns - 1:
                results.append({
                    "type": "text",
                    "text": "Tool budget exhausted. Give your final answer now.",
                })
                tool_choice = {"type": "none"}
            messages.append({"role": "user", "content": results})

        raise AgentError(f"no final answer within {self.max_turns} turns")

    async def _call(self, block, extra: dict) -> dict:
        result = {"type": "tool_result", "tool_use_id": block.id}
        try:
            if block.name in extra:
                result["content"] = await extra[block.name][1](**block.input)
            else:
                result["content"] = await asyncio.to_thread(
                    self.repo.run_tool, block.name, block.input)
        except Exception as exc:  # report bad arguments back to the model
            result["content"] = f"{type(exc).__name__}: {exc}"
            result["is_error"] = True
        return result
