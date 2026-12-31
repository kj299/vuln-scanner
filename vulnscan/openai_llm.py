"""The agent loop on OpenAI's Responses API."""

from __future__ import annotations

import json
from pathlib import Path

import httpx2
import openai

from .llm import AgentError, BaseLLM, FatalError, T
from .repo import TOOLS, Repo

# Carrying on after these would fail every time or, for a safety block, make it worse.
FATAL_CODES = {"cyber_policy", "insufficient_quota"}
FINAL_EVENTS = {"response.completed", "response.incomplete", "response.failed"}


def _failure(code: str | None, message: str) -> Exception:
    kind = FatalError if code in FATAL_CODES else AgentError
    return kind(f"{code or 'error'}: {message}")


def _function(definition: dict) -> dict:
    return {
        "type": "function",
        "name": definition["name"],
        "description": definition["description"],
        "parameters": definition["input_schema"],
        "strict": True,
    }


def _schema(output: type[T]) -> dict:
    return openai.pydantic_function_tool(output)["function"]["parameters"]


class OpenAILLM(BaseLLM):
    def __init__(self, client: openai.AsyncOpenAI, repo: Repo,
                 effort: str = "high", max_turns: int = 30,
                 sessions: Path | None = None, safety_identifier: str | None = None):
        super().__init__(repo, effort, max_turns, sessions)
        self.client = client
        self.safety_identifier = safety_identifier

    async def _loop(self, model: str, system: list[str], messages: list[dict],
                    output: type[T], extra: dict) -> T:
        # Developer messages, shared text first, so agents share a cached prefix.
        preamble = [{"role": "developer", "content": text} for text in system]
        tools = [_function(d) for d in [*TOOLS, *(d for d, _ in extra.values())]]
        tool_choice = "auto"

        for turn in range(1, self.max_turns + 1):
            request = dict(
                model=model,
                input=[*preamble, *messages],
                tools=tools,
                tool_choice=tool_choice,
                reasoning={"effort": self.effort},
                text={"format": {"type": "json_schema", "name": output.__name__,
                                 "schema": _schema(output), "strict": True}},
                max_output_tokens=64000,
                # The request holds the target's source: do not keep it as a stored response.
                store=False,
                include=["reasoning.encrypted_content"],
                stream=True,
            )
            if self.safety_identifier:
                request["safety_identifier"] = self.safety_identifier
            response = await self._send(request)

            if response.usage:
                self._count(response.usage)
            if response.status == "failed":
                error = response.error
                raise _failure(getattr(error, "code", None), getattr(error, "message", "failed"))
            if response.status != "completed":
                reason = getattr(response.incomplete_details, "reason", None)
                raise AgentError(f"stopped early: {reason or response.status}")

            # Reasoning items must go back with the tool results, in order.
            messages.extend(item.to_dict(mode="json") for item in response.output)
            calls = [item for item in response.output if item.type == "function_call"]
            if not calls:
                return self._answer(response.output, output)
            for call in calls:
                messages.append({
                    "type": "function_call_output",
                    "call_id": call.call_id,
                    "output": await self._call(call, extra),
                })
            if turn == self.max_turns - 1:
                messages.append({
                    "role": "user",
                    "content": "Tool budget exhausted. Give your final answer now.",
                })
                tool_choice = "none"

        raise AgentError(f"no final answer within {self.max_turns} turns")

    async def _send(self, request: dict):
        final = None
        try:
            async with await self.client.responses.create(**request) as stream:
                async for event in stream:
                    if event.type in FINAL_EVENTS:
                        final = event.response
                    elif event.type == "error":
                        raise _failure(event.code, event.message)
        except openai.APIError as exc:
            if exc.code in FATAL_CODES:
                raise FatalError(f"{exc.code}: {exc.message}") from exc
            raise
        except (httpx2.HTTPError, ValueError) as exc:  # broken or unparseable stream
            raise AgentError(f"unreadable response: {exc}") from exc
        if final is None:
            raise AgentError("the stream ended without a final response")
        return final

    async def _call(self, call, extra: dict) -> str:
        try:
            args = json.loads(call.arguments)
            if not isinstance(args, dict):
                raise ValueError("arguments must be an object")
        except ValueError as exc:
            return f"Error: invalid arguments: {exc}"
        result, failed = await self._run_tool(call.name, args, extra)
        return f"Error: {result}" if failed else result

    def _answer(self, items: list, output: type[T]) -> T:
        # Progress notes are messages too, marked as commentary.
        replies = [item for item in items
                   if item.type == "message" and getattr(item, "phase", None) != "commentary"]
        parts = replies[-1].content if replies else []
        if any(part.type == "refusal" for part in parts):
            raise AgentError("stopped early: refusal")
        text = "".join(part.text for part in parts if part.type == "output_text")
        try:
            return output.model_validate_json(text)
        except ValueError as exc:
            raise AgentError(f"output did not match {output.__name__}: {exc}") from exc

    def _count(self, usage) -> None:
        # Report the same categories as for Claude: `input_tokens` excludes the cache.
        details = usage.input_tokens_details
        cached = getattr(details, "cached_tokens", 0) or 0
        written = getattr(details, "cache_write_tokens", 0) or 0
        self.usage["input_tokens"] += usage.input_tokens - cached - written
        self.usage["output_tokens"] += usage.output_tokens
        self.usage["cache_read_input_tokens"] += cached
        self.usage["cache_creation_input_tokens"] += written
