import asyncio
import inspect
import json
from types import SimpleNamespace as NS

import httpx2
import openai
import pytest
from openai.resources.responses import AsyncResponses
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseReasoningItem
from openai.types.responses.response_create_params import ResponseCreateParamsStreaming
from pydantic import TypeAdapter

from vulnscan import cli
from vulnscan.llm import AgentError, FatalError
from vulnscan.models import Chains, DuplicateGroups, HuntResult, Judgement, PocReport, Recon, Trace, Verdict
from vulnscan.openai_llm import OpenAILLM
from vulnscan.pipeline import FATAL
from vulnscan.repo import Repo

ANSWER = '{"verdict": "rejected", "reason": "guarded", "severity": "low"}'


def message(text=ANSWER, phase=None, kind="output_text"):
    part = ({"type": "output_text", "text": text, "annotations": []} if kind == "output_text"
            else {"type": "refusal", "refusal": text})
    return ResponseOutputMessage.model_validate({
        "id": "msg_1", "type": "message", "role": "assistant", "status": "completed",
        "content": [part], **({"phase": phase} if phase else {})})


def call(arguments, name="read_file", call_id="call_1"):
    return ResponseFunctionToolCall(type="function_call", call_id=call_id, name=name,
                                    arguments=arguments)


def response(*output, status="completed", error=None, reason=None):
    usage = NS(input_tokens=100, output_tokens=5,
               input_tokens_details=NS(cached_tokens=60, cache_write_tokens=30))
    return NS(status=status, output=list(output), usage=usage, error=error,
              incomplete_details=NS(reason=reason))


class FakeClient:
    """Each reply is a final response, a list of events, or an exception to raise."""

    def __init__(self, *replies):
        self.replies, self.requests = list(replies), []
        self.responses = NS(create=self.create)

    async def create(self, **request):
        self.requests.append(json.loads(json.dumps(request)))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        events = reply if isinstance(reply, list) else [
            NS(type=f"response.{reply.status}", response=reply)]

        class Stream:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def __aiter__(self):
                for event in events:
                    yield event

        return Stream()


def run(tmp_path, client, output=Verdict, **kwargs):
    (tmp_path / "a.py").write_text("x = 1\n")
    llm = OpenAILLM(client, Repo(tmp_path), **kwargs)
    return llm, asyncio.run(
        llm.run(model="m", system=["shared", "role"], prompt="p", output=output))


def test_tool_loop_echoes_reasoning_and_returns_validated_output(tmp_path):
    thought = ResponseReasoningItem(type="reasoning", id="rs_1", summary=[], encrypted_content="enc")
    client = FakeClient(
        response(thought, message("Looking.", phase="commentary"),
                 call('{"path": "a.py", "start_line": 1}')),
        response(message("Nearly there.", phase="commentary"), message()))
    llm, verdict = run(tmp_path, client)
    assert verdict.verdict == "rejected"

    first, second = client.requests
    assert first["store"] is False and first["reasoning"] == {"effort": "high"}
    assert [i["content"] for i in first["input"]] == ["shared", "role", "p"]
    assert [i.get("type") or i["role"] for i in second["input"][3:]] == [
        "reasoning", "message", "function_call", "function_call_output"]
    assert second["input"][3]["encrypted_content"] == "enc"
    assert second["input"][-1] == {
        "type": "function_call_output", "call_id": "call_1", "output": "1\tx = 1"}
    # Same categories as for Claude: uncached input excludes cache reads and writes.
    assert llm.usage == {"input_tokens": 20, "output_tokens": 10,
                         "cache_read_input_tokens": 120, "cache_creation_input_tokens": 60}


@pytest.mark.parametrize("output", [
    Recon, HuntResult, Verdict, DuplicateGroups, Trace, Chains, Judgement, PocReport])
def test_requests_match_the_sdks_parameter_types(tmp_path, output):
    client = FakeClient(response(message("{}")))
    try:
        run(tmp_path, client, output, safety_identifier="u1")
    except AgentError:
        pass  # "{}" satisfies none of the models with required fields
    request = client.requests[0]
    TypeAdapter(ResponseCreateParamsStreaming).validate_python(request)
    # The check above ignores unknown keys, so catch misspelled parameters separately.
    assert set(request) <= set(inspect.signature(AsyncResponses.create).parameters)
    assert request["safety_identifier"] == "u1"
    for schema in [t["parameters"] for t in request["tools"]] + [request["text"]["format"]["schema"]]:
        for node in [schema, *schema.get("$defs", {}).values()]:
            assert node["additionalProperties"] is False
            assert node["required"] == list(node["properties"])


def test_bad_tool_calls_go_back_to_the_model_and_last_turn_forbids_tools(tmp_path):
    client = FakeClient(
        response(call("not json"), call('{"path": "../x", "start_line": 1}', call_id="call_2")),
        response(message()))
    run(tmp_path, client, max_turns=2)
    last = client.requests[1]
    outputs = [i["output"] for i in last["input"] if i.get("type") == "function_call_output"]
    assert len(outputs) == 2 and all(o.startswith("Error:") for o in outputs)
    assert last["tool_choice"] == "none"


@pytest.mark.parametrize("reply, match", [
    (response(message("I will not.", kind="refusal")), "refusal"),
    (response(status="incomplete", reason="max_output_tokens"), "max_output_tokens"),
    (response(status="failed", error=NS(code="server_error", message="oops")), "server_error"),
    (response(), "did not match"),
    (response(message("not json")), "did not match"),
    ([NS(type="response.created")], "without a final response"),
    ([NS(type="error", code="server_error", message="oops")], "server_error"),
    (httpx2.ReadError("dropped"), "unreadable"),
])
def test_failures_cost_one_agent(tmp_path, reply, match):
    with pytest.raises(AgentError, match=match):
        run(tmp_path, FakeClient(reply))


def api_error(code):
    return openai.APIError("blocked", httpx2.Request("POST", "http://x"), body={"code": code})


@pytest.mark.parametrize("reply", [
    api_error("cyber_policy"),
    api_error("insufficient_quota"),
    [NS(type="error", code="cyber_policy", message="blocked")],
    response(status="failed", error=NS(code="cyber_policy", message="blocked")),
])
def test_safety_blocks_and_empty_quota_stop_the_scan(tmp_path, reply):
    with pytest.raises(FatalError):
        run(tmp_path, FakeClient(reply))
    assert FatalError in FATAL


@pytest.mark.parametrize("argv, message_", [
    (["--model", "gpt-6.3-astra"], "not an anthropic model"),
    (["--provider", "openai", "--validator-model", "claude-opus-5-6"], "not an openai model"),
    (["--safety-identifier", "u1"], "needs --provider openai"),
])
def test_cli_rejects_mixed_up_options(tmp_path, capsys, argv, message_):
    assert cli.main([str(tmp_path), *argv]) == 2
    assert message_ in capsys.readouterr().err


def test_cli_without_an_openai_key_exits_2(tmp_path, capsys, monkeypatch):
    for name in ("OPENAI_API_KEY", "OPENAI_ADMIN_KEY"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "a.py").write_text("x")
    assert cli.main([str(tmp_path), "--provider", "openai", "-o", str(tmp_path / "out")]) == 2
    assert "OPENAI_API_KEY" in capsys.readouterr().err
