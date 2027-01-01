import asyncio
from types import SimpleNamespace as NS

import pytest

from vulnscan.llm import LLM, AgentError
from vulnscan.models import Verdict
from vulnscan.repo import Repo

ANSWER = '{"verdict": "rejected", "reason": "guarded", "severity": "low"}'


def reply(stop_reason, *content):
    return NS(stop_reason=stop_reason, content=list(content), usage=NS(input_tokens=1, output_tokens=2),
              stop_details=NS(category="cyber"))


def tool_use(path):
    return NS(type="tool_use", id="t1", name="read_file", input={"path": path, "start_line": 1})


class FakeClient:
    def __init__(self, *replies):
        self.replies, self.requests = list(replies), []
        self.beta = NS(messages=NS(stream=self.stream))

    def stream(self, **request):
        self.requests.append({**request, "messages": list(request["messages"])})
        response = self.replies.pop(0)

        class Stream:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def get_final_message(self):
                return response

        return Stream()


def run(tmp_path, client, **kwargs):
    (tmp_path / "a.py").write_text("x = 1\n")
    llm = LLM(client, Repo(tmp_path), **kwargs)
    return llm, asyncio.run(llm.run(model="m", system=["a", "b"], prompt="p", output=Verdict))


def test_tool_loop_returns_validated_output(tmp_path):
    client = FakeClient(reply("tool_use", tool_use("a.py")), reply("end_turn", NS(type="text", text=ANSWER)))
    llm, verdict = run(tmp_path, client)
    assert verdict.verdict == "rejected"
    assert client.requests[1]["messages"][-1]["content"][0]["content"] == "1\tx = 1"
    assert llm.usage["output_tokens"] == 4


def test_tool_errors_go_back_to_the_model_and_last_turn_forbids_tools(tmp_path):
    client = FakeClient(reply("tool_use", tool_use("../x")), reply("end_turn", NS(type="text", text=ANSWER)))
    run(tmp_path, client, max_turns=2)
    last = client.requests[1]
    assert last["messages"][-1]["content"][0]["is_error"]
    assert last["tool_choice"] == {"type": "none"}


def test_a_reply_that_did_not_fit_the_schema_is_asked_for_again(tmp_path):
    unfit = reply("schema_enforcement_failed", NS(type="text", text='{"verdict": "rej'))
    client = FakeClient(reply("tool_use", tool_use("a.py")), unfit, unfit,
                        reply("end_turn", NS(type="text", text=ANSWER)))
    llm, verdict = run(tmp_path, client)
    assert verdict.verdict == "rejected" and llm.usage["output_tokens"] == 8
    # The unusable reply is dropped: each resend carries exactly what was sent before it.
    assert client.requests[1]["messages"] == client.requests[2]["messages"] == client.requests[3]["messages"]

    client = FakeClient(unfit, unfit, unfit, reply("end_turn", NS(type="text", text=ANSWER)))
    with pytest.raises(AgentError, match="stopped early: schema_enforcement_failed"):
        run(tmp_path, client)
    assert len(client.requests) == 3


@pytest.mark.parametrize("stop_reason", ["refusal", "max_tokens"])
def test_early_stop_raises(tmp_path, stop_reason):
    with pytest.raises(AgentError, match=stop_reason):
        run(tmp_path, FakeClient(reply(stop_reason)))


def test_transcript_is_saved_even_when_the_agent_fails(tmp_path):
    out = tmp_path / "sessions"
    with pytest.raises(AgentError):
        run(tmp_path, FakeClient(reply("refusal")), sessions=out)
    assert [f.name for f in out.iterdir()] == ["0001-agent.json"]


def text(value):
    return NS(type="text", text=value)


def test_unparseable_stream_is_an_agent_failure(tmp_path):
    class Garbled(FakeClient):
        def stream(self, **request):
            raise ValueError("Unable to parse tool parameter JSON")

    with pytest.raises(AgentError, match="unreadable"):
        run(tmp_path, Garbled())


def test_fallback_mid_reply_drops_earlier_tool_calls_and_joins_text(tmp_path):
    switch = NS(type="fallback")
    thinking = NS(type="thinking")
    early, late = tool_use("a.py"), tool_use("a.py")
    early.id, late.id = "early", "late"
    client = FakeClient(
        reply("tool_use", thinking, early, switch, late),
        reply("end_turn", text(ANSWER[:20]), switch, text(ANSWER[20:])))
    _, verdict = run(tmp_path, client)
    assert verdict.verdict == "rejected"
    echoed, results = client.requests[1]["messages"][1:3]
    assert echoed["content"] == [switch, late]
    assert [r["tool_use_id"] for r in results["content"]] == ["late"]


def test_usage_counts_every_attempt(tmp_path):
    answer = reply("end_turn", text(ANSWER))
    answer.usage.iterations = [NS(input_tokens=10, output_tokens=1), NS(input_tokens=20, output_tokens=2)]
    llm, _ = run(tmp_path, FakeClient(answer))
    assert llm.usage["input_tokens"] == 30 and llm.usage["output_tokens"] == 3
