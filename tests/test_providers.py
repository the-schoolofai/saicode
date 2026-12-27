"""The provider adapters with the real SDKs, against a small server on this computer."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from saicode.ai.anthropic import AnthropicProvider
from saicode.ai.base import ProviderError, ToolResult
from saicode.ai.errors import status_error
from saicode.ai.history import CUT_OFF, NOT_RUN
from saicode.ai.openai import BAD_JSON, OpenAIProvider
from saicode.core.vendors import VENDORS
from saicode.tools import specs


class Service:
    """Answers every POST with the next scripted reply and remembers what it was sent."""

    def __init__(self):
        self.replies: list = []  # a dict, or (status, headers, dict)
        self.models: object = {"object": "list", "data": []}
        self.requests: list[dict] = []
        self.headers: list[dict] = []
        self.paths: list[str] = []
        service = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, headers, body, kind="application/json"):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(data)))
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                service.headers.append({k.lower(): v for k, v in self.headers.items()})
                if service.models is None:
                    self._send(404, {}, {"error": {"message": "no such path"}})
                else:
                    self._send(200, {}, service.models)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                service.requests.append(body)
                service.paths.append(self.path)
                service.headers.append({k.lower(): v for k, v in self.headers.items()})
                reply = service.replies.pop(0)
                status, headers, reply = reply if isinstance(reply, tuple) else (200, {}, reply)
                if status == 200 and body.get("stream"):
                    self._send(200, headers, claude_stream(reply), "text/event-stream")
                else:
                    self._send(status, headers, reply)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()


def claude_stream(message: dict) -> bytes:
    """A complete Claude message as the events the API streams."""
    start = {**message, "content": [], "stop_reason": None}
    events: list[dict] = [{"type": "message_start", "message": start}]
    for index, block in enumerate(message["content"]):
        if block["type"] == "text":
            empty, delta = {**block, "text": ""}, {"type": "text_delta", "text": block["text"]}
        elif block["type"] == "tool_use":
            empty = {**block, "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            empty = {**block, "signature": ""}
            delta = {"type": "signature_delta", "signature": block["signature"]}
        events += [
            {"type": "content_block_start", "index": index, "content_block": empty},
            {"type": "content_block_delta", "index": index, "delta": delta},
            {"type": "content_block_stop", "index": index},
        ]
    delta = {k: message.get(k) for k in ("stop_reason", "stop_sequence", "stop_details")}
    events += [
        {"type": "message_delta", "delta": delta, "usage": message["usage"]},
        {"type": "message_stop"},
    ]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


@pytest.fixture
def service():
    service = Service()
    yield service
    service.server.shutdown()
    service.server.server_close()


def claude(content: list[dict], stop: str = "end_turn", **more) -> dict:
    usage = {
        "input_tokens": 3,
        "output_tokens": 5,
        "cache_read_input_tokens": 100,
        "cache_creation_input_tokens": 20,
    }
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-6",
        "content": content,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": usage,
        **more,
    }


def completion(message: dict, finish: str = "stop") -> dict:
    return {
        "id": "c1",
        "object": "chat.completion",
        "created": 1,
        "model": "m",
        "choices": [
            {"index": 0, "finish_reason": finish, "message": {"role": "assistant", **message}}
        ],
        "usage": {"prompt_tokens": 7, "completion_tokens": 2, "total_tokens": 9},
    }


def chat_call(arguments: object, call_id: str = "c1", name: str = "read_file") -> dict:
    function = {"name": name, "arguments": arguments}
    return {"id": call_id, "type": "function", "function": function}


def response(output: list[dict], status: str = "completed", **more) -> dict:
    return {
        "id": "resp_1",
        "object": "response",
        "created_at": 1,
        "model": "m",
        "status": status,
        "output": output,
        "error": None,
        "incomplete_details": None,
        "parallel_tool_calls": True,
        "tool_choice": "auto",
        "tools": [],
        "usage": {
            "input_tokens": 11,
            "output_tokens": 4,
            "total_tokens": 15,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens_details": {"reasoning_tokens": 0},
        },
        **more,
    }


REASONING = {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "SECRET=="}
FUNCTION_CALL = {
    "type": "function_call",
    "id": "fc_1",
    "call_id": "call_1",
    "name": "read_file",
    "arguments": '{"path": "a.py"}',
    "status": "completed",
}


def said(text: str) -> dict:
    part = {"type": "output_text", "text": text, "annotations": []}
    return {
        "type": "message",
        "id": "msg_1",
        "role": "assistant",
        "status": "completed",
        "content": [part],
    }


THINKING = {"type": "thinking", "thinking": "", "signature": "sig=="}
TOOL_USE = {"type": "tool_use", "id": "tu_1", "name": "read_file", "input": {"path": "a.py"}}

# One turn with a tool call in the form of each API: (vendor, the call, the end of the turn).
TURNS = {
    "anthropic": (
        claude([THINKING, {"type": "text", "text": "Reading."}, TOOL_USE], "tool_use"),
        claude([{"type": "text", "text": "Done."}]),
    ),
    "openai": (response([REASONING, FUNCTION_CALL]), response([said("Done.")])),
    "deepseek": (
        completion(
            {
                "content": None,
                "reasoning_content": "Hm.",
                "tool_calls": [chat_call('{"path":"a.py"}')],
            },
            "tool_calls",
        ),
        completion({"content": "Done.", "reasoning_content": "Ok."}),
    ),
}


def provider_for(name: str, service: Service):
    if name == "anthropic":
        service.models = {"id": "m", "type": "model", "display_name": "M", "max_tokens": 64000}
        return AnthropicProvider("sk-test", service.url)
    return OpenAIProvider(VENDORS[name], "sk-test", f"{service.url}/v1")


def start(name: str, service: Service):
    return provider_for(name, service).start_chat("m", "be brief", specs())


def sent(request: dict) -> list:
    return request.get("messages") or request["input"]


# ---- rules that hold for every API -------------------------------------------------------


@pytest.mark.parametrize("name", TURNS)
def test_a_turn_with_a_tool_call(name, service):
    service.replies = list(TURNS[name])
    chat = start(name, service)
    first = chat.send("read a.py")
    assert [(c.name, c.args) for c in first.tool_calls] == [("read_file", {"path": "a.py"})]
    last = chat.send_tool_results([ToolResult(first.tool_calls[0], "print(1)")])
    assert (last.text, last.tool_calls) == ("Done.", [])
    assert "print(1)" in json.dumps(sent(service.requests[1])[-1])
    assert len(service.requests[0]["tools"]) == len(specs())


@pytest.mark.parametrize("name", TURNS)
def test_the_history_only_grows(name, service):
    """Changing what was sent breaks the check on Claude's reasoning and every prompt cache."""
    service.replies = [*TURNS[name], TURNS[name][1]]
    chat = start(name, service)
    first = chat.send("read a.py")
    chat.send_tool_results([ToolResult(first.tool_calls[0], "x")])
    chat.send("thanks")
    one, two, three = (sent(r) for r in service.requests)
    assert two[: len(one)] == one
    assert three[: len(two)] == two
    fixed = ("system", "instructions", "tools", "model")
    assert [service.requests[0].get(k) for k in fixed] == [
        service.requests[2].get(k) for k in fixed
    ]


@pytest.mark.parametrize("name", TURNS)
def test_a_failed_request_can_be_sent_again(name, service):
    busy = (503, {}, {"error": {"message": "busy"}})
    service.replies = [busy, TURNS[name][0], busy, TURNS[name][1]]
    chat = start(name, service)
    with pytest.raises(ProviderError) as e:
        chat.send("read a.py")
    assert e.value.kind == "server"
    result = [ToolResult(chat.send("read a.py").tool_calls[0], "x")]
    with pytest.raises(ProviderError):
        chat.send_tool_results(result)
    assert chat.send_tool_results(result).text == "Done."
    assert service.requests[0] == service.requests[1]
    assert service.requests[2] == service.requests[3]


@pytest.mark.parametrize("name", TURNS)
def test_calls_that_did_not_run_are_answered_with_the_next_message(name, service):
    service.replies = list(TURNS[name])
    chat = start(name, service)
    chat.send("read a.py")
    chat.send("stop, do something else")
    new = json.dumps(sent(service.requests[1])[len(sent(service.requests[0])) :])
    assert NOT_RUN in new
    assert new.index(NOT_RUN) < new.index("something else")


@pytest.mark.parametrize("name", TURNS)
def test_results_survive_an_error(name, service):
    """The command has run. The model must learn its result, not that it did not run."""
    refused = (400, {}, {"error": {"message": "bad"}})
    service.replies = [TURNS[name][0], refused, TURNS[name][1]]
    chat = start(name, service)
    first = chat.send("read a.py")
    with pytest.raises(ProviderError):
        chat.send_tool_results([ToolResult(first.tool_calls[0], "RESULT")])
    chat.send("go on")
    assert "RESULT" in json.dumps(service.requests[2])
    assert NOT_RUN not in json.dumps(service.requests[2])


@pytest.mark.parametrize("name", TURNS)
def test_another_model_can_take_over_between_call_and_result(name, service):
    """What the quota menu does."""
    limit = (429, {"retry-after": "7"}, {"error": {"message": "slow down"}})
    service.replies = [TURNS[name][0], limit, TURNS[name][1]]
    provider = provider_for(name, service)
    chat = provider.start_chat("m", "be brief", specs())
    result = [ToolResult(chat.send("read a.py").tool_calls[0], "RESULT")]
    with pytest.raises(ProviderError) as e:
        chat.send_tool_results(result)
    assert (e.value.kind, e.value.retry_after) == ("quota", 7)
    other = provider.start_chat("m2", "be brief", specs(), chat.history())
    assert other.send_tool_results(result).text == "Done."
    assert service.requests[2]["model"] == "m2"
    assert sent(service.requests[2]) == sent(service.requests[1])


@pytest.mark.parametrize("name", TURNS)
def test_the_agent_loop_works_with_every_api(name, service, project):
    from saicode.core.agent import Agent
    from saicode.core.events import EventBus
    from test_robustness import make_ctx

    (project / "a.py").write_text("print('from the file')")
    service.replies = [(503, {}, {"error": {"message": "busy"}}), *TURNS[name]]
    bus, events = EventBus(user="tester"), []
    bus.subscribe(lambda event: events.append(event.type))
    agent = Agent(
        provider=provider_for(name, service),
        model="m",
        bus=bus,
        ctx=make_ctx(project),
        sleep=lambda seconds: None,
    )
    agent.run_turn("read a.py")
    assert events[-2:] == ["assistant_message", "turn_end"] and "waiting" in events
    assert "from the file" in json.dumps(sent(service.requests[-1])[-1])
    assert agent.tokens_in > 0 and agent.tokens_out > 0


# ---- Anthropic ---------------------------------------------------------------------------


def test_claude_gets_its_reasoning_back_unchanged(service):
    service.replies = list(TURNS["anthropic"])
    chat = start("anthropic", service)
    first = chat.send("read a.py")
    assert first.text == "Reading."
    assert first.usage.input_tokens == 123  # with the cached ones
    chat.send_tool_results([ToolResult(first.tool_calls[0], "x")])
    request = service.requests[1]
    assert request["messages"][1]["content"][0] == THINKING
    assert request["messages"][1]["content"][2] == TOOL_USE
    assert request["cache_control"] == {"type": "ephemeral"}
    assert request["max_tokens"] == 64000  # what the model can do


def test_a_cut_off_call_of_claude_never_runs(service):
    cut = claude([{**TOOL_USE, "name": "write_file"}], "max_tokens")
    service.replies = [cut, TURNS["anthropic"][1]]
    chat = start("anthropic", service)
    reply = chat.send("write")
    assert reply.tool_calls == [] and CUT_OFF in reply.text
    chat.send("go on")
    assert service.requests[1]["messages"][-1]["content"][0]["tool_use_id"] == "tu_1"


def test_a_refusal_of_claude_leaves_no_trace(service):
    details = {"type": "refusal", "category": "cyber", "explanation": "no"}
    service.replies = [
        claude([TOOL_USE], "refusal", stop_details=details),
        TURNS["anthropic"][1],
    ]
    chat = start("anthropic", service)
    with pytest.raises(ProviderError) as e:
        chat.send("first")
    assert e.value.kind == "refused" and "cyber" in e.value.message
    chat.send("second")
    assert "first" not in json.dumps(service.requests[1])


# ---- Responses API -----------------------------------------------------------------------


@pytest.mark.parametrize("name", ["openai", "xai", "meta"])
def test_the_responses_api_keeps_no_copy_and_gets_the_reasoning_back(name, service):
    service.replies = list(TURNS["openai"])
    chat = start(name, service)
    first = chat.send("read a.py")
    chat.send_tool_results([ToolResult(first.tool_calls[0], "x")])
    assert service.paths == ["/v1/responses"] * 2
    assert [r["store"] for r in service.requests] == [False, False]
    assert service.requests[0]["include"] == ["reasoning.encrypted_content"]
    assert service.requests[1]["input"][1:3] == [REASONING, FUNCTION_CALL]


def test_an_incomplete_response_runs_nothing(service):
    details = {"reason": "max_output_tokens"}
    service.replies = [response([FUNCTION_CALL], "incomplete", incomplete_details=details)]
    reply = start("openai", service).send("hi")
    assert reply.tool_calls == [] and CUT_OFF in reply.text


def test_a_failed_response_is_an_error(service):
    error = {"code": "server_error", "message": "try later"}
    service.replies = [response([], "failed", error=error)]
    with pytest.raises(ProviderError) as e:
        start("openai", service).send("hi")
    assert (e.value.kind, e.value.message) == ("server", "try later")


# ---- Chat Completions API ----------------------------------------------------------------


def test_only_known_reasoning_fields_go_back(service):
    extra = {"content": "Hi.", "reasoning_content": "Hm.", "annotations": [], "audio": None}
    for name, expected in (("deepseek", True), ("mistral", False)):
        service.requests.clear()
        service.replies = [completion(extra), completion({"content": "Bye."})]
        chat = start(name, service)
        chat.send("a")
        chat.send("b")
        kept = service.requests[1]["messages"][2]
        assert set(kept) == {"role", "content"} | ({"reasoning_content"} if expected else set())


@pytest.mark.parametrize("raw", ['{"path": "a', "[1]", '"text"'])
def test_invalid_arguments_are_reported_to_the_model(raw, service, project):
    from saicode import tools
    from test_robustness import make_ctx

    service.replies = [completion({"content": "", "tool_calls": [chat_call(raw)]}, "tool_calls")]
    call = start("glm", service).send("hi").tool_calls[0]
    outcome = tools.execute(make_ctx(project), call.name, call.args)
    assert outcome.status == "error" and BAD_JSON in outcome.output


def test_invalid_arguments_go_back_as_valid_json(service):
    message = {"content": "", "tool_calls": [chat_call('{"path": "a')]}
    service.replies = [completion(message, "tool_calls"), completion({"content": "ok"})]
    chat = start("ollama", service)
    first = chat.send("hi")
    chat.send_tool_results([ToolResult(first.tool_calls[0], "error")])
    call = service.requests[1]["messages"][2]["tool_calls"][0]
    assert json.loads(call["function"]["arguments"]) == {BAD_JSON: '{"path": "a'}


def test_a_cut_off_completion_runs_nothing(service):
    message = {"content": "", "tool_calls": [chat_call('{"path": "a.py"}')]}
    service.replies = [completion(message, "length")]
    reply = start("nvidia", service).send("hi")
    assert reply.tool_calls == [] and CUT_OFF in reply.text


def test_reasoning_in_the_text_is_not_shown(service):
    parts = [{"type": "thinking", "thinking": []}, {"type": "text", "text": "Hello."}]
    service.replies = [
        completion({"content": "<think>\nsecret\n</think>\n\nHello."}),
        completion({"content": parts}),
    ]
    assert start("ollama", service).send("hi").text == "Hello."
    assert start("mistral", service).send("hi").text == "Hello."


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        (
            {"base_resp": {"status_code": 1008, "status_msg": "no balance"}, "choices": None},
            "other",
        ),
        ({"error": {"code": 402, "message": "no balance"}}, "quota"),
    ],
)
def test_an_error_with_status_200(body, kind, service):
    service.replies = [body]
    with pytest.raises(ProviderError) as e:
        start("minimax", service).send("hi")
    assert e.value.kind == kind and "no balance" in e.value.message


# ---- errors, keys and lists --------------------------------------------------------------


def test_kinds_of_errors():
    def kind(code, body=None, message="x", headers=None):
        e = status_error(code, message, body, headers or {})
        return e.kind, e.no_quota, e.retry_after

    assert kind(401) == ("auth", False, None)
    assert kind(400, message="Incorrect API key provided") == ("auth", False, None)
    assert kind(400)[0] == "other"
    assert kind(403)[0] == "permission"
    assert kind(404)[0] == "not_found"
    assert kind(529)[0] == "server"
    assert kind(402) == ("quota", True, None)
    assert kind(429, {"code": "insufficient_quota"}) == ("quota", True, None)
    assert kind(429, headers={"retry-after": "2.6"}) == ("quota", False, 3)
    assert kind(429, headers={"retry-after": "Wed, 21 Oct 2015 07:28:00 GMT"})[2] == 0
    for unknown in ("", "soon", "nan", "inf"):
        assert kind(429, headers={"retry-after": unknown})[2] == 10


@pytest.mark.parametrize(
    "body",
    [
        {"error": {"message": "Incorrect API key"}},
        {"code": "invalid-argument", "error": "Incorrect API key"},  # xAI
        {"detail": "Incorrect API key"},  # Mistral
        {"type": "error", "error": {"type": "x", "message": "Incorrect API key"}},  # Anthropic
    ],
)
@pytest.mark.parametrize("name", TURNS)
def test_the_words_of_the_provider_are_shown(name, body, service):
    service.replies = [(400, {}, body)]
    with pytest.raises(ProviderError) as e:
        start(name, service).send("hi")
    assert (e.value.kind, e.value.message) == ("auth", "Incorrect API key")


@pytest.mark.parametrize("name", TURNS)
def test_a_server_that_is_not_there(name, service):
    provider = provider_for(name, service)
    provider.client = provider.client.with_options(base_url="http://127.0.0.1:1")
    with pytest.raises(ProviderError) as e:
        provider.start_chat("m", "s", specs()).send("hi")
    assert e.value.kind == "network"


def test_settings_of_the_sdks_in_the_environment_are_not_used(service, monkeypatch):
    """A key or an account name of one company must not go to another."""
    for name in ("OPENAI_ORG_ID", "OPENAI_PROJECT_ID", "OPENAI_ADMIN_KEY", "OPENAI_API_KEY"):
        monkeypatch.setenv(name, "PRIVATE")
    for name in ("ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"):
        monkeypatch.setenv(name, "PRIVATE")
    for name in ("OPENAI_BASE_URL", "ANTHROPIC_BASE_URL"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    service.replies = [TURNS["deepseek"][1], TURNS["anthropic"][1], TURNS["deepseek"][1]]
    start("deepseek", service).send("hi")
    start("anthropic", service).send("hi")
    OpenAIProvider(VENDORS["ollama"], None, f"{service.url}/v1").start_chat("m", "s", []).send("x")
    assert len(service.requests) == 3
    assert "PRIVATE" not in json.dumps(service.headers)


def test_lists_have_only_models_that_can_be_used(service):
    data = [{"id": i, "object": "model"} for i in ("gpt-6-luna", "text-embedding-4", "gpt-live-1")]
    data += [
        {"id": "a/with-tools", "object": "model", "supported_parameters": ["tools"]},
        {"id": "a/without", "object": "model", "supported_parameters": ["seed"]},
    ]
    service.models = {"object": "list", "data": data}
    assert provider_for("openai", service).list_models() == ["a/with-tools", "gpt-6-luna"]
    service.models = None  # a server without a list
    assert provider_for("glm", service).list_models()[0] == VENDORS["glm"].model


def test_a_model_that_ollama_does_not_have(service):
    service.models = {"object": "list", "data": [{"id": "muse-glimmer:latest", "object": "model"}]}
    provider = provider_for("ollama", service)
    provider.check_model("muse-glimmer")
    with pytest.raises(ProviderError) as e:
        provider.check_model("other")
    assert e.value.kind == "not_found"
    provider_for("deepseek", service).check_model("an-alias")  # others accept unlisted names
