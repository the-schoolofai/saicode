"""Everything that speaks the OpenAI protocol: OpenAI itself and many other providers.

There are two forms. The Responses API is the newer one: OpenAI, xAI and Meta return the
model's reasoning only there, and the newest OpenAI models can call tools only there. All
others have the Chat Completions API.
"""

from __future__ import annotations

import json
import re
from typing import Any

import openai

from saicode.ai.base import ProviderError, Reply, ToolCall, ToolResult, ToolSpec, Usage
from saicode.ai.errors import status_error, translate
from saicode.ai.history import CUT_OFF, Answer, History, StatelessChat
from saicode.core.vendors import Vendor

# Models think for a long time, and one on this computer may be slow.
TIMEOUT = openai.Timeout(1800, connect=15)

# Models in the list of a provider that cannot hold a conversation.
_OTHER_MODELS = re.compile(
    r"embed|rerank|moderation|guard|safety|whisper|transcri|tts|speech|voice|audio|realtime"
    r"|-live|image|dall-e|sora|video|-ocr|translate",
    re.IGNORECASE,
)

# Some models write their reasoning into the answer. It stays in the history.
_THINKING = re.compile(r"\A\s*<think>.*?</think>\s*", re.DOTALL)

# The tools refuse this unknown argument, so the model reads what was wrong.
BAD_JSON = "arguments_were_not_valid_json"


def _arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        args = json.loads(raw or "{}")
    except ValueError:
        return {BAD_JSON: raw}
    return args if isinstance(args, dict) else {BAD_JSON: raw}


# ---- Responses API -------------------------------------------------------------------------


def _responses_answer(response: Any) -> Answer:
    if response.status == "failed":
        error = response.error
        busy = error is not None and error.code in ("server_error", "rate_limit_exceeded")
        raise ProviderError(
            "server" if busy else "other", error.message if error else "The request failed."
        )
    items, text, calls = [], [], []
    for item in response.output:
        # Only what was received, without added defaults.
        items.append(item.to_dict(mode="json", warnings=False))
        if item.type == "message":
            for part in item.content:
                text.append(part.text if part.type == "output_text" else part.refusal)
        elif item.type == "function_call":
            calls.append(ToolCall(item.name, _arguments(item.arguments), item.call_id))
    runnable = calls
    if response.status == "incomplete":
        runnable = []  # the last call may be cut off
        reason = response.incomplete_details.reason if response.incomplete_details else ""
        if reason == "content_filter":
            raise ProviderError("refused", "The provider's content filter stopped the answer.")
        text.append(f"\n\n{CUT_OFF}")
    usage = Usage()
    if response.usage:
        usage = Usage(response.usage.input_tokens, response.usage.output_tokens)
    return Answer(items, calls, Reply("".join(text), runnable, usage))


class ResponsesChat(StatelessChat):
    def __init__(
        self,
        client: openai.OpenAI,
        model: str,
        system: str,
        tools: list[ToolSpec],
        history: History | None,
    ):
        super().__init__(history)
        self._client = client
        self._model = model
        self._system = system
        self._tools = [
            {
                "type": "function",
                "name": t.name,
                "description": t.description,
                "parameters": t.parameters,
                "strict": False,
            }
            for t in tools
        ]

    def _new_items(self, results: list[ToolResult], message: str | None) -> list[Any]:
        items: list[dict[str, Any]] = [
            {"type": "function_call_output", "call_id": r.call.id, "output": r.output}
            for r in results
        ]
        if message is not None:
            items.append({"role": "user", "content": message})
        return items

    def _request(self, items: list[Any]) -> Answer:
        try:
            response = self._client.responses.create(
                model=self._model,
                instructions=self._system,
                input=items,
                tools=self._tools,  # type: ignore[arg-type]
                # The provider keeps no copy of the conversation. It returns the reasoning
                # encrypted instead, to be sent back.
                store=False,
                include=["reasoning.encrypted_content"],
            )
            return _responses_answer(response)
        except Exception as e:
            raise translate(e, openai) from e


# ---- Chat Completions API ------------------------------------------------------------------


def _text(content: Any) -> str:
    """The visible text. Mistral returns a list with separate parts for the reasoning."""
    if isinstance(content, list):
        content = "".join(
            part.get("text") or ""
            for part in content
            if isinstance(part, dict) and part.get("type") == "text"
        )
    return _THINKING.sub("", content or "")


def _chat_answer(completion: Any, vendor: Vendor) -> Answer:
    data = completion.to_dict(mode="json", warnings=False) if hasattr(completion, "to_dict") else {}
    if not data.get("choices"):
        # Some providers report an error with the status 200.
        error = data.get("error") or data.get("base_resp") or {}
        message = "The answer was empty."
        code = 0
        if isinstance(error, dict):
            message = str(error.get("message") or error.get("status_msg") or message)
            code = error["code"] if isinstance(error.get("code"), int) else 0
        if code >= 400:
            raise status_error(code, message, data, {})
        raise ProviderError("other", message)
    choice = data["choices"][0]
    received = choice.get("message") or {}
    finish = choice.get("finish_reason")
    if finish == "content_filter":
        raise ProviderError("refused", "The provider's content filter stopped the answer.")

    calls, wire_calls = [], []
    for number, call in enumerate(received.get("tool_calls") or []):
        function = call.get("function") or {}
        args = _arguments(function.get("arguments"))
        call_id = call.get("id") or f"call_{number}"
        calls.append(ToolCall(function.get("name") or "", args, call_id))
        raw = function.get("arguments")
        valid = isinstance(raw, str) and raw and BAD_JSON not in args
        wire_calls.append(
            {
                "id": call_id,
                "type": "function",
                "function": {
                    "name": function.get("name") or "",
                    # Servers read this again as JSON and fail if it is not.
                    "arguments": raw if valid else json.dumps(args),
                },
            }
        )
    content = received.get("content")
    kept: dict[str, Any] = {"role": "assistant", "content": content or ""}
    if wire_calls:
        kept["tool_calls"] = wire_calls
    for key in vendor.reasoning:
        if received.get(key) is not None:
            kept[key] = received[key]

    text = _text(content) or received.get("refusal") or ""
    runnable = calls
    if finish == "length":
        text = f"{text}\n\n{CUT_OFF}"
        runnable = []  # the last call may be cut off
    usage = data.get("usage") or {}
    return Answer(
        [kept] if len(kept) > 2 or content else [],
        calls,
        Reply(
            text,
            runnable,
            Usage(usage.get("prompt_tokens") or 0, usage.get("completion_tokens") or 0),
        ),
    )


class CompletionsChat(StatelessChat):
    def __init__(
        self,
        client: openai.OpenAI,
        vendor: Vendor,
        model: str,
        system: str,
        tools: list[ToolSpec],
        history: History | None,
    ):
        super().__init__(history)
        self._client = client
        self._vendor = vendor
        self._model = model
        self._system = system
        self._tools = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                },
            }
            for t in tools
        ]

    def _new_items(self, results: list[ToolResult], message: str | None) -> list[Any]:
        items: list[dict[str, Any]] = [
            {"role": "tool", "tool_call_id": r.call.id, "content": r.output} for r in results
        ]
        if message is not None:
            items.append({"role": "user", "content": message})
        return items

    def _request(self, items: list[Any]) -> Answer:
        try:
            completion = self._client.chat.completions.create(
                model=self._model,
                messages=[{"role": "system", "content": self._system}, *items],
                tools=self._tools,  # type: ignore[arg-type]
            )
            return _chat_answer(completion, self._vendor)
        except Exception as e:
            raise translate(e, openai) from e


# ---- the provider --------------------------------------------------------------------------


class OpenAIProvider:
    """OpenAI, or a provider or server with an API like it."""

    def __init__(self, vendor: Vendor, api_key: str | None, base_url: str):
        self.name = vendor.name
        self.vendor = vendor
        self.client = openai.OpenAI(
            api_key=api_key or "none",  # the SDK insists on one; local servers ignore it
            base_url=base_url,
            max_retries=0,  # the agent loop repeats failed requests and shows that it waits
            timeout=TIMEOUT,
        )
        if vendor.name != "openai":
            # The SDK took these from OPENAI_ORG_ID and OPENAI_PROJECT_ID. They are nobody
            # else's business.
            self.client.organization = None
            self.client.project = None

    def start_chat(
        self, model: str, system: str, tools: list[ToolSpec], history: Any = None
    ) -> StatelessChat:
        if self.vendor.api == "responses":
            return ResponsesChat(self.client, model, system, tools, history)
        return CompletionsChat(self.client, self.vendor, model, system, tools, history)

    def list_models(self) -> list[str]:
        try:
            models = list(self.client.models.list())
        except openai.NotFoundError:  # not every server has a list
            return [m for m in (self.vendor.model, *self.vendor.fallbacks) if m]
        except Exception as e:
            raise translate(e, openai) from e
        names = []
        for model in models:
            abilities = getattr(model, "supported_parameters", None)  # OpenRouter says it
            if isinstance(abilities, list) and "tools" not in abilities:
                continue
            if not _OTHER_MODELS.search(model.id):
                names.append(model.id)
        return sorted(names)

    def check_model(self, model: str) -> None:
        """Can the provider be reached? For models on this computer: is it there?

        Lists of the others are not complete: they accept names that are not in them.
        """
        names = self.list_models()
        if self.vendor.name == "ollama" and not {model, f"{model}:latest"} & set(names):
            raise ProviderError("not_found", f"Ollama does not have the model {model}.")
