"""Anthropic provider (Claude models, Messages API)."""

from __future__ import annotations

from typing import Any

import anthropic

from saicode.ai.base import ProviderError, Reply, ToolCall, ToolResult, ToolSpec, Usage
from saicode.ai.errors import translate
from saicode.ai.history import CUT_OFF, Answer, History, StatelessChat

# Used if the service does not say how long an answer of a model can be.
DEFAULT_MAX_TOKENS = 32_000


def _usage(usage: Any) -> Usage:
    # input_tokens counts only what did not come from the prompt cache or go into it.
    cached = (usage.cache_read_input_tokens or 0) + (usage.cache_creation_input_tokens or 0)
    return Usage(usage.input_tokens + cached, usage.output_tokens)


def _answer(message: Any) -> Answer:
    if message.stop_reason == "refusal":
        details = message.stop_details
        category = f" (category: {details.category})" if details and details.category else ""
        raise ProviderError("refused", f"The model declined this request{category}.")
    text = "".join(block.text for block in message.content if block.type == "text")
    calls = [
        ToolCall(name=block.name, args=dict(block.input or {}), id=block.id)
        for block in message.content
        if block.type == "tool_use"
    ]
    if message.stop_reason in ("max_tokens", "model_context_window_exceeded"):
        text = f"{text}\n\n{CUT_OFF}"
    # A call in an answer that ended for another reason may be incomplete: never run it.
    runnable = calls if message.stop_reason == "tool_use" else []
    # An empty answer cannot be part of the history.
    items = [{"role": "assistant", "content": message.content}] if message.content else []
    return Answer(items, calls, Reply(text, runnable, _usage(message.usage)))


class AnthropicChat(StatelessChat):
    def __init__(
        self,
        provider: AnthropicProvider,
        model: str,
        system: str,
        tools: list[ToolSpec],
        history: History | None,
    ):
        super().__init__(history)
        self._provider = provider
        self._model = model
        self._system = system
        self._tools = [
            {"name": t.name, "description": t.description, "input_schema": t.parameters}
            for t in tools
        ]

    def _new_items(self, results: list[ToolResult], message: str | None) -> list[Any]:
        content: list[dict[str, Any]] = [
            {"type": "tool_result", "tool_use_id": r.call.id, "content": r.output} for r in results
        ]
        if message is not None:
            content.append({"type": "text", "text": message})
        return [{"role": "user", "content": content}]

    def _request(self, items: list[Any]) -> Answer:
        try:
            # Streamed because long answers would run into time limits otherwise.
            with self._provider.client.messages.stream(
                model=self._model,
                max_tokens=self._provider.max_tokens(self._model),
                system=self._system,
                tools=self._tools,  # type: ignore[arg-type]
                messages=items,
                cache_control={"type": "ephemeral"},
            ) as stream:
                message = stream.get_final_message()
        except Exception as e:
            raise translate(e, anthropic) from e
        return _answer(message)


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, api_key: str, base_url: str):
        # Both are given, so the SDK looks for neither in the environment. The agent loop
        # repeats failed requests itself and shows that it waits.
        self.client = anthropic.Anthropic(api_key=api_key, base_url=base_url, max_retries=0)
        self._max_tokens: dict[str, int] = {}

    def max_tokens(self, model: str) -> int:
        """The longest answer the model can give: the API wants a number."""
        if model not in self._max_tokens:
            try:
                limit = self.client.models.retrieve(model).max_tokens
            except anthropic.APIError:
                return DEFAULT_MAX_TOKENS  # the request itself will say what is wrong
            self._max_tokens[model] = limit or DEFAULT_MAX_TOKENS
        return self._max_tokens[model]

    def start_chat(
        self, model: str, system: str, tools: list[ToolSpec], history: Any = None
    ) -> AnthropicChat:
        return AnthropicChat(self, model, system, tools, history)

    def list_models(self) -> list[str]:
        try:
            return [m.id for m in self.client.models.list()]  # newest first
        except Exception as e:
            raise translate(e, anthropic) from e

    def check_model(self, model: str) -> None:
        try:
            self._max_tokens[model] = (
                self.client.models.retrieve(model).max_tokens or DEFAULT_MAX_TOKENS
            )
        except Exception as e:
            raise translate(e, anthropic) from e
