"""A conversation that is kept here and sent in full with every request.

Two rules hold for every provider built on this:

- What was sent once is never changed, only added to. Some models refuse their own earlier
  reasoning if anything before it is different, and prompt caches need the same beginning.
- A request that fails leaves no trace, so it can be sent again. Tool calls that were never
  answered (an error, Ctrl-C, the step limit) are answered with the next message, because
  providers refuse a history with open calls.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from saicode.ai.base import Reply, ToolCall, ToolResult

NOT_RUN = "Not run: the turn was stopped before this call."
CUT_OFF = "*(The answer was cut off: it reached the output limit of the model.)*"


@dataclass
class History:
    items: list[Any] = field(default_factory=list)
    open_calls: list[ToolCall] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)  # results of open_calls, if they ran


@dataclass
class Answer:
    """What one request returned."""

    items: list[Any]  # to add to the history, exactly as received
    calls: list[ToolCall]  # every call in the items, also those that must not run
    reply: Reply


class StatelessChat:
    """Implements ChatSession. Subclasses say how things look on the wire."""

    def __init__(self, history: History | None = None):
        self._history = copy.copy(history) if history else History()

    # ---- for the subclasses --------------------------------------------------------------

    def _request(self, items: list[Any]) -> Answer:
        raise NotImplementedError

    def _new_items(self, results: list[ToolResult], message: str | None) -> list[Any]:
        raise NotImplementedError

    # ---- ChatSession ---------------------------------------------------------------------

    def send(self, message: str) -> Reply:
        return self._send(message)

    def send_tool_results(self, results: list[ToolResult]) -> Reply:
        # Kept until a request succeeds: the commands have run, whatever happens next.
        self._history.outputs = [r.output for r in results]
        return self._send(None)

    def history(self) -> History:
        return self._history

    def _send(self, message: str | None) -> Reply:
        past = self._history
        outputs = past.outputs or [NOT_RUN] * len(past.open_calls)
        results = [
            ToolResult(call, output) for call, output in zip(past.open_calls, outputs, strict=True)
        ]
        new = self._new_items(results, message)
        answer = self._request([*past.items, *new])
        self._history = History([*past.items, *new, *answer.items], answer.calls)
        return answer.reply
