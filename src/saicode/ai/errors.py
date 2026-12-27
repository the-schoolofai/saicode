"""Errors of the Anthropic and OpenAI SDKs, which have the same shape, as ProviderError."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from saicode.ai.base import ProviderError

# Many providers do not say how long to wait.
DEFAULT_WAIT = 10

_NO_CREDIT = {"insufficient_quota", "billing_error", "insufficient_balance"}


def _retry_after(headers: Mapping[str, str]) -> int:
    value = headers.get("retry-after", "")
    try:
        return max(0, round(float(value)))
    except (ValueError, OverflowError):
        pass
    try:
        wait = parsedate_to_datetime(value) - datetime.now(UTC)
    except (TypeError, ValueError):
        return DEFAULT_WAIT
    return max(0, round(wait.total_seconds()))


def _error_names(body: Any) -> set[str]:
    """Type and code of an error like {"error": {"type": ..., "code": ...}}."""
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        body = body["error"]
    if not isinstance(body, dict):
        return set()
    return {str(body[key]) for key in ("type", "code") if body.get(key)}


def _message(e: Any) -> str:
    """The provider's own words. The SDK finds them only if they are where OpenAI puts them."""
    body = e.body
    for key in ("error", "message", "detail"):
        if isinstance(body, dict) and body.get(key):
            body = body[key]
    return body if isinstance(body, str) and body.strip() else str(e.message)


def status_error(code: int, message: str, body: Any, headers: Mapping[str, str]) -> ProviderError:
    """An answer with an HTTP status that is an error."""
    if code == 402 or _error_names(body) & _NO_CREDIT:
        return ProviderError("quota", message, code=code, no_quota=True)
    if code == 429:
        return ProviderError("quota", message, code=code, retry_after=_retry_after(headers))
    if code == 401 or (code == 400 and "api key" in message.lower()):
        return ProviderError("auth", message, code=code)
    if code == 403:
        return ProviderError("permission", message, code=code)
    if code == 404:
        return ProviderError("not_found", message, code=code)
    if code in (408, 409) or code >= 500:
        return ProviderError("server", message, code=code)
    return ProviderError("other", message, code=code)


def translate(e: Exception, sdk: Any) -> ProviderError:
    """``sdk`` is the module ``anthropic`` or ``openai`` that raised the error."""
    if isinstance(e, ProviderError):
        return e
    if isinstance(e, sdk.APIStatusError):
        return status_error(e.status_code, _message(e), e.body, e.response.headers)
    if isinstance(e, sdk.APIConnectionError):  # also a timeout
        cause = f" ({e.__cause__})" if e.__cause__ else ""
        return ProviderError("network", f"{e}{cause}")
    if isinstance(e, sdk.APIError):  # an error in the middle of a streamed answer
        names = _error_names(e.body)
        kind = "server" if names & {"overloaded_error", "api_error", "server_error"} else "other"
        return ProviderError(kind, e.message)
    return ProviderError("other", f"{type(e).__name__}: {e}")
