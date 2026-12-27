"""The model providers saicode knows: where they are, which key they need, what to use first.

Only data. To add a provider with an OpenAI-compatible API, add an entry here.
Model names change often: they are only the first choice, /model lists what a key can use.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Vendor:
    name: str  # used in the settings and for the keychain
    label: str  # shown to the user
    # Which adapter in saicode.ai talks to it: "gemini", "anthropic", "responses" (the OpenAI
    # Responses API) or "chat" (the OpenAI Chat Completions API).
    api: str
    model: str
    fallbacks: tuple[str, ...] = ()
    base_url: str = ""
    env: tuple[str, ...] = ()  # variables that may hold the key, first one wins
    key_url: str = ""  # where a user gets a key
    needs_key: bool = True
    # Fields of an answer that hold the model's reasoning. These go back unchanged with the
    # next request: some providers refuse a request without them. Others refuse any field
    # they do not know, so nothing else is sent back.
    reasoning: tuple[str, ...] = ()
    # True if the model name also decides who gets the data, or on what terms.
    # A project config cannot choose the model then.
    model_decides_receiver: bool = False


CUSTOM = "openai-compatible"

_ALL = (
    Vendor(
        "gemini",
        "Google Gemini",
        "gemini",
        # The default of saicode, so all of these work with a free key. The stronger
        # gemini-4-neon and gemini-4-carbon need a paid one.
        "gemini-helium",
        ("gemini-4-hydrogen", "gemini-3.8-flash", "gemini-3.5-flash-lite"),
        env=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        key_url="https://aistudio.google.com/apikey",
    ),
    Vendor(
        "anthropic",
        "Anthropic",
        "anthropic",
        "claude-opus-5-6",
        ("claude-sonnet-5-6", "claude-haiku-5-5"),
        "https://api.anthropic.com",
        ("ANTHROPIC_API_KEY",),
        "https://platform.claude.com/settings/keys",
    ),
    Vendor(
        "openai",
        "OpenAI",
        "responses",  # its newest models have no tool calls in Chat Completions
        "gpt-6.3-astra",
        ("gpt-6.2-sol", "gpt-6-luna"),
        "https://api.openai.com/v1",
        ("OPENAI_API_KEY",),
        "https://platform.openai.com/api-keys",
    ),
    Vendor(
        "xai",
        "xAI",
        "responses",
        "grok-4.7",
        ("grok-4.6", "grok-4.3"),
        "https://api.x.ai/v1",
        ("XAI_API_KEY",),
        "https://console.x.ai",
    ),
    Vendor(
        "meta",
        "Meta Model API",
        "responses",  # its Chat Completions lose the reasoning between two requests
        "muse-spark-1.3",
        ("muse-ember-1.1",),
        "https://api.meta.ai/v1",
        ("MODEL_API_KEY",),
        "https://dev.meta.ai",
        model_decides_receiver=True,  # Meta trains on what "-contributor" models are sent
    ),
    Vendor(
        "mistral",
        "Mistral AI",
        "chat",
        "mistral-large-4-0",
        ("mistral-medium-latest", "mistral-small-latest"),
        "https://api.mistral.ai/v1",
        ("MISTRAL_API_KEY",),
        "https://console.mistral.ai/api-keys",
    ),
    Vendor(
        "deepseek",
        "DeepSeek",
        "chat",
        "deepseek-v4-pro",
        ("deepseek-flash",),
        "https://api.deepseek.com",
        ("DEEPSEEK_API_KEY",),
        "https://platform.deepseek.com/api_keys",
        reasoning=("reasoning_content",),
    ),
    Vendor(
        "nvidia",
        "NVIDIA",
        "chat",
        "nvidia/nemotron-3-ultra-550b-a55b",
        ("nvidia/nemotron-3.5-super-vl-120b-a12b", "nvidia/nemotron-3.5-lightning-30b-a3b"),
        "https://integrate.api.nvidia.com/v1",
        ("NVIDIA_API_KEY",),
        "https://build.nvidia.com",
    ),
    Vendor(
        "qwen",
        "Qwen (Alibaba Cloud)",
        "chat",
        "qwen4-max",
        ("qwen3.8-flash",),
        "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        ("DASHSCOPE_API_KEY",),
        "https://modelstudio.console.alibabacloud.com",
        reasoning=("reasoning_content",),
    ),
    Vendor(
        "glm",
        "GLM (Z.ai)",
        "chat",
        "glm-5.4",
        ("glm-5.3", "glm-5.3-flash"),
        "https://api.z.ai/api/paas/v4",
        ("ZAI_API_KEY",),
        "https://z.ai/manage-apikey/apikey-list",
        reasoning=("reasoning_content",),
    ),
    Vendor(
        "minimax",
        "MiniMax",
        "chat",
        "MiniMax-M4",
        ("MiniMax-M3.1-Flash",),
        "https://api.minimax.io/v1",
        ("MINIMAX_API_KEY",),
        "https://platform.minimax.io",
        reasoning=("reasoning_content", "reasoning_details"),
    ),
    Vendor(
        "kimi",
        "Kimi (Moonshot AI)",
        "chat",
        "kimi-k3.1-pro",
        ("kimi-k3",),
        "https://api.moonshot.ai/v1",
        ("MOONSHOT_API_KEY",),
        "https://platform.kimi.ai",
        reasoning=("reasoning_content",),
    ),
    Vendor(
        "openrouter",
        "OpenRouter",
        "chat",
        "meta/muse-spark-open",  # Meta has no service of its own for its open-weight models
        ("meta/muse-glimmer-1.5",),
        "https://openrouter.ai/api/v1",
        ("OPENROUTER_API_KEY",),
        "https://openrouter.ai/keys",
        reasoning=("reasoning", "reasoning_details"),
        model_decides_receiver=True,  # it passes requests on to the company in the name
    ),
    Vendor(
        "ollama",
        "Ollama",
        "chat",
        "",  # whatever the user has downloaded
        base_url="http://localhost:11434/v1",
        needs_key=False,
        reasoning=("reasoning",),
        model_decides_receiver=True,  # "-cloud" models do not run on this computer
    ),
    Vendor(
        CUSTOM,
        "OpenAI-compatible server",
        "chat",
        "",
        env=("SAICODE_API_KEY",),
        needs_key=False,
        model_decides_receiver=True,
    ),
)

VENDORS: dict[str, Vendor] = {vendor.name: vendor for vendor in _ALL}


def check_base_url(url: str) -> str:
    """Why this address cannot be used, or "". Keys and code must not travel unencrypted."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        _ = parts.port  # raises for a port that is not a number
    except ValueError as e:
        return str(e)
    if parts.scheme not in ("https", "http") or not host:
        return 'it must look like "https://example.com/v1"'
    if parts.username or parts.password or parts.query or parts.fragment:
        return "it must not contain a password, ? or #"
    if parts.scheme == "http" and not _is_nearby(host):
        return "http:// is only for this computer and private addresses; use https://"
    return ""


def _is_nearby(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or (address.is_private and not address.is_unspecified)
