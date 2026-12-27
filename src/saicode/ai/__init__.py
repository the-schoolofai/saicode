"""Model providers behind one interface, with an administrator allowlist."""

from __future__ import annotations

from saicode.ai.base import Provider, ProviderError
from saicode.core.config import Config
from saicode.core.credentials import get_api_key
from saicode.core.vendors import CUSTOM, VENDORS


class ProviderNotAllowed(Exception):
    pass


class MissingCredentials(Exception):
    pass


class MissingSetting(Exception):
    pass


def endpoint(config: Config) -> str:
    """The address that receives the code, or "" for the usual one of the provider's SDK."""
    vendor = VENDORS[config.get("model.provider")]
    return str(config.get("model.base_url") or vendor.base_url)


def create_provider(config: Config) -> Provider:
    name = config.get("model.provider", "gemini")
    allowed = config.get("providers.allowed", [])
    if name not in allowed:
        raise ProviderNotAllowed(
            f"Provider '{name}' is not allowed by your configuration "
            f"(allowed: {', '.join(allowed) or 'none'})."
        )
    vendor = VENDORS.get(name)
    if vendor is None:
        raise ProviderNotAllowed(f"Provider '{name}' is not supported yet.")
    own_address = config.get("model.base_url", "")
    if own_address and CUSTOM not in allowed and not config.is_locked("model.base_url"):
        # Otherwise the allowlist would only limit the name, not who receives the code.
        raise ProviderNotAllowed(
            f"model.base_url sends requests to {own_address} instead of {vendor.label}. "
            f"Your configuration does not allow that ('{CUSTOM}' is not in providers.allowed)."
        )
    if own_address and vendor.api == "gemini":
        raise MissingSetting("model.base_url does not work with the provider gemini.")
    base_url = endpoint(config)
    if vendor.api != "gemini" and not base_url:
        raise MissingSetting(
            f"The provider {name} needs the address of your server. Add it to your user config:"
            f'\n\n[model]\nprovider = "{name}"\nbase_url = "http://localhost:8000/v1"\n'
            'name = "the-model"'
        )
    if not config.get("model.name"):
        raise MissingSetting(
            f"The provider {name} has no usual model. Choose one with --model, or with "
            "model.name in your user config."
        )
    key, _source = get_api_key(name)
    if not key and vendor.needs_key:
        raise MissingCredentials(name)

    # The SDKs are large: load only the one that is used.
    if vendor.api == "gemini":
        from saicode.ai.gemini import GeminiProvider

        return GeminiProvider(key or "")
    if vendor.api == "anthropic":
        from saicode.ai.anthropic import AnthropicProvider

        return AnthropicProvider(key or "", base_url)
    from saicode.ai.openai import OpenAIProvider

    return OpenAIProvider(vendor, key, base_url)


__all__ = [
    "MissingCredentials",
    "MissingSetting",
    "Provider",
    "ProviderError",
    "ProviderNotAllowed",
    "create_provider",
    "endpoint",
]
