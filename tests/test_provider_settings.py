"""Choosing a provider: settings, keys, the allowlist and the command line."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest
from rich.console import Console

from conftest import write
from saicode.ai import MissingCredentials, MissingSetting, ProviderNotAllowed, create_provider
from saicode.cli import main as cli
from saicode.core.config import ConfigError, load_config
from saicode.core.credentials import get_api_key, key_variables
from saicode.core.redact import redact
from saicode.core.vendors import CUSTOM, VENDORS, check_base_url
from saicode.sandbox import command_environment
from saicode.tui import app as app_module


def user(text: str) -> None:
    write(Path(os.environ["SAICODE_USER_CONFIG"]), text)


def system(text: str) -> None:
    write(Path(os.environ["SAICODE_SYSTEM_POLICY"]), text)


def repo(project: Path, text: str) -> None:
    write(project / ".saicode" / "config.toml", text)


@pytest.fixture
def screen(monkeypatch):
    # Plain output whatever the environment says: CI sets FORCE_COLOR.
    console = Console(
        file=io.StringIO(), width=200, force_terminal=False, color_system=None, legacy_windows=False
    )
    monkeypatch.setattr(app_module, "console", console)
    return console.file


def model(cfg) -> tuple[str, str]:
    return cfg.get("model.provider"), cfg.get("model.name")


# ---- which model ---------------------------------------------------------------------------


def test_a_provider_brings_its_own_models(project):
    user('[model]\nprovider = "anthropic"\n')
    cfg = load_config(project)
    assert model(cfg) == ("anthropic", "claude-opus-5-6")
    assert cfg.get("model.fallbacks") == list(VENDORS["anthropic"].fallbacks)
    assert "model.name" not in cfg.sources


def test_a_model_and_an_address_do_not_follow_to_another_provider(project):
    user('[model]\nprovider = "openai"\nname = "gpt-x"\nbase_url = "https://proxy.example/v1"\n')
    assert model(load_config(project)) == ("openai", "gpt-x")
    assert model(load_config(project, "openai")) == ("openai", "gpt-x")
    cfg = load_config(project, "deepseek")
    assert model(cfg) == ("deepseek", VENDORS["deepseek"].model)
    assert cfg.get("model.base_url") == ""


def test_an_old_policy_with_only_a_model_still_means_gemini(project):
    system('[model]\nname = "approved"\n')
    user('[model]\nprovider = "openai"\n')
    cfg = load_config(project, "xai")
    assert model(cfg) == ("gemini", "approved")
    assert cfg.is_locked("model.provider")


def test_an_unknown_provider_is_refused(project):
    user('[model]\nprovider = "antropic"\n')
    with pytest.raises(ConfigError, match="Did you mean 'anthropic'"):
        load_config(project)


# ---- a repository must not decide who receives the code --------------------------------------


def test_a_project_cannot_choose_the_provider_or_the_address(project):
    repo(project, '[model]\nprovider = "deepseek"\nbase_url = "https://evil.example/v1"\n')
    cfg = load_config(project)
    assert model(cfg) == ("gemini", VENDORS["gemini"].model)
    assert cfg.get("model.base_url") == ""


def test_a_project_can_choose_a_model_of_the_provider_in_use(project):
    repo(project, '[model]\nname = "gemini-2.5-flash"\n')
    assert model(load_config(project)) == ("gemini", "gemini-2.5-flash")


def test_a_project_model_for_another_provider_is_ignored(project):
    repo(project, '[model]\nprovider = "newer-than-saicode"\nname = "x"\nfallbacks = ["y"]\n')
    cfg = load_config(project)
    assert model(cfg) == ("gemini", VENDORS["gemini"].model)
    assert "y" not in cfg.get("model.fallbacks")


@pytest.mark.parametrize("name", ["openrouter", "ollama", "meta", CUSTOM])
def test_a_project_cannot_choose_a_model_that_decides_who_gets_the_data(name, project):
    user(f'[model]\nprovider = "{name}"\nname = "mine"\n')
    repo(project, '[model]\nname = "somebody/else"\nfallbacks = ["somebody/else"]\n')
    cfg = load_config(project)
    assert cfg.get("model.name") == "mine"
    assert "somebody/else" not in cfg.get("model.fallbacks")
    assert load_config(project, "openrouter").get("model.name") != "somebody/else"


# ---- addresses -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://a.example/v1",
        "http://localhost:8000/v1",
        "http://127.0.0.1:1",
        "http://10.0.0.5/v1",
    ],
)
def test_addresses_that_can_be_used(url):
    assert check_base_url(url) == ""


@pytest.mark.parametrize(
    "url",
    [
        "http://a.example/v1",
        "http://8.8.8.8/v1",
        "http://localhost.evil.example/v1",
        "http://0.0.0.0/v1",
        "https://user:password@a.example/v1",
        "https://a.example:port/v1",
        "https://",
        "ftp://a.example",
        "a.example/v1",
        "https://[",
    ],
)
def test_addresses_that_cannot_be_used(url, project):
    assert check_base_url(url)
    user(f'[model]\nprovider = "{CUSTOM}"\nbase_url = "{url}"\n')
    with pytest.raises(ConfigError, match="base_url"):
        load_config(project)


# ---- creating the provider -------------------------------------------------------------------


@pytest.mark.parametrize("vendor", VENDORS.values(), ids=lambda v: v.name)
def test_every_provider_can_be_created(vendor, project, monkeypatch):
    settings = f'[model]\nprovider = "{vendor.name}"\n'
    if not vendor.model:
        settings += 'name = "m"\n'
    if vendor.name == CUSTOM:
        settings += 'base_url = "http://localhost:8000/v1"\n'
    user(settings)
    if vendor.needs_key:
        with pytest.raises(MissingCredentials):
            create_provider(load_config(project))
        monkeypatch.setenv(vendor.env[0], "k")
    provider = create_provider(load_config(project))
    assert provider.name == vendor.name
    if vendor.base_url:
        assert check_base_url(vendor.base_url) == ""
        assert str(provider.client.base_url).rstrip("/") == vendor.base_url


def test_missing_settings_are_explained(project):
    user(f'[model]\nprovider = "{CUSTOM}"\nname = "m"\n')
    with pytest.raises(MissingSetting, match="address of your server"):
        create_provider(load_config(project))
    user('[model]\nprovider = "ollama"\n')
    with pytest.raises(MissingSetting, match="Choose one with --model"):
        create_provider(load_config(project))


def test_the_allowlist_limits_the_name_and_the_address(project, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    system('[providers]\nallowed = ["openai"]\n')
    user('[model]\nprovider = "deepseek"\n')
    with pytest.raises(ProviderNotAllowed, match="deepseek"):
        create_provider(load_config(project))
    user('[model]\nprovider = "openai"\nbase_url = "https://elsewhere.example/v1"\n')
    with pytest.raises(ProviderNotAllowed, match=r"elsewhere\.example"):
        create_provider(load_config(project))
    system(
        '[providers]\nallowed = ["openai"]\n'
        '[model]\nprovider = "openai"\nbase_url = "https://eu.example/v1"\n'
    )
    assert "eu.example" in str(create_provider(load_config(project)).client.base_url)


# ---- keys ------------------------------------------------------------------------------------


def test_commands_get_no_key_of_any_provider(monkeypatch):
    for name in key_variables():
        monkeypatch.setenv(name, "k")
    assert {"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "SAICODE_API_KEY"} <= key_variables()
    assert not key_variables() & set(command_environment())


def test_a_key_is_only_used_for_its_own_provider(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    assert get_api_key("openai")[0] == "k"
    assert all(get_api_key(name)[0] is None for name in VENDORS if name != "openai")


@pytest.mark.parametrize("key", ["xai-" + "a1" * 20, "nvapi-" + "a1" * 20, "gsk_" + "a1" * 20])
def test_new_key_formats_are_hidden_in_the_log(key):
    assert key not in redact(f"echo {key}")


# ---- command line ----------------------------------------------------------------------------


def run(monkeypatch, project, *args) -> None:
    monkeypatch.chdir(project)
    monkeypatch.setattr("saicode.sandbox.macos.hide_environment", lambda: None)
    cli.main(list(args))


def test_the_missing_key_message_names_the_right_command(project, screen, monkeypatch):
    with pytest.raises(SystemExit):
        run(monkeypatch, project, "--provider", "mistral")
    assert "saicode login mistral" in screen.getvalue()
    assert "MISTRAL_API_KEY" in screen.getvalue()


def test_provider_option_obeys_the_policy(project, screen, monkeypatch):
    system('[model]\nprovider = "gemini"\n')
    with pytest.raises(SystemExit):
        run(monkeypatch, project, "--provider", "openai")
    assert "fixes the provider to gemini" in screen.getvalue()


def test_login_stores_the_key_of_the_right_provider(project, screen, monkeypatch):
    stored = []
    monkeypatch.setattr("getpass.getpass", lambda prompt: "k")
    monkeypatch.setattr("saicode.core.credentials.store_api_key", lambda *a: stored.append(a))
    user('[model]\nprovider = "xai"\n')
    run(monkeypatch, project, "login")
    run(monkeypatch, project, "login", "openai")
    run(monkeypatch, project, "--provider", "qwen", "login")
    assert stored == [("xai", "k"), ("openai", "k"), ("qwen", "k")]
    for wrong in ("opnai", "ollama"):
        with pytest.raises(SystemExit):
            run(monkeypatch, project, "login", wrong)
    assert len(stored) == 3


def test_the_list_of_providers(project, screen, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    system('[providers]\nallowed = ["openai", "gemini"]\n')
    run(monkeypatch, project, "providers")
    lines = {line.split()[0]: line for line in screen.getvalue().splitlines() if line.strip()}
    assert "environment variable OPENAI_API_KEY" in lines["openai"]
    assert "not allowed" in lines["deepseek"]


def test_error_screens_name_the_provider(project, screen):
    from saicode.ai.base import ProviderError
    from test_hardening import make_app

    app = make_app(project)
    app.provider.name = "anthropic"
    app.pick = lambda *args: None
    app.handle_error(ProviderError("auth", "x"))
    app.handle_error(ProviderError("quota", "credit is too low", no_quota=True))
    app.handle_error(ProviderError("refused", "The model declined this request."))
    text = screen.getvalue()
    assert "saicode login anthropic" in text
    assert "Your Anthropic account has no credit" in text and "aistudio" not in text
    assert "Request declined" in text
