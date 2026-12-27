"""Command line entry point: `saicode`, `saicode login`, `saicode logout`, `saicode providers`,
`saicode config`, `saicode sandbox`."""

from __future__ import annotations

import argparse
import getpass
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn

from saicode import __version__

if TYPE_CHECKING:
    from saicode.ai.base import Provider
    from saicode.core.config import Config
    from saicode.core.events import EventBus, SessionLog
    from saicode.sandbox import Runner


def _fail(title: str, body: str) -> NoReturn:
    from rich.markup import escape

    from saicode.tui.app import ERR, notice

    # Bodies include error text and paths, so they are printed literally, not as markup.
    notice(title, escape(body), ERR)
    sys.exit(1)


def _known_provider(name: str | None, workdir: Path) -> str:
    """The provider the user typed, or the one in the settings."""
    from saicode.core.config import ConfigError, load_config
    from saicode.core.vendors import VENDORS

    if name is None:
        try:
            name = str(load_config(workdir).get("model.provider"))
        except ConfigError as e:
            _fail("Configuration error", str(e))
    if name not in VENDORS:
        _fail("Unknown provider", f"There is no provider {name}.\n\nKnown: {', '.join(VENDORS)}")
    return name


def cmd_providers(workdir: Path) -> None:
    from rich.table import Table

    from saicode.core.config import ConfigError, load_config
    from saicode.core.credentials import get_api_key
    from saicode.core.vendors import VENDORS
    from saicode.tui.app import ACCENT, MUTED, console

    try:
        config = load_config(workdir)
    except ConfigError as e:
        _fail("Configuration error", str(e))
    table = Table(box=None, padding=(0, 2), header_style=MUTED)
    for title in ("", "provider", "first model"):
        table.add_column(title, no_wrap=True)
    table.add_column("api key")
    for vendor in VENDORS.values():
        key, source = get_api_key(vendor.name)
        if vendor.name not in config.get("providers.allowed", []):
            state = "not allowed by your configuration"
        elif key:
            state = source
        else:
            state = "-" if vendor.needs_key else "not needed"
        table.add_row(
            "●" if vendor.name == config.get("model.provider") else "",
            f"[{ACCENT}]{vendor.name}[/]",
            vendor.model or "-",
            state,
        )
    console.print(table)


def cmd_login(provider: str) -> None:
    from saicode.core.credentials import ENV_VARS, store_api_key
    from saicode.core.vendors import VENDORS
    from saicode.tui.app import OK, console

    vendor = VENDORS[provider]
    if not vendor.env:
        _fail("No key needed", f"{vendor.label} works without an API key.")
    if vendor.key_url:
        console.print(f"Create a key at {vendor.key_url}", highlight=False)
    key = getpass.getpass(f"Paste your {provider} API key (input is hidden): ").strip()
    if not key:
        _fail("No key entered", "Nothing was saved.")
    try:
        store_api_key(provider, key)
    except Exception as e:
        _fail(
            "Could not save the key",
            f"{e}\n\nYou can set it as an environment variable instead, for example in ~/.zshrc:\n"
            f'  export {ENV_VARS[provider][0]}="..."',
        )
    console.print(f"[{OK}]Saved.[/] Your {provider} key is in the system keychain.")


def cmd_logout(provider: str) -> None:
    from saicode.core.credentials import delete_api_key
    from saicode.tui.app import console

    removed = delete_api_key(provider)
    console.print("Removed the key from the keychain." if removed else "No stored key was found.")


def cmd_config(workdir: Path) -> None:
    from rich.markup import escape

    from saicode.core.config import ConfigError, load_config
    from saicode.tui.app import console, visible

    try:
        config = load_config(workdir)
    except ConfigError as e:
        _fail("Configuration error", str(e))
    for key, value, source in config.flat():
        lock = " (locked)" if config.is_locked(key) else ""
        console.print(
            f"{escape(visible(key))} = {escape(repr(value))}  [grey50]# {source}{lock}[/]"
        )


def cmd_sandbox(workdir: Path, words: list[str]) -> None:
    """Check the sandbox, or run one command in it to see what it allows."""
    from rich.text import Text

    from saicode.core.config import ConfigError, load_config
    from saicode.sandbox import SandboxError, create_runner
    from saicode.sandbox.selftest import run_checks
    from saicode.tui.app import ERR, OK, console, visible

    try:
        config = load_config(workdir)
    except ConfigError as e:
        _fail("Configuration error", str(e))
    runner = create_runner(config, workdir)
    try:
        if not runner.isolated:
            _fail("No sandbox", runner.warning or "sandbox.mode is off.")
        if words:
            result = runner.run(words[0] if len(words) == 1 else shlex.join(words), workdir)
            console.print(Text(visible(result.output)), soft_wrap=True)
            for note in result.notes:
                console.print(Text(f"[sandbox] {visible(note)}", style=ERR), soft_wrap=True)
            sys.exit(result.exit_code if 0 <= result.exit_code < 256 else 1)
        console.print(Text(f"{runner.name}. {runner.describe()}\n"))
        if runner.warning:
            console.print(Text(f"  warning  {visible(runner.warning)}", style=ERR))
        checks = run_checks(runner, workdir)
        for check in checks:
            console.print(
                Text(
                    f"  {'ok    ' if check.passed else 'FAILED'}  ",
                    style=OK if check.passed else ERR,
                )
                + Text(check.name, style="default")
            )
            if check.detail:
                console.print(Text(f"          {visible(check.detail)}"))
        if not all(check.passed for check in checks):
            _fail("The sandbox does not hold", "Do not rely on it on this computer.")
    except SandboxError as e:
        _fail("Sandbox error", str(e))
    finally:
        runner.close()


def run_interactive(
    workdir: Path, model_override: str | None, provider_override: str | None = None
) -> None:
    from saicode.ai import (
        MissingCredentials,
        MissingSetting,
        ProviderNotAllowed,
        create_provider,
    )
    from saicode.core.config import ConfigError, load_config
    from saicode.core.credentials import ENV_VARS
    from saicode.core.events import EventBus, SessionLog
    from saicode.sandbox import create_runner

    try:
        config = load_config(workdir, provider_override)
    except ConfigError as e:
        _fail("Configuration error", str(e))

    if provider_override and provider_override != config.get("model.provider"):
        _fail(
            "Provider is set by your organization",
            f"Your organization's policy fixes the provider to {config.get('model.provider')}.",
        )
    if model_override:
        if config.is_locked("model.name"):
            _fail(
                "Model is set by your organization",
                f"Your organization's policy fixes the model to {config.get('model.name')}.",
            )
        config.data["model"]["name"] = model_override

    try:
        provider = create_provider(config)
    except MissingCredentials as e:
        _fail(
            "API key missing",
            f"No {e} API key was found.\n\nStore one securely with:\n  saicode login {e}\n\n"
            f"or set the environment variable {ENV_VARS[str(e)][0]}.",
        )
    except MissingSetting as e:
        _fail("Setting missing", str(e))
    except ProviderNotAllowed as e:
        _fail("Provider not allowed", str(e))

    bus = EventBus(user=config.get("identity.email", "") or getpass.getuser())
    log = None
    if config.get("logging.sessions", True):
        try:
            log = SessionLog(
                Path(config.get("logging.dir")),
                bus.session_id,
                bool(config.get("logging.include_content", False)),
            )
        except OSError as e:
            _fail("The session log cannot be written", f"{e}\n\nCheck the setting logging.dir.")
        bus.subscribe(log)

    runner = None
    try:
        runner = create_runner(config, workdir)
        _run_session(config, provider, runner, bus, log, workdir)
    finally:  # also if the session never started
        if runner:
            runner.close()
        if log:
            log.close()


def _run_session(
    config: Config,
    provider: Provider,
    runner: Runner,
    bus: EventBus,
    log: SessionLog | None,
    workdir: Path,
) -> None:
    from saicode.ai import endpoint
    from saicode.core.agent import Agent
    from saicode.core.credentials import get_api_key
    from saicode.core.events import session_metadata
    from saicode.core.policy import Policy
    from saicode.tools import ToolContext
    from saicode.tui.app import App, Renderer, approver

    _, key_source = get_api_key(provider.name)
    bus.subscribe(Renderer())

    policy = Policy(config, workdir, sandboxed=runner.isolated)
    ctx = ToolContext(workdir=workdir, policy=policy, runner=runner, approver=approver)
    model = config.get("model.name")
    agent = Agent(
        provider=provider,
        model=model,
        bus=bus,
        ctx=ctx,
        max_steps=int(config.get("ui.max_tool_steps", 40)),
    )

    bus.emit(
        "session_start",
        **session_metadata(
            workdir,
            model,
            provider.name,
            [f"{layer.name}:{layer.path}" if layer.path else layer.name for layer in config.layers],
            config.get("identity.email", ""),
        ),
        endpoint=endpoint(config) or None,
        sandbox=runner.name,
        sandbox_mode=config.get("sandbox.mode"),
        sandbox_warning=runner.warning or None,
    )
    app = App(
        config=config,
        provider=provider,
        agent=agent,
        bus=bus,
        policy=policy,
        log=log,
        key_source=key_source,
        workdir=workdir,
        runner=runner,
    )
    try:
        app.run()
    finally:
        bus.emit("session_end", tokens_in=agent.tokens_in, tokens_out=agent.tokens_out)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="saicode", description="saicode - terminal coding agent")
    parser.add_argument("--version", action="version", version=f"saicode {__version__}")
    parser.add_argument("--provider", help="provider for this session, see 'saicode providers'")
    parser.add_argument("--model", help="model to use for this session")
    sub = parser.add_subparsers(dest="command")
    p_login = sub.add_parser("login", help="store an API key in the system keychain")
    p_login.add_argument("name", nargs="?", metavar="provider")
    p_logout = sub.add_parser("logout", help="remove a stored API key")
    p_logout.add_argument("name", nargs="?", metavar="provider")
    sub.add_parser("providers", help="show the model providers and which have a key")
    sub.add_parser("config", help="show effective settings and where each comes from")
    p_sandbox = sub.add_parser("sandbox", help="check the sandbox, or run a command in it")
    p_sandbox.add_argument("words", nargs=argparse.REMAINDER, metavar="command")
    args = parser.parse_args(argv)

    if sys.platform == "darwin":
        from saicode.sandbox.macos import hide_environment

        hide_environment()

    workdir = Path.cwd().resolve()
    if args.command == "login":
        cmd_login(_known_provider(args.name or args.provider, workdir))
    elif args.command == "logout":
        cmd_logout(_known_provider(args.name or args.provider, workdir))
    elif args.command == "providers":
        cmd_providers(workdir)
    elif args.command == "config":
        cmd_config(workdir)
    elif args.command == "sandbox":
        cmd_sandbox(workdir, args.words[1:] if args.words[:1] == ["--"] else args.words)
    else:
        provider = _known_provider(args.provider, workdir) if args.provider else None
        run_interactive(workdir, args.model, provider)


if __name__ == "__main__":
    main()
