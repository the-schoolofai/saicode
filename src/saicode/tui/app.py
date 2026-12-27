"""Terminal front end. Draws events from the core and asks the user for approvals."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path

from prompt_toolkit import PromptSession
from prompt_toolkit.formatted_text import StyleAndTextTuples
from prompt_toolkit.history import FileHistory
from rich.console import Console, Group
from rich.markdown import Markdown
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich.status import Status
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from saicode import __version__
from saicode.ai.base import Provider, ProviderError
from saicode.core.agent import Agent
from saicode.core.config import Config
from saicode.core.events import Event, EventBus, SessionLog
from saicode.core.policy import Policy
from saicode.core.private import open_private, private_dir
from saicode.core.vendors import VENDORS
from saicode.sandbox import Runner, SandboxError, SandboxRunner
from saicode.tools import ApprovalRequest

ACCENT = "#7aa2f7"
MUTED = "grey50"
OK = "#9ece6a"
WARN = "#e0af68"
ERR = "#f7768e"

LOGO = r"""
 ███████╗  █████╗  ██╗  ██████╗  ██████╗  ██████╗  ███████╗
 ██╔════╝ ██╔══██╗ ██║ ██╔════╝ ██╔═══██╗ ██╔══██╗ ██╔════╝
 ███████╗ ███████║ ██║ ██║      ██║   ██║ ██║  ██║ █████╗
 ╚════██║ ██╔══██║ ██║ ██║      ██║   ██║ ██║  ██║ ██╔══╝
 ███████║ ██║  ██║ ██║ ╚██████╗ ╚██████╔╝ ██████╔╝ ███████╗
 ╚══════╝ ╚═╝  ╚═╝ ╚═╝  ╚═════╝  ╚═════╝  ╚═════╝  ╚══════╝
"""
GRADIENT = ["#7dcfff", "#7aa2f7", "#7aa2f7", "#9a8cf7", "#bb9af7", "#bb9af7"]

PREVIEW_LINES = 60  # of a new file, before the user asks to see all of it

console = Console(highlight=False)


def short_home(path: Path | str) -> str:
    home, s = str(Path.home()), str(path)
    return "~" + s[len(home) :] if s.startswith(home) else s


# Terminal control characters (except tab and newline), text-direction overrides and
# halves of a character (surrogates), which cannot be printed.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def _escaped(char: str) -> str:
    code = ord(char)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def visible(text: object, strict: bool = False) -> str:
    """Outside text that is safe to print: control characters are shown, not obeyed.

    Without this, a command could erase itself from the approval screen. With strict,
    every invisible character is shown too. That is right for approvals, but not for
    prose, where some languages and emoji need zero-width characters.
    """
    shown = _CONTROL.sub(lambda m: _escaped(m.group()), str(text))
    if strict:
        shown = "".join(
            _escaped(c) if unicodedata.category(c) in ("Cf", "Zl", "Zp") else c for c in shown
        )
    return shown


def notice(title: str, body: str, style: str = WARN) -> None:
    console.print(
        Panel(
            visible(body),
            title=f"[bold {style}]{title}[/]",
            title_align="left",
            border_style=style,
            padding=(1, 2),
        )
    )


# ---- event renderer ------------------------------------------------------------


class Renderer:
    """Turns core events into screen output."""

    def __init__(self) -> None:
        self.status: Status | None = None

    def _stop(self) -> None:
        if self.status is not None:
            self.status.stop()
            self.status = None

    def _spin(self, message: str) -> None:
        self._stop()
        self.status = console.status(message, spinner="dots")
        self.status.start()

    def __call__(self, e: Event) -> None:
        d = e.data
        t = e.type
        if t == "thinking":
            self._spin(f"[{MUTED}]thinking...[/]")
            return
        if t == "waiting":
            self._spin(f"[{WARN}]{d['reason']}, retrying in {d['seconds']}s[/]")
            return
        if t == "running":
            self._spin(f"[{MUTED}]running...[/]")
            return
        self._stop()
        if t == "assistant_message":
            console.print()
            console.print(Markdown(visible(d["text"])))
            console.print()
        elif t == "tool_call":
            console.print(
                Text.assemble(
                    ("● ", ACCENT),
                    (visible(d["action"], strict=True), "bold"),
                    ("  " + visible(d["target"], strict=True), ""),
                )
            )
        elif t == "tool_result":
            style = {"ok": MUTED, "denied": ERR, "error": ERR}.get(d["status"], MUTED)
            if d["tool"] in ("write_file", "edit_file") and d["status"] == "ok":
                style = OK
            if d["tool"] == "run_command" and d["status"] == "ok":
                style = OK
            console.print(Text("  └ " + visible(d["summary"]), style=style))
            if d["tool"] == "run_command" and d.get("content"):
                for line in str(d["content"]).splitlines()[-8:]:
                    console.print(Text("    " + visible(line), style=MUTED))
            for note in d.get("notes") or []:
                console.print(Text("    sandbox: " + visible(note), style=WARN))
        elif t == "turn_end":
            console.print(
                Text(f"  {d['tokens_in']:,} in · {d['tokens_out']:,} out (session)", style=MUTED)
            )
        elif t == "cancelled":
            console.print(Text("  cancelled", style=WARN))
        elif t == "step_limit":
            notice("Stopped", f"Reached the limit of {d['limit']} tool steps for one request.")
        elif t == "model_switched":
            console.print(
                Text.assemble(
                    ("  model switched to ", MUTED), (visible(d["new"]), f"bold {ACCENT}")
                )
            )
        elif t == "conversation_reset":
            console.print(Text("  new conversation started", style=MUTED))


# ---- approvals -----------------------------------------------------------------


def _show_detail(detail: str, lexer: str, line_numbers: bool = False) -> None:
    # word_wrap: a long line must never run past the edge, where nobody can see it.
    body = Syntax(detail, lexer, theme="ansi_dark", line_numbers=line_numbers, word_wrap=True)
    console.print(Panel(body, border_style=MUTED, padding=(0, 1)))


def approver(req: ApprovalRequest) -> str:
    """Show exactly what will happen, then ask."""
    detail = visible(req.detail, strict=True)
    is_file = req.detail_format.startswith("file:")
    if is_file:
        lexer = Syntax.guess_lexer(req.detail_format[5:], code=detail)
    else:
        lexer = "diff" if req.detail_format == "diff" else "bash"
    lines = detail.removesuffix("\n").split("\n")
    hidden = len(lines) - PREVIEW_LINES if is_file else 0
    _show_detail("\n".join(lines[:PREVIEW_LINES]) if hidden > 0 else detail, lexer, is_file)
    if hidden > 0:
        plural = "line is" if hidden == 1 else "lines are"
        console.print(Text(f"  {hidden} more {plural} not shown. Type v to see all.", style=WARN))
    if req.note:
        # Without a sandbox this is a warning; with one, it says what the answer means.
        style = MUTED if req.note.startswith("Sandbox:") else WARN
        console.print(Text(f"  {visible(req.note)}", style=style))
    if req.warning:
        console.print(Text(f"  {req.warning}", style=WARN))
    kind_name = "file changes" if req.kind == "write" else "commands"
    options = (
        "(y) yes  (n) no"
        + ("  (v) view all" if hidden > 0 else "")
        + (f"  (a) always for {kind_name}" if req.can_always else "")
    )
    while True:
        try:
            answer = console.input(f"  [bold]Allow?[/] [{MUTED}]{options}[/] ").strip().lower()
        except EOFError:  # Ctrl-D
            return "no"
        if answer in ("y", "yes"):
            return "yes"
        if answer in ("n", "no", ""):
            return "no"
        if answer in ("v", "view") and hidden > 0:
            _show_detail(detail, lexer, is_file)
        if answer in ("a", "always") and req.can_always:
            console.print(Text(f"  {kind_name} auto-approved for this session", style=MUTED))
            return "always"


# ---- the app -------------------------------------------------------------------


class App:
    def __init__(
        self,
        *,
        config: Config,
        provider: Provider,
        agent: Agent,
        bus: EventBus,
        policy: Policy,
        log: SessionLog | None,
        key_source: str,
        workdir: Path,
        runner: Runner,
    ):
        self.config = config
        self.provider = provider
        self.agent = agent
        self.bus = bus
        self.policy = policy
        self.log = log
        self.key_source = key_source
        self.workdir = workdir
        self.runner = runner
        agent.on_error = self.handle_error

    # ---- model ----------------------------------------------------------------

    def model_is_locked(self) -> bool:
        """True, with a message, if the system policy fixes the model."""
        if not self.config.is_locked("model.name"):
            return False
        name = escape(str(self.config.get("model.name")))
        notice(
            "Model is set by your organization",
            f"Your organization's policy fixes the model to {name}.",
        )
        return True

    # ---- errors ----------------------------------------------------------------

    def pick(self, candidates: list[str], prompt: str) -> str | None:
        table = Table(show_header=False, box=None, padding=(0, 2))
        for i, name in enumerate(candidates, 1):
            table.add_row(f"[{ACCENT}]{i}[/]", Text(visible(name)))
        console.print(table)
        try:
            choice = console.input(
                f"  [bold]{prompt}[/] [{MUTED}](number, Enter to cancel)[/] "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(candidates):
            return candidates[int(choice) - 1]
        return None

    def handle_error(self, e: ProviderError) -> str | None:
        # Model names and API messages are outside text: escape them before using rich markup.
        model = escape(self.agent.model)
        detail = escape(e.message or "")
        provider = self.provider.name
        vendor = VENDORS.get(provider)
        label = vendor.label if vendor else provider
        if e.kind == "quota":
            hint = f"[{MUTED}]{detail[:300]}[/]"
            if provider == "gemini":
                hint = (
                    f"[{MUTED}]To use paid models: aistudio.google.com → API keys → Set up billing "
                    "for this key's project.[/]"
                )
            if e.no_quota and e.free_tier:
                reason = (
                    f"[bold]{model}[/] is not available on the Gemini API free tier.\n"
                    "Your API key's project has no billing attached, so this model has zero quota."
                )
            elif e.no_quota:
                reason = f"Your {label} account has no credit or quota left for [bold]{model}[/]."
            elif e.daily:
                reason = f"The daily quota for [bold]{model}[/] has been used up."
                if e.retry_after:
                    h, rem = divmod(e.retry_after, 3600)
                    reason += f" It resets in about {h}h {rem // 60}m."
            else:
                reason = f"The quota for [bold]{model}[/] has been reached."
            notice("Quota exceeded", f"{reason}\n\n{hint}")
            if self.config.is_locked("model.name"):
                return None  # another model is not the user's choice
            options = [m for m in self.config.get("model.fallbacks", []) if m != self.agent.model]
            chosen = self.pick(options, "Switch to another model and retry?") if options else None
            if chosen:
                self.agent.switch_model(chosen)
                return "retry"
            return None
        messages = {
            "auth": (
                "Invalid API key",
                f"{label} rejected the API key.\n"
                f"[{MUTED}]Run [bold]saicode login {provider}[/bold] to store a new key.[/]",
            ),
            "permission": (
                "Permission denied",
                f"This key cannot use this model.\n[{MUTED}]{detail[:300]}[/]",
            ),
            "not_found": (
                "Model not found",
                f"[bold]{model}[/] is not available for this key.\n"
                f"[{MUTED}]Type /model to choose one from the list.[/]",
            ),
            "refused": (
                "Request declined",
                f"{detail[:300]}\n[{MUTED}]Nothing was added to the conversation. Say it "
                "differently, or type /model to choose another model.[/]",
            ),
            "network": (
                "Connection problem",
                f"Could not reach {label}. Check your connection.\n[{MUTED}]{detail[:300]}[/]",
            ),
        }
        title, body = messages.get(
            e.kind, (f"API error {e.code or ''}".strip(), f"[{MUTED}]{detail[:500]}[/]")
        )
        notice(title, body, ERR)
        return None

    # ---- screens -------------------------------------------------------------------

    def check_connection(self) -> tuple[str, str]:
        try:
            with console.status(f"[{MUTED}]connecting...[/]", spinner="dots"):
                self.provider.check_model(self.agent.model)
            return "connected", OK
        except ProviderError as e:
            return {
                "not_found": "model not found - type /model",
                "auth": "invalid API key",
                "permission": "permission denied for this key",
                "network": "offline",
            }.get(e.kind, f"error {e.code or ''}".strip()), ERR

    def receiver(self) -> str:
        """Who gets the code: the provider, and the address if it is not the usual one."""
        vendor = VENDORS.get(self.provider.name)
        label = vendor.label if vendor else self.provider.name
        address = self.config.get("model.base_url")
        return f"{label} at {address}" if address else label

    def sandbox_line(self) -> Text:
        if self.runner.isolated:
            return Text(visible(self.runner.describe()))
        return Text(visible(self.runner.warning or self.runner.describe()), style=WARN)

    def sandbox_command(self, arg: str) -> None:
        """/sandbox, /sandbox allow <domain>. Typed by the user; the model cannot call it."""
        action, _, domain = arg.partition(" ")
        if not arg:
            console.print(Text("  ") + self.sandbox_line())
        elif action != "allow" or not domain.strip():
            console.print(Text("  use /sandbox or /sandbox allow <domain>", style=WARN))
        elif not isinstance(self.runner, SandboxRunner):
            console.print(Text("  commands do not run in a sandbox", style=WARN))
        elif self.config.is_locked("sandbox.allowed_domains"):
            notice(
                "Domains are set by your organization",
                "Your organization's policy fixes which domains commands can reach.",
            )
        else:
            try:
                self.runner.allow_domain(domain.strip())
            except SandboxError as e:
                console.print(Text(f"  {visible(e)}", style=ERR))
                return
            self.bus.emit("sandbox_changed", allowed_domain=domain.strip())
            console.print(Text("  ") + self.sandbox_line())

    def welcome(self) -> None:
        console.clear()
        logo = Text()
        for i, line in enumerate(LOGO.strip("\n").splitlines()):
            logo.append(line + "\n", style=f"bold {GRADIENT[i % len(GRADIENT)]}")
        status, style = self.check_connection()
        info = Table.grid(padding=(0, 2))
        info.add_column(style=MUTED, justify="right")
        info.add_column()
        info.add_row("version", __version__)
        info.add_row("provider", Text(visible(self.receiver())))
        info.add_row("model", Text(visible(self.agent.model), style=f"bold {ACCENT}"))
        info.add_row("workspace", Text(visible(short_home(self.workdir))))
        info.add_row(
            "permissions",
            self.policy.mode
            + (" (set by your organization)" if self.config.is_locked("permissions.mode") else ""),
        )
        info.add_row("commands", self.sandbox_line())
        if self.runner.isolated and self.runner.warning:
            info.add_row("warning", Text(visible(self.runner.warning), style=WARN))
        info.add_row("status", Text(status, style=style))
        tips = Text.assemble(
            ("/help", ACCENT),
            (" commands   ", MUTED),
            ("/model", ACCENT),
            (" switch model   ", MUTED),
            ("/status", ACCENT),
            (" session info   ", MUTED),
            ("/exit", ACCENT),
            (" quit", MUTED),
        )
        console.print(logo)
        console.print(
            Panel(
                Group(info, Text(""), tips),
                title="[bold]saicode[/]",
                title_align="left",
                subtitle=f"[{MUTED}]terminal coding agent[/]",
                subtitle_align="right",
                border_style=ACCENT,
                padding=(1, 2),
            )
        )
        if any(layer.name == "system" for layer in self.config.layers):
            console.print(
                Text("  Your organization's policy is active. Type /config to see it.", style=MUTED)
            )
        console.print()

    def show_help(self) -> None:
        table = Table(show_header=False, box=None, padding=(0, 2))
        table.add_column(style=ACCENT)
        table.add_column()
        for cmd, desc in [
            ("/help", "show this help"),
            ("/model", "choose a model from the list"),
            ("/model <name>", "switch to a model by name"),
            ("/models", "list available models"),
            ("/status", "session, log file, key and policy"),
            ("/config", "effective settings and where each comes from"),
            ("/sandbox", "what commands can change and reach"),
            ("/sandbox allow <domain>", "let commands reach a domain until you quit"),
            ("/clear", "start a new conversation"),
            ("/exit", "quit saicode"),
        ]:
            table.add_row(cmd, desc)
        console.print(
            Panel(
                table,
                title="[bold]commands[/]",
                title_align="left",
                border_style=MUTED,
                padding=(1, 2),
            )
        )

    def show_status(self) -> None:
        table = Table.grid(padding=(0, 2))
        table.add_column(style=MUTED, justify="right")
        table.add_column()
        layers = ", ".join(
            layer.name + (f" ({short_home(layer.path)})" if layer.path else "")
            for layer in self.config.layers
        )
        for name, value in (
            ("session", self.bus.session_id),
            ("user", self.bus.user),
            ("provider", self.receiver()),
            ("model", self.agent.model),
            ("api key", self.key_source),
            ("permissions", self.policy.mode),
            ("commands", self.sandbox_line().plain),
            ("session log", short_home(self.log.path) if self.log else "off"),
            ("config layers", layers),
        ):
            table.add_row(name, Text(visible(value)))  # Text: a "[" in a path is not markup
        console.print(
            Panel(
                table,
                title="[bold]status[/]",
                title_align="left",
                border_style=MUTED,
                padding=(1, 2),
            )
        )

    def show_config(self) -> None:
        table = Table(box=None, padding=(0, 2), header_style=MUTED)
        table.add_column("setting", style=ACCENT)
        table.add_column("value")
        table.add_column("from", style=MUTED)
        for key, value, source in self.config.flat():
            shown = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
            lock = " (locked)" if self.config.is_locked(key) else ""
            table.add_row(Text(visible(key)), Text(visible(shown) or "-"), source + lock)
        console.print(
            Panel(
                table,
                title="[bold]config[/]",
                title_align="left",
                border_style=MUTED,
                padding=(1, 1),
            )
        )

    # ---- commands ------------------------------------------------------------------

    def models(self) -> list[str]:
        with console.status(f"[{MUTED}]loading models...[/]", spinner="dots"):
            return self.provider.list_models()

    def command(self, line: str) -> bool:
        cmd, _, arg = line.partition(" ")
        cmd, arg = cmd.lower(), arg.strip()
        if cmd in ("/exit", "/quit"):
            return False
        try:
            if cmd == "/help":
                self.show_help()
            elif cmd == "/status":
                self.show_status()
            elif cmd == "/config":
                self.show_config()
            elif cmd == "/sandbox":
                self.sandbox_command(arg)
            elif cmd == "/clear":
                self.agent.reset()
            elif cmd == "/models":
                for name in self.models():
                    marker = "●" if name == self.agent.model else " "
                    console.print(Text.assemble((f"  {marker} ", ACCENT), name))
            elif cmd == "/model":
                if self.model_is_locked():
                    return True
                chosen = arg or self.pick(self.models(), "Choose a model")
                if chosen:
                    self.agent.switch_model(chosen)
            else:
                console.print(Text(f"  unknown command {cmd} - type /help", style=WARN))
        except ProviderError as e:
            self.handle_error(e)
        except KeyboardInterrupt:  # while the model service is asked for its models
            console.print(Text("  cancelled", style=WARN))
        return True

    def run(self) -> None:
        self.welcome()
        # tighten: folders from older versions could be read by other users.
        history = private_dir(Path.home() / ".saicode", tighten=True) / "history"
        open_private(history).close()
        session: PromptSession[str] = PromptSession(history=FileHistory(str(history)))

        def toolbar() -> StyleAndTextTuples:
            return [
                (
                    "class:bottom-toolbar",
                    f" {self.agent.model}  ·  {short_home(self.workdir)}"
                    f"  ·  {self.policy.mode}  ·  /help ",
                )
            ]

        while True:
            try:
                line = session.prompt([("bold", "› ")], bottom_toolbar=toolbar).strip()
            except KeyboardInterrupt:
                continue
            except EOFError:
                break
            if not line:
                continue
            if line.lower() in ("exit", "quit"):
                break
            if line.startswith("/"):
                if not self.command(line):
                    break
                continue
            console.print(Rule(style="grey23"))
            self.agent.run_turn(line)
            console.print()
        console.print(Text("  goodbye", style=MUTED))
