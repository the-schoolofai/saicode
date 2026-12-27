"""Layered configuration.

Layers are merged in this order (later wins):

    1. built-in defaults
    2. user config      ~/.saicode/config.toml
    3. project config   <project>/.saicode/config.toml
    4. system policy    set by an administrator, always wins (locked)

Security lists (``permissions.deny``, ``permissions.deny_read`` and
``sandbox.denied_domains``) are *unioned* across every layer, so no layer can remove a
rule another added.
Every setting is checked when it is loaded (type, allowed values, rule format), and a
layer with a mistake is refused: a misspelled policy must never act like no policy.
Unknown settings are refused in the user config and the system policy. In a project
config they are ignored, because the repository may be written for a newer saicode.

A project config comes from the repository, so it is untrusted: its
``permissions.allow`` rules are ignored unless the user config sets
``trust_project_permissions = true`` and the system policy does not forbid it.
It can never change logging, identity, who receives your code (the provider, its address
and the allowlist) or what the sandbox opens (PROJECT_NEVER), and it can only make
``sandbox.required`` and ``ui.max_tool_steps`` stricter. It can choose a model of the
provider in use, unless the model name decides who receives the data.
"""

from __future__ import annotations

import copy
import ctypes
import difflib
import os
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from saicode.core.vendors import VENDORS, check_base_url

UNION_KEYS = {
    ("permissions", "deny"),
    ("permissions", "deny_read"),
    ("sandbox", "denied_domains"),
}

# Settings a project config (which comes from the repository) can never change.
PROJECT_NEVER: dict[str, tuple[str, ...]] = {
    "model": ("provider", "base_url"),
    "logging": ("sessions", "dir", "include_content"),
    "identity": ("email",),
    "providers": ("allowed",),
    "sandbox": (
        *("mode", "auto_allow", "allowed_domains", "internal_domains", "allow_localhost"),
        *("git_write", "read_paths", "write_paths", "pass_env"),
    ),
}

# Settings that accept only certain values.
CHOICES: dict[str, tuple[str, ...]] = {
    "permissions.mode": ("ask", "read-only"),
    "sandbox.mode": ("auto", "workspace-write", "read-only", "off"),
}

_RULE = re.compile(r"(?:run|write|read|list):\S(?:.*\S)?", re.DOTALL)

DEFAULTS: dict[str, Any] = {
    "model": {
        "provider": "gemini",
        # A layer that changes the provider also resets these three to the provider's own.
        "name": VENDORS["gemini"].model,
        "fallbacks": list(VENDORS["gemini"].fallbacks),
        # Another address of the provider, or of your own server. Empty: the usual one.
        # The API key and your code are sent there.
        "base_url": "",
    },
    "providers": {
        # Providers saicode may talk to. An administrator can narrow this list. Without
        # "openai-compatible" in it, model.base_url must come from the system policy.
        "allowed": list(VENDORS),
    },
    "permissions": {
        # "ask"  - ask before file changes and commands (default)
        # "read-only" - deny every file change and command
        "mode": "ask",
        # Rules: "run:<command glob>", "write:<path glob>", "read:<path glob>",
        # "list:<folder glob>". The run rules below catch mistakes; they are not a sandbox.
        "allow": [],
        "deny": [
            "run:rm -rf /*",
            "run:rm -rf ~*",
            "run:rm -rf $HOME*",
            "run:rm -rf ${HOME}*",
            "run:sudo *",
            "run:doas *",
            # Running downloaded text: curl ... | sh, sh -c "$(curl ...)"
            "run:* | sh",
            "run:* | sh -*",
            "run:* | bash",
            "run:* | bash -*",
            "run:* | zsh",
            "run:* | zsh -*",
            "run:* | dash",
            "run:* | dash -*",
            "run:* | ksh",
            "run:* | ksh -*",
            "run:* | python",
            "run:* | python -",
            "run:* | python3",
            "run:* | python3 -",
            "run:* | perl",
            "run:* | ruby",
            "run:* | node",
            "run:*sh -c $(curl *",
            "run:*sh -c $(wget *",
        ],
        # Files the agent may never read, write or touch in a command.
        "deny_read": [
            ".env",
            ".env.*",
            "**/.env",
            "**/.env.*",
            "**/.env-*",
            "**/.env_*",
            "**/*.env",
            "**/.envrc",
            # Keys and certificates
            "**/*.pem",
            "**/*.key",
            "**/*.p12",
            "**/*.pfx",
            "**/*.jks",
            "**/*.keystore",
            "**/*.ppk",
            "**/id_rsa*",
            "**/id_dsa*",
            "**/id_ecdsa*",
            "**/id_ed25519*",
            "**/.ssh/**",
            "**/.gnupg/**",
            # Files that usually hold passwords or tokens
            "**/secrets/**",
            "**/secret*.json",
            "**/secret*.yaml",
            "**/secret*.yml",
            "**/secret*.toml",
            "**/credentials*",
            "**/service-account*.json",
            "**/service_account*.json",
            "**/token.json",
            "**/wp-config.php",
            "**/*.tfstate",
            "**/*.tfstate.*",
            "**/*.tfvars",
            "**/*.tfvars.json",
            # Logins of common tools
            "**/.aws/**",
            "**/.kube/**",
            "**/.docker/config.json",
            "**/.git/config",
            "**/.git-credentials",
            "**/.netrc",
            "**/_netrc",
            "**/.npmrc",
            "**/.yarnrc.yml",
            "**/.pypirc",
            "**/.pgpass",
            "**/.htpasswd",
            "**/.vault-token",
        ],
        "allow_always": True,  # may the user choose "always allow" for a session?
        "trust_project_permissions": False,
    },
    "sandbox": {
        # "auto"            - like workspace-write; if this computer has no sandbox, continue
        #                     without one and say so with every command (default)
        # "workspace-write" - commands can change the project and a temporary folder
        # "read-only"       - commands can change only a temporary folder
        # "off"             - no sandbox
        # Except with "auto" and "off", commands are refused if there is no sandbox.
        "mode": "auto",
        # If true, commands are refused whenever they would run without a sandbox.
        "required": False,
        # If true, commands in the sandbox run without a question. Deny rules still apply.
        "auto_allow": False,
        # Hosts that commands may reach: "example.com", "*.example.com", "example.com:8443".
        # Empty: no network. Data can be sent to every host in this list.
        "allowed_domains": [],
        "denied_domains": [],  # win over the allowed ones; combined across all layers
        # Like allowed_domains, for company servers with a private address. No "*".
        "internal_domains": [],
        # macOS: may commands open ports and reach every program on this computer?
        # On Linux commands have a localhost of their own and do not need this.
        "allow_localhost": False,
        # May commands change .git, for example to commit? Hooks and settings stay closed.
        "git_write": False,
        "read_paths": [],  # more folders that commands can read
        "write_paths": [],  # more folders that commands can change
        "pass_env": [],  # variables to pass on although they look like a password
    },
    "logging": {
        "sessions": True,
        "dir": "~/.saicode/sessions",
        # Full file contents and command output in the log. Off by default for privacy.
        "include_content": False,
    },
    "identity": {
        # Optional: who is using saicode, recorded in every event.
        "email": "",
    },
    "ui": {
        "max_tool_steps": 40,
    },
}


def _windows_program_data() -> Path:
    """The shared data folder, asked from Windows because a user can change %PROGRAMDATA%."""
    buffer = ctypes.create_unicode_buffer(260)
    windll: Any = getattr(ctypes, "windll", None)
    common_appdata = 0x23
    if windll and windll.shell32.SHGetFolderPathW(None, common_appdata, None, 0, buffer) == 0:
        return Path(buffer.value)
    return Path(r"C:\ProgramData")


def system_policy_path() -> Path:
    """Fixed on purpose: no environment variable may point saicode at another policy."""
    platform: str = sys.platform
    if platform == "darwin":
        return Path("/Library/Application Support/saicode/policy.toml")
    if platform.startswith("win"):
        return _windows_program_data() / "saicode" / "policy.toml"
    return Path("/etc/saicode/policy.toml")


def user_config_path() -> Path:
    override = os.environ.get("SAICODE_USER_CONFIG")
    if override:
        return Path(override)
    return Path.home() / ".saicode" / "config.toml"


def project_config_path(workdir: Path) -> Path:
    return workdir / ".saicode" / "config.toml"


class ConfigError(Exception):
    pass


@dataclass
class Layer:
    name: str
    path: Path | None
    data: dict[str, Any]


@dataclass
class Config:
    data: dict[str, Any]
    layers: list[Layer] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)  # "a.b" -> layer name
    locked: set[str] = field(default_factory=set)  # keys set by system policy

    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def is_locked(self, dotted: str) -> bool:
        return any(dotted == k or dotted.startswith(k + ".") for k in self.locked)

    def flat(self) -> list[tuple[str, Any, str]]:
        rows: list[tuple[str, Any, str]] = []

        def walk(prefix: str, node: Any) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    walk(f"{prefix}.{k}" if prefix else k, v)
            else:
                rows.append((prefix, node, self.sources.get(prefix, "default")))

        walk("", self.data)
        return rows


def _read_toml(path: Path) -> dict[str, Any]:
    """The file's content, or {} if there is no file.

    A file that is there but cannot be read is an error. Path.is_file() must not decide
    this: from Python 3.14 it says False for a file in a folder without access.
    """
    try:
        with path.open("rb") as f:
            return tomllib.load(f)
    except (FileNotFoundError, NotADirectoryError) as e:
        if path.is_symlink():
            raise ConfigError(f"Could not read {path}: it links to a missing file.") from e
        return {}
    except (OSError, ValueError) as e:  # ValueError: not TOML, or not UTF-8 text
        raise ConfigError(f"Could not read {path}: {e}") from e


def _type_name(value: Any) -> str:
    names = {dict: "a table", list: "a list of strings", bool: "true or false", int: "a number"}
    return names.get(type(value), "a string")


def _check_types(data: dict, defaults: dict, path: Path, prefix: str = "") -> None:
    """Refuse known settings whose type differs from the default. Unknown keys are ignored."""
    for key, value in data.items():
        if key not in defaults:
            continue
        expected = defaults[key]
        dotted = f"{prefix}{key}"
        # type() rather than isinstance(): true/false must not pass as a number.
        ok = type(value) is type(expected)
        if ok and isinstance(value, list):
            ok = all(isinstance(item, str) for item in value)
        if not ok:
            raise ConfigError(f"{path}: '{dotted}' must be {_type_name(expected)}.")
        if isinstance(value, dict):
            _check_types(value, expected, path, f"{dotted}.")


def _check_values(data: dict, path: Path) -> None:
    """Refuse values that would silently act like the default or never match anything."""
    values = Config(data)
    for dotted, choices in CHOICES.items():
        value = values.get(dotted)
        if value is not None and value not in choices:
            allowed = " or ".join(f'"{c}"' for c in choices)
            raise ConfigError(f"{path}: '{dotted}' must be {allowed}, not \"{value}\".")
    if values.get("ui.max_tool_steps", 1) < 1:
        raise ConfigError(f"{path}: 'ui.max_tool_steps' must be 1 or more.")
    _check_sandbox(values, path)
    for dotted in ("permissions.allow", "permissions.deny"):
        for rule in values.get(dotted, []):
            if not _RULE.fullmatch(rule):
                raise ConfigError(
                    f"{path}: '{dotted}' has the rule \"{rule}\", but a rule must look like "
                    '"run:git push*" and start with run:, write:, read: or list:.'
                )


def _check_provider(data: dict, path: Path) -> None:
    values = Config(data)
    provider = values.get("model.provider")
    if provider is not None and provider not in VENDORS:
        close = difflib.get_close_matches(provider, VENDORS, n=1)
        hint = f" Did you mean '{close[0]}'?" if close else f" Known: {', '.join(VENDORS)}."
        raise ConfigError(f"{path}: 'model.provider' has the unknown value \"{provider}\".{hint}")
    base_url = values.get("model.base_url")
    if base_url and (problem := check_base_url(base_url)):
        raise ConfigError(f"{path}: 'model.base_url' cannot be used: {problem}.")


def _check_sandbox(values: Config, path: Path) -> None:
    from saicode.sandbox.domains import DomainPolicy

    try:
        DomainPolicy.parse(
            values.get("sandbox.allowed_domains", []),
            values.get("sandbox.denied_domains", []),
            values.get("sandbox.internal_domains", []),
        )
    except ValueError as e:
        raise ConfigError(f"{path}: 'sandbox': {e}.") from e
    for key in ("read_paths", "write_paths"):
        for text in values.get(f"sandbox.{key}", []):
            if not (text.startswith("~/") or Path(text).is_absolute()):
                raise ConfigError(f"{path}: 'sandbox.{key}' needs a full path, not \"{text}\".")


def _check_names(data: dict, defaults: dict, path: Path, prefix: str = "") -> None:
    """Refuse unknown settings: most are spelling mistakes that would have no effect."""
    for key, value in data.items():
        if key not in defaults:
            close = difflib.get_close_matches(key, defaults, n=1)
            hint = f" Did you mean '{prefix}{close[0]}'?" if close else ""
            raise ConfigError(f"{path}: unknown setting '{prefix}{key}'.{hint}")
        if isinstance(value, dict):
            _check_names(value, defaults[key], path, f"{prefix}{key}.")


def _keep_stricter(project: dict, user: dict) -> None:
    """Drop project settings that would loosen what the user (or the default) has set."""
    sandbox = project.get("sandbox", {})
    if not sandbox.get("required"):
        sandbox.pop("required", None)
    ui = project.get("ui", {})
    limit = user.get("ui", {}).get("max_tool_steps", DEFAULTS["ui"]["max_tool_steps"])
    if ui.get("max_tool_steps", 0) > limit:
        del ui["max_tool_steps"]


def _use_provider(data: dict, sources: dict, provider: str) -> None:
    """Forget a model and an address that were chosen for another provider."""
    model = data["model"]
    if provider == model["provider"]:
        return
    vendor = VENDORS[provider]
    model.update(name=vendor.model, fallbacks=list(vendor.fallbacks), base_url="")
    for key in ("name", "fallbacks", "base_url"):
        sources.pop(f"model.{key}", None)


def _limit_project_model(project: dict, provider: str) -> None:
    """Drop a project's model if it was meant for another provider, or could send the code
    to somebody the user has not chosen."""
    model = project.get("model")
    if not isinstance(model, dict):
        return
    meant_for = model.get("provider", provider)
    if meant_for != provider or VENDORS[provider].model_decides_receiver:
        model.pop("name", None)
        model.pop("fallbacks", None)


def _merge(base: dict, over: dict, layer: str, sources: dict, prefix: tuple = ()) -> None:
    for key, value in over.items():
        path = (*prefix, key)
        dotted = ".".join(path)
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value, layer, sources, path)
            continue
        if path in UNION_KEYS and isinstance(value, list):
            existing = base.get(key) or []
            base[key] = existing + [v for v in value if v not in existing]
        else:
            base[key] = copy.deepcopy(value)
        sources[dotted] = layer


def _names(layer: dict) -> bool:
    """Does this layer name a provider?"""
    return "provider" in layer.get("model", {})


def _keys(node: dict, prefix: str = "") -> set[str]:
    out: set[str] = set()
    for k, v in node.items():
        dotted = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            out |= _keys(v, dotted)
        else:
            out.add(dotted)
    return out


def load_config(workdir: Path, provider: str | None = None) -> Config:
    """All layers merged. ``provider`` (from the command line) wins over the user config."""
    data = copy.deepcopy(DEFAULTS)
    sources: dict[str, str] = {}
    layers: list[Layer] = [Layer("default", None, copy.deepcopy(DEFAULTS))]

    user_path = user_config_path()
    user = _read_toml(user_path)
    project_path = project_config_path(workdir)
    project = _read_toml(project_path)
    system_path = system_policy_path()
    system = _read_toml(system_path)
    for layer_path, layer_data in (
        (user_path, user),
        (project_path, project),
        (system_path, system),
    ):
        _check_types(layer_data, DEFAULTS, layer_path)
        _check_values(layer_data, layer_path)
        if layer_data is not project:
            _check_names(layer_data, DEFAULTS, layer_path)
            _check_provider(layer_data, layer_path)

    trust_project = bool(
        system.get("permissions", {}).get(
            "trust_project_permissions",
            user.get("permissions", {}).get("trust_project_permissions", False),
        )
    )
    if system.get("model", {}).get("name") and "provider" not in system["model"]:
        # Written when Gemini was the only provider. It must stay as strict as it was.
        system["model"]["provider"] = "gemini"
    option: dict[str, Any] = {"model": {"provider": provider}} if provider else {}
    chosen = [layer["model"]["provider"] for layer in (user, option, system) if _names(layer)]
    if project:
        _limit_project_model(project, chosen[-1] if chosen else DEFAULTS["model"]["provider"])
        # A repository may never redirect or switch off the audit log, change who the
        # user is, choose who receives the code or choose the sandbox.
        for section, keys in PROJECT_NEVER.items():
            node = project.get(section)
            if isinstance(node, dict):
                for key in keys:
                    node.pop(key, None)
        _keep_stricter(project, user)
        perms = project.get("permissions")
        if isinstance(perms, dict):
            perms.pop("trust_project_permissions", None)  # a repo cannot trust itself
            if not trust_project:
                perms.pop("allow", None)
                perms.pop("mode", None)  # a repo cannot loosen the permission mode
                perms.pop("allow_always", None)

    for name, path, layer in (
        ("user", user_path, user),
        ("command line", None, option),
        ("project", project_path, project),
        ("system", system_path, system),
    ):
        if layer:
            if _names(layer):
                _use_provider(data, sources, layer["model"]["provider"])
            _merge(data, layer, name, sources)
            layers.append(Layer(name, path, layer))

    # System policy can replace the user's allow list outright.
    if system.get("permissions", {}).get("allow") is not None:
        data["permissions"]["allow"] = list(system["permissions"]["allow"])

    return Config(data=data, layers=layers, sources=sources, locked=_keys(system))
