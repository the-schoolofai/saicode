"""Permission decisions for every tool action.

Order of evaluation (first match wins):

    1. outside the workspace       -> deny
    2. protected file (deny_read)  -> deny
    3. deny rule                   -> deny
    4. read-only mode              -> deny changes and commands
    5. allow rule                  -> allow
    6. reads and listings          -> allow
    7. everything else             -> ask

Rules that block (deny, deny_read) ignore letter case, because ".ENV" and ".env" are
the same file on macOS and Windows. Rules that allow stay case-sensitive.
"""

from __future__ import annotations

import fnmatch
import re
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath

from saicode.core.config import Config


class Decision(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    reason: str = ""


# Action kinds, also used as the "always allow" bucket names.
READ, LIST, WRITE, RUN = "read", "list", "write", "run"


def _glob(pattern: str, value: str) -> bool:
    # fnmatch "*" already crosses "/", so "**/" also needs to match "no directory".
    if fnmatch.fnmatchcase(value, pattern):
        return True
    return bool(pattern.startswith("**/") and fnmatch.fnmatchcase(value, pattern[3:]))


def _fold(text: str) -> str:
    """One spelling for names a case-insensitive file system treats as the same file."""
    folded = unicodedata.normalize("NFD", text).casefold()
    return unicodedata.normalize("NFC", folded)


def _glob_any_case(pattern: str, value: str) -> bool:
    return _glob(pattern, value) or _glob(_fold(pattern), _fold(value))


# Shell syntax that can start another command or write to a file.
_SHELL_CONTROL = re.compile(r"[;&|<>`\r\n]|\$\(")

_WORD = "A-Za-z0-9_"


def _literal_tokens(pattern: str) -> list[re.Pattern[str]]:
    """Plain words of a glob as regexes, e.g. '**/id_rsa*' -> id_rsa, '**/*.pem' -> .pem.

    The regexes are for text that went through _fold.

    A word must stand on its own unless the glob has a wildcard right next to it,
    so '**/*.key' matches 'cat server.key' but not 'python -c "d.keys()"', and
    '**/id_rsa*' still matches 'id_rsa.pub'.
    """
    pattern = _fold(pattern)
    tokens: list[re.Pattern[str]] = []
    for m in re.finditer(r"[^*?/\[\]]+", pattern):
        word = m.group(0)
        if len(word) < 3:
            continue
        before = pattern[m.start() - 1] if m.start() > 0 else ""
        after = pattern[m.end()] if m.end() < len(pattern) else ""
        left = "" if before in ("*", "?") else f"(?<![{_WORD}])"
        right = "" if after in ("*", "?") else f"(?![{_WORD}])"
        tokens.append(re.compile(left + re.escape(word) + right))
    return tokens


class Policy:
    def __init__(self, config: Config, workdir: Path):
        self.config = config
        self.workdir = workdir.resolve()
        perms = config.get("permissions", {})
        self.mode: str = perms.get("mode", "ask")
        self.allow_rules: list[str] = list(perms.get("allow", []))
        self.deny_rules: list[str] = list(perms.get("deny", []))
        self.deny_read: list[str] = list(perms.get("deny_read", []))
        self.allow_always: bool = bool(perms.get("allow_always", True))
        self.sandbox_required: bool = bool(config.get("sandbox.required", False))
        self.session_always: set[str] = set()

    # ---- paths -------------------------------------------------------------

    def resolve(self, path: str) -> Path | None:
        target = (self.workdir / path).resolve()
        if target == self.workdir or self.workdir in target.parents:
            return target
        return None

    def relative(self, target: Path) -> str:
        try:
            rel = target.relative_to(self.workdir)
        except ValueError:
            return str(target)
        return str(PurePosixPath(*rel.parts)) or "."

    def is_protected(self, target: Path) -> str | None:
        rel = self.relative(target)
        name = target.name
        for pattern in self.deny_read:
            if _glob_any_case(pattern, rel) or _glob_any_case(pattern, name):
                return pattern
        return None

    # ---- rules -------------------------------------------------------------

    def _deny_rule(self, kind: str, value: str) -> str | None:
        for rule in self.deny_rules:
            rkind, _, pattern = rule.partition(":")
            if rkind == kind and _glob_any_case(pattern, value):
                return rule
        return None

    def _allow_rule(self, kind: str, value: str) -> str | None:
        for rule in self.allow_rules:
            rkind, _, pattern = rule.partition(":")
            if rkind == kind and _glob(pattern, value):
                return rule
        return None

    def _allow_command_rule(self, command: str) -> str | None:
        """Like _allow_rule, but a wildcard never covers a second, chained command.

        "run:git status*" must not allow "git status; rm -rf x". Commands with shell
        control syntax need a rule with exactly the same text, or "run:*".
        """
        command = command.strip()
        if not _SHELL_CONTROL.search(command):
            return self._allow_rule(RUN, " ".join(command.split()))
        for rule in self.allow_rules:
            if rule in (f"{RUN}:{command}", f"{RUN}:*"):
                return rule
        return None

    # ---- checks ------------------------------------------------------------

    def check_path(self, kind: str, path: str) -> Verdict:
        target = self.resolve(path)
        if target is None:
            return Verdict(Decision.DENY, "path is outside the project folder")
        protected = self.is_protected(target)
        if protected:
            return Verdict(Decision.DENY, f"protected file (matches {protected})")
        rel = self.relative(target)
        rule = self._deny_rule(kind, rel)
        if rule:
            return Verdict(Decision.DENY, f"blocked by rule {rule}")
        if kind == WRITE and self.mode == "read-only":
            return Verdict(Decision.DENY, "saicode is in read-only mode")
        rule = self._allow_rule(kind, rel)
        if rule:
            return Verdict(Decision.ALLOW, f"allowed by rule {rule}")
        if kind in (READ, LIST):
            return Verdict(Decision.ALLOW)
        if kind in self.session_always:
            return Verdict(Decision.ALLOW, "allowed for this session")
        return Verdict(Decision.ASK)

    def check_command(self, command: str) -> Verdict:
        cmd = " ".join(command.split())
        folded = _fold(cmd)
        for pattern in self.deny_read:
            for token in _literal_tokens(pattern):
                found = token.search(folded)
                if found:
                    return Verdict(
                        Decision.DENY, f"command touches a protected file ({found.group(0)})"
                    )
        rule = self._deny_rule(RUN, cmd)
        if rule:
            return Verdict(Decision.DENY, f"blocked by rule {rule}")
        if self.mode == "read-only":
            return Verdict(Decision.DENY, "saicode is in read-only mode")
        if self.sandbox_required and self.config.get("sandbox.mode", "off") == "off":
            return Verdict(Decision.DENY, "policy requires a sandbox and none is available")
        rule = self._allow_command_rule(command)
        if rule:
            return Verdict(Decision.ALLOW, f"allowed by rule {rule}")
        if RUN in self.session_always:
            return Verdict(Decision.ALLOW, "allowed for this session")
        return Verdict(Decision.ASK)

    def remember_always(self, kind: str) -> bool:
        if not self.allow_always:
            return False
        self.session_always.add(kind)
        return True
