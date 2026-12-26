"""Permission decisions for every tool action.

Order of evaluation (first match wins):

    1. outside the workspace       -> deny
    2. protected file (deny_read)  -> deny
    3. deny rule                   -> deny
    4. read-only mode              -> deny changes and commands
    5. change in .git or .saicode  -> ask, every time
    6. allow rule                  -> allow
    7. reads and listings          -> allow
    8. everything else             -> ask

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

from saicode.core import shell
from saicode.core.config import Config


class Decision(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    reason: str = ""
    warning: str = ""  # shown with the question; such a question is asked every time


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

# Folders whose files start programs or loosen rules: a hook or an alias in .git runs with
# the next git command, and .saicode holds the permissions of the project.
_CONTROL_DIRS = {".git", ".saicode"}
_CONTROL_WARNING = (
    "Git and saicode read this folder. A change here can start programs or loosen rules."
)

# JavaScript code, not a file name: "process.env" would match the pattern "*.env".
_NOT_A_FILE = re.compile(r"(?<![\w./\\-])(?:process|import\.meta)\.env(?!\w)")


def _in_control_dir(parts: tuple[str, ...]) -> bool:
    # Windows ignores dots and spaces at the end, and ":name" opens the same folder.
    names = {_fold(part).split(":")[0].rstrip(" .") for part in parts}
    return not names.isdisjoint(_CONTROL_DIRS | {"git~1"})


def _name_patterns(pattern: str) -> list[re.Pattern[str]]:
    """Each file or folder name in a path glob, as a regex to search for in a command.

    '**/id_rsa*' -> id_rsa, '**/*.pem' -> .pem, '**/.docker/config.json' -> both names.
    The regexes are for text that went through _fold.

    A name must stand on its own unless the glob has a wildcard right next to it,
    so '**/*.key' matches 'cat server.key' but not 'python -c "d.keys()"', and
    '**/id_rsa*' still matches 'id_rsa.pub'.
    """
    found: list[re.Pattern[str]] = []
    for name in _fold(pattern).split("/"):
        core = name.strip("*?")
        pieces = re.split(r"(\*|\?|\[[^\]]*\])", core)  # odd positions are wildcards
        if sum(map(len, pieces[::2])) < 3:
            continue
        body = "".join(
            re.escape(piece) if i % 2 == 0 else r"[^\s'\"]*" if piece == "*" else "."
            for i, piece in enumerate(pieces)
        )
        left = "" if name[0] in "*?" else r"(?<!\w)"
        right = "" if name[-1] in "*?" else r"(?!\w)"
        found.append(re.compile(left + body + right))
    return found


class Policy:
    def __init__(self, config: Config, workdir: Path, sandboxed: bool = False):
        """sandboxed: commands really run in a sandbox (Runner.isolated), not just by setting."""
        self.config = config
        self.workdir = workdir.resolve()
        perms = config.get("permissions", {})
        self.mode: str = perms.get("mode", "ask")
        self.allow_rules: list[str] = list(perms.get("allow", []))
        self.deny_rules: list[str] = list(perms.get("deny", []))
        self.deny_read: list[str] = list(perms.get("deny_read", []))
        self.allow_always: bool = bool(perms.get("allow_always", True))
        self._protected_names = [_name_patterns(pattern) for pattern in self.deny_read]
        self.sandboxed = sandboxed
        self.sandbox_required: bool = bool(config.get("sandbox.required", False))
        self.auto_allow: bool = bool(config.get("sandbox.auto_allow", False))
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
            # "secrets/**" protects the folder itself too: its file names can be telling.
            for glob in {pattern, pattern.removesuffix("/**")}:
                if _glob_any_case(glob, rel) or _glob_any_case(glob, name):
                    return pattern
        return None

    # ---- rules -------------------------------------------------------------

    def _deny_rule(self, kind: str, value: str) -> str | None:
        for rule in self.deny_rules:
            rkind, _, pattern = rule.partition(":")
            if rkind == kind and _glob_any_case(pattern, value):
                return rule
        return None

    def _deny_command_rule(self, command: str) -> str | None:
        """A deny rule that matches the command or any command found inside it."""
        rule = self._deny_rule(RUN, " ".join(command.split()))
        if rule:
            return rule
        patterns = [
            (rule, _fold(rule.partition(":")[2]))
            for rule in self.deny_rules
            if rule.startswith(f"{RUN}:")
        ]
        for words in shell.spellings(command):
            words = [_fold(word) for word in words]
            text = " ".join(words)
            for rule, pattern in patterns:
                if any(_glob(pattern, t) for t in (text, *shell.with_rule_flags(words, pattern))):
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
        if kind == WRITE and (
            _in_control_dir(Path(path).parts) or _in_control_dir(PurePosixPath(rel).parts)
        ):
            return Verdict(Decision.ASK, warning=_CONTROL_WARNING)
        rule = self._allow_rule(kind, rel)
        if rule:
            return Verdict(Decision.ALLOW, f"allowed by rule {rule}")
        if kind in (READ, LIST):
            return Verdict(Decision.ALLOW)
        if kind in self.session_always:
            return Verdict(Decision.ALLOW, "allowed for this session")
        return Verdict(Decision.ASK)

    def check_command(self, command: str) -> Verdict:
        text = _NOT_A_FILE.sub(" ", _fold(" ".join(command.split())))
        for names in self._protected_names:
            found = [name.search(text) for name in names]
            if found and found[-1] and all(found):
                return Verdict(
                    Decision.DENY, f"command touches a protected file ({found[-1].group(0)})"
                )
        rule = self._deny_command_rule(command)
        if rule:
            return Verdict(Decision.DENY, f"blocked by rule {rule}")
        if self.mode == "read-only":
            return Verdict(Decision.DENY, "saicode is in read-only mode")
        if self.sandbox_required and not self.sandboxed:
            return Verdict(Decision.DENY, "policy requires a sandbox and none is available")
        rule = self._allow_command_rule(command)
        if rule:
            return Verdict(Decision.ALLOW, f"allowed by rule {rule}")
        if self.auto_allow and self.sandboxed:
            return Verdict(Decision.ALLOW, "allowed in the sandbox (sandbox.auto_allow)")
        if RUN in self.session_always:
            return Verdict(Decision.ALLOW, "allowed for this session")
        return Verdict(Decision.ASK)

    def remember_always(self, kind: str) -> bool:
        if not self.allow_always:
            return False
        self.session_always.add(kind)
        return True
