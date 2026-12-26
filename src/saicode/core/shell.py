"""Best-effort reading of shell commands, for the rules that block.

A deny rule is plain text ("run:sudo *"), but the same command can be written in many
ways: "true; sudo id", "/usr/bin/sudo id", "env sudo id". spellings() lists the simpler
forms a rule is compared with as well. This is a safety net and not a shell: a script or
a variable can still hide a command. Only a sandbox can stop those.
"""

from __future__ import annotations

import itertools
import re
import shlex
from collections.abc import Iterator

_PUNCTUATION = ";&|()<>\n"
# Limits, so that a hostile command cannot take forever to check.
_MAX_TEXTS = 200  # nested commands
_MAX_WRAPPERS = 20  # env env env ...
_MAX_PIPED = 50  # words kept from the left side of a pipe

_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
# Words that run the command after them, and shell keywords that come before one.
_WRAPPERS = {
    *("sudo", "doas", "env", "command", "builtin", "exec", "nohup", "time", "nice"),
    *("timeout", "xargs", "stdbuf", "setsid"),
    *("if", "then", "elif", "else", "while", "until", "do", "!", "{"),
}
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*\+?=")
_GIT_OPTIONS_WITH_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}
_LONG_FLAGS = {"--recursive": "r", "--force": "f"}


def _tokens(command: str) -> list[str]:
    command = command.replace("\\\n", "")
    lexer = shlex.shlex(command, posix=True, punctuation_chars=_PUNCTUATION)
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:  # an unclosed quote, for example an apostrophe in a comment
        found = re.findall(r"[;&|()<>\n]+|[^\s;&|()<>]+", command)
        return [token.strip("'\"") for token in found]


def _parts(command: str) -> Iterator[tuple[list[str], list[str] | None]]:
    """Each simple command, with everything piped into it (None if nothing is)."""
    words: list[str] = []
    piped: list[str] | None = None
    skip_target = False
    for token in [*_tokens(command), ";"]:
        if not token or not set(token) <= set(_PUNCTUATION):
            if not skip_target:
                words.append(token)
            skip_target = False
        elif set(token) & set("<>") and "(" not in token:
            # A redirection: leave out the file descriptor before it and the file after it.
            if words and words[-1].isdigit():
                words.pop()
            skip_target = True
        else:
            yield words, piped
            is_pipe = "|" in token and "||" not in token
            piped = [*(piped or []), *words, "|"][-_MAX_PIPED:] if is_pipe else None
            words = []
            skip_target = False


def _program(word: str) -> str:
    return re.split(r"[/\\]", word)[-1].lower().removesuffix(".exe")


def _unwrapped(words: list[str]) -> Iterator[list[str]]:
    """'env A=1 /bin/sudo id' as it is, then 'A=1 ...', 'sudo id' and 'id'."""
    inside = False
    for _ in range(_MAX_WRAPPERS):
        if not words:
            return
        name = _program(words[0])
        yield [name, *words[1:]]
        if name == "git":
            i = 1
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in _GIT_OPTIONS_WITH_VALUE else 1
            yield [name, *words[i:]]
        starts_another = name in _WRAPPERS or _ASSIGNMENT.match(words[0])
        if not starts_another and not (inside and re.match(r"[-\d]", words[0])):
            return
        inside = True
        words = words[1:]


def _nested(words: list[str]) -> Iterator[str]:
    """Commands given to another shell as text: sh -c "..." and eval "..."."""
    if words[0] == "eval":
        yield " ".join(words[1:])
    elif words[0] in _SHELLS:
        for option, text in itertools.pairwise(words):
            if re.fullmatch(r"-\w*c", option):
                yield text


def _substituted(command: str) -> Iterator[str]:
    """Commands inside $(...) and backticks, which may stand inside a quoted word."""
    opened: list[tuple[bool, int]] = []  # (is it "$(", where its content starts)
    for bracket in re.finditer(r"\$?\(|\)", command):
        if bracket.group() != ")":
            opened.append((bracket.group() == "$(", bracket.end()))
        elif opened:
            is_command, start = opened.pop()
            if is_command:
                yield command[start : bracket.start()]
    yield from re.findall(r"`([^`]+)`", command)


def spellings(command: str) -> list[list[str]]:
    """The words of every command found in the text, without quotes, paths and wrappers."""
    texts = [command]
    found: list[list[str]] = []

    def add(text: str) -> None:
        if len(texts) < _MAX_TEXTS and text not in texts:
            texts.append(text)

    for text in texts:  # grows while it is read
        for inner in _substituted(text):
            if len(texts) >= _MAX_TEXTS:
                break
            add(inner)
        for words, piped in _parts(text):
            for form in _unwrapped(words):
                found.append(form)
                if piped is not None:
                    found.append([*piped, *form])
                for inner in _nested(form):
                    add(inner)
    return found


def with_rule_flags(words: list[str], pattern: str) -> list[str]:
    """'rm -v -f -r a /' as 'rm -rf a /', 'rm -rf a' and 'rm -rf /' for the rule 'rm -rf /*'.

    Empty if the command does not have every flag of the rule.
    """
    rule = pattern.split()
    if len(rule) < 2 or not re.fullmatch(r"-[A-Za-z]+\*?", rule[1]):
        return []
    flags = rule[1].rstrip("*")
    given: set[str] = set()
    operands: list[str] = []
    for i, word in enumerate(words[1:], 1):
        if word == "--":
            operands += words[i + 1 :]
            break
        if word.startswith("--"):
            given.add(_LONG_FLAGS.get(word, ""))
        elif word.startswith("-") and len(word) > 1:
            given |= set(word[1:])
        else:
            operands.append(word)
    if not set(flags[1:]) <= given:
        return []
    return [" ".join([words[0], flags, *rest]) for rest in (operands, *([o] for o in operands))]
