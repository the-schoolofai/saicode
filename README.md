# SAI Code

A terminal coding agent: small core, safe by default, built on enterprise-ready foundations.

Version 0.3.0 completes roadmap phase **A1 (Foundation)**.

> **Safety note.** saicode reads files, edits files and runs shell commands in your project.
> It asks before every change and command, but in 0.3.x approved commands run **without an
> OS sandbox**, with your own permissions. Review each command before you approve it.

## Install

Requires Python 3.11 or newer on macOS, Linux or Windows.

```bash
uv tool install saicode       # recommended
# or
pipx install saicode
```

Upgrade with `uv tool upgrade saicode` (or `pipx upgrade saicode`).

### From source

```bash
git clone https://github.com/the-schoolofai/saicode.git
cd saicode
uv tool install .
```

## Store your API key (once)

```bash
saicode login
```

The key goes into the system keychain (macOS Keychain). You can also use the
`GEMINI_API_KEY` environment variable; it takes priority over the keychain.

## Use

```bash
cd ~/your-project
saicode
saicode --model gemini-3-flash-preview
```

Inside saicode: `/help`, `/model`, `/models`, `/status`, `/config`, `/clear`, `/exit`.

Other commands:

```bash
saicode config      # effective settings and where each one comes from
saicode logout      # remove the stored key
saicode --version
```

## Configuration layers

Later layers win. The system policy always wins and cannot be overridden.

| Layer   | File |
| ------- | ---- |
| default | built in |
| user    | `~/.saicode/config.toml` |
| project | `<project>/.saicode/config.toml` |
| system  | macOS `/Library/Application Support/saicode/policy.toml`, Linux `/etc/saicode/policy.toml`, Windows `%ProgramData%\saicode\policy.toml` |

Rules that make the layers safe:

- `permissions.deny` and `permissions.deny_read` are combined across all layers. No layer can remove a rule.
- A project config comes from the repository, so its `permissions.allow`, `permissions.mode` and
  `permissions.allow_always` are ignored unless your user config sets `trust_project_permissions = true`
  (and the system policy does not forbid it).
- Every setting must have the right type and an allowed value, and every rule must have the right
  form. A file with a mistake is refused with an error, so a misspelled policy never acts like no
  policy. Unknown settings are refused too, except in a project config, where they are ignored.
- A project config can never change `logging.*`, `identity.email`, `providers.allowed` or
  `sandbox.mode`, so a cloned repository cannot switch off or redirect your session log.
- A project config can only make `sandbox.required` and `ui.max_tool_steps` stricter.
- The location of the system policy is fixed. If the file is there but cannot be read, saicode stops.
- A model set by the system policy cannot be changed with `--model`, `/model` or the quota menu.

Example user config:

```toml
[model]
name = "gemini-3-flash-preview"

[permissions]
allow = ["run:git status*", "run:pytest*"]

[identity]
email = "you@example.com"
```

A wildcard in an `allow` rule covers one command only. `git status; other-command` still asks,
and so does any command with shell control syntax (`;`, `&`, `|`, `<`, `>`, a backtick, `$(` or a
new line), unless a rule has exactly the same text or is `run:*`. Allowing a command such as
`pytest` also allows the project code it runs.

Example system policy (set by an administrator):

```toml
[providers]
allowed = ["gemini"]

[permissions]
mode = "ask"               # or "read-only"
allow_always = false       # users must approve every change
deny = ["run:git push*"]

[logging]
sessions = true
include_content = false
```

## Permissions

| Action | Default |
| ------ | ------- |
| list and read files | allowed |
| protected files (`.env`, keys, `.ssh`, `secrets/`, `.netrc`, `*.tfstate`, ...) | always blocked |
| anything outside the project folder | always blocked |
| write or edit files | asks, with a diff |
| change files in `.git/` or `.saicode/` | asks every time, even after "always" or with an `allow` rule |
| run commands | asks; dangerous patterns blocked |

`saicode config` shows the complete list of protected files (`permissions.deny_read`).

Rules use the form `run:<command glob>`, `write:<path glob>`, `read:<path glob>`, `list:<folder glob>`.
Rules that block ignore letter case (`.ENV` is treated like `.env`); `allow` rules do not.

`deny` rules for commands also look at each part of a longer command and at other spellings, so
`run:git push*` blocks `cd . && git push` and `git -C . push`. They catch mistakes; they are **not** a
guarantee. A script, a variable or another program can still do the same thing.

Commands get no keyboard input, so use options such as `--yes` for programs that ask questions. After
5 minutes a command is stopped, together with every program it started.

Commands do not receive `GEMINI_API_KEY` or `GOOGLE_API_KEY`. If your own tests need such a key, let
them read it from somewhere else, or run them yourself.

## Session logs

Every session is written to `~/.saicode/sessions/<date>/<session id>.jsonl`, one event per line,
each with a session ID, turn ID, event ID, user and timestamp. File contents and command output are
left out unless `logging.include_content = true`.

- Only you can read the files (rights `0600`, folders `0700` on macOS and Linux).
- Each decision about a change or a command is recorded as an `approval` event: `yes`, `no`, `always`
  or `automatic`, with the rule that allowed it.
- Likely secrets in commands, such as `API_KEY=...`, `--token ...` or known key formats, are replaced
  with `<hidden>`. A secret that looks like an ordinary word cannot be recognized, so do not put
  secrets in commands.

## Project layout

```
src/saicode/
  ai/        providers behind one interface (Gemini today), provider allowlist
  core/      config layers, policy engine, events and session log, credentials, agent loop
  tools/     list, read, write, edit, run - each checks the policy first
  sandbox/   command runner interface (OS sandbox arrives in phase A2)
  tui/       the terminal screen; the only package that draws
  cli/       the `saicode` command
tests/       pytest suite
```

The core never imports the UI. Editor integrations (ACP, VS Code) and headless mode will reuse the same core.

## Development

```bash
uv sync --extra dev          # install saicode and the dev tools
uv run pytest                # tests
uv run ruff check            # lint
uv run ruff format           # format
uv run mypy                  # type check
```

CI runs all of these on every push and pull request: Python 3.11 to 3.14 on Linux,
and Python 3.11 and 3.14 on macOS and Windows. A pull request should keep every check green.

Maintainers: the release process is described in [RELEASING.md](https://github.com/the-schoolofai/saicode/blob/main/RELEASING.md).

## Known limits in 0.3.0

- Commands run without an OS sandbox (phase A2). Set `sandbox.required = true` to refuse commands until then.
- Blocking protected files inside shell commands is best-effort text matching until the sandbox ships.
- `deny` rules for commands are a safety net, not a guarantee, until the sandbox ships.
- "Always" for file changes also covers code that your next test run or build will execute.
- Gemini is the only provider (phase A3 adds more).

## Security

Please report vulnerabilities privately. See [SECURITY.md](https://github.com/the-schoolofai/saicode/blob/main/SECURITY.md).

## Changelog

See [CHANGELOG.md](https://github.com/the-schoolofai/saicode/blob/main/CHANGELOG.md).

## License

Licensed under the [Apache License, Version 2.0](https://github.com/the-schoolofai/saicode/blob/main/LICENSE). Copyright 2026 SAI Code Team.
