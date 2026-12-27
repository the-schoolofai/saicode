# SAI Code

A terminal coding agent: small core, safe by default, built on enterprise-ready foundations.

Version 0.3.0 completed roadmap phase **A1 (Foundation)**. Phase **A2 (Sandbox)** is in the
unreleased version described here.

> **Safety note.** saicode reads files, edits files and runs shell commands in your project.
> It asks before every change and command. On macOS and Linux, commands also run in a
> [sandbox](#sandbox). On Windows there is none yet: approved commands have all your rights
> there, unless you run saicode in WSL 2.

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

Inside saicode: `/help`, `/model`, `/models`, `/status`, `/config`, `/sandbox`, `/clear`, `/exit`.

Other commands:

```bash
saicode config      # effective settings and where each one comes from
saicode logout      # remove the stored key
saicode sandbox     # check that the sandbox works on this computer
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

- `permissions.deny`, `permissions.deny_read` and `sandbox.denied_domains` are combined across all
  layers. No layer can remove a rule.
- A project config comes from the repository, so its `permissions.allow`, `permissions.mode` and
  `permissions.allow_always` are ignored unless your user config sets `trust_project_permissions = true`
  (and the system policy does not forbid it).
- Every setting must have the right type and an allowed value, and every rule must have the right
  form. A file with a mistake is refused with an error, so a misspelled policy never acts like no
  policy. Unknown settings are refused too, except in a project config, where they are ignored.
- A project config can never change `logging.*`, `identity.email`, `providers.allowed` or anything
  that opens the sandbox, so a cloned repository cannot redirect your session log or free itself.
- A project config can only make `sandbox.required` and `ui.max_tool_steps` stricter, and add
  `sandbox.denied_domains`.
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

[sandbox]
required = true                                   # no sandbox, no commands
allowed_domains = ["pypi.org", "files.pythonhosted.org"]
internal_domains = ["packages.corp.example"]      # may have a private address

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

## Sandbox

On macOS and Linux, the operating system limits every command, whoever approved it:

| | Default | Setting to open more |
| --- | --- | --- |
| Change files | the project and a private temporary folder (`$TMPDIR`) | `write_paths` |
| Read files | the project, the system, language toolchains. The rest of the home folder is closed | `read_paths` |
| Protected files | closed, also inside the project | none |
| `.git`, `.saicode`, `.vscode`, `.idea`, `.husky` and settings of coding agents | read-only | `git_write` (only what a commit needs) |
| Network | none | `allowed_domains`, `internal_domains`, `allow_localhost` |
| Variables that look like passwords | removed | `pass_env` |

All settings are in the `[sandbox]` section of your user config or the system policy:

```toml
[sandbox]
mode = "auto"                # "workspace-write", "read-only" or "off"
allowed_domains = ["pypi.org", "files.pythonhosted.org", "registry.npmjs.org"]
git_write = true             # let commands commit; hooks and git settings stay closed
auto_allow = true            # do not ask about commands that run in the sandbox
```

- `/sandbox` shows what commands can do. `/sandbox allow example.com` opens a domain until you quit.
  Only you can type this; the model has no way to leave the sandbox.
- `saicode sandbox` tests the sandbox on your computer. `saicode sandbox 'npm test'` runs one command
  in it, to see what it needs.
- With `mode = "auto"`, saicode continues without a sandbox if the computer has none, and says so
  with every question. With any other mode except `off`, or with `required = true`, it refuses
  commands instead.
- **macOS** needs nothing. **Linux** needs bubblewrap (`sudo apt install bubblewrap`); Ubuntu 24.04 also
  needs the AppArmor profile `bwrap-userns-restrict` from `apparmor-profiles`. **Windows**: use WSL 2.
- Data can be sent to every domain that you allow. Allow few, and prefer package registries to sites
  where anybody can upload.

How it works, what it protects against and what it does not:
[docs/saicode-sandbox-phase-a2.pdf](https://github.com/the-schoolofai/saicode/blob/main/docs/saicode-sandbox-phase-a2.pdf).

## Session logs

Every session is written to `~/.saicode/sessions/<date>/<session id>.jsonl`, one event per line,
each with a session ID, turn ID, event ID, user and timestamp. File contents and command output are
left out unless `logging.include_content = true`.

- Only you can read the files (rights `0600`, folders `0700` on macOS and Linux).
- Each decision about a change or a command is recorded as an `approval` event: `yes`, `no`, `always`
  or `automatic`, with the rule that allowed it.
- Every host that a command asked for is recorded as a `network` event, allowed or refused.
- Likely secrets in commands, such as `API_KEY=...`, `--token ...` or known key formats, are replaced
  with `<hidden>`. A secret that looks like an ordinary word cannot be recognized, so do not put
  secrets in commands.

## Project layout

```
src/saicode/
  ai/        providers behind one interface (Gemini today), provider allowlist
  core/      config layers, policy engine, events and session log, credentials, agent loop
  tools/     list, read, write, edit, run - each checks the policy first
  sandbox/   runs commands: macOS and Linux sandbox, network proxy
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

`tests/test_sandbox_live.py` attacks the real sandbox. Without one, its tests are skipped; set
`SAICODE_REQUIRE_SANDBOX_TESTS=1` to make that a failure.

CI runs all of these on every push and pull request: Python 3.11 to 3.14 on Linux,
and Python 3.11 and 3.14 on macOS and Windows. The tests also run inside WSL 2, sandbox included.
A pull request should keep every check green.

Maintainers: the release process is described in [RELEASING.md](https://github.com/the-schoolofai/saicode/blob/main/RELEASING.md).

## Known limits

- There is no sandbox on Windows. Without a sandbox, blocking protected files inside shell commands
  is best-effort text matching.
- `deny` rules for commands are a safety net, not a guarantee. The sandbox is the boundary.
- The sandbox shares the kernel with your system. For code you know to be hostile, use a virtual machine.
- In the sandbox, git over SSH does not work (use HTTPS). On macOS, programs that check certificates
  through the system fail: `go get`, and Apple's `curl` for some sites. pip, npm, uv and git work.
- On macOS, a command can read the environment variables of your other running programs, except
  Apple's own: no sandbox rule stops it. saicode hides its own. Keep keys in the keychain
  (`saicode login`), not in variables of programs that stay open.
- On macOS, the system now and then refuses a program's first connection to an allowed domain (6 of
  about 3,600 in our measurements). Run the command again.
- "Always" for file changes also covers code that your next test run or build will execute.
- Gemini is the only provider (phase A3 adds more).

## Security

Please report vulnerabilities privately. See [SECURITY.md](https://github.com/the-schoolofai/saicode/blob/main/SECURITY.md).

## Changelog

See [CHANGELOG.md](https://github.com/the-schoolofai/saicode/blob/main/CHANGELOG.md).

## License

Licensed under the [Apache License, Version 2.0](https://github.com/the-schoolofai/saicode/blob/main/LICENSE). Copyright 2026 SAI Code Team.
