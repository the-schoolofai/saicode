# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the version is `0.x`, minor releases may contain breaking changes.

## [Unreleased]

### Changed

- Unknown settings in the user config and the system policy are refused with an error.
  In a project config they are still ignored.
- `SAICODE_SYSTEM_POLICY` is no longer read. The system policy has one fixed location.
- Commands no longer receive `GEMINI_API_KEY` and `GOOGLE_API_KEY`.
- Commands get no keyboard input. One that asks a question fails instead of waiting.
- A `deny_read` rule with a folder and a file, such as `private/key.txt`, now blocks a
  command that has both names. Before, one of them was enough.

### Added

- The session log has an `approval` event for every decision about a change or a command.

### Fixed

- The time limit and Ctrl-C stop every program a command started, not only the shell.
- Editing or overwriting a file keeps its Windows line endings. Before, changing one word
  changed every line. New files get `\n` on every system.
- Unusual input no longer ends the session: null characters, arguments that are not text,
  links in a circle, output that is not text, brackets in folder names, and Ctrl-C or
  Ctrl-D during a wait or a question.
- Short rate limits are retried 5 times and then reported. Before, retries never ended.

### Security

- A project config can only make `sandbox.required` and `ui.max_tool_steps` stricter, and
  cannot change `sandbox.mode`.
- Changes in `.git/` and `.saicode/` are asked about every time, also after "always" and
  with an `allow` rule, because they can start programs or loosen rules.
- `/model` and the quota menu obey a model that the system policy fixes. A policy file
  that exists but cannot be read is an error on every Python version.
- `deny` rules for commands look at each part of a command and at other spellings, such
  as `true; sudo id`, `rm -fr /` and `git -C . push`. More shells are blocked after a pipe.
- Many more secret files are protected by default (`.netrc`, `*.env`, `*.p12`, `*.tfstate`,
  `.kube/`, `.git/config`, ...), and protected folders such as `secrets/` cannot be listed.
- Session logs and the prompt history can be read only by the user. Likely secrets in
  commands are hidden in the log, and unknown tool arguments are only counted.
- Unknown values (`mode = "readonly"`) and malformed rules (`"git push*"` without `run:`)
  are refused. Before, they silently had no effect.
- A file or link that changes while saicode waits for your answer is not overwritten or
  followed.
- The published files are built with tools pinned in `uv.lock`, and are stored before any
  other step runs.

- Config files with a wrong type for a known setting are refused. Before, a project
  config could replace the protected-file and deny lists instead of adding to them.
- A wildcard `allow` rule no longer matches a command that chains or redirects, such
  as `git status; other-command`. Such commands ask for approval.
- Protected files and deny rules ignore letter case, so `.ENV` is blocked like `.env`.
- The approval screen wraps long lines, shows control and invisible characters instead
  of obeying them, and says how many lines of a new file are hidden, with an option to
  see them all.

## [0.3.0] - 2026-11-24

First public release. Completes roadmap phase A1 (Foundation).

### Added

- Layered configuration: built-in defaults, user config, project config and
  system policy. The system policy always wins and locks the keys it sets.
- `permissions.deny` and `permissions.deny_read` are combined across all layers,
  so no layer can remove a rule another layer added.
- Policy engine that allows, asks or denies every tool action, confines the agent
  to the project folder and always blocks protected files (`.env`, keys, `.ssh`,
  `secrets/`, ...).
- Event bus with stable session, turn and event IDs, and an append-only JSONL
  session log that leaves out file contents and command output by default.
- API keys read from environment variables or the system keychain
  (`saicode login`, `saicode logout`); keys are never written to config files.
- Provider-neutral agent loop with automatic retry on rate limits and transient
  server errors, and fallback models when a quota is used up.
- Gemini provider behind a common interface and an administrator allowlist.
- Tools: list, read, write, edit and run. Changes and commands ask for approval
  with a diff or command preview.
- Terminal UI with `/help`, `/model`, `/models`, `/status`, `/config`, `/clear`
  and `/exit`, and the `saicode config` command.

### Security

- A project config (which comes from the repository) cannot loosen permissions,
  mark itself as trusted, or change logging, identity or the provider allowlist.

[Unreleased]: https://github.com/the-schoolofai/saicode/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/the-schoolofai/saicode/releases/tag/v0.3.0
