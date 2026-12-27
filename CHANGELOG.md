# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the version is `0.x`, minor releases may contain breaking changes.

## [Unreleased]

## [0.4.0] - 2026-12-27

Completes the roadmap phases A2 (Sandbox) and A3 (Providers), and closes several ways around
the safety controls of 0.3.0. Everyone should upgrade; 0.3.x gets no more fixes.

### Upgrading from 0.3.0

- **Commands run in a sandbox by default** on macOS and Linux, without network. Open what your
  project needs in `[sandbox]`, for example with `allowed_domains`. Linux needs bubblewrap; without
  it, commands run without a sandbox and every question says so. On Windows, use WSL 2.
- **Unknown settings are errors** in the user config and the system policy. Correct or remove them.
- **`SAICODE_SYSTEM_POLICY` is no longer read.** Move the policy to its fixed location, which is in
  the README.
- **Commands no longer receive the API keys of providers**, such as `GEMINI_API_KEY`.
- **The default model is now `gemini-helium`.** To keep the old one, set `model.name` to
  `gemini-3.1-pro-preview`. With a free key, Google may use your code to improve its products.
- **Administrators:** all providers are allowed by default. Set `providers.allowed` in the system
  policy to limit them.

### Providers (roadmap phase A3)

- New providers: Anthropic, OpenAI, xAI, Meta, Mistral AI, DeepSeek, NVIDIA, Qwen, GLM, MiniMax, Kimi,
  OpenRouter, Ollama and any server with an OpenAI-compatible API. Gemini stays the default.
- The default model is `gemini-helium`, which has a free tier. It was `gemini-3.1-pro-preview`, which
  has none. The models offered when a quota is used up are current ones with a free tier.
- `--provider` chooses one for a session, `model.provider` for always. Each has its own first model.
- `saicode providers` lists them. `saicode login` and `logout` take the name of a provider and
  use the one in your settings without it.
- `model.base_url` sets another address, for example of your own server.
- A project config cannot choose the provider or its address. With providers where the model name
  decides who gets the data, it cannot choose the model either.
- `providers.allowed` contains all providers by default; it was only `gemini`. **Administrators:** set
  it in the system policy to limit them. A policy with a model but no provider still means Gemini.
- Commands no longer receive the API key variables of any provider, such as `OPENAI_API_KEY`, even if
  `sandbox.pass_env` names them.
- The welcome screen and the session log say who receives the code.

### Sandbox (roadmap phase A2)

- Commands run in a sandbox of the operating system on macOS (`sandbox-exec`) and Linux
  (bubblewrap and a seccomp filter). They can change the project and a private temporary
  folder, cannot see the home folder or protected files, and have no network.
- `sandbox.allowed_domains` opens single domains through a proxy that checks the host name,
  the address behind it and the server name of the encrypted connection.
- Commands cannot change `.git`, `.saicode` or the settings of editors and coding agents, so
  they cannot leave something that starts outside the sandbox later. `sandbox.git_write`
  allows commits; hooks and git settings stay closed.
- New settings in `[sandbox]`: `auto_allow`, `allowed_domains`, `denied_domains`,
  `internal_domains`, `allow_localhost`, `git_write`, `read_paths`, `write_paths`, `pass_env`.
  A project config cannot open anything with them.
- New commands: `saicode sandbox` checks the sandbox, `/sandbox` shows it and
  `/sandbox allow <domain>` opens a domain for the session.
- On macOS, saicode hides its own environment variables, API keys included, from other programs.
- The session log has a `network` event for every host a command asked for.

### Changed

- `sandbox.mode` is `"auto"` by default. It was `"off"`, the only value.
- If `sandbox.required` is true, commands are refused unless they really run in a sandbox.
- Only the last 4 MB of each output stream of a command are kept.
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
- Gemini gets the ID of the call with each tool result, so two calls of one tool cannot be mixed up.
- Short rate limits are retried 5 times and then reported. Before, retries never ended.
- A session log that cannot be written is a clear error at the start, and a session that does not
  start leaves no temporary folder behind.

### Security

- The file tools open every folder on the way to a file without following links. Before, a
  program in the project could swap a folder for a link during a save.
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

[Unreleased]: https://github.com/the-schoolofai/saicode/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/the-schoolofai/saicode/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/the-schoolofai/saicode/releases/tag/v0.3.0
