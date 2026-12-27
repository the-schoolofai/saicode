# Security Policy

saicode is a coding agent: it reads files, edits files and runs shell commands
on the user's computer. We take reports about bypassing its safety controls
seriously.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.3.x   | Yes       |
| < 0.3   | No        |

## Reporting a vulnerability

Please **do not** open a public issue for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Include:

- the saicode version (`saicode --version`), operating system and Python version
- the steps or the configuration needed to reproduce the problem
- what you expected to happen and what happened instead

We aim to acknowledge a report within 3 working days and to agree on a fix and
disclosure timeline with you.

## What counts as a vulnerability

Examples of issues we want to hear about:

- reading, writing or running anything outside the project folder
- reading or changing a protected file (`permissions.deny_read`)
- a command in the sandbox that reads, changes or reaches something the sandbox settings do not open,
  or leaves something in the project that later starts a program outside the sandbox without a warning
- a change or command that runs without the approval the policy requires
- a project config (`.saicode/config.toml`) loosening permissions or changing
  logging, identity, the provider allowlist or the sandbox
- a way for a user to avoid the system policy
- an API key being written to disk or into the session log

## Known limits

These are documented and are not treated as vulnerabilities:

- Without a sandbox (Windows, `sandbox.mode = "off"`, or `"auto"` on a computer that has none) a
  command the user approves runs with the user's own permissions, and blocking protected files
  inside commands is best-effort text matching.
- A command can send data to every domain that the user or administrator has allowed.
- Project files that a command may change, such as build scripts and tests, can start programs when
  the user runs them outside the sandbox.
- Weaknesses of the kernel itself. The sandbox is not a virtual machine.
- On macOS, a command can read the arguments and environment variables of the user's other programs
  (`kern.procargs2`), except programs that macOS protects. The rules of the macOS sandbox have no
  effect on this. saicode removes its own environment from there when it starts.
- `deny` rules for commands are a safety net. They look at each part of a command
  and at common other spellings, but a script or a variable can still hide a command.
- The session log hides likely secrets in commands. It cannot recognize every secret.
