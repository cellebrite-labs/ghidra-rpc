# Installing ghidra-rpc

Source: <https://github.com/cellebrite-labs/ghidra-rpc>

## Prerequisites

1. **Ghidra 12.0+**: download it from the
   [Ghidra releases page](https://github.com/NationalSecurityAgency/ghidra/releases) and
   unzip it somewhere. PyGhidra 3, which a fresh install pulls in, rejects older versions.
2. **A 64-bit JDK**: 21+ for Ghidra 12.0 and 12.1, 25+ for 12.2. For other releases see
   `application.java.min` in `<ghidra>/Ghidra/application.properties`. Check yours with
   `java --version`.
3. **Python 3.11+**: check with `python3 --version`.
4. **[uv](https://docs.astral.sh/uv/getting-started/installation/)**:
   ```bash
   # Linux / macOS
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```
   ```powershell
   # Windows
   powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
   ```
5. **git**

## Set GHIDRA_INSTALL_DIR

Point this at your Ghidra installation directory (the one containing `ghidraRun`, or
`ghidraRun.bat` on Windows). The daemon refuses to start without it.

```bash
# Linux / macOS: add to your shell profile (~/.bashrc, ~/.zshrc, etc.)
export GHIDRA_INSTALL_DIR=/opt/ghidra_12.2_PUBLIC
```

```powershell
# Windows PowerShell: this session only
$env:GHIDRA_INSTALL_DIR = 'C:\Tools\ghidra_12.2_PUBLIC'

# Windows: persist it for new terminals
setx GHIDRA_INSTALL_DIR "C:\Tools\ghidra_12.2_PUBLIC"
```

## Install the Skill

This is what your AI assistant uses. The skill is the repository itself: the assistant
reads `SKILL.md` and runs the CLI from the checkout with `uv run`, which installs the
Python dependencies on first use.

**Claude Code** (personal skill, available in every project):

```bash
git clone https://github.com/cellebrite-labs/ghidra-rpc ~/.claude/skills/ghidra-rpc
```

On Windows PowerShell:

```powershell
git clone https://github.com/cellebrite-labs/ghidra-rpc "$HOME\.claude\skills\ghidra-rpc"
```

**pi**:

```bash
pi install git:github.com/cellebrite-labs/ghidra-rpc
```

**Other assistants**: clone the repository into the assistant's skills directory, or
anywhere else and tell the assistant to read its `SKILL.md`.

## Install the CLI on Your PATH (optional)

To run `ghidra-rpc` yourself from any directory:

```bash
uv tool install git+https://github.com/cellebrite-labs/ghidra-rpc
```

This installs only the commands, not the skill:

- `ghidra-rpc` — the CLI
- `ghidra-rpcd` — standalone daemon entry point; `ghidra-rpc start` is the usual way to
  start the daemon

If the shell can't find `ghidra-rpc` afterwards, run `uv tool update-shell` and open a new
terminal. Without this step, run the same commands from the checkout as
`uv run ghidra-rpc ...`.

## Verify Installation

```bash
ghidra-rpc --version          # CLI on PATH
uv run ghidra-rpc --version   # from the checkout
# Should print: ghidra-rpc, version 0.3.0
```

This doesn't touch Ghidra. To check the whole setup, start a daemon as shown in
[quickstart.md](quickstart.md).

## Update

Use the command that matches how you installed it:

```bash
git -C ~/.claude/skills/ghidra-rpc pull   # cloned skill
pi update git:github.com/cellebrite-labs/ghidra-rpc
uv tool upgrade ghidra-rpc                # CLI on PATH
```

Then restart running daemons (`ghidra-rpc restart --project <gpr>`); they keep running the
old code until then.

These follow the `main` branch. For a fixed version, use a
[release tag](https://github.com/cellebrite-labs/ghidra-rpc/tags): `git clone --branch <tag>`,
or append `@<tag>` to the `pi install` or `uv tool install` URL.

## Development Install

```bash
git clone https://github.com/cellebrite-labs/ghidra-rpc
cd ghidra-rpc
uv sync
```

This creates `.venv` with an editable install and the test dependencies.

## Windows Notes

Headless and GUI mode both work, including `goto`.

**Transport.** CPython on Windows exposes no `AF_UNIX`, so the daemon listens on
a TCP socket bound to `127.0.0.1` instead of a socket file. A loopback port is
reachable by every process on the machine, so the daemon mints a random token at
startup and rejects any request that does not carry it. The port and token live
in a per-user descriptor at
`%LOCALAPPDATA%\ghidra-rpc\ghidra-rpc-<hash>.sock` — treat that file as a
credential. The wire protocol and CLI are the same on every platform.

## Dependencies

Installed automatically into an isolated environment managed by uv:
- `pyghidra` — Python bindings for Ghidra
- `click` — CLI framework
- `jpype1` — Java/Python bridge (used by pyghidra)
