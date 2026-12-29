# Agent Instructions for ghidra-rpc

## What This Is

`ghidra-rpc` is a skill that wraps Ghidra's reverse engineering capabilities in a
CLI daemon communicating over a local socket (Unix domain socket; loopback TCP on
Windows). It lets an AI assistant analyze
binaries, decompile functions, trace cross-references, rename symbols, and annotate
findings — all by running `ghidra-rpc` commands from the shell.

## Project Layout

```
ghidra-rpc/
├── SKILL.md              — Skill prompt (what the assistant sees when triggered)
├── package.json          — pi package metadata
├── pyproject.toml        — Python package config (entry points, deps)
├── README.md             — Human-facing overview
├── CHANGELOG.md          — Notable changes per release (Keep a Changelog format)
├── LICENSE               — Apache-2.0
├── NOTICE                — Copyright, and credit for code adapted from pyghidra-mcp
│
├── docs/                 — Extended documentation (loaded on demand from SKILL.md)
│   ├── install.md        — Prerequisites, installing the skill / the CLI, updating
│   ├── quickstart.md     — First-session walkthrough
│   ├── troubleshooting.md — Common failure modes and fixes
│   ├── internals.md      — Implementation details: session persistence, known gotchas,
│   │                        Ghidra API reference, background-start mechanics
│   └── flows/            — Workflow guides for specific RE tasks
│       ├── binary-audit.md
│       ├── patch-analysis.md
│       ├── vulnerability-research.md
│       └── android-apk.md   — APK/DEX (Dalvik) loading + multi-dex caveat
│
├── ghidra_rpc/           — Python package
│   ├── __init__.py       — Version
│   ├── cli.py            — Click CLI (ghidra-rpc entry point, all user commands).
│   │                       Daemon commands register via @_daemon_command(), which
│   │                       adds BINARY + -p and sends the dict the function returns;
│   │                       helpers _optional_args, _read_json_ops, _parse_int,
│   │                       _parse_pairs.  _rpc_command runs a heartbeat thread
│   │                       (_start_heartbeat: pings every 30 s, prints progress to
│   │                       stderr) and turns a socket timeout into a message naming
│   │                       what the daemon is busy with; status pings first and
│   │                       skips list_binaries while busy
│   ├── client.py         — Local transport client (send_request, auto-restart logic;
│   │                       UNBOUNDED_COMMANDS = load/analyze wait with no timeout)
│   ├── daemon.py         — Daemon lifecycle (start_blocking — which takes SIGINT
│   │                       back from the JVM via _restore_sigint — start_background,
│   │                       stop_daemon, is_running, daemon_command_args — the argv
│   │                       that recreates a Session, default_start_timeout —
│   │                       180 s GUI / 60 s headless, shared by start, restart
│   │                       and auto-restart). stop_daemon(wait=STOP_TIMEOUT) =
│   │                       request_stop (sends stop; the reply, or a ping
│   │                       before it for older daemons, gives the pid) +
│   │                       wait_stopped (pid exited, or endpoint gone if the
│   │                       pid is unknown): a GUI daemon holds the project
│   │                       lock until it exits, after removing its endpoint.
│   │                       start_background() explicitly forwards GHIDRA_INSTALL_DIR
│   │                       from session or current env to the child process.
│   ├── session.py        — Session persistence
│   │                       • Endpoint path: /tmp/ghidra-rpc-<hash>.sock, or
│   │                         %LOCALAPPDATA%\ghidra-rpc\ghidra-rpc-<hash>.sock on
│   │                         Windows (a descriptor holding the loopback port +
│   │                         auth token — see transport.py)
│   │                       • Session file: <gpr-dir>/.ghidra-rpc-<hash>.json (default)
│   │                         or $GHIDRA_RPC_STATE_DIR/<hash>.json
│   │                       • Fields: mode, project_gpr, socket_path, ghidra_install_dir
│   │                         (Session.to_dict/from_dict; <hash> is _project_hash())
│   ├── transport.py      — Cross-platform local transport: AF_UNIX socket on POSIX,
│   │                       token-authenticated 127.0.0.1 TCP on Windows (where
│   │                       CPython exposes no AF_UNIX).  listen()/connect() return
│   │                       the auth token, None on POSIX.  Also owns
│   │                       endpoint_directory() and windows_state_dir().
│   ├── timeouts.py       — Decompile budgets shared by handlers and client.py
│   │                       (DEFAULT_DECOMPILE_TIMEOUT, DOUBLE_DECOMPILE_COMMANDS);
│   │                       the client sizes its wait from them, so keep them in
│   │                       sync with what each handler actually decompiles
│   │
│   └── server/           — Daemon internals (runs inside Ghidra's JVM via pyghidra)
│       ├── __init__.py
│       ├── main.py       — Socket server, request dispatch, handler registry. On stop,
│       │                   run_server waits (_DRAIN_TIMEOUT) for the running handler
│       │                   before returning, since the caller then closes the programs
│       ├── activity.py   — The running command + its progress (plain Python state);
│       │                   ping reports it as `busy` without taking the handler lock.
│       │                   Also stop_requested() / check_stop(), polled by long handlers
│       ├── launcher.py   — Ghidra init (headless & GUI), macOS framework Python re-exec
│       ├── _gui_launcher.py — GUI launcher (adapted from pyghidra-mcp)
│       ├── context.py    — HeadlessContext, GuiContext, DecompilerPool, ProgramInfo,
│       │                   _run_analysis() (worker thread + TaskMonitorAdapter;
│       │                   samples analyzer name/counts into activity every 5 s;
│       │                   timeout or daemon stop cancels via the monitor; opens its own
│       │                   transaction when nothing else holds one),
│       │                   analyze_program() on both contexts,
│       │                   _fmt_address() / _parse_address() (0x-prefixed address
│       │                   output and its inverse; _looks_like_address()),
│       │                   _iter_functions_in_range() (shared
│       │                   address_min/max filter for functions + search_decompiled)
│       └── tools/        — Command handlers (one module per domain)
│           ├── __init__.py     — register_all_tools()
│           ├── _common.py      — shared helpers, no handlers: ghidra_transaction,
│           │                     _maybe_swing, _commit (swing + invalidate + save),
│           │                     _decompile / _decompile_high, _find_function,
│           │                     _resolve_address (both take ::-qualified names),
│           │                     _resolve_data_type,
│           │                     _resolve_namespace, _comment_types; undefined-code
│           │                     helpers _no_code_warning, _define_code,
│           │                     _fixup_function_bodies, _non_executable_block,
│           │                     _disassembly_failure
│           ├── _diff.py        — text diff behind function_diff, no Ghidra: maps the
│           │                     second version's auto names/addresses one-to-one onto
│           │                     the first's, reporting pairs it had to assume
│           ├── analysis.py     — load (analyze=, analysis_timeout=; already_loaded +
│           │                     warning hints), analyze (re-run analysis, optional
│           │                     address range), list_binaries,
│           │                     list_project_programs, save, functions (with
│           │                     address_min/max range filter and with_body),
│           │                     imports, exports, metadata, relocations,
│           │                     list_calling_conventions
│           ├── decompiler.py   — decompile,
│           │                     search_decompiled (regex-search decompiled C across
│           │                     many functions in one call; optional class_filter,
│           │                     address_min/max; reports scanned_range +
│           │                     next_unscanned_address for paging)
│           ├── search.py       — strings, symbols, find_bytes (byte pattern search)
│           ├── xrefs.py        — xrefs_to (optional all_binaries: also searches every
│           │                     other loaded program for a matching fully-qualified
│           │                     symbol name and merges in real callers, tagged with
│           │                     a "binary" field — see _collect_xrefs_at/_program_key),
│           │                     xrefs_from
│           ├── navigation.py   — goto (GUI-only)
│           ├── bookmarks.py    — set_bookmark, list_bookmarks (type/category/address
│           │                     filters), remove_bookmark
│           ├── memory.py       — read_bytes (raw memory inspection), read_pointers
│           │                     (read + symbol-resolve a pointer table; pointer_target
│           │                     maps a Thumb/MIPS16 code pointer to its function),
│           │                     write_bytes (raw memory patching),
│           │                     memory_map (list all memory segments/sections)
│           ├── cpp.py          — list_vtable (walk a vtable, resolve slots to
│           │                     methods; builds on read_pointers + xrefs)
│           ├── disassembly.py  — disassemble (read-only; warning when the address is
│           │                     mid-instruction, error naming what is there otherwise;
│           │                     listing by default, with_instructions flag adds
│           │                     the structured per-instruction array),
│           │                     define_code (DisassembleCommand following flow, then
│           │                     fixes bodies of functions whose entry it reached),
│           │                     assemble (SLEIGH assembler: text → bytes)
│           ├── cfg.py          — basic_blocks (CFG from BasicBlockModel),
│           │                     pcode (raw listing P-code or high SSA P-code)
│           ├── tags.py         — tag_function, untag_function, list_tags,
│           │                     functions_by_tag
│           ├── data_types.py   — create_struct, create_union, create_enum,
│           │                     modify_enum, modify_struct,
│           │                     clear_data_range, apply_data_type_range,
│           │                     list_labels, list_data_types,
│           │                     set_equate (with enum-linking), list_equates
│           ├── version_tracking.py — version_track (Auto VT + BSim between
│           │                     two loaded binaries, in a temporary _vt_session on
│           │                     the programs the daemon has open), match_function (find
│           │                     corresponding function via correlators),
│           │                     decompile_all (bulk decompile all functions),
│           │                     function_diff (unified diff; see _diff.py)
│           ├── processor_context.py — get_processor_context (read ISA register
│           │                     values at an address), set_processor_context
│           │                     (write ISA register over range — ARM TMode fix)
│           └── modifications.py — create_label, create_function (disassembles an
│                                  undefined entry first; refuses non-executable blocks),
│                                  delete_function (remove function definition),
│                                  rename_function (with --namespace), rename_symbol,
│                                  set_comment, batch_rename (many renames, one tx),
│                                  batch_set_comment (many comments, one tx),
│                                  set_function_signature, set_data_type,
│                                  retype_variable (with --timeout), rename_variable (with --timeout),
│                                  batch_edit_variables (rename/retype many locals
│                                    against one decompiler snapshot),
│                                  set_calling_convention, set_thunk, set_flow_override,
│                                  create_namespace, list_namespaces
│                                  _sanitize_signature() — strips trailing `;` and
│                                    extracts inline calling conventions (__thiscall, etc.)
│
├── .github/workflows/    — tests.yml (offline suite on Ubuntu/macOS/Windows),
│                           integration.yml (Ghidra integration suite)
│
└── tests/
    ├── conftest.py              — `short_tmp_path` fixture (short /tmp-rooted dir for
    │                              AF_UNIX sockets; see gotcha 9)
    ├── test_protocol.py         — Wire protocol tests (no Ghidra needed), incl. ping's
    │                              `busy` report while a handler holds the lock, and
    │                              stop waiting for the running command
    ├── test_client.py           — Client + session tests (no Ghidra needed)
    ├── test_session_registry.py — Registry, discover-instances, list-instances CLI
    ├── test_cli.py              — General CLI-parsing tests (no Ghidra needed): the
    │                              JSON-usage-error contract in main() (incl. errors
    │                              raised from command bodies), set-comment's
    │                              --comment option, list-bookmarks --category,
    │                              search-decompiled --address-min/max forwarding,
    │                              disassemble --with-instructions, status while busy,
    │                              heartbeat/timeout messages, analyze/define-code args,
    │                              hex integer arguments
    ├── test_search_decompiled.py — search_decompiled handler logic (regex matching,
    │                              class_filter, limit/max_functions truncation,
    │                              scanned_range/next_unscanned_address, address
    │                              range) against a fully mocked program; no Ghidra needed
    ├── test_gui_context.py      — GuiContext._project_matches / _normalize_project_location
    │                              against a fake ProjectLocator (no Ghidra needed); regression
    │                              coverage for the Windows drive-letter path bug (gotcha 12);
    │                              refresh_programs replacing closed program handles and not
    │                              stacking consumers (gotcha 15), against fake tools/files
    ├── test_address_format.py   — _fmt_address / _looks_like_address and _find_function's
    │                              address vs. bare-hex handling, qualified names and
    │                              duplicate labels, with fakes (no Ghidra needed)
    ├── test_gui_modal_dialogs.py — GUI mode never blocks on a Ghidra modal: load_binary flags
    │                              the program not to ask "Analyze now?" (and saves after
    │                              analysis), close() clears the
    │                              duplicate-CodeBrowser "Save Tool Changes?" (fakes; gotcha 14)
    ├── test_function_diff.py    — tools/_diff.py: real changes survive the name
    │                              translation, renumbering and relocation don't show,
    │                              assumed pairs are reported (no Ghidra needed)
    ├── test_tool_helpers.py     — Pure helpers (_normalize_byte_pattern,
    │                              _sanitize_signature, _signature_matches,
    │                              _format_hexdump, C type spellings), symbols ranking,
    │                              version tracking's session, and the argument
    │                              validation write_bytes/assemble/function_diff/decompile_all/
    │                              goto do before resolving a program (no Ghidra needed)
    ├── test_integration.py      — End-to-end integration tests against a real headless
    │                              Ghidra daemon loading tests/fixtures/testapp, covering
    │                              every API domain.  Skipped unless GHIDRA_INSTALL_DIR is
    │                              set.  Uses a single module-scoped daemon fixture so
    │                              Ghidra starts only once per pytest run.  Writes with no
    │                              inverse (set-thunk, set-equate, set-signature, ...) run
    │                              against throwaway copies of testapp (the `scratch` /
    │                              `diff_copy` fixtures), not the shared `testapp`.
    └── fixtures/                — testapp (x86-64 ELF) + testapp.c, the committed test
                                    binary loaded by test_integration.py, thumbapp
                                    (ARM Thumb code pointers) + thumbapp.c, plus
                                    dex/ (two real-world DEX fixtures for
                                    Dalvik-specific behavior; see fixtures/README.md)
```

## Architecture

```
User Terminal                      Background Process (same machine)
┌──────────────┐                  ┌─────────────────────────────────────┐
│  ghidra-rpc  │ ── Unix sock ──→ │  ghidra-rpc daemon                  │
│  CLI         │ ←── JSON ──────  │                                     │
│  (cli.py)    │                  │  server/main.py (socket listener)   │
│              │                  │  ├─ tools/*.py  (command handlers)  │
│  client.py   │                  │  └─ context.py  (Ghidra API calls)  │
│  (transport) │                  │                                     │
└──────────────┘                  │  PyGhidra (JVM + Ghidra in-process) │
                                  └─────────────────────────────────────┘
```

- **Wire protocol**: newline-delimited JSON over a Unix domain socket (token-authenticated
  loopback TCP on Windows; see `transport.py`)
- **Request**: `{"id": "uuid", "cmd": "decompile", "args": {"binary": "...", "func": "..."}}`
- **Response**: `{"id": "uuid", "ok": true, "result": {...}}` or `{"id": "uuid", "ok": false, "error": "...", "message": "..."}`
- **Threading**: each client connection runs in its own thread; a global `_HANDLER_LOCK` in `main.py` serialises all command handler invocations to prevent Ghidra transaction conflicts.
  `ping` and `stop` are answered without the lock; `ping` includes `busy` (the running
  command and its progress, from `server/activity.py`) and must never call into Ghidra
- **CLI-level errors are JSON too**: `cli.main()` calls `cli(standalone_mode=False)` and
  catches `click.ClickException` (bad options, unknown subcommands, invalid choices,
  missing required args) so they're reported as `{"ok": false, "error": ..., "message":
  ...}` on stdout with the same exit code Click would have used, instead of a plain-text
  usage string. `--help`/`--version` are unaffected (Click handles those via `Exit`,
  which is caught internally in non-standalone mode and returned as an exit code).
  Argument checks inside a command body must likewise raise `click.UsageError` /
  `click.BadParameter` (e.g. `_read_json_ops`, `_parse_int`, `_parse_pairs`), never
  `click.echo(..., err=True)` + `sys.exit`, and must not let a `ValueError` escape.

## Key Design Patterns

### Adding a New Command

1. Create or edit a file in `ghidra_rpc/server/tools/`.
2. Write a handler: `def _handle_foo(ctx, args: dict) -> dict`
   - `ctx` is a `HeadlessContext` or `GuiContext` (from `context.py`)
   - `args` is the `"args"` dict from the request
   - Return a dict (becomes `"result"` in the response)
   - Raise exceptions for errors (become `"error"` + `"message"`)
   - Emit addresses with `_fmt_address(addr)` from `context.py` (0x-prefixed,
     round-trips through `_parse_address`), never `str(addr)`
3. Register: `register_handler("foo", _handle_foo)` at module level.
4. Import the module in `tools/__init__.py` → `register_all_tools()` auto-registers it.
5. Add a CLI subcommand in `cli.py` with `@_daemon_command`. It adds the leading
   `BINARY` argument (`binary=False` to opt out) and the trailing `--project/-p`,
   resolves the project and sends whatever dict the function returns:
   ```python
   @_daemon_command("foo")              # RPC name defaults to "foo"; pass it if it differs
   @click.argument("address")
   @click.option("--name", default="")
   def foo(address: str, name: str):
       """Help text."""
       return {"address": address, **_optional_args(name=name)}
   ```
   `_optional_args()` drops only `None` and `""` (unset options), so `0`/`False`
   values are still sent.
   Long sweeps (`decompile-all`, `search-decompiled`, `version-track`,
   `match-function`) pass `socket_timeout=True`, which adds `--socket-timeout` and
   hands it to `_rpc_command` instead of the args.
6. Update the docs in the same change: the command's row in `SKILL.md` (every option
   and the output keys; also the write-operations list if it writes, and the "Result
   limits" paragraph if it has a `--limit`), the Project Layout above, and
   `CHANGELOG.md`.

### Write Operations (Transactions + Save)

All Ghidra mutations need a transaction, and every write handler ends with
`_commit()`, which runs the write on the Swing EDT in GUI mode (`_maybe_swing`),
flushes the decompiler cache, and saves:
```python
from ghidra_rpc.server.tools._common import _commit, ghidra_transaction

def do_write():
    with ghidra_transaction(pi.program, "description"):
        # Ghidra API calls that modify program state
    return {...}  # read back + build the result inside do_write

return _commit(ctx, pi, do_write)
```
Pass `invalidate=False` only for writes the decompiler never reads (bookmarks, tags,
namespaces). `_commit` is a helper, not a decorator: work that must stay off the EDT
(e.g. decompiling with `_decompile_high()` before a variable edit) runs before it.
`ctx.save_program` works in both modes: headless calls `project.save(program)`; GUI
calls `domainFile.save()` on the Swing EDT.

### Data-Type Resolution

Use `_resolve_data_type(program, type_str)` in `tools/_common.py` — it handles built-ins,
pointer decoration (`char *`), array decoration (`char[11]`), and DTM lookup by name/path.
Built-ins must be cloned into the program's DTM: an unbound `LongDataType` or
`PointerDataType` is 4 bytes whatever the program is.
Works in both headless and GUI mode. **Do not use** `ghidra.util.data.DataTypeParser` —
it requires a `DataTypeQueryService` that is only available in GUI mode.

### Function/Address Resolution

`_find_function(pi, target)` in `tools/_common.py`:
- Hex addresses: `0x401000` → `getFunctionAt` / `getFunctionContaining`
- Exact name match (case-insensitive); with `::`, against the qualified name or its end
- Partial name match (if unambiguous)
- Clear errors for ambiguous or not-found

### GUI vs Headless

Both modes use the same tool handlers. Differences:
- **Headless**: `HeadlessContext` uses `GhidraProject` API directly. No Swing thread needed.
- **GUI**: `GuiContext` uses `run_on_swing()` for all Ghidra API calls. The `goto` command
  is GUI-only.

The check `if hasattr(ctx, "run_on_swing")` distinguishes modes.

## Development Workflow

### Setup
```bash
git clone https://github.com/cellebrite-labs/ghidra-rpc && cd ghidra-rpc
export GHIDRA_INSTALL_DIR=/path/to/ghidra
uv sync   # editable install plus the dev dependencies (pytest)
```

### Running Tests (no Ghidra needed)
```bash
python -m pytest tests/test_protocol.py tests/test_client.py tests/test_session_registry.py \
  tests/test_cli.py tests/test_search_decompiled.py tests/test_gui_context.py \
  tests/test_address_format.py tests/test_gui_modal_dialogs.py tests/test_function_diff.py \
  tests/test_tool_helpers.py -v
```

### Running Integration Tests (requires Ghidra)
```bash
# Starts a real headless daemon, loads tests/fixtures/testapp, exercises every API domain.
# First run is slow (JVM + analysis); budget ~10 min on a typical laptop.
GHIDRA_INSTALL_DIR=/path/to/ghidra pytest tests/test_integration.py -v
```

### Manual Testing with Ghidra
```bash
# Terminal 1: foreground daemon (shows logs)
GHIDRA_INSTALL_DIR=/path/to/ghidra \
  .venv/bin/python -m ghidra_rpc.cli start --project /tmp/test.gpr --headless

# Terminal 2: run commands
export GHIDRA_RPC_PROJECT=/tmp/test.gpr
uv run ghidra-rpc load /usr/bin/ls
uv run ghidra-rpc decompile ls main
```

## Key Gotchas

1. **Saving freshly imported programs**: Use `saveAs()` → `close()` → `openProgram()`,
   not `save()` directly — Ghidra raises `ReadOnlyException` on a freshly imported program.

2. **`DataTypeParser` is GUI-only**: Use `_resolve_data_type()` in `tools/_common.py`
   instead of `ghidra.util.data.DataTypeParser` (needs `DataTypeQueryService`).

3. **JVM memory**: Set `_JAVA_OPTIONS="-Xmx8g"` for large binaries to avoid OOM.

4. **Ghidra imports before JVM start**: Never import `ghidra.*` at module level in tool
   files — the JVM may not be started yet. Import inside handler functions.

5. **GUI restart timeout**: GUI startup can take > 60 s. `restart` defaults to 180 s and
   returns `ok: true` with a `"warning"` field if the socket exists but ping timed out.

6. **Handler serialisation**: All handler invocations are serialised by `_HANDLER_LOCK`.
   Never hold long-running resources across handler boundaries; the lock blocks all
   other commands until the current one completes. `stop` waits for the running
   handler too, so a handler that loops over many functions must call
   `activity.check_stop()` on each iteration (outside any `try` that swallows errors).

7. **`list-instances`/`stop --all` glob real `/tmp`, not just the registry**: sockets
   always live in `/tmp` (`%LOCALAPPDATA%\ghidra-rpc` on Windows; not covered by
   `GHIDRA_RPC_STATE_DIR`), so any test touching
   `_discover_instances()` must also monkeypatch `cli._SOCKET_SCAN_DIR` to a `tmp_path` —
   otherwise it can see, and `stop --all` can actually kill, real daemons on the host.

8. **`ReferenceManager`/`SymbolTable` are per-`Program`, not per-project**: two loaded
   binaries never share reference/symbol data, even byte-identical ones. A reference
   whose source and target live in two different loaded programs is invisible to any
   single-program lookup — there is no cross-program equivalent to call. When a feature
   needs to look something up across every loaded binary (e.g. `xrefs_to`'s
   `all_binaries` option), iterate `ctx.programs` yourself and match by fully-qualified
   symbol name (`Symbol.getName(True)`) via `SymbolTable.getSymbols(leafName)` (indexed
   by leaf name, then filter on the full qualified name) — don't assume Ghidra resolves
   this for you. First hit on DEX (`invoke-*` to a method in another `classesN.dex`
   resolves only to a local placeholder symbol, not the real function), but it's a
   general multi-binary limitation, not Dalvik-specific.

9. **Test sockets must not use pytest's `tmp_path`**: macOS caps `AF_UNIX`
   `sun_path` at 104 bytes (Linux allows 108), and `tmp_path` there is rooted
   under `/private/var/folders/<random>/T/...` — already ~120 bytes before a
   filename. Any test that binds a socket must take the `short_tmp_path`
   fixture from `tests/conftest.py`, which roots under `/tmp`. In
   `test_session_registry.py` the whole class must switch, not just the socket:
   `_SOCKET_SCAN_DIR` has to be monkeypatched to the *same* directory the
   sockets are created in, or the discovery tests glob an empty directory and
   pass vacuously (see gotcha 7).

10. **`DETACHED_PROCESS` alone does not survive a Job Object on Windows**:
    a launcher that puts its children in a Job Object (OpenSSH's `sshd` does)
    kills every process still in that job when the job closes, and neither
    `DETACHED_PROCESS` nor `CREATE_NEW_PROCESS_GROUP` removes a child from its
    parent's job — only `CREATE_BREAKAWAY_FROM_JOB` does. Without it, a
    `--detach`'d daemon vanished within ~1s of the launching ssh session
    closing, with no shutdown log entry — verified on a real Windows VM, not
    inferred. A job can itself forbid breakaway
    (`JOB_OBJECT_LIMIT_BREAKAWAY_OK` unset), which makes `CreateProcess` fail
    outright rather than ignore the flag, so `start_background()` retries once
    without it rather than failing the start.

11. **The detached child re-saves its own session from bare argv** — `main()`
    in `daemon.py` reconstructs a fresh `Session` from just `--mode`/
    `--project` and `start_blocking()` saves it again as part of normal
    startup, moments after the parent's `start_background()` already saved
    the correct one. Any field the parent resolved (currently
    `ghidra_install_dir`) that isn't also passed through as an argv flag gets
    silently clobbered back to its default by this second save. This bit us
    for real: `ghidra_install_dir` persistence was broken this way since the
    first public release, on every platform, defeating the exact
    auto-restart-from-a-stripped-environment case it exists for. Fixed by
    threading it through as `--ghidra-install-dir` — but the general trap
    (child re-save silently drops anything not in its own argv) applies to
    any future field added to `Session`: add it to `daemon_command_args()`,
    which the macOS framework-Python relaunch uses as well.

12. **`ProjectLocator.getLocation()` is URL-derived and Windows-hostile**:
    it returns a Windows drive path with a leading slash (`/C:/test/`, the
    `file:///C:/test/` convention), and `pathlib` silently misparses that as
    *drive-relative* (`Path("/C:/test/").resolve()` → `WindowsPath('C:test')`,
    no root) rather than absolute. This made `GuiContext._project_matches()`
    unconditionally `False` on Windows — `_wait_for_project()` always ran out
    its full 240 s and raised, even when Ghidra had opened the exact right
    project within seconds, confirmed by watching a real GUI session open
    normally while `status` still reported `running: false`. GUI mode was
    listed as merely "unverified" on Windows; it was actually broken outright,
    every time. Fixed by `GuiContext._normalize_project_location()`, which
    strips the leading slash before comparing (see `docs/internals.md`).

13. **A crashed GUI daemon can leave an orphaned process holding the project
    lock** — if `create_gui_context()` raises after Ghidra's JVM has already
    created Swing windows (e.g. the timeout in gotcha 12, or a genuine project
    lock conflict), the Python process can exit its own main thread while a
    non-daemon Java/Swing thread keeps the OS process (and its window) alive
    indefinitely, invisible to the user's shell (the command "returns" with a
    traceback, but `tasklist` still shows the process). A second `start`
    attempt against the same project then hits a real lock held by that
    zombie and times out for a *different* reason than whatever killed the
    first attempt. Diagnose with `tasklist /FI "IMAGENAME eq python.exe"` and
    `taskkill /F /PID <pid>` before assuming a fresh retry will behave any
    differently.

14. **Ghidra's modal dialogs block the GUI daemon until a human clicks them**
    (the first two seen on Ghidra 12.0.4, 12.1 and 12.2). Three have been hit:
    - *"Analyze now?"* — opening an unanalyzed program in a tool shows
      `AutoAnalysisManager.askToAnalyze` on the Swing thread, and every GUI-mode
      call hangs. `GuiContext.load_binary` therefore calls
      `GhidraProgramUtilities.markProgramNotToAskToAnalyze` on the imported
      program *before* saving it and launching the tool; `load` runs analysis
      itself. Any new code path that opens a not-yet-analyzed program in a GUI
      tool must do the same.
    - *"Save Tool Changes?"* — each `load` launches its own CodeBrowser, and
      closing the project with several changed instances of one tool asks which
      to save (`ToolManagerImpl.saveToolSet`), so `stop` reported "stopped" but
      the process lingered. `GuiContext.close` clears the changed flag on such
      duplicate instances before requesting shutdown.
    - *"Initializing PyGhidraPlugin failed"* — a CodeBrowser without saved tool
      settings enables PyGhidraPlugin, whose Python initializer raises when
      `pyghidra` is too old for the Ghidra install (2.2.1 on 12.x; dialog seen
      on 12.1, same exception on 12.0.4 and 12.2).
      `_gui_launcher._guard_pyghidra_plugin` wraps the initializer (by
      reflection, before `Ghidra.main`) so it logs a warning and only the
      PyGhidra console is lost. JPype returns the registered `Consumer` as the
      bare Python function, not an object with `.accept`.

    To diagnose a hung GUI daemon, `jcmd <pid> Thread.print` and look at
    `AWT-EventQueue-0`.

15. **`getDomainObject(consumer, ...)` stacks a consumer on every call** —
    `DomainObjectAdapter.addConsumer` doesn't de-duplicate (Ghidra 12.1 source),
    so calling it again with the same consumer leaks one that must be
    `release()`d separately. Open once and cache; see
    `GuiContext.refresh_programs` / `_own_programs`.

16. **Analysis outside the initial load needs its own transaction** — analyzers only
    write inside a transaction. GhidraProject's long-lived one covers the initial
    load, but `_take_ownership` releases it, after which analysis "succeeds" and
    creates nothing. `_run_analysis` opens one when no tool runs the analysis and none
    is open.

17. **Don't implement a `TaskMonitor` in Python for analysis** — analysis calls the
    monitor ~230k times a second and a JPype proxy call costs ~1.1 us (up to ~25%
    slower analysis). `GTaskMonitor` records messages but throws on
    `addCancelledListener`, which the decompiler-based analyzers call. Use
    `TaskMonitorAdapter(True)` and sample state from another thread (see
    `context._active_analyzer`).

18. **Functions can exist with no code behind them** — loaders create a one-byte
    placeholder function per function symbol, and only analysis disassembles behind
    it (`load --no-analyze` leaves them all that way). The decompiler decodes raw
    bytes, so `decompile` looks fine while every listing-based command (`disassemble`,
    `xrefs-from`, `basic-blocks`, raw `pcode`) silently sees nothing. Any new
    listing-based command should add `_no_code_warning()`. Don't detect them by
    `body_size == 1`: real one-byte functions (`RET` stubs) are common.

> For more detail on all gotchas plus the Ghidra API reference and session/daemon
> internals, read **`docs/internals.md`**.
