---
name: ghidra-rpc
description: >
  Reverse engineering assistant powered by Ghidra. Use for binary analysis,
  decompilation, vulnerability research, auditing compiled code, renaming symbols,
  annotating disassembly, cross-references, or any RE task - even without explicit
  mention of Ghidra.
---

# Ghidra RPC

A CLI daemon that exposes Ghidra reverse engineering capabilities over a local socket
(a Unix domain socket; token-authenticated loopback TCP on Windows).
You interact with it by running `ghidra-rpc` commands via the bash tool - every command
outputs JSON to stdout.

## Running Commands

**All `ghidra-rpc` commands must be run with `uv run` from the ghidra-rpc skill directory
(the directory containing this SKILL.md file):**
```bash
cd <skill-dir> && uv run ghidra-rpc <command> ...
```
After that `cd`, relative paths resolve against the skill directory, so pass **absolute
paths** to `load`, `--project` and `--json-file`.

## Prerequisites Check

Before using any commands, verify the setup:

1. **Is the daemon running?** Run `uv run ghidra-rpc status --project <path>`. If not running,
   the user needs to start it in a separate terminal: `uv run ghidra-rpc start --project /path/to/project.gpr`
   (blocking, human-only). The `--headless` flag skips the GUI. For non-blocking / automated
   startup use `start --detach --headless` or `restart --headless`. Both accept
   `--timeout SECS` (seconds to wait for the daemon to respond; for `start` it only applies
   with `--detach`; default: 60 s headless, 180 s GUI) and log daemon output to
   `/tmp/ghidra-rpc-<hash>.log` (`%LOCALAPPDATA%\ghidra-rpc\ghidra-rpc-<hash>.log`
   on Windows).
2. **GUI mode: verify the correct project is active.** The daemon passes the `--project` path
   directly to GhidraRun so Ghidra opens the requested project immediately. After
   `start --detach` (GUI mode), confirm the right project is loaded before issuing any
   analysis commands:
   ```bash
   uv run ghidra-rpc list-project-programs --project /path/to/project.gpr
   ```
   Cross-check the returned binary names against what you expect. If the names don't match
   (or a `warning` field appears in the response), stop and ask the user to open the correct
   project in Ghidra's Project window before proceeding.
3. **GUI mode: programs outside the project's root folder must be open in CodeBrowser.**
   The daemon sees programs open in any running tool plus every program in the project's
   root folder (which is where `load` puts them). A program in a project subfolder that
   isn't open in CodeBrowser is invisible and commands fail with "Binary not found"; use
   `list-project-programs` to see what's stored, then double-click it in Ghidra's Project
   window.
4. **Is `GHIDRA_INSTALL_DIR` set?** The daemon will fail loudly if this is missing.

Once the daemon is running, all commands below work automatically. If the daemon dies,
commands will attempt auto-restart from the saved session. A clean `stop` deletes that
session, so after it you need `start` (or `restart --headless`) again.

## Command Reference

Every command except `list-instances` and `stop --all` accepts `--project <path>` (or reads
`GHIDRA_RPC_PROJECT`).
All output is JSON. Exit code 0 = success, nonzero = error.
Examples below omit the `cd <skill-dir> && uv run` prefix.

**Result limits.** Listing commands stop at a default `--limit`: `symbols` 25; `xrefs-to`,
`xrefs-from` and `search-decompiled` 50; `strings`, `find-bytes` and `list-labels` 100;
`relocations`, `list-bookmarks`, `list-data-types`, `list-equates` and `functions-by-tag`
200; `basic-blocks`, `list-namespaces` and `version-track` 500; `pcode` 1000 ops. Most
report `total` or `truncated`; `version-track`'s `summary` counts everything, not just the
returned matches. `xrefs-to`, `xrefs-from`, `strings`, `basic-blocks` and
`list-namespaces` do not: when their `count` (`num_blocks`) equals the limit, assume the
list was cut and rerun with a higher `--limit`.

### Project Management

| Command | Description | Example |
|---------|-------------|---------|
| `ghidra-rpc start --project <gpr> [--headless] [--detach] [--timeout SECS] [--ghidra-install-dir DIR]` | Start daemon (blocking by default; `--detach` backgrounds it) | `ghidra-rpc start -p /tmp/re.gpr --headless --detach` |
| `ghidra-rpc stop --project <gpr>` | Stop the daemon (returns once it has saved and shut down). It first waits up to 90 s for a running command: `load`/`analyze` end early and keep partial analysis, sweeps like `decompile-all` fail with `DaemonStopping`, as do queued commands | `ghidra-rpc stop -p /tmp/re.gpr` |
| `ghidra-rpc status --project <gpr>` | Check if daemon is running | `ghidra-rpc status -p /tmp/re.gpr` |
| `ghidra-rpc list-instances [--all]` | List running daemons and their projects (`--all` also lists registered-but-dead ones); use it to find the `--project` of a daemon that is already up | `ghidra-rpc list-instances` |
| `ghidra-rpc stop --all` | Stop every running daemon | `ghidra-rpc stop --all` |
| `ghidra-rpc restart --project <gpr> [--headless] [--timeout SECS] [--ghidra-install-dir DIR]` | Restart daemon in background (`--headless` to override mode) | `ghidra-rpc restart -p /tmp/re.gpr --headless` |
| `ghidra-rpc list-binaries --project <gpr>` | List binaries loaded in daemon | `ghidra-rpc list-binaries -p /tmp/re.gpr` |
| `ghidra-rpc list-project-programs --project <gpr>` | List all programs stored in the project repo (reads project folder, not CodeBrowser live state; returns `warning` if the active Ghidra project doesn't match) | `ghidra-rpc list-project-programs -p /tmp/re.gpr` |
| `ghidra-rpc save [binary] --project <gpr>` | Save program(s) to disk (auto-save also runs after every write) | `ghidra-rpc save -p /tmp/re.gpr` |

`status` output: `{running, socket, mode, mode_source, project, binaries, busy}`. `binaries` is the
loaded-binary list when the daemon is running and idle, `null` when stopped or busy (one-shot
health check without a second `list-binaries` call). `mode_source` is `"running"` when the
daemon is live, `"session"` when the mode is from the saved session only (daemon died without
a clean `stop`), and `null` if no session exists (never started, or cleanly stopped).

`busy` is `null` when the daemon is idle, otherwise the command it is running:
`{cmd, binary, elapsed_s, waiting, progress}`. The daemon runs one command at a time, so
every other command queues behind a long one; `waiting` counts them. During analysis
`progress` is `{stage, message, functions, instructions}`: `stage` is `importing`,
`analyzing` or `saving`, `message` the analyzer running now, and the counts grow as analysis
finds code. `status` answers immediately even mid-analysis, so use it to tell a slow
command from a hung one.

`list-instances` output: `{instances: [{running, socket, project, mode, pid}], count}`.

### Loading & Analysis

| Command | Description | Example |
|---------|-------------|---------|
| `ghidra-rpc load <path> -p <gpr> [--no-analyze] [--analysis-timeout SECS]` | Import & analyze a binary | `ghidra-rpc load /usr/bin/target -p /tmp/re.gpr` |
| `ghidra-rpc analyze <binary> [--analysis-timeout SECS] [--address-min ADDR] [--address-max ADDR]` | Run auto-analysis on an already loaded binary (whole program, or only the given range) | `ghidra-rpc analyze target --address-min 0x401000 --address-max 0x40ffff` |
| `ghidra-rpc metadata <binary> -p <gpr>` | Binary metadata (arch, bits, format) | `ghidra-rpc metadata target -p /tmp/re.gpr` |

`load` flags:
- `--no-analyze` - skip auto-analysis entirely (fast). Nothing is disassembled: functions
  exist only as one-byte placeholders for the binary's symbols (see "Functions with no
  code" below). Run `analyze` later, or `define-code` on the parts you need.
- `--analysis-timeout SECS` - stop auto-analysis after the given wall-clock budget; the
  binary is saved with whatever analysis completed in time, and the result carries a
  `warning`.

`load` returns `{binary, short_name, analysis_complete}`, plus `already_loaded: true` when
the binary was loaded before (load never re-runs analysis then; a `warning` says to use
`analyze`).

`analyze` returns `{binary, completed, analysis_complete, range, elapsed_s,
functions_before, functions_after, instructions_before, instructions_after}`; `completed`
is false when `--analysis-timeout` or stopping the daemon ended it early. It re-runs Ghidra's analyzers from the start
(over the range, if given), so it also finishes an analysis that hit `--analysis-timeout`.

**Large binaries: analysis time grows fast with size.** Measured on one machine: a 1 MB
binary took ~30 s, a 4.4 MB one over 13 minutes, and a 76 MB one was still analyzing after
150 s with ~65k functions found. The CLI waits for the whole `load`/`analyze` (import,
analysis, save) and has no client-side timeout. Run it as a background job instead of
guessing a huge timeout for your shell.
While a command runs longer than 30 s, the CLI prints a progress line to **stderr** every
30 s (stdout stays pure JSON), e.g.
`[ghidra-rpc] load: still running after 4m30s - analyzing: Decompiler Switch Analysis, 23456 functions, 1201345 instructions`.
Read the background job's output, or run `status` (its `busy` field), to check progress.
A reply to `status` only proves the daemon process is alive (it answers even while
analysis runs). Progress shows as a changing analyzer name or growing counts. Some
analyzers run for minutes without changing either, so a long stretch with neither may be
slow or stuck, and these tools can't tell which. Bound the run with `--analysis-timeout`
and continue with `analyze` (on a range, if only part of the binary matters); to see what
a stuck analysis is doing, `jcmd <pid> Thread.print` (`list-instances` shows the pid).
Commands sent meanwhile wait for the load to finish; if one gives up first, its
`TimeoutError` message names what the daemon is busy with.

### Listing

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc functions <binary> [--offset N] [--limit N] [--address-min ADDR] [--address-max ADDR] [--with-body]` | List functions (paginated), without externals and thunks (`metadata`'s `num_functions` counts those too); `--address-min/max` for server-side range filter; `--with-body` adds body range fields and `has_code` (false for a function whose entry was never disassembled) | `{functions: [{name, address, signature[, body_min, body_max, body_size, has_code]}], count, total, offset}` |
| `ghidra-rpc imports <binary>` | List imports | `{imports: [{name, address, library}], count}` |
| `ghidra-rpc exports <binary>` | List exports | `{exports: [{name, address}], count}` |
| `ghidra-rpc relocations <binary> [--address ADDR] [--limit N]` | List relocation table entries | `{relocations: [{address, type, symbol, bytes, status}], count, total}` |
| `ghidra-rpc list-calling-conventions <binary>` | List valid calling convention names for the architecture | `{conventions: [str], default, count}` |

### Decompilation

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc decompile <binary> <func> [--timeout SECS]` | Decompile to pseudo-C (default **120 s**). A failed or timed-out decompile still has `ok: true`, with `c_code: null` and an `error` | `{name, address, signature, c_code[, error][, warning]}` |
| `ghidra-rpc basic-blocks <binary> <func> [--limit N]` | Get basic blocks (CFG) of a function; `num_blocks` and `edges` count only the returned blocks | `{name, address, blocks:[{start,end,size,instructions,successors,predecessors}], num_blocks, edges}` |
| `ghidra-rpc pcode <binary> <func> [--high] [--timeout SECS] [--limit N]` | Get P-code (Ghidra IR); raw or high SSA form (--high) | `{name, address, mode, ops:[{address,seq,opcode,output,inputs}], count, truncated}` |
| `ghidra-rpc search-decompiled <binary> <regex> [--class NAME] [--case-sensitive] [--limit N] [--max-scan N] [--address-min ADDR] [--address-max ADDR] [--timeout SECS] [--socket-timeout SECS]` | Regex-search decompiled C across many functions in one call (skips one-RPC-per-function `decompile`+grep loops) | `{matches:[{function,address,matching_lines:[{line,text}]}], count, functions_searched, functions_total, truncated, scanned_range:{min,max}, next_unscanned_address}` |

`<func>` can be a function name or hex address (e.g., `main` or `0x401000`). Names may be
namespace-qualified, as `symbols` prints them (`Net::Conn::open`); leading namespaces can be
left out (`Conn::open`). If a name fits several functions, or several labels where a label is
accepted (`set-comment`, `batch-set-comment`, `xrefs-to`, `xrefs-from`, `list-vtable`), the
error lists them with their qualified names and addresses; pass one of those instead.

**Addresses.** Every address in command output is `0x`-prefixed (`0x00101139`;
non-default spaces keep their qualifier: `EXTERNAL:0x00000001`, overlays `ov1::0x00001000`;
stack offsets stay `Stack[-0x10]`; `xrefs-to` shows `Entry Point` as the source of a reference
from outside the program). Pass them back verbatim. Only `0x`-prefixed input is
treated as an address — bare hex like `00101139` is a name query and will not match
auto-named `FUN_00101139`.

`search-decompiled` is especially useful on multidex Android projects, where `xrefs-to`
on a method only sees callers within the same DEX program (see the Android APK/DEX
section) — use it in place of a symbols+decompile+grep loop, e.g.
`search-decompiled app.apk targetF1 --class com::example::Foo`. `--max-scan` (default 5000)
caps how many functions get decompiled per call, so a search on a 50k+-function binary can't
run away; raise `--socket-timeout` (default 1800s) alongside it if you do widen the scan.

**Check coverage before concluding "no matches".** `truncated: true` means only
`scanned_range` was searched, not the whole binary. Resume with
`--address-min <next_unscanned_address>` (keeping the same `--address-max`, if any)
until `next_unscanned_address` is `null`.

### Search

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc find-bytes <binary> <pattern> [--limit N] [--address ADDR]` | Search for byte pattern with wildcards (e.g. `"55 8b ?? 83 ec"`); without spaces, only whole two-digit bytes | `{pattern, matches: [{address, context_hex}], count, truncated}` |
| `ghidra-rpc strings <binary> [query] [--limit N]` | Search strings (substring; omit the query to list all) | `{strings: [{address, value, type}], count}` |
| `ghidra-rpc symbols <binary> <query> [--limit N] [--offset N]` | Search symbols; exact names come first (with or without their namespace), then names starting with the query | `{symbols: [{name, address, type}], count, total}` |

`symbols` normalizes literal spaces and underscores as equivalent before matching, so a
query pasted straight from `strings` output (real spaces) still finds the corresponding
label even though Ghidra auto-generates labels from string content by turning each space
into `_` (and leaving every other character, including non-ASCII/CJK text, untouched).

Names Ghidra generates on the fly (`DAT_...`, `LAB_...`, `s_...`) are not stored symbols, so
`symbols` never finds them (`FUN_...` names it does). Look those up by address with
`list-labels <binary> <address>`.

### Cross-References

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc xrefs-to <binary> <target> [--limit N] [--all-binaries]` | Who references this? | `{xrefs: [{from_address, from_function, type}], count}` |
| `ghidra-rpc xrefs-from <binary> <target> [--limit N] [--no-stack]` | What does this reference? A function (name or entry address) scans its whole body; any other address or label lists only its own references. `--no-stack` hides `Stack[-0x...]` entries | `{xrefs: [{from_address, to_address, to_function, type}], count}` |

Ghidra's reference manager is per-binary: a call whose caller and target live in two
*different* loaded binaries is invisible to a single-binary `xrefs-to` lookup (most
commonly hit on multidex Android projects, where a method in one `classesN.dex` is
called from another, but this isn't DEX-specific — it applies to any project with more
than one binary loaded in the daemon). Pass `--all-binaries` to also search every other
currently loaded binary for a symbol with the same fully-qualified name and merge in
real callers found there; each merged entry carries a `binary` field so you can tell
which binary it came from.

### Navigation (GUI mode only)

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc goto <binary> <target> [function\|address]` | Navigate GUI | `{address, success}` |

### Memory & Disassembly

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc memory-map <binary>` | List all memory segments (name, address range, size, rwx flags, type) | `{segments: [{name, start, end, size, read, write, execute, volatile, initialized, type, source_name}], count}` |
| `ghidra-rpc write-bytes <binary> <address> <hex>` | Write raw bytes (max 4096) to an address. Fails over a disassembled instruction — `clear-data-range` it first, write, then `define-code` to disassemble the new bytes (or use `assemble` instead of writing bytes); data bytes write directly | `{address, length, hex, verified}` |
| `ghidra-rpc read-bytes <binary> <address> <length>` | Read raw bytes; LENGTH accepts decimal or `0x` hex | `{address, length, hex, hexdump}` |
| `ghidra-rpc read-pointers <binary> <address> <count> [--pointer-size N]` | Read COUNT pointers and resolve each to its symbol (vtables, import/jump tables, RTTI arrays). For an ARM Thumb function pointer (bit 0 set), `value` is the raw pointer and `target_address` the function | `{address, count, pointer_size, endian, pointers:[{index, offset, slot_address, value, target_address, target_name, target_kind}]}` |
| `ghidra-rpc list-vtable <binary> <address> [--count N] [--pointer-size N]` | Dump a C++ vtable's slots as resolved methods; ADDRESS may be a symbol name. Without `--count`, stops at the next vftable symbol / first non-function pointer (see `stopped_reason`) | `{vtable_address, symbol, count, pointer_size, stopped_reason, slots:[{index, offset, slot_address, target_address, target_name, target_kind}]}` |
| `ghidra-rpc disassemble <binary> <address> [--count N] [--with-instructions]` | List N instructions already defined in the listing (default 20; read-only); returns `listing` text, which already carries address/bytes/mnemonic/operands/comment — pass `--with-instructions` only when you need the machine-parseable array (~4× the output). An address inside an instruction starts at the next one (`warning` field); undefined bytes, data or unmapped addresses are an error saying which, and what to run | `{address, count, listing[, instructions][, warning]}` |
| `ghidra-rpc define-code <binary> <address> [--end ADDR]` | Disassemble undefined bytes, following control flow (Ghidra's Disassemble / D key); `--end` stops flow past ADDR. Recomputes the body of every function whose entry lands in the new code, fixing one-byte placeholders. Does not run analysis (use `analyze --address-min/--address-max`) | `{address, end, instructions, ranges, range_count, functions_updated:[{name, address, old_size, size}], bad_instructions, already_code[, warning]}` |
| `ghidra-rpc assemble <binary> <address> <instr> [<instr> ...]` | Assemble instruction text at address (Ghidra SLEIGH assembler). An address inside an existing instruction is an error; `warning` when the new code ends inside one, leaving its last bytes undefined (pad with `NOP`) | `{address, bytes_written, hex, instructions:[{address,bytes,mnemonic,operands,length}], warning?}` |

### Modifications

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc create-function <binary> <address> [--name NAME]` | Create a function at an address (auto-detects body from flow). Undefined bytes at the address are disassembled first (`disassembled` counts the instructions); bytes that don't decode, or sit in a non-executable block, are an error | `{name, address, size, body, disassembled}` |
| `ghidra-rpc delete-function <binary> <target>` | Remove a function definition (its instructions and bytes stay in the listing) | `{address, name, deleted}` |
| `ghidra-rpc rename-function <binary> <target> <new_name> [--namespace NS]` | Rename function; `--namespace` moves it into a namespace | `{address, old_name, new_name, verified[, old_namespace, new_namespace]}` |
| `ghidra-rpc rename-symbol <binary> <address> <new_name> [--create]` | Rename symbol; `--create` makes a new label if none exists | `{address, old_name, new_name, created, verified}` |
| `ghidra-rpc create-label <binary> <address> <name>` | Create-or-rename a label at any address (upsert) | `{address, name, old_name, action, created, verified}` |
| `ghidra-rpc set-comment <binary> <address> --comment <text> [--type TYPE]` | Set comment at a `0x` address, or at a function or label given by name (comment text is `--comment`, matching `set-bookmark`) | `{address, comment_type, comment, verified}` |
| `ghidra-rpc batch-rename <binary> --json \|--json-file FILE [--mode function\|label]` | Rename 40+ functions/labels in one transaction; per-item error reporting | `{results:[{ok, index, address, old_name, new_name}], count, ok_count, error_count}` |
| `ghidra-rpc batch-set-comment <binary> --json \|--json-file FILE` | Set comments at many addresses in one transaction | `{results:[{ok, index, address, comment_type, comment}], count, ok_count, error_count}` |
| `ghidra-rpc set-signature <binary> <target> <signature>` | Set function signature | `{address, old_signature, new_signature, verified}` |
| `ghidra-rpc set-data-type <binary> <address> <type>` | Define data type in listing | `{address, data_type, length, value}` |
| `ghidra-rpc retype-variable <binary> <func> <variable> <type> [--timeout SECS]` | Retype decompiler variable | `{function, variable, old_type, new_type, verified}` |
| `ghidra-rpc rename-variable <binary> <func> <variable> <new_name> [--timeout SECS]` | Rename decompiler variable | `{function, variable, new_name, verified}` |
| `ghidra-rpc batch-edit-variable <binary> <func> --json \|--json-file FILE [--timeout SECS]` | Rename and/or retype many locals in ONE decompiler snapshot — avoids the auto-name renumbering that breaks chained single edits. Each op: `{variable\|storage, new_name?, data_type?}` (identify by name or storage string; at least one of new_name/data_type) | `{function, results:[{ok, index, variable, storage, old_name, new_name, old_type, new_type, verified}], count, ok_count, error_count, verified_count}` |
| `ghidra-rpc set-calling-convention <binary> <target> <convention>` | Change a function's calling convention | `{address, name, old_convention, new_convention, verified}` |
| `ghidra-rpc set-thunk <binary> <thunk> <target>` | Mark a function as a thunk (forwarding wrapper) | `{thunk_address, thunk_name, target_address, target_name, verified}` |
| `ghidra-rpc set-flow-override <binary> <address> <override>` | Override instruction flow type (NONE/BRANCH/CALL/CALL_RETURN/RETURN) | `{address, override, old_override, verified}` |
| `ghidra-rpc get-processor-context <binary> <address> [--register REG]` | Inspect ISA context register values (e.g. TMode on ARM) | `{address, registers:{name:value}}` |
| `ghidra-rpc set-processor-context <binary> <address> <register> <value> [--end ADDR]` | Set ISA context register over a range — fixes ARM Thumb mis-classification | `{address, end, register, value, verified}` |
| `ghidra-rpc create-namespace <binary> <name> [--parent NS]` | Create or look up a namespace | `{name, path, id, created}` |
| `ghidra-rpc list-namespaces <binary> [--limit N]` | List all namespaces with symbol counts | `{namespaces:[{name,path,id,type,symbol_count}], count}` |

Comment types: `plate`, `pre`, `post`, `eol` (default), `repeatable`.

Signature input is sanitised automatically: trailing semicolons are stripped,
whitespace is trimmed, and inline calling conventions (`__thiscall`, `__fastcall`,
`__stdcall`, `__cdecl`, `__vectorcall`, `__pascal`) are extracted from the string
and applied via the proper Ghidra API. So you can paste a C prototype directly
(e.g. `void __thiscall Foo::Bar(int x);` works without manual cleanup).

Type expressions for `set-data-type`, `retype-variable`, and struct field types:
- Built-ins: `byte`, `char`, `int`, `uint`, `short`, `long`, `float`, `double`, `void`, `pointer`, `string`, `unicode` (UTF-16), `unicode32`; `long` and pointers take the program's size
- C spellings: `unsigned int`, `long long`, `unsigned char`, …; `uint8_t`…`int64_t`, `size_t`, `intptr_t`, … (the program's own typedef if it has one). `const`, `volatile` and a leading `struct`/`union`/`enum` are ignored
- Pointer: `char *`, `void *`, `int **`
- Array: `char[11]`, `int[4]`, `int[2][3]` (C order)
- Any type in the program's data type manager by name or path: `MyStruct`, `/POSIX/size_t`

**Order of operations — set signatures/types before naming locals.** Each of
`set-signature`, `set-data-type`, `retype-variable`, and `rename-variable` re-runs the
decompiler, which re-numbers the remaining auto-named locals (`uVar1`, `dVar2`, …). So
chaining single-variable edits is fragile: after renaming `dVar1`, the old `dVar2` may
now be `dVar1`. Do all signature/`this`-typing first, then name locals — or, better, use
`batch-edit-variable` to apply every rename **and** retype against a single decompiler
snapshot in one call (it also lets you address a variable by its stable `storage` string
instead of the volatile auto name).

### Bookmarks

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc set-bookmark <binary> <address> [--type TYPE] [--category CAT] [--comment TEXT]` | Create/update a bookmark at an address | `{address, type, category, comment, action}` |
| `ghidra-rpc list-bookmarks <binary> [--type TYPE] [--category CAT] [--address ADDR] [--limit N]` | List bookmarks (all, by type, category, or at address) | `{bookmarks: [{address, type, category, comment}], count, total}` |
| `ghidra-rpc remove-bookmark <binary> <address> [--type TYPE] [--category CAT]` | Remove a bookmark at an address | `{address, type, removed}` |

Bookmark types: `Note` (default), `Warning`, `Error`, `Info`, `Analysis`.

`--category` is a case-insensitive substring filter. On heavily auto-analyzed binaries
(large native programs, and especially DEX/Dalvik — 50k+ functions is normal), Ghidra
generates many `Analysis`-type bookmarks (commonly category `Address Table`) that can
bury a handful of your own; filter them out with `--category` (or `--type` to isolate
your own type, e.g. `Note`) instead of paging through the unfiltered list.

Bookmarks are visible in the Ghidra GUI's Bookmarks window. Use them to
persistently mark interesting locations, track analysis progress, or flag
findings for human review.

### Function Tags

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc tag-function <binary> <target> --tag TAG` | Add a tag to a function for classification | `{address, name, tag, all_tags}` |
| `ghidra-rpc untag-function <binary> <target> --tag TAG` | Remove a tag from a function | `{address, name, tag, removed, all_tags}` |
| `ghidra-rpc list-tags <binary>` | List all defined tags with use counts | `{tags:[{name,count}], count}` |
| `ghidra-rpc functions-by-tag <binary> --tag TAG [--limit N]` | List functions with a specific tag | `{tag, functions:[{name,address,signature}], count, total}` |

Tags are string labels (e.g. `crypto`, `vuln-sink`, `analyzed`, `needs-review`)
visible in Ghidra's Function Tags window. Use them to classify functions
and track analysis progress.

### Data-Type Authoring

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc create-struct <binary> <name> TYPE FIELD [TYPE FIELD ...] [--if-not-exists\|--or-replace]` | Create a named struct; `--if-not-exists` is idempotent, `--or-replace` redefines it in place: fields, applied data and signatures using it follow the new definition (if that fails, the old one is kept). A larger type grows only into undefined bytes: `warning` names the struct fields and applied data left at the old length | `{name, path, size, fields:[...], already_existed, warning?}` |
| `ghidra-rpc create-struct <binary> <name> --field OFFSET TYPE NAME [--field ...]` | Create a struct laying fields at explicit byte offsets (OFFSET is decimal or 0x hex); gaps between fields are auto-padded with undefined bytes (no manual pad fields). Overlaps are rejected. | `{name, path, size, fields:[...], already_existed}` |
| `ghidra-rpc create-union <binary> <name> TYPE FIELD [TYPE FIELD ...] [--if-not-exists\|--or-replace]` | Create a named union; all fields share offset 0; flags as in `create-struct` | `{name, path, size, fields:[...], already_existed, warning?}` |
| `ghidra-rpc modify-struct <binary> <struct_name> --field-offset N\|--field-name NAME [--new-type TYPE] [--new-name NAME] [--new-comment TEXT]` | Retype, rename, or re-comment a struct field (`--field-offset` is decimal or 0x hex). A wider type needs undefined bytes after the field; it never overwrites the next one | `{name, path, size, fields:[...], modified_field:{...}}` |
| `ghidra-rpc clear-data-range <binary> <start> <end>` | Reset inclusive byte range to undefined | `{start, end, cleared}` |
| `ghidra-rpc apply-data-type-range <binary> <start> <end> <type> [--clear]` | Stamp a type repeatedly across an inclusive range; `--clear` clears the region atomically before stamping | `{start, end, data_type, type_size, applied_count, cleared[, errors]}` |
| `ghidra-rpc list-labels <binary> <address> [--end ADDR] [--limit N]` | List symbols at an address or in a range, including data type at each location. With `--end`, only stored primary symbols (no auto-generated `DAT_`/`LAB_` names) | `{labels:[{address,name,type,source,is_primary,data_type,data_length}], count, total}` |
| `ghidra-rpc create-enum <binary> <name> NAME VAL [NAME VAL ...] [--size 1\|2\|4\|8] [--if-not-exists\|--or-replace]` | Create a named enum in the DTM; flags as in `create-struct` | `{name, path, size, values:[{name,value}], already_existed, warning?}` |
| `ghidra-rpc modify-enum <binary> <name> [--add NAME:VAL ...] [--remove NAME ...]` | Add/remove individual entries from an existing enum; removing a name it doesn't have is an error | `{name, path, size, values:[{name,value}]}` |
| `ghidra-rpc set-equate <binary> <addr> <equate_name> <value> [--operand-index N] [--enum-path PATH]` | Attach a named scalar constant to an instruction operand (index 1 by default; 0 for defined data); auto-links to enum if found. Fails if the operand doesn't contain the value, listing the scalars that are there | `{address, operand_index, equate_name, value, enum_linked, verified}` |
| `ghidra-rpc list-equates <binary> [address] [--limit N]` | List all equates in the program or only those applied at an address | `{equates:[{name,value[,operand_index,address]}], count, total}` |
| `ghidra-rpc list-data-types <binary> [--category CAT] [--query SUBSTR] [--limit N]` | List types in the DTM; category: struct, enum, union, typedef, pointer, array, other, all | `{data_types:[{name,path,category,size}], count, total}` |

### Version Tracking & Diff

| Command | Description | Output shape |
|---------|-------------|--------------|
| `ghidra-rpc version-track <old> <new> [--changed-only] [--limit N] [--min-similarity F] [--include-data] [--socket-timeout SECS]` | Match functions between two versions; find what changed. Results deduplicated per source function. | `{matched:[{source_name,source_address,destination_name,destination_address,similarity,confidence,type,status,correlator}], unmatched_source, unmatched_destination, summary:{source_functions_total, changed_functions, identical_functions, ...}}` |
| `ghidra-rpc function-diff <bin1> <func1> <bin2> <func2> [--mode decompile\|disassembly] [--timeout SECS]` | Unified diff of a function between two versions, written with bin1's auto-generated names and addresses (`FUN_*`, `DAT_*`, `local_*`, `iVar*`) so renumbering and relocation don't show; a trailing `'` marks a new name that clashes with one of bin1's. `assumed_equal` lists the functions/addresses that were paired by position only (including an address used by both but holding different bytes): `is_identical` does not mean those are the same, so check them. Callees with the same real name are taken as the same | `{binary1, func1, func1_address, binary2, func2, func2_address, mode, is_identical, assumed_equal:[{name1, name2}], diff, raw_code1, raw_code2}` |
| `ghidra-rpc match-function <bin1> <func> <bin2> [--threshold F] [--socket-timeout SECS]` | Find best match for a function in another binary using BSim + correlators | `{source:{name,address}, candidates:[{name,address,similarity,confidence,correlator}], count}` |
| `ghidra-rpc decompile-all <binary> [--limit N] [--offset N] [--timeout SECS] [--socket-timeout SECS]` | Bulk decompile all functions; for export and external diff tools | `{functions:[{name,address,signature,c_code}], count, total, offset, errors}` |

`decompile-all`'s default `--socket-timeout` (1800s) assumes a bulk sweep can take much
longer than any single function's `--timeout`; raise it further for binaries with tens of
thousands of functions (e.g. large DEX/APK programs).

`version-track` and `match-function` are headless-only and need two different loaded
binaries; their `--socket-timeout` defaults to 1800s.

For the full patch-diff workflow see `docs/flows/patch-analysis.md`.

## Error Handling

Error responses look like:
```json
{"id": "...", "ok": false, "error": "ValueError", "message": "Function 'foo' not found. ..."}
```

Common errors:
- **DaemonNotRunning**: Daemon isn't started. Tell the user to run `ghidra-rpc start`.
- **TimeoutError**: No reply in time. The message says if the daemon is busy with another
  command (e.g. a long `load`); the request stays queued and still runs when that finishes.
- **ValueError**: Bad argument (ambiguous name, invalid address). The message usually tells
  you what to do - e.g., use a more specific name or an address.
- **RuntimeError**: Ghidra-level error. For GUI-only commands in headless mode, the error
  says so explicitly.

**All CLI output is JSON, including usage errors.** A malformed invocation (unknown
option, invalid `--type` choice, unknown subcommand, missing required argument) is also
reported as `{"ok": false, "error": "...", "message": "..."}` on stdout, with a nonzero
exit code — never a plain-text Click usage string. Scripted callers can always
`json.loads()` stdout unconditionally, without special-casing argument errors.

## Write Operations & Persistence

Write operations (rename-function, rename-symbol, create-label, create-function, define-code, analyze, delete-function, set-comment, batch-rename, batch-set-comment, set-signature, set-data-type, retype-variable, rename-variable, batch-edit-variable, set-calling-convention, set-thunk, set-flow-override, set-processor-context, create-struct, create-union, modify-struct, create-enum, modify-enum, set-equate, set-bookmark, remove-bookmark, clear-data-range, apply-data-type-range, write-bytes, assemble, tag-function, untag-function, create-namespace)
use Ghidra transactions internally. **Every write is automatically saved to the project
database on disk** after the transaction commits, so changes survive daemon restarts and
are visible when the project is reopened in the Ghidra GUI.

Most single-item edits (`rename-function`, `rename-symbol`, `create-label`, `set-comment`,
`set-signature`, `retype-variable`, `rename-variable`, `set-calling-convention`, `set-thunk`,
`set-flow-override`, `set-equate`, `set-processor-context`, `write-bytes`, and each
`batch-edit-variable` result) include a `verified` boolean that confirms the change was read
back after committing. `verified: false` also prints a warning on stderr. For `set-signature`
it means Ghidra kept a different type, name or calling convention than you asked for (compare
`new_signature`).
Leave `this` out of a `__thiscall` signature: Ghidra adds it and picks its type (`void *` in a
namespace made with `create-namespace`).

You can also save explicitly at any time:
```bash
ghidra-rpc save              # saves all loaded programs
ghidra-rpc save <binary>     # saves one program
```

On clean shutdown (`stop`, or Ctrl+C in the daemon's terminal), all programs are saved
automatically.

## Patch / Diff Analysis Quick Start

```bash
# 1. Load both versions
ghidra-rpc load /path/to/binary_v1 -p project.gpr
ghidra-rpc load /path/to/binary_v2 -p project.gpr

# 2. Find changed functions (summary counts all changes; matched list is filtered)
ghidra-rpc version-track binary_v1 binary_v2 --changed-only

# 3. Diff a specific changed function
ghidra-rpc function-diff binary_v1 <func> binary_v2 <func>
```

Full workflow — correlator details, unmatched analysis, bulk decompile:
read `docs/flows/patch-analysis.md`.

## Android APK / DEX Analysis

Ghidra has **built-in** APK and DEX support (Dalvik processor + FileFormats
loaders) — no extension install needed. `load` a `.dex` or `.apk` directly and
the usual commands (`decompile`, `functions`, `strings`, `xrefs-*`, …) work on
the Dalvik program, which decompiles to Java-like pseudocode. Note the
**multi-dex caveat**: `load app.apk` imports only the primary `classes.dex`.

For the full workflow — multi-dex extraction, class-qualified `::` symbols and
ambiguous methods, the DEX string-vs-`xrefs-to` gotcha, minified apps, and
manifest/`.so` extraction — read `docs/flows/android-apk.md`.

## Typical Workflow

1. User starts daemon: `cd <skill-dir> && uv run ghidra-rpc start --project /path/to/project.gpr --headless`
   For automation / non-blocking start: `uv run ghidra-rpc start --project /path/to/project.gpr --headless --detach`
2. Load binary: `uv run ghidra-rpc load /path/to/binary -p /path/to/project.gpr`
   Response includes `short_name` (usable alias in all subsequent commands).
   (add `--no-analyze` to skip analysis, `--analysis-timeout SECS` to cap it; for a large
   binary run it as a background job and check `status`, see Loading & Analysis)
3. Get overview: `metadata`, `functions`, `imports`, `exports`
4. Investigate: `decompile` interesting functions, `xrefs-to` to trace callers
5. Annotate: `rename-function`, `set-comment` to document findings
6. Search: `strings` for hardcoded values, `symbols` for specific patterns

## FAQ / Common Gotchas

**`create-label` properly replaces DEFAULT (auto-analysis) symbols**:
`create-label` creates a USER_DEFINED label and sets it as the primary symbol at the
address. If a DEFAULT symbol (e.g. `DAT_00418138`) already exists, it is demoted to
secondary. The decompiler will then use the new name. `rename-symbol` renames in
place but requires an existing symbol; `create-label` is preferred for annotating
addresses regardless of existing symbols.

**Annotating an address with no existing symbol** (`rename-symbol` fails with "No symbol found"):
`rename-symbol` requires a symbol to already exist at the address. Auto-analysis only
places `DAT_` symbols where it detects data; inside arrays or dense struct regions
many addresses have no symbol. Use `create-label` instead - it creates a new USER_DEFINED
label if none exists, or renames the existing one:
```bash
ghidra-rpc create-label <binary> 0x0040e4ac topPtrErrorMsg
```
You can also add `--create` to `rename-symbol` for the same upsert behaviour.

**Defining and applying a struct across a memory region**:
Full workflow to stamp a struct across a repeated data table:
```bash
# 1. Create the struct type in the DTM (--if-not-exists makes the call idempotent)
ghidra-rpc create-struct binary ErrorEntry int errorNumber "char *" ptrErrorMsg --if-not-exists

# 2. Stamp the struct across the range with --clear to atomically clear + apply
#    (23 × 8-byte ErrorEntry structs, both endpoints inclusive)
ghidra-rpc apply-data-type-range binary 0x0040e4a8 0x0040e55f ErrorEntry --clear
```
After this, each address `0x0040e4a8`, `0x0040e4b0`, ... has type `ErrorEntry`.
Without `--clear`, `apply-data-type-range` skips positions where existing data
conflicts and reports them in the `errors` list. Use `clear-data-range` first if
you need finer control over which region is cleared.

**Discovering what labels exist at an address or range**:
```bash
# Single address
ghidra-rpc list-labels binary 0x0040e4a8

# Range
ghidra-rpc list-labels binary 0x0040e4a8 --end 0x0040e55f --limit 50
```

**Using the binary name after `load`**:
`load` returns both a full key (`binary`) with a hash suffix and a `short_name`
(the original filename). Use `short_name` in all subsequent commands - it works
because commands match binary names by substring:
```bash
# Load response: {"binary": "/WinHelloCPP.exe-85cbcc", "short_name": "WinHelloCPP.exe", ...}
ghidra-rpc decompile WinHelloCPP.exe main        # short_name works
ghidra-rpc decompile WinHelloCPP main            # even without extension, if unambiguous
```
If two binaries share the same stem, use the full key to disambiguate.

**Trailing semicolons in signatures**: Ghidra's parser rejects C prototypes that end
with `;`. ghidra-rpc strips trailing semicolons automatically, so you can paste verbatim.

**`list-binaries` is missing a program in GUI mode**: The daemon sees programs open in a
running tool plus those in the project's root folder. For a program in a subfolder, use
`list-project-programs` to find it, then open it in CodeBrowser from the Project window.

**Daemon log file**: When started in the background (`start --detach` or `restart`),
logs are written to `/tmp/ghidra-rpc-<hash>.log` — same directory and stem as the
daemon endpoint, so on Windows that is
`%LOCALAPPDATA%\ghidra-rpc\ghidra-rpc-<hash>.log`. If the daemon fails to start or
become responsive, check that file first:
```bash
tail -50 /tmp/ghidra-rpc-*.log
```
The timeout error message always prints the exact log path, on every platform.

**`GHIDRA_INSTALL_DIR` not found after backgrounding**: Environment variables may be
lost when daemonising (nohup, cron, systemd units, etc.). Fix options, in order of preference:
1. Pass `--ghidra-install-dir /path/to/ghidra` to `start` or `restart` - the value is
   persisted in the session file and reused by auto-restart and `restart` for as long as
   that session exists. A clean `stop` deletes the session, so the next `start` takes the
   flag or env var afresh — that is how you switch to a different Ghidra version
   (`restart --ghidra-install-dir NEW` also overrides it).
2. Export `GHIDRA_INSTALL_DIR` in your shell profile (`~/.bashrc`, `~/.zshrc`) so it
   survives login sessions.
3. Use `start --detach --headless` from the same terminal where the env var is set.

**Session file location**: By default the session file (`.ghidra-rpc-<hash>.json`) is
written alongside the `.gpr` project file, keeping all state self-contained. To use a
custom directory (e.g. a shared location or a RAM-disk), set `GHIDRA_RPC_STATE_DIR`:
```bash
export GHIDRA_RPC_STATE_DIR=/tmp/ghidra-sessions
```

**Changes not visible in the Ghidra GUI**: Make sure you open the project copy
(e.g. `basic_code-501243` in the Project window), not the raw binary via File → Open.
Also ensure you are not running two separate Ghidra instances on the same project
(causes lock conflicts). Changes made by ghidra-rpc are auto-saved to disk and will
be visible the next time the program is opened in the GUI.

**`restart` without a prior session**: Pass `--headless` so `restart` can create
a fresh headless session instead of requiring a prior `start`.

**Decompiler timeout on certain functions**: Some functions trigger expensive
decompiler analysis paths and time out even with simple assembly. Use
`decompile --timeout 300` (or higher) for stubborn functions. The default timeout
is **120 s** for `decompile` and **60 s** for the other commands that decompile
(`retype-variable`, `rename-variable`, `batch-edit-variable`, `pcode --high`,
`function-diff`, and per function in `decompile-all` and `search-decompiled`).

**`decompile` returns bad-instruction warnings**:
Output like *"Bad instruction data"* or `halt_baddata()` means the bytes don't decode in
the current processor mode, or aren't code. `pcode --high` is no way around it: it runs the
same decompile and stops at the same place. On ARM the usual cause is Thumb code decoded
as ARM; fix it with `set-processor-context` (see below). Otherwise check the bytes with
`disassemble` and `read-bytes`.

**`disassemble` starts from the wrong address**:
If `disassemble` is called in the middle of an instruction, the listing starts at
the next instruction and the response includes a `warning` field naming the
instruction the address falls in. Any other address without an instruction is an
error saying what is there (undefined bytes, defined data, no memory).

**Functions with no code (one-byte placeholders)**:
Loaders create a function for every function symbol, but only analysis disassembles
the code behind it. After `load --no-analyze` (or where analysis never reached some
code), such a function has a one-byte body and no instructions. `decompile` still
works (the decompiler decodes raw bytes) and adds a `warning`; `disassemble` errors;
`xrefs-from`, `basic-blocks` and raw `pcode` return nothing plus a `warning`.
`functions --with-body` marks them `has_code: false` (`body_size` alone can't tell them
from a real one-byte function such as a lone `RET`). Fix one function with
`define-code` (it also disassembles everything reachable from it); fix everything with
`analyze`:
```bash
ghidra-rpc define-code binary 0x00101462          # disassemble main + its callees
ghidra-rpc analyze binary --address-min 0x00101000 --address-max 0x00101fff   # references, new functions
ghidra-rpc analyze binary                         # or the whole program
```
Do not reach for an external disassembler for bytes that are merely undefined:
`define-code` puts them in the listing, where renames, comments and xrefs keep working.

**ARM Thumb mis-classification — `set-processor-context` is the fix**:
When ARM auto-analysis classifies Thumb code as data, the listing disassembler
decodes it as 32-bit ARM (TMode=0) and produces garbage. The full recovery
workflow:
```bash
# 1. Diagnose: check TMode at the affected address
ghidra-rpc get-processor-context binary 0x03288100 --register TMode
# Result: {"address": "0x03288100", "registers": {"TMode": 0}}  ← TMode 0 is the problem

# 2. Clear the bad data/code classification
ghidra-rpc clear-data-range binary 0x03288100 0x032883ff

# 3. Set Thumb mode for the range
ghidra-rpc set-processor-context binary 0x03288100 TMode 1 --end 0x032883ff

# 4. Re-disassemble from the entry point (flow stays inside the range)
ghidra-rpc define-code binary 0x03288100 --end 0x032883ff

# 5. Verify the listing now shows Thumb-2 instructions
ghidra-rpc disassemble binary 0x03288100 --count 20

# 6. Create the function, if none exists there (define-code already fixed
#    the body of a function whose entry it disassembled)
ghidra-rpc create-function binary 0x03288100
```
If `create-function` fails because a bad stub still exists at the address,
use `delete-function` first to remove it.

**Bad stubs blocking re-creation — use `delete-function`**:
If `create-function 0x03288103` (wrong parity) left a stub, and now
`create-function 0x03288102` (correct address) fails with *"already exists at
overlapping address"*, delete the bad stub first:
```bash
ghidra-rpc delete-function binary 0x03288103
ghidra-rpc create-function  binary 0x03288102
```

**Batch rename / comment 40+ functions without round-trip overhead**:
Use `batch-rename` and `batch-set-comment` to apply many annotations in a single
server round-trip and Ghidra transaction:
```bash
# Rename functions from a JSON file
ghidra-rpc batch-rename binary --json-file renames.json

# Or inline
ghidra-rpc batch-rename binary --json \
  '[{"target":"sub_401234","new_name":"init_uart"},{"target":"0x400200","new_name":"isr_handler"}]'

# Label-mode (symbol/label rename by address)
ghidra-rpc batch-rename binary --mode label --json \
  '[{"address":"0x0333afcc","new_name":"g_debugStr"}]'

# Batch comments
ghidra-rpc batch-set-comment binary --json \
  '[{"address":"0x03288102","comment":"Thumb ISR entry","comment_type":"plate"}]'
```
All items that succeed are committed in one transaction; failed items are
reported per-item in `results[].ok=false` and do not roll back the successes.

**Concurrent write operations are serialised**: The daemon serialises all command
handler invocations internally to prevent Ghidra transaction conflicts. You do
not need to serialize write commands externally — parallel writes are queued
automatically. This is slightly slower than concurrent execution but eliminates
silent partial failures.

## Reporting Bugs and Missing Features

While using ghidra-rpc you may encounter bugs, errors, or missing capabilities.
**Please report them** - real-world usage drives continuous improvement.

At the end of any analysis session where you hit a problem, save a brief report:

```bash
cat > /tmp/ghidra-rpc-issues-$(date +%Y%m%d-%H%M%S).md << 'EOF'
## ghidra-rpc Issue Report

**Binary:** <name of binary analysed>

### Bugs encountered
<!-- Describe: command used, error message / unexpected output, expected behaviour -->

### Missing features
<!-- Describe what you needed but couldn't do with the current command set -->

### Suggestions
<!-- Any UX improvements or new commands that would have helped -->
EOF
```

Then inform the user:
> "I saved a ghidra-rpc issue report to `/tmp/ghidra-rpc-issues-<timestamp>.md`.
>  If you'd like to submit it, run: `cat /tmp/ghidra-rpc-issues-*.md`"

The report is written to `/tmp` so it stays local to the machine and is lost on reboot -
it is never sent anywhere automatically. On Windows write it to `%TEMP%` instead; the
snippet above is bash, so adapt it to the shell you are actually running.

## Further Documentation

For detailed guidance on specific workflows:
- **Installation & setup**: read `docs/install.md`
- **Quick start tutorial**: read `docs/quickstart.md`
- **Troubleshooting**: read `docs/troubleshooting.md`
- **Binary audit workflow**: read `docs/flows/binary-audit.md`
- **Vulnerability research**: read `docs/flows/vulnerability-research.md`
- **Patch/diff analysis**: read `docs/flows/patch-analysis.md`
- **Android APK / DEX analysis**: read `docs/flows/android-apk.md`
