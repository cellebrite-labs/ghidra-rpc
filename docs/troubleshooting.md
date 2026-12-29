# Troubleshooting

## GHIDRA_INSTALL_DIR Not Set

**Symptom**: Daemon fails to start with "GHIDRA_INSTALL_DIR environment variable is not set"

**Fix**: Set the environment variable to your Ghidra installation:
```bash
export GHIDRA_INSTALL_DIR=/opt/ghidra_11.3
```
This must be set in the terminal where the daemon runs.

## JVM Out of Memory on Large Binaries

**Symptom**: Analysis hangs or crashes with Java heap space errors.

**Fix**: Increase JVM heap size before starting:
```bash
export _JAVA_OPTIONS="-Xmx8g"
ghidra-rpc start --project /tmp/project.gpr --headless
```
For very large binaries (>100MB), 8GB or more may be needed.

## Stale Socket File

The daemon normally removes its socket on shutdown; if it's killed (SIGKILL, power loss)
the socket file `/tmp/ghidra-rpc-XXXXXXXX.sock` may remain. No manual cleanup is needed:
`status` reports it as not running, and the next `start` replaces the leftover file before
binding.

On Windows the equivalent file is the endpoint descriptor recording the daemon's
loopback port and auth token, at
`%LOCALAPPDATA%\ghidra-rpc\ghidra-rpc-XXXXXXXX.sock`. Unlike `/tmp`, that directory is
not cleared on reboot, so a descriptor left behind by a killed daemon persists — but it is
handled the same way: the next command finds the recorded port dead and restarts the
daemon, which rewrites the descriptor with a fresh port and token.

## macOS Framework Python Issue

**Symptom**: GUI mode crashes immediately on macOS with AWT or Swing errors.

**Cause**: Ghidra's GUI needs macOS "framework Python" for proper Swing integration. The
daemon attempts to re-exec into framework Python automatically, but this can fail if:
- You're using a non-standard Python install
- The framework Python path doesn't exist

**Fix**: Try running with the system Python or a framework-aware install:
```bash
/usr/bin/python3 -m ghidra_rpc.cli start --project /tmp/project.gpr
```

Or use headless mode, which doesn't need framework Python:
```bash
ghidra-rpc start --project /tmp/project.gpr --headless
```

## GUI Restart Reports Timeout (or `ok: true` With Warning)

**Symptom**: `ghidra-rpc restart` in GUI mode returns a response with a `warning` field
instead of a clean `{"status": "restarted"}`.

**Cause**: GUI startup (JVM boot → Ghidra window → project open) routinely takes 60–120 s
or more on a cold machine.

**Behaviour**: `restart` waits up to **180 s** in GUI mode (60 s headless). If the socket
becomes responsive within that window you get
`{"ok": true, "result": {"status": "restarted", "socket": ...}}`. If
the daemon starts listening but has not yet responded to a ping within 180 s, you get:
```json
{"ok": true, "result": {"status": "started", "warning": "Daemon started but did not become fully responsive within 180 s …"}}
```
The daemon **is** running — simply retry your first command in a few seconds.

**Override the timeout** if your machine is especially slow:
```bash
ghidra-rpc restart --project /tmp/re.gpr --timeout 300
```

**If the response is `ok: false` with `RestartTimeout`** (socket file does not exist),
the background process failed to start. Check the log file whose path is printed in the
error message.

## GUI Not Appearing

**Symptom**: `ghidra-rpc start` without `--headless` seems to hang, no Ghidra window.

**Possible causes**:
1. **No display**: Running over SSH without X11 forwarding. Use `--headless` or set up X11.
2. **Wayland issues**: Some Wayland compositors don't work well with Java Swing. Try:
   ```bash
   export _JAVA_AWT_WM_NONREPARENTING=1
   ```
3. **Slow startup**: Ghidra's GUI can take 30-60 seconds to appear on first run. Check
   the daemon's stderr output for progress.

## Connection Timeout

**Symptom**: A command fails with `TimeoutError` after waiting, or other commands block
behind it.

**Cause**: The daemon is processing a heavy operation (large binary analysis, decompilation
of a very complex function) and runs one command at a time. The CLI waits for the
command's own budget (`--timeout`, `--socket-timeout`) plus 30 s, or 120 s for commands
without one; `load` waits until it finishes.

**Fix**: The `TimeoutError` message names what the daemon is busy with, and the request
stays queued (it still runs once the daemon is free). `ghidra-rpc status` shows the running
command in its `busy` field without waiting. Wait for it to finish, or raise the timed-out
command's own timeout option.

## `load` Never Returns

**Symptom**: `load` keeps waiting.

**Cause**: The CLI waits for `load` to import, analyze and save the binary however long
that takes; only analysis can be capped (`--analysis-timeout`). In GUI mode it can also
be stuck behind a Ghidra modal dialog that is waiting for a click.

**Fix**: Check whether it is progressing: after 30 s `load` prints a progress line to
stderr every 30 s, and `ghidra-rpc status` answers right away with a `busy` field
(`progress.stage`, the analyzer running now, function and instruction counts); the daemon
log has the same line every 30 s. A changing analyzer or growing counts mean progress.
`status` answering at all only means the process is alive: some analyzers run for minutes
without changing either, and a stuck one looks the same. Analysis time grows fast with
size (measured: ~30 s for a 1 MB binary, over 13 minutes for 4.4 MB). To bound it, pass
`--analysis-timeout SECS` and later run `analyze` (on a range, if only part of the binary
matters). In GUI mode, look for an open dialog in Ghidra; to
confirm, run `jcmd <daemon-pid> Thread.print` and check what `AWT-EventQueue-0` is blocked
on (`ghidra-rpc list-instances` shows the pid, even while `load` is still running).

## PyGhidra Console Unavailable in GUI Mode

**Symptom**: The daemon log says `Ghidra's PyGhidra console is unavailable: it failed to
initialise with pyghidra X`, and the PyGhidra window in CodeBrowser doesn't respond.

**Cause**: The installed `pyghidra` doesn't match the one the Ghidra install ships (e.g.
pyghidra 2.2.1 with Ghidra 12.x). `ghidra-rpc` commands are not affected. In v0.3.0 and
earlier, the same mismatch made GUI-mode `load` hang at "importing" behind an
"Initializing PyGhidraPlugin failed" dialog.

**Fix**: Only needed if you want that console. Install the version named in the log message
into the environment `ghidra-rpc` runs from, then restart the daemon:
```bash
uv pip install "pyghidra==3.1.0"
```
Ghidra 12.0.4 ships pyghidra 3.0.2, 12.1 ships 3.1.0 and 12.2 ships 3.2.0. pyghidra 3.0.2
and 3.1.0 require JPype 1.5.2, which has no prebuilt wheel for Python 3.14; use Python 3.13
or older with them.

## "Binary not found" After Restart

**Symptom**: Commands that worked before fail with "Binary not found" after daemon restart.

**Cause**: A restarted daemon reopens the project but starts with no programs loaded.

**Fix**: Re-load the binary with `ghidra-rpc load <path>` — this reopens the saved,
already-analyzed copy from the project rather than re-importing it. Use `ghidra-rpc list-binaries`
to see what's currently loaded, or `ghidra-rpc list-project-programs` to see what's
stored in the project.

## "Unexpected trailing text" on set-signature

**Symptom**: `set-signature` fails with "Unexpected trailing text" when you paste a C
prototype that ends with a semicolon.

**Fix**: ghidra-rpc now strips trailing semicolons automatically, so this should be
resolved. If you hit this on an older version, remove the trailing `;` from the
signature string.

## `list-binaries` Is Missing a Program in GUI Mode

**Symptom**: `list-binaries` doesn't show a program you know is in the project.

**Cause**: In GUI mode, `list-binaries` shows programs open in a running Ghidra tool
(e.g. CodeBrowser) plus programs in the project's root folder (where `load` puts them).
A program in a project subfolder that isn't open in any tool won't appear.

**Fix**: Use `ghidra-rpc list-project-programs` to see everything in the project repo.
Then open the program in CodeBrowser (double-click in Ghidra's Project window).

## `restart` Fails with "NoSession"

**Symptom**: `ghidra-rpc restart` fails with
`"No saved session for /path. Use 'ghidra-rpc start' first."`

**Cause**: `restart` needs a saved session (created by a previous `start`) to know
which mode (GUI / headless) to use.

**Fix**: Pass `--headless` to `restart` so it can create a fresh headless session
without requiring a prior start:
```bash
ghidra-rpc restart --project /tmp/re.gpr --headless
```

## Edits Not Visible After Reopening in Ghidra GUI

**Symptom**: You applied renames / comments via ghidra-rpc but they are not visible
when you open the project in the Ghidra GUI.

**Possible causes**:

1. **You opened the raw file instead of the project copy.** Ghidra can open a binary
   directly from disk (File → Open File) or from the Project window. Only the Project
   copy (e.g. `basic_code-501243`) contains the saved database changes. Always open
   from the Project window.

2. **You opened a different program name/version.** When ghidra-rpc imports a binary
   it appends a hash suffix (e.g. `basic_code-501243`). If you opened a program with
   a different name or suffix you will see different contents. Run
   `ghidra-rpc list-project-programs` to find the exact name.

3. **Two Ghidra instances on the same project.** Running a second Ghidra (not the one
   managed by ghidra-rpc) causes lock conflicts and can prevent saves. Stop the daemon
   before opening the project in a standalone Ghidra, or use the GUI managed by
   `ghidra-rpc start` (without `--headless`).

4. **The daemon crashed before saving.** On older versions, writes were committed to
   the in-memory database but not persisted to disk. The current version auto-saves
   after every write operation and on clean shutdown. If the daemon is killed with
   SIGKILL (e.g. `kill -9`), in-flight changes may be lost. Use `ghidra-rpc stop`
   for a clean shutdown.

**How to verify**: Run `ghidra-rpc functions <binary>` — if the renames are visible
there, the project database is up to date. If not, the changes were lost and need to
be reapplied.
