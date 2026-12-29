"""Tests for the client module."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

from ghidra_rpc.client import DaemonError, DaemonNotRunning, send_request
from ghidra_rpc.client import (
    _DEFAULT_SOCKET_TIMEOUT,
    _SOCKET_TIMEOUT_BUFFER,
    _derive_socket_timeout,
)
from ghidra_rpc import transport
from ghidra_rpc.daemon import is_running
from ghidra_rpc.timeouts import DEFAULT_DECOMPILE_TIMEOUT, DOUBLE_DECOMPILE_COMMANDS


class TestClient:
    """Test client send_request against a simple echo server."""

    @pytest.fixture(autouse=True)
    def setup_echo_server(self, short_tmp_path):
        self.sock_path = short_tmp_path / "echo.sock"

        def echo_server():
            srv, _ = transport.listen(self.sock_path)
            srv.settimeout(5)
            try:
                while True:
                    try:
                        conn, _ = srv.accept()
                    except TimeoutError:
                        continue
                    buf = b""
                    while b"\n" not in buf:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        buf += chunk
                    if buf.strip():
                        req = json.loads(buf.decode().strip())
                        resp = {"id": req.get("id"), "ok": True, "result": {"cmd": req["cmd"]}}
                        conn.sendall((json.dumps(resp) + "\n").encode())
                    conn.close()
            except Exception:
                pass
            finally:
                srv.close()
                transport.remove_endpoint(self.sock_path)

        self.server_thread = threading.Thread(target=echo_server, daemon=True)
        self.server_thread.start()
        deadline = time.time() + 5
        while time.time() < deadline:
            if self.sock_path.exists():
                break
            time.sleep(0.05)

    def test_send_request_success(self):
        result = send_request(self.sock_path, "test_cmd")
        assert result["ok"] is True
        assert result["result"]["cmd"] == "test_cmd"

    def test_send_request_socket_missing(self, tmp_path):
        with pytest.raises(DaemonNotRunning):
            send_request(tmp_path / "nonexistent.sock", "test")

    def test_explicit_socket_timeout_is_respected(self):
        """socket_timeout kwarg is forwarded to the underlying socket."""
        import socket as _socket
        recorded = []
        orig_settimeout = _socket.socket.settimeout

        def fake_settimeout(self, t):
            recorded.append(t)
            orig_settimeout(self, t)

        _socket.socket.settimeout = fake_settimeout
        try:
            send_request(self.sock_path, "test_cmd", socket_timeout=42.0)
        finally:
            _socket.socket.settimeout = orig_settimeout

        assert 42.0 in recorded


class TestDeriveSocketTimeout:
    """Unit tests for the socket-timeout derivation logic."""

    def test_no_args_returns_default(self):
        assert _derive_socket_timeout("decompile", None) == _DEFAULT_SOCKET_TIMEOUT
        assert _derive_socket_timeout("decompile", {}) == _DEFAULT_SOCKET_TIMEOUT
        assert _derive_socket_timeout("functions", {"binary": "ls"}) == _DEFAULT_SOCKET_TIMEOUT

    def test_timeout_arg_adds_buffer(self):
        result = _derive_socket_timeout("decompile", {"timeout": 180})
        assert result == 180 + _SOCKET_TIMEOUT_BUFFER

    def test_default_is_at_least_120(self):
        # Regression guard: default must not shrink below 2 minutes.
        assert _DEFAULT_SOCKET_TIMEOUT >= 120.0

    def test_buffer_is_positive(self):
        assert _SOCKET_TIMEOUT_BUFFER > 0

    def test_small_op_timeout_still_exceeds_default(self):
        # A decompile --timeout 5 should still give a reasonable socket window.
        result = _derive_socket_timeout("decompile", {"timeout": 5})
        assert result == 5 + _SOCKET_TIMEOUT_BUFFER

    @pytest.mark.parametrize("args", [
        {"path": "/bin/ls"},
        {"path": "/bin/ls", "analysis_timeout": 30},
        {"path": "/bin/ls", "analyze": False},
    ])
    def test_load_waits_without_limit(self, args):
        # Import and save are unbounded on the server (analysis too, unless
        # capped); a fixed client limit would give up while the daemon keeps
        # working and holding the handler lock.
        assert _derive_socket_timeout("load", args) is None

    @pytest.mark.parametrize("args", [{"binary": "ls"}, {"binary": "ls", "analysis_timeout": 30}])
    def test_analyze_waits_without_limit(self, args):
        assert _derive_socket_timeout("analyze", args) is None

    @pytest.mark.parametrize("cmd", sorted(DOUBLE_DECOMPILE_COMMANDS))
    def test_double_decompile_commands_wait_for_both(self, cmd):
        assert _derive_socket_timeout(cmd, {"timeout": 100}) == 200 + _SOCKET_TIMEOUT_BUFFER
        # The server's default timeout applies when the arg is absent.
        assert (_derive_socket_timeout(cmd, {})
                == 2 * DEFAULT_DECOMPILE_TIMEOUT + _SOCKET_TIMEOUT_BUFFER)


class TestSession:
    """Test session persistence."""

    def test_socket_path_deterministic(self):
        from ghidra_rpc.session import socket_path_for_project
        p = Path("/tmp/test.gpr")
        a = socket_path_for_project(p)
        b = socket_path_for_project(p)
        assert a == b
        assert a.parent == transport.endpoint_directory()
        assert a.name.startswith("ghidra-rpc-")
        assert str(a).endswith(".sock")

    def test_save_and_load(self, tmp_path):
        from ghidra_rpc.session import Session, save, load
        gpr = tmp_path / "test.gpr"
        gpr.touch()
        session = Session(
            mode="headless",
            project_gpr=gpr,
            socket_path=Path("/tmp/test.sock"),
            ghidra_install_dir=Path("/opt/ghidra"),
        )
        save(session)

        # Session file should now be written alongside the .gpr file
        session_files = list(tmp_path.glob(".ghidra-rpc-*.json"))
        assert len(session_files) == 1, "Expected exactly one session file next to .gpr"

        loaded = load(gpr)
        assert loaded is not None
        assert loaded.mode == "headless"
        assert loaded.project_gpr == gpr.resolve()
        assert loaded.ghidra_install_dir == Path("/opt/ghidra")

    def test_save_and_load_no_ghidra_dir(self, tmp_path):
        from ghidra_rpc.session import Session, save, load
        gpr = tmp_path / "project.gpr"
        gpr.touch()
        session = Session(mode="gui", project_gpr=gpr, socket_path=Path("/tmp/s.sock"))
        save(session)
        loaded = load(gpr)
        assert loaded is not None
        assert loaded.ghidra_install_dir is None

    def test_state_dir_env_var(self, tmp_path, monkeypatch):
        from ghidra_rpc.session import session_file_path
        custom_dir = tmp_path / "custom-state"
        custom_dir.mkdir()
        monkeypatch.setenv("GHIDRA_RPC_STATE_DIR", str(custom_dir))
        gpr = tmp_path / "test.gpr"
        path = session_file_path(gpr)
        assert path.parent == custom_dir

    def test_load_missing(self, tmp_path):
        from ghidra_rpc.session import load
        assert load(tmp_path / "nonexistent.gpr") is None

    @pytest.mark.parametrize("content", [
        "not json",
        '{"mode": "headless"}',
        '{"mode": "headless", "project_gpr": null, "socket_path": "/tmp/x.sock"}',
        '["headless"]',
    ])
    def test_load_malformed_is_none(self, tmp_path, monkeypatch, content):
        from ghidra_rpc.session import load, session_file_path
        monkeypatch.setenv("GHIDRA_RPC_STATE_DIR", str(tmp_path))
        gpr = tmp_path / "p.gpr"
        session_file_path(gpr).write_text(content, encoding="utf-8")
        assert load(gpr) is None


class TestAutoRestart:
    """send_request_with_auto_restart when the daemon is down."""

    def _gpr_with_session(self, tmp_path, monkeypatch, mode):
        from ghidra_rpc import session as session_mod
        monkeypatch.setenv("GHIDRA_RPC_STATE_DIR", str(tmp_path / "state"))
        gpr = tmp_path / "p.gpr"
        session_mod.save(session_mod.Session(
            mode=mode, project_gpr=gpr, socket_path=tmp_path / "missing.sock"))
        return gpr

    def test_gui_restart_waits_for_a_gui_start(self, tmp_path, monkeypatch):
        from ghidra_rpc import daemon
        from ghidra_rpc.client import send_request_with_auto_restart
        gpr = self._gpr_with_session(tmp_path, monkeypatch, "gui")
        seen = {}

        def fake_start(session, timeout=None):
            seen["timeout"] = timeout
            seen["effective"] = (timeout if timeout is not None
                                 else daemon.default_start_timeout(session.mode))
            raise TimeoutError("still booting")

        monkeypatch.setattr(daemon, "start_background", fake_start)
        with pytest.raises(DaemonNotRunning) as exc_info:
            send_request_with_auto_restart(gpr, "list_binaries")

        assert seen["effective"] == daemon.default_start_timeout("gui") == 180.0
        # The real cause is kept, and the advice doesn't push a second start.
        assert "still booting" in str(exc_info.value)
        assert "status" in str(exc_info.value)


class TestMacosRelaunch:
    """GUI mode on macOS replaces the process with framework Python."""

    @pytest.mark.parametrize("ghidra_dir", [None, Path("/opt/ghidra")])
    def test_relaunch_recreates_the_session(self, tmp_path, monkeypatch, ghidra_dir):
        """`ghidra-rpc start` has its own arguments, which the daemon module
        does not accept, so they can't be passed on."""
        from ghidra_rpc import daemon
        from ghidra_rpc.server import launcher
        from ghidra_rpc.session import Session, socket_path_for_project

        gpr = tmp_path / "p.gpr"
        session = Session(mode="gui", project_gpr=gpr, ghidra_install_dir=ghidra_dir,
                          socket_path=socket_path_for_project(gpr))
        framework = tmp_path / "Python"
        framework.touch()
        calls = []
        monkeypatch.setattr(launcher, "_framework_python_path", lambda: framework)
        monkeypatch.setattr(launcher.os, "execve", lambda *args: calls.append(args))
        monkeypatch.delenv(launcher._REEXEC_ENV, raising=False)
        monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
        monkeypatch.setattr(sys, "argv", ["ghidra-rpc", "start", "--project", str(gpr)])

        with monkeypatch.context() as mac:   # sys is shared: only for this call
            mac.setattr(launcher.sys, "platform", "darwin")
            launcher._ensure_macos_framework_python(session)

        [(path, argv, env)] = calls
        assert path == str(framework) and env[launcher._REEXEC_ENV]
        assert argv[:3] == [sys.executable, "-m", "ghidra_rpc.daemon"]
        started = []
        monkeypatch.setattr(daemon, "start_blocking", started.append)
        monkeypatch.setattr(sys, "argv", argv[2:])
        daemon.main()
        assert started == [session]


class TestStopWait:
    """daemon.stop_daemon/wait_stopped: wait for the endpoint *and* the process."""

    def test_pid_alive_for_this_process(self):
        import os
        from ghidra_rpc.daemon import _pid_alive
        assert _pid_alive(os.getpid())

    def test_pid_alive_false_for_an_exited_child(self):
        # Our own exited child is a zombie until reaped; _pid_alive reaps it.
        import subprocess
        import sys
        from ghidra_rpc.daemon import _pid_alive
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        deadline = time.time() + 10
        while _pid_alive(proc.pid) and time.time() < deadline:
            time.sleep(0.05)
        assert not _pid_alive(proc.pid)

    def test_wait_stopped_waits_for_the_process(self, tmp_path, monkeypatch):
        from ghidra_rpc import daemon
        alive = {"n": 3}

        def fake_alive(pid):
            alive["n"] -= 1
            return alive["n"] > 0

        monkeypatch.setattr(daemon, "_pid_alive", fake_alive)
        monkeypatch.setattr(daemon.time, "sleep", lambda s: None)
        daemon.wait_stopped(tmp_path / "gone.sock", 1234, timeout=60)
        assert alive["n"] == 0   # polled until the process was gone

    def test_wait_stopped_times_out_while_endpoint_remains(self, tmp_path, monkeypatch):
        from ghidra_rpc import daemon
        sock = tmp_path / "still.sock"
        sock.touch()
        monkeypatch.setattr(daemon, "_pid_alive", lambda pid: False)
        with pytest.raises(TimeoutError, match="did not shut down"):
            daemon.wait_stopped(sock, 0, timeout=0.3)

    def test_wait_stopped_ignores_a_stale_endpoint_once_the_process_is_gone(
            self, tmp_path, monkeypatch):
        # A daemon killed mid-shutdown leaves its endpoint behind.
        from ghidra_rpc import daemon
        sock = tmp_path / "stale.sock"
        sock.touch()
        monkeypatch.setattr(daemon, "_pid_alive", lambda pid: False)
        daemon.wait_stopped(sock, 1234, timeout=0.3)

    @pytest.mark.parametrize("ping, stop_reply, expected", [
        # The stop reply carries the pid even when the ping timed out ...
        (TimeoutError("timed out"), {"status": "stopping", "pid": 4321}, 4321),
        # ... and an older daemon's ping supplies it when the reply doesn't.
        ({"status": "alive", "pid": 77}, {"status": "stopping"}, 77),
        (TimeoutError("timed out"), {"status": "stopping"}, 0),
    ])
    def test_request_stop_pid(self, tmp_path, monkeypatch, ping, stop_reply, expected):
        from ghidra_rpc import client, daemon

        def fake_send(sock, cmd, args=None, **kw):
            reply = ping if cmd == "ping" else stop_reply
            if isinstance(reply, Exception):
                raise reply
            return {"ok": True, "result": reply}

        monkeypatch.setattr(client, "send_request", fake_send)
        assert daemon.request_stop(tmp_path / "d.sock") == expected

    def test_request_stop_when_not_running(self, tmp_path):
        from ghidra_rpc import daemon
        assert daemon.request_stop(tmp_path / "missing.sock") is None


# Stands in for Ghidra startup: like the JVM, it replaces the SIGINT handler
# behind Python's back.
_SIGINT_DAEMON = """
import ctypes, sys, types
from pathlib import Path
from ghidra_rpc import daemon, session as session_mod
from ghidra_rpc.server import launcher

class Ctx:
    def close(self):
        print("closed", flush=True)

def create(session):
    ctypes.CDLL(None).signal(2, 0)   # SIGINT -> SIG_DFL: exit at once
    return Ctx()

launcher.create_headless_context = create
root = Path(sys.argv[1])
daemon.start_blocking(session_mod.Session(
    mode="headless", project_gpr=root / "p.gpr", socket_path=root / "d.sock"))
print("returned", flush=True)
"""


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
class TestCtrlC:
    @pytest.fixture
    def spawn(self, short_tmp_path):
        procs = []

        def start(**kwargs):
            env = {**os.environ, "GHIDRA_RPC_STATE_DIR": str(short_tmp_path / "state")}
            proc = subprocess.Popen([sys.executable, "-c", _SIGINT_DAEMON, str(short_tmp_path)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, env=env, **kwargs)
            procs.append(proc)
            deadline = time.time() + 10
            while not is_running(short_tmp_path / "d.sock"):
                assert proc.poll() is None and time.time() < deadline
                time.sleep(0.05)
            return proc

        yield start
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()

    def test_ctrl_c_shuts_down_cleanly(self, spawn, short_tmp_path):
        proc = spawn()
        proc.send_signal(signal.SIGINT)
        out, err = proc.communicate(timeout=10)
        assert proc.returncode == 0, err
        assert out.split() == ["closed", "returned"]
        assert not (short_tmp_path / "d.sock").exists()

    def test_ignored_sigint_stays_ignored(self, spawn, short_tmp_path):
        """A daemon backgrounded from a script (`start &`) ignores Ctrl+C."""
        proc = spawn(preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))
        proc.send_signal(signal.SIGINT)
        time.sleep(0.3)
        assert is_running(short_tmp_path / "d.sock")
