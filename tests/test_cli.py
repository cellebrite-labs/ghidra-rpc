"""CLI-level tests that don't need Ghidra or a running daemon.

Covers the ``main()`` entry point's error-handling contract (all output is
JSON, including Click usage errors) and a couple of argument-parsing
ergonomics fixes.
"""

from __future__ import annotations

import json
import sys
import time

import pytest
from click.testing import CliRunner

from ghidra_rpc.cli import cli, main


def _run_main(monkeypatch, argv):
    """Invoke ghidra_rpc.cli.main() with argv patched, capturing SystemExit."""
    monkeypatch.setattr(sys, "argv", ["ghidra-rpc"] + argv)
    with pytest.raises(SystemExit) as exc_info:
        main()
    return exc_info.value.code


class TestUsageErrorsAsJson:
    """Click usage errors (bad options, unknown flags, bad choices) must come
    out as the same {"ok": false, ...} JSON envelope as RPC errors, not a
    plain-text usage string -- see ghidra-rpc-issues-20260705-122346.md #2."""

    def test_invalid_choice_reported_as_json(self, monkeypatch, capsys, tmp_path):
        gpr = tmp_path / "test.gpr"
        code = _run_main(monkeypatch, [
            "set-comment", "bin", "0x1000", "--comment", "hi",
            "--type", "not-a-real-type",
            "--project", str(gpr),
        ])
        assert code == 2
        out = capsys.readouterr().out
        data = json.loads(out)  # must not raise -- this is the whole point
        assert data["ok"] is False
        assert "error" in data and "message" in data

    def test_unknown_option_reported_as_json(self, monkeypatch, capsys, tmp_path):
        gpr = tmp_path / "test.gpr"
        code = _run_main(monkeypatch, [
            "set-comment", "bin", "0x1000", "--comment", "hi",
            "--this-flag-does-not-exist",
            "--project", str(gpr),
        ])
        assert code == 2
        data = json.loads(capsys.readouterr().out)
        assert data["ok"] is False

    def test_help_still_exits_zero_and_prints_text(self, monkeypatch, capsys):
        code = _run_main(monkeypatch, ["--help"])
        assert code == 0
        out = capsys.readouterr().out
        assert "Usage" in out

    def test_version_still_exits_zero(self, monkeypatch, capsys):
        code = _run_main(monkeypatch, ["--version"])
        assert code == 0



class TestArgumentErrorsAsJson:
    """Argument errors the command bodies detect (bad JSON, non-integer values,
    unpaired tokens, no project) use the same JSON envelope as Click's own
    usage errors, never a traceback or a plain-text stderr message."""

    @pytest.fixture
    def no_rpc(self, monkeypatch):
        import ghidra_rpc.cli as cli_mod

        def fail(*args, **kwargs):
            raise AssertionError("argument error must be caught before any RPC")
        monkeypatch.setattr(cli_mod, "_rpc_command", fail)

    def _usage_error(self, monkeypatch, capsys, argv, tmp_path, *, project=True):
        if project:
            argv = argv + ["--project", str(tmp_path / "test.gpr")]
        code = _run_main(monkeypatch, argv)
        data = json.loads(capsys.readouterr().out)
        assert code == 2
        assert data["ok"] is False
        return data["message"]

    def test_malformed_json_file(self, monkeypatch, capsys, tmp_path, no_rpc):
        bad = tmp_path / "ops.json"
        bad.write_text("{bad")
        for cmd in (["batch-rename", "b"], ["batch-set-comment", "b"],
                    ["batch-edit-variable", "b", "f"]):
            msg = self._usage_error(monkeypatch, capsys,
                                    cmd + ["--json-file", str(bad)], tmp_path)
            assert "--json-file" in msg

    def test_malformed_inline_json(self, monkeypatch, capsys, tmp_path, no_rpc):
        msg = self._usage_error(monkeypatch, capsys,
                                ["batch-rename", "b", "--json", "{bad"], tmp_path)
        assert "invalid JSON" in msg

    def test_missing_json(self, monkeypatch, capsys, tmp_path, no_rpc):
        msg = self._usage_error(monkeypatch, capsys, ["batch-set-comment", "b"], tmp_path)
        assert "--json-file" in msg

    def test_non_integer_enum_value(self, monkeypatch, capsys, tmp_path, no_rpc):
        msg = self._usage_error(monkeypatch, capsys,
                                ["create-enum", "b", "E", "A", "zz"], tmp_path)
        assert "'zz' is not a valid integer" in msg

    def test_non_integer_modify_enum_value(self, monkeypatch, capsys, tmp_path, no_rpc):
        msg = self._usage_error(monkeypatch, capsys,
                                ["modify-enum", "b", "E", "--add", "A:zz"], tmp_path)
        assert "'zz' is not a valid integer" in msg

    def test_non_integer_equate_value(self, monkeypatch, capsys, tmp_path, no_rpc):
        msg = self._usage_error(monkeypatch, capsys,
                                ["set-equate", "b", "0x1", "N", "zz"], tmp_path)
        assert "'zz' is not a valid integer" in msg

    def test_unpaired_fields(self, monkeypatch, capsys, tmp_path, no_rpc):
        msg = self._usage_error(monkeypatch, capsys,
                                ["create-union", "b", "U", "int"], tmp_path)
        assert "pairs of TYPE NAME" in msg

    def test_no_project(self, monkeypatch, capsys, tmp_path, no_rpc):
        monkeypatch.delenv("GHIDRA_RPC_PROJECT", raising=False)
        msg = self._usage_error(monkeypatch, capsys, ["imports", "b"], tmp_path,
                                project=False)
        assert "No project specified" in msg

    def test_hex_values_still_parse(self, monkeypatch, tmp_path):
        captured = {}

        def fake_rpc_command(gpr, cmd, args, socket_timeout=None):
            captured[cmd] = args

        import ghidra_rpc.cli as cli_mod
        monkeypatch.setattr(cli_mod, "_rpc_command", fake_rpc_command)
        gpr = ["--project", str(tmp_path / "test.gpr")]
        runner = CliRunner()
        assert runner.invoke(cli, ["create-enum", "b", "E", "A", "0x81"] + gpr).exit_code == 0
        assert runner.invoke(cli, ["set-equate", "b", "0x1", "N", "0x81"] + gpr).exit_code == 0
        assert runner.invoke(cli, ["modify-enum", "b", "E", "--add", "A:0"] + gpr).exit_code == 0
        assert captured["create_enum"]["values"] == [{"name": "A", "value": 0x81}]
        assert captured["set_equate"]["value"] == 0x81
        assert captured["modify_enum"]["add"] == [{"name": "A", "value": 0}]

class TestSetCommentUsesCommentOption:
    """COMMENT is passed via --comment (matching set-bookmark's --comment
    option), not positionally -- see ghidra-rpc-issues-20260705-122346.md #1."""

    def test_dash_dash_comment_parses(self, tmp_path):
        gpr = tmp_path / "nonexistent.gpr"
        result = CliRunner().invoke(
            cli, ["set-comment", "bin", "0x1000", "--comment", "hello", "--project", str(gpr)]
        )
        # No daemon is running for this project, so we expect a clean
        # DaemonNotRunning JSON error -- proof the args parsed successfully
        # and reached RPC dispatch, not a Click usage error.
        data = json.loads(result.output)
        assert data["ok"] is False
        assert data["error"] == "DaemonNotRunning"

    def test_missing_comment_is_a_usage_error(self, tmp_path):
        gpr = tmp_path / "nonexistent.gpr"
        result = CliRunner().invoke(
            cli, ["set-comment", "bin", "0x1000", "--project", str(gpr)]
        )
        assert result.exit_code != 0

    def test_positional_comment_no_longer_accepted(self, tmp_path):
        gpr = tmp_path / "nonexistent.gpr"
        result = CliRunner().invoke(
            cli, ["set-comment", "bin", "0x1000", "positional-text", "--project", str(gpr)]
        )
        assert result.exit_code != 0


class TestListBookmarksCategoryFilter:
    """--category must be accepted and forwarded -- see report item #3."""

    def test_category_flag_forwarded_to_rpc_args(self, tmp_path, monkeypatch):
        captured = {}

        def fake_rpc_command(gpr, cmd, args, socket_timeout=None):
            captured["args"] = args

        import ghidra_rpc.cli as cli_mod
        monkeypatch.setattr(cli_mod, "_rpc_command", fake_rpc_command)

        result = CliRunner().invoke(
            cli, ["list-bookmarks", "bin", "--category", "BLE-Protocol",
                  "--project", str(tmp_path / "test.gpr")]
        )
        assert result.exit_code == 0
        assert captured["args"]["category"] == "BLE-Protocol"


class TestSearchDecompiledOptions:
    """--address-min/--address-max are forwarded to the RPC args."""

    def _invoke(self, tmp_path, monkeypatch, *extra):
        captured = {}

        def fake_rpc_command(gpr, cmd, args, socket_timeout=None):
            captured["args"] = args

        import ghidra_rpc.cli as cli_mod
        monkeypatch.setattr(cli_mod, "_rpc_command", fake_rpc_command)

        result = CliRunner().invoke(
            cli, ["search-decompiled", "bin", "target", *extra,
                  "--project", str(tmp_path / "test.gpr")]
        )
        assert result.exit_code == 0
        return captured

    def test_address_range_forwarded(self, tmp_path, monkeypatch):
        captured = self._invoke(tmp_path, monkeypatch,
                                "--address-min", "0x1000", "--address-max", "0x2000")
        assert captured["args"]["address_min"] == "0x1000"
        assert captured["args"]["address_max"] == "0x2000"

    def test_address_range_omitted_by_default(self, tmp_path, monkeypatch):
        captured = self._invoke(tmp_path, monkeypatch)
        assert "address_min" not in captured["args"]
        assert "address_max" not in captured["args"]


class TestDisassembleWithInstructions:
    """--with-instructions flag parsing and forwarding test."""

    def test_with_instructions_default_is_false(self, tmp_path, monkeypatch):
        captured = {}

        def fake_rpc_command(gpr, cmd, args, socket_timeout=None):
            captured["args"] = args

        import ghidra_rpc.cli as cli_mod
        monkeypatch.setattr(cli_mod, "_rpc_command", fake_rpc_command)

        result = CliRunner().invoke(
            cli, ["disassemble", "bin", "0x1000", "--project", str(tmp_path / "test.gpr")]
        )
        assert result.exit_code == 0
        assert captured["args"]["with_instructions"] is False

    def test_with_instructions_flag_passed_as_true(self, tmp_path, monkeypatch):
        captured = {}

        def fake_rpc_command(gpr, cmd, args, socket_timeout=None):
            captured["args"] = args

        import ghidra_rpc.cli as cli_mod
        monkeypatch.setattr(cli_mod, "_rpc_command", fake_rpc_command)

        result = CliRunner().invoke(
            cli, ["disassemble", "bin", "0x1000", "--with-instructions",
                  "--project", str(tmp_path / "test.gpr")]
        )
        assert result.exit_code == 0
        assert captured["args"]["with_instructions"] is True


class TestNegativeValues:
    """set-equate VALUE and create-enum NAME VALUE pairs accept negative numbers
    (error codes like -1), which Click would otherwise parse as options, while
    a mistyped option still fails instead of becoming a name."""

    def _invoke(self, monkeypatch, capsys, argv):
        captured = {}

        def fake_rpc_command(gpr, cmd, args, socket_timeout=None):
            captured["args"] = args

        import ghidra_rpc.cli as cli_mod
        monkeypatch.setattr(cli_mod, "_rpc_command", fake_rpc_command)
        monkeypatch.setattr(cli_mod, "_resolve_project", lambda p: "P")
        monkeypatch.setattr(sys, "argv", ["ghidra-rpc"] + argv)
        try:
            main()
        except SystemExit as e:
            return e.code, captured, capsys.readouterr().out
        return 0, captured, capsys.readouterr().out

    def test_set_equate_negative_value(self, monkeypatch, capsys):
        code, captured, _ = self._invoke(monkeypatch, capsys, [
            "set-equate", "bin", "0x10", "ERR_FAIL", "-1", "--operand-index", "2"])
        assert code == 0
        assert captured["args"]["value"] == -1
        assert captured["args"]["operand_index"] == 2

    def test_create_enum_negative_values(self, monkeypatch, capsys):
        code, captured, _ = self._invoke(monkeypatch, capsys, [
            "create-enum", "bin", "Status", "FAIL", "-1", "BAD", "-0x10", "OK", "0",
            "--size", "4"])
        assert code == 0
        assert captured["args"]["values"] == [
            {"name": "FAIL", "value": -1}, {"name": "BAD", "value": -16},
            {"name": "OK", "value": 0}]
        assert captured["args"]["size"] == 4

    def test_every_number_form_hexint_accepts_can_be_negative(self, monkeypatch, capsys):
        code, captured, _ = self._invoke(monkeypatch, capsys, [
            "create-enum", "bin", "Flags", "A", "-0b1", "B", "-0o7", "C", "-1_000"])
        assert code == 0
        assert [v["value"] for v in captured["args"]["values"]] == [-1, -7, -1000]

    @pytest.mark.parametrize("argv", [
        ["set-equate", "bin", "0x10", "--typo", "5"],
        ["create-enum", "bin", "Status", "FAIL", "-1", "--siz", "4"],
        ["create-enum", "bin", "Status", "FAIL", "1", "--if-not-exist"],
    ])
    def test_mistyped_option_is_still_a_json_usage_error(self, monkeypatch, capsys, argv):
        code, captured, out = self._invoke(monkeypatch, capsys, argv)
        assert code == 2
        assert captured == {}
        data = json.loads(out)
        assert data["ok"] is False and "No such option" in data["message"]


class TestStartFailureIsJson:
    """A daemon that exits during startup (e.g. bad GHIDRA_INSTALL_DIR) makes
    start_background raise RuntimeError; start/restart report it as JSON."""

    @pytest.mark.parametrize("exc", [
        RuntimeError("Daemon process exited immediately with code 1."),
        PermissionError("Daemon process exited immediately with code 1."),  # launch failed
    ])
    @pytest.mark.parametrize("argv, error", [
        (["start", "--headless", "--detach"], "StartFailed"),
        (["restart", "--headless"], "RestartFailed"),
    ])
    def test_early_exit_reported_as_json(self, monkeypatch, capsys, tmp_path, argv, error, exc):
        from ghidra_rpc import daemon
        monkeypatch.setenv("GHIDRA_RPC_STATE_DIR", str(tmp_path / "state"))

        def fake_start(session, timeout=None):
            raise exc

        monkeypatch.setattr(daemon, "start_background", fake_start)
        monkeypatch.setattr(daemon, "stop_daemon", lambda sock, **kw: False)
        code = _run_main(monkeypatch, argv + ["--project", str(tmp_path / "p.gpr")])

        assert code == 1
        data = json.loads(capsys.readouterr().out)
        assert data == {"ok": False, "error": error,
                        "message": "Daemon process exited immediately with code 1."}


class TestStopAllOverlaps:
    """stop --all asks every daemon to stop before waiting on any of them."""

    def test_all_stops_requested_before_waiting(self, monkeypatch, capsys):
        import ghidra_rpc.cli as cli_mod
        from ghidra_rpc import daemon
        events = []
        monkeypatch.setattr(cli_mod, "_discover_instances", lambda include_dead=False: [
            {"socket": "/tmp/a.sock", "project": "/p/a.gpr"},
            {"socket": "/tmp/b.sock", "project": "/p/b.gpr"},
        ])
        monkeypatch.setattr(daemon, "request_stop",
                            lambda sock: events.append(("stop", str(sock))) or 42)
        monkeypatch.setattr(daemon, "wait_stopped",
                            lambda sock, pid, timeout: events.append(("wait", str(sock))))

        code = _run_main(monkeypatch, ["stop", "--all"])

        assert code == 0
        assert [e[0] for e in events] == ["stop", "stop", "wait", "wait"]
        assert json.loads(capsys.readouterr().out)["result"]["count"] == 2


class TestStatusWhileBusy:
    """status must not queue behind a long command (it used to block for
    120 s on list_binaries during a big load, then report binaries: null)."""

    def _status(self, tmp_path, monkeypatch, ping_results, list_binaries=None):
        import ghidra_rpc.cli as cli_mod
        import ghidra_rpc.client as client_mod

        pings = iter(ping_results)
        monkeypatch.setattr(cli_mod, "_ping", lambda sock: next(pings))
        calls = []

        def fake_send_request(sock, cmd, args=None, *, socket_timeout=None):
            calls.append((cmd, socket_timeout))
            if list_binaries is None:
                raise TimeoutError("timed out")
            return {"ok": True, "result": {"binaries": list_binaries}}

        monkeypatch.setattr(client_mod, "send_request", fake_send_request)
        result = CliRunner().invoke(cli, ["status", "-p", str(tmp_path / "p.gpr")])
        assert result.exit_code == 0, result.output
        return json.loads(result.output)["result"], calls

    def test_busy_daemon_skips_list_binaries(self, tmp_path, monkeypatch):
        busy = {"cmd": "load", "binary": "/x", "elapsed_s": 300.0, "waiting": 0,
                "progress": {"stage": "analyzing"}}
        result, calls = self._status(tmp_path, monkeypatch, [{"busy": busy}])
        assert result["running"] is True
        assert result["busy"] == busy
        assert result["binaries"] is None
        assert calls == []

    def test_idle_daemon_lists_binaries_with_short_timeout(self, tmp_path, monkeypatch):
        import ghidra_rpc.cli as cli_mod

        result, calls = self._status(tmp_path, monkeypatch, [{"busy": None}],
                                     list_binaries=[{"name": "a"}])
        assert result["busy"] is None
        assert result["binaries"] == [{"name": "a"}]
        assert calls == [("list_binaries", cli_mod._STATUS_LIST_TIMEOUT)]

    def test_command_starting_meanwhile_is_reported(self, tmp_path, monkeypatch):
        busy = {"cmd": "analyze", "binary": "a", "elapsed_s": 1.0, "waiting": 1,
                "progress": None}
        result, _ = self._status(tmp_path, monkeypatch,
                                 [{"busy": None}, {"busy": busy}])
        assert result["binaries"] is None
        assert result["busy"] == busy

    def test_stopped_daemon(self, tmp_path, monkeypatch):
        result, calls = self._status(tmp_path, monkeypatch, [None])
        assert (result["running"], result["busy"], result["binaries"]) == (False, None, None)
        assert calls == []


class TestProgressMessages:
    """The stderr heartbeat and the socket-timeout error say what the daemon
    is doing, so a caller can tell a long command from a hung one."""

    BUSY = {"cmd": "load", "binary": "/big.so-abc123", "elapsed_s": 312.4, "waiting": 2,
            "progress": {"stage": "analyzing", "message": "Decompiler Switch Analysis",
                         "functions": 2310, "instructions": 90000}}

    def test_format_duration(self):
        from ghidra_rpc.cli import _format_duration
        assert [_format_duration(s) for s in (5, 75, 3725)] == ["5s", "1m15s", "1h02m"]

    def test_heartbeat_for_own_command_shows_progress(self):
        from ghidra_rpc.cli import _heartbeat_line
        line = _heartbeat_line("load", 300, self.BUSY)
        assert line == ("[ghidra-rpc] load: still running after 5m00s - analyzing: "
                        "Decompiler Switch Analysis, 2310 functions, 90000 instructions")

    def test_heartbeat_while_queued_names_the_blocker(self):
        from ghidra_rpc.cli import _heartbeat_line
        line = _heartbeat_line("decompile", 45, self.BUSY)
        assert line.startswith("[ghidra-rpc] decompile: waiting 45s for the daemon, "
                               "busy with 'load' on /big.so-abc123 (running 5m12s: ")
        assert line.endswith(", 2 request(s) queued")

    def test_heartbeat_when_daemon_does_not_answer(self):
        from ghidra_rpc.cli import _heartbeat_line
        assert "not responding" in _heartbeat_line("load", 60, None)

    def test_heartbeat_prints_to_stderr_until_stopped(self, tmp_path, monkeypatch):
        import ghidra_rpc.cli as cli_mod

        monkeypatch.setattr(cli_mod, "_HEARTBEAT_INTERVAL", 0.01)
        monkeypatch.setattr(cli_mod, "_ping", lambda sock: {"busy": self.BUSY})
        lines = []
        monkeypatch.setattr(cli_mod.click, "echo",
                            lambda msg, err=False: lines.append((msg, err)))
        stop = cli_mod._start_heartbeat(tmp_path / "s.sock", "load")
        deadline = time.time() + 5
        while not lines and time.time() < deadline:
            time.sleep(0.01)
        stop.set()
        assert lines and all(err for _, err in lines)
        assert lines[0][0].startswith("[ghidra-rpc] load: still running")

    def test_heartbeat_stays_quiet_when_reply_is_imminent(self, tmp_path, monkeypatch):
        import ghidra_rpc.cli as cli_mod

        monkeypatch.setattr(cli_mod, "_HEARTBEAT_INTERVAL", 0.01)
        pinged = []
        monkeypatch.setattr(cli_mod, "_ping",
                            lambda sock: pinged.append(1) or {"busy": None})
        lines = []
        monkeypatch.setattr(cli_mod.click, "echo", lambda msg, err=False: lines.append(msg))
        stop = cli_mod._start_heartbeat(tmp_path / "s.sock", "load")
        deadline = time.time() + 5
        while len(pinged) < 3 and time.time() < deadline:
            time.sleep(0.01)
        stop.set()
        assert lines == []

    def test_timeout_while_queued_explains_and_keeps_json(self, tmp_path, monkeypatch, capsys):
        import ghidra_rpc.cli as cli_mod
        import ghidra_rpc.client as client_mod

        def timing_out(*a, **k):
            raise TimeoutError("timed out")

        monkeypatch.setattr(client_mod, "send_request_with_auto_restart", timing_out)
        monkeypatch.setattr(cli_mod, "_ping", lambda sock: {"busy": self.BUSY})
        with pytest.raises(SystemExit) as exc:
            cli_mod._rpc_command(tmp_path / "p.gpr", "decompile", {"func": "main"})
        assert exc.value.code == 1
        out = json.loads(capsys.readouterr().out)
        assert out["error"] == "TimeoutError"
        assert "busy with 'load'" in out["message"]
        assert "will still run" in out["message"]


class TestAnalysisCommands:
    """analyze and define-code forward their options."""

    def _invoke(self, tmp_path, monkeypatch, argv):
        captured = {}

        def fake_rpc_command(gpr, cmd, args, socket_timeout=None):
            captured.update(cmd=cmd, args=args)

        import ghidra_rpc.cli as cli_mod
        monkeypatch.setattr(cli_mod, "_rpc_command", fake_rpc_command)
        result = CliRunner().invoke(cli, [*argv, "--project", str(tmp_path / "t.gpr")])
        assert result.exit_code == 0, result.output
        return captured

    def test_analyze_defaults(self, tmp_path, monkeypatch):
        captured = self._invoke(tmp_path, monkeypatch, ["analyze", "bin"])
        assert captured == {"cmd": "analyze", "args": {"binary": "bin"}}

    def test_analyze_range_and_timeout(self, tmp_path, monkeypatch):
        captured = self._invoke(tmp_path, monkeypatch, [
            "analyze", "bin", "--analysis-timeout", "600",
            "--address-min", "0x1000", "--address-max", "0x2000"])
        assert captured["args"] == {"binary": "bin", "analysis_timeout": 600,
                                    "address_min": "0x1000", "address_max": "0x2000"}

    def test_define_code(self, tmp_path, monkeypatch):
        captured = self._invoke(tmp_path, monkeypatch,
                                ["define-code", "bin", "0x1000", "--end", "0x10ff"])
        assert captured == {"cmd": "define_code",
                            "args": {"binary": "bin", "address": "0x1000", "end": "0x10ff"}}
        captured = self._invoke(tmp_path, monkeypatch, ["define-code", "bin", "0x1000"])
        assert captured["args"] == {"binary": "bin", "address": "0x1000"}


@pytest.mark.parametrize("argv, key, expected", [
    (["modify-struct", "bin", "Node", "--field-offset", "0x10", "--new-name", "x"],
     "field_offset", 16),
    (["modify-struct", "bin", "Node", "--field-offset", "16", "--new-name", "x"],
     "field_offset", 16),
    (["set-processor-context", "bin", "0x1000", "TMode", "0x1"], "value", 1),
    (["set-processor-context", "bin", "0x1000", "TMode", "1"], "value", 1),
])
def test_integer_arguments_accept_hex(tmp_path, monkeypatch, argv, key, expected):
    import ghidra_rpc.cli as cli_mod
    captured = {}
    monkeypatch.setattr(cli_mod, "_rpc_command",
                        lambda gpr, cmd, args, socket_timeout=None: captured.update(args))
    result = CliRunner().invoke(cli, [*argv, "--project", str(tmp_path / "t.gpr")])
    assert result.exit_code == 0, result.output
    assert captured[key] == expected
