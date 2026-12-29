"""Unit tests for tool-handler helpers and argument validation (no Ghidra needed).

Two kinds of logic live here, both reachable without a JVM:

* Pure helpers (``_normalize_byte_pattern``, ``_c_integer_type``,
  ``_strip_c_qualifiers``, ``_sanitize_signature``, ``_signature_matches``,
  ``_format_hexdump``).
* Argument validation that handlers perform *before* they resolve a program
  (``write_bytes``, ``assemble``, ``function_diff``, ``decompile_all``,
  ``goto``) -- each test also asserts the program was never looked up, so a
  bad request can't have touched Ghidra state.

Behavior against a real program is covered by tests/test_integration.py.
"""

from __future__ import annotations

import sys
import threading
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from ghidra_rpc.server.tools.disassembly import _handle_assemble
from ghidra_rpc.server.tools.memory import _format_hexdump, _handle_write_bytes
from ghidra_rpc.server.context import ProgramInfo
from ghidra_rpc.server.tools.modifications import _sanitize_signature, _signature_matches
from ghidra_rpc.server.tools.navigation import _handle_goto
from ghidra_rpc.server.tools._common import _c_integer_type, _strip_c_qualifiers
from ghidra_rpc.server.tools.search import (
    _handle_find_bytes,
    _handle_search_symbols,
    _normalize_byte_pattern,
)
from ghidra_rpc.server.tools.version_tracking import (
    _handle_decompile_all,
    _handle_function_diff,
    _create_vt_session,
    _open_vt_programs,
    _restore_daemon_programs,
)


# ── _normalize_byte_pattern ───────────────────────────────────────────────────

class TestNormalizeBytePattern:
    @pytest.mark.parametrize("pattern, expected", [
        ("55 8b ?? 83 ec", "55 8b . 83 ec"),
        ("558B??83ec", "55 8b . 83 ec"),
        ("55 8b . 83", "55 8b . 83"),
        ("90", "90"),
        (".", "."),
    ])
    def test_accepted_forms(self, pattern, expected):
        assert _normalize_byte_pattern(pattern) == expected

    @pytest.mark.parametrize("pattern", ["dea", "d", "deadb", "de?ad", "zz", "55 100", ""])
    def test_rejected_forms(self, pattern):
        with pytest.raises(ValueError):
            _normalize_byte_pattern(pattern)


# ── _sanitize_signature ───────────────────────────────────────────────────────

class TestSanitizeSignature:
    def test_plain_signature_is_unchanged(self):
        assert _sanitize_signature("int add(int a, int b)") == ("int add(int a, int b)", None)

    def test_strips_whitespace_and_trailing_semicolon(self):
        assert _sanitize_signature("  int add(int a, int b) ;  ") == (
            "int add(int a, int b)", None
        )

    def test_extracts_inline_calling_convention(self):
        sig, cc = _sanitize_signature("void __thiscall Foo::bar(int x);")
        assert (sig, cc) == ("void Foo::bar(int x)", "__thiscall")

    def test_extracts_convention_at_start_of_string(self):
        sig, cc = _sanitize_signature("__fastcall int f(int a)")
        assert (sig, cc) == ("int f(int a)", "__fastcall")

    @pytest.mark.parametrize("cc", [
        "__thiscall", "__fastcall", "__stdcall", "__cdecl", "__vectorcall", "__pascal",
    ])
    def test_every_known_convention_is_recognised(self, cc):
        sig, found = _sanitize_signature(f"int {cc} f(int a)")
        assert (sig, found) == ("int f(int a)", cc)

    def test_identifier_containing_a_convention_is_not_mangled(self):
        sig, cc = _sanitize_signature("int my__thiscall_helper(int a)")
        assert (sig, cc) == ("int my__thiscall_helper(int a)", None)


# ── _format_hexdump ───────────────────────────────────────────────────────────

class _FakeStart:
    def __init__(self, offset):
        self._offset = offset

    def getUnsignedOffset(self):
        return self._offset


class TestFormatHexdump:
    def test_full_line_matches_documented_format(self):
        data = b"%10s\x00C3ll3br1te\x00"
        assert len(data) == 16
        assert _format_hexdump(_FakeStart(0x102039), data) == (
            "0x00102039  25 31 30 73 00 43 33 6c  6c 33 62 72 31 74 65 00  "
            "|%10s.C3ll3br1te.|"
        )

    def test_partial_last_line_is_padded_so_columns_align(self):
        lines = _format_hexdump(_FakeStart(0x1000), bytes(range(0x41, 0x41 + 20))).split("\n")
        assert len(lines) == 2
        # Both lines put the ASCII gutter at the same column.
        assert lines[0].index("|") == lines[1].index("|")
        assert lines[1].endswith("|QRST|")

    def test_line_addresses_advance_by_width(self):
        lines = _format_hexdump(_FakeStart(0x2000), b"\x00" * 40).split("\n")
        assert [l[:10] for l in lines] == ["0x00002000", "0x00002010", "0x00002020"]

    def test_non_printable_bytes_render_as_dots(self):
        out = _format_hexdump(_FakeStart(0), b"\x00\x1f\x7f\x80A~")
        assert out.endswith("|....A~|")

    def test_second_group_is_empty_for_short_input(self):
        out = _format_hexdump(_FakeStart(0), b"ABC")
        assert out.startswith("0x00000000  41 42 43")
        assert out.endswith("|ABC|")


# ── write_bytes validation ────────────────────────────────────────────────────

def _ctx():
    return MagicMock()


class TestWriteBytesValidation:
    @pytest.mark.parametrize("args, fragment", [
        ({"hex": "90"}, "address"),
        ({"address": "0x1000"}, "hex"),
        ({"address": "0x1000", "hex": "9"}, "even number"),
        ({"address": "0x1000", "hex": "9 0 9"}, "even number"),
        ({"address": "0x1000", "hex": "zz"}, "Invalid hex"),
        ({"address": "0x1000", "hex": "  "}, "At least 1 byte"),
        ({"address": "0x1000", "hex": "00" * 4097}, "4096"),
    ])
    def test_bad_request_is_rejected_before_touching_the_program(self, args, fragment):
        ctx = _ctx()
        with pytest.raises(ValueError, match=fragment):
            _handle_write_bytes(ctx, {"binary": "bin", **args})
        ctx.get_program.assert_not_called()
        ctx.save_program.assert_not_called()

    def test_size_limit_is_inclusive_at_4096(self):
        """4096 bytes passes validation (it then fails on the mock program, not on size)."""
        ctx = _ctx()
        ctx.get_program.side_effect = RuntimeError("reached program lookup")
        with pytest.raises(RuntimeError, match="reached program lookup"):
            _handle_write_bytes(ctx, {"binary": "b", "address": "0x1000", "hex": "00" * 4096})


# ── assemble validation ───────────────────────────────────────────────────────

class TestAssembleValidation:
    @pytest.mark.parametrize("args, fragment", [
        ({"instructions": ["NOP"]}, "address"),
        ({"address": "0x1000"}, "instructions"),
        ({"address": "0x1000", "instructions": []}, "instructions"),
        ({"address": "0x1000", "instructions": "NOP"}, "must be a list"),
    ])
    def test_bad_request_is_rejected_before_touching_the_program(self, args, fragment):
        ctx = _ctx()
        with pytest.raises(ValueError, match=fragment):
            _handle_assemble(ctx, {"binary": "bin", **args})
        ctx.get_program.assert_not_called()
        ctx.save_program.assert_not_called()


# ── function_diff / decompile_all validation ──────────────────────────────────

class TestFunctionDiffValidation:
    _good = {"binary1": "a", "func1": "f", "binary2": "b", "func2": "f"}

    def test_invalid_mode_is_rejected(self):
        ctx = _ctx()
        with pytest.raises(ValueError, match="Invalid mode 'bogus'"):
            _handle_function_diff(ctx, {**self._good, "mode": "bogus"})
        ctx.get_program.assert_not_called()

    @pytest.mark.parametrize("missing", ["binary1", "func1", "binary2", "func2"])
    def test_each_required_argument_is_enforced(self, missing):
        ctx = _ctx()
        args = {k: v for k, v in self._good.items() if k != missing}
        with pytest.raises(ValueError, match="Missing required arguments"):
            _handle_function_diff(ctx, args)
        ctx.get_program.assert_not_called()


@pytest.fixture
def fake_ghidra_util_task(monkeypatch):
    """decompile_all imports ``ghidra.util.task`` inside the handler (the
    "no ghidra.* at module level" rule), so stub the chain for the call."""
    ghidra = types.ModuleType("ghidra")
    util = types.ModuleType("ghidra.util")
    task = types.ModuleType("ghidra.util.task")
    task.TaskMonitor = types.SimpleNamespace(DUMMY=object())
    monkeypatch.setitem(sys.modules, "ghidra", ghidra)
    monkeypatch.setitem(sys.modules, "ghidra.util", util)
    monkeypatch.setitem(sys.modules, "ghidra.util.task", task)


class TestDecompileAllValidation:
    def test_missing_binary_is_rejected(self, fake_ghidra_util_task):
        ctx = _ctx()
        with pytest.raises(ValueError, match="binary"):
            _handle_decompile_all(ctx, {})
        ctx.get_program.assert_not_called()


# ── version_track / match_function program swap ───────────────────────────────

class TestOpenVtProgramsGuards:
    """_open_vt_programs closes and drops the daemon's program handles, so any
    request it can't serve must be rejected before that, or the binaries
    vanish from the daemon until re-loaded."""

    def test_gui_mode_is_rejected_before_touching_programs(self, fake_ghidra_util_task):
        gui = MagicMock()   # GuiContext has run_on_swing
        with pytest.raises(RuntimeError, match="headless"):
            _open_vt_programs(gui, "a", "b", "consumer")
        gui.get_program.assert_not_called()

    def test_same_binary_twice_is_rejected_before_closing_it(self, fake_ghidra_util_task):
        pi = MagicMock()
        ctx = types.SimpleNamespace(
            get_program=lambda _name: pi,
            save_program=MagicMock(),
            project=MagicMock(),
            programs={"/a": pi},
        )
        with pytest.raises(ValueError, match="same binary"):
            _open_vt_programs(ctx, "a", "/a", "consumer")
        ctx.save_program.assert_not_called()
        pi.decompiler_pool.dispose.assert_not_called()
        assert ctx.programs == {"/a": pi}


class _VtProgram:
    def __init__(self):
        self.releases = []

    def release(self, consumer):
        self.releases.append(consumer)


class TestVtFailureRestoresPrograms:
    """When version tracking fails after the daemon's handles were closed, the
    programs must be released and reopened, not left missing from the daemon."""

    @pytest.fixture
    def restored(self, monkeypatch):
        import ghidra_rpc.server.tools.version_tracking as vt
        calls = []
        monkeypatch.setattr(vt, "_restore_daemon_programs",
                            lambda ctx, released: calls.append(released))
        return calls

    def _headless_ctx(self, src_df, dst_df):
        pi_src, pi_dst = MagicMock(name="pi_src"), MagicMock(name="pi_dst")
        pi_src.name, pi_dst.name = "a", "b"
        files = {"a": src_df, "b": dst_df}
        project = MagicMock()
        project.getProjectData.return_value.getRootFolder.return_value.getFile = files.get
        return types.SimpleNamespace(
            get_program={"a": pi_src, "b": pi_dst}.get,
            save_program=lambda pi: None,
            _programs_lock=threading.RLock(),
            programs={"/a": pi_src, "/b": pi_dst},
            project=project,
        )

    def test_second_open_failing_releases_the_first_and_restores(
            self, fake_ghidra_util_task, restored):
        src_prog = _VtProgram()
        src_df, dst_df = MagicMock(), MagicMock()
        src_df.getDomainObject.return_value = src_prog
        dst_df.getDomainObject.side_effect = RuntimeError("locked")
        ctx = self._headless_ctx(src_df, dst_df)

        with pytest.raises(RuntimeError, match="locked"):
            _open_vt_programs(ctx, "a", "b", "vt")

        assert src_prog.releases == ["vt"]
        assert restored == [[("/a", ctx.get_program("a")), ("/b", ctx.get_program("b"))]]

    def test_session_creation_failing_releases_both_and_restores(
            self, monkeypatch, restored):
        db = types.ModuleType("ghidra.feature.vt.api.db")
        db.VTSessionDB = types.SimpleNamespace(
            createVTSession=MagicMock(side_effect=RuntimeError("vt failed")))
        for name in ("ghidra", "ghidra.feature", "ghidra.feature.vt", "ghidra.feature.vt.api"):
            monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
        monkeypatch.setitem(sys.modules, "ghidra.feature.vt.api.db", db)
        src, dst = _VtProgram(), _VtProgram()
        released = [("/a", object()), ("/b", object())]

        with pytest.raises(RuntimeError, match="vt failed"):
            _create_vt_session(object(), "s", src, dst, "vt", released)

        assert src.releases == ["vt"] and dst.releases == ["vt"]
        assert restored == [released]


def test_vt_restore_keeps_analysis_state_and_path(monkeypatch):
    """Only the program handles are new after version tracking: an unanalyzed
    binary must not come back marked analyzed."""
    flatapi = types.ModuleType("ghidra.program.flatapi")
    flatapi.FlatProgramAPI = lambda program: ("flat", program)
    for name in ("ghidra", "ghidra.program"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "ghidra.program.flatapi", flatapi)

    def info(name, analyzed):
        return ProgramInfo(name=name, program="old", flat_api=None, decompiler_pool=None,
                           metadata={}, analysis_complete=analyzed, file_path=Path("/bin") / name)

    ctx = types.SimpleNamespace(
        project=MagicMock(), _take_ownership=MagicMock(),
        _programs_lock=threading.RLock(), programs={})
    ctx.project.openProgram.return_value.getMetadata.return_value = {"k": "v"}

    _restore_daemon_programs(ctx, [("/a", info("a", False)), ("/b", info("b", True))])

    assert {k: (p.name, p.analysis_complete, p.file_path) for k, p in ctx.programs.items()} == {
        "/a": ("a", False, Path("/bin/a")), "/b": ("b", True, Path("/bin/b"))}
    assert ctx.programs["/a"].program is ctx.project.openProgram.return_value
    assert ctx._take_ownership.call_count == 2


# ── C type spellings ──────────────────────────────────────────────────────────

class TestCTypeSpellings:
    @pytest.mark.parametrize("spelling, expected", [
        ("unsigned", "UnsignedInteger"), ("unsigned int", "UnsignedInteger"),
        ("int unsigned", "UnsignedInteger"), ("signed", "Integer"),
        ("short int", "Short"), ("unsigned short", "UnsignedShort"),
        ("long int", "Long"), ("long unsigned int", "UnsignedLong"),
        ("long long", "LongLong"), ("unsigned long long int", "UnsignedLongLong"),
        ("Signed Char", "SignedChar"), ("unsigned char", "UnsignedChar"),
    ])
    def test_integers(self, spelling, expected):
        assert _c_integer_type(spelling) == f"{expected}DataType"

    @pytest.mark.parametrize("spelling", [
        "", "MyStruct", "unsigned MyStruct", "signed unsigned", "long long long", "int int",
        "short long", "char int", "long char", "long double"])
    def test_not_an_integer_type(self, spelling):
        assert _c_integer_type(spelling) is None

    @pytest.mark.parametrize("spelling, expected", [
        ("const char *", "char *"), ("char const *", "char const *"),
        ("char * const", "char *"), ("char *const", "char *"), ("char const", "char"),
        ("const volatile  int", "int"), ("struct Foo *", "Foo *"), ("enum Color", "Color"),
        ("const_iterator", "const_iterator"), ("structure", "structure"), ("const", "const"),
        ("/lib/struct x", "/lib/struct x"),
    ])
    def test_qualifiers(self, spelling, expected):
        """Only the outermost ones: resolving "char const *" strips the "*",
        then resolves "char const"."""
        assert _strip_c_qualifiers(spelling) == expected


# ── symbols ranking / find_bytes limit ────────────────────────────────────────

class TestSearchHandlers:
    def _symbols(self, *full_names):
        syms = []
        for i, full in enumerate(full_names):
            sym = MagicMock()
            sym.getName.side_effect = lambda q=False, full=full: full if q else full.split("::")[-1]
            sym.getAddress.return_value.getAddressSpace.return_value.isStackSpace.return_value = True
            sym.getAddress.return_value.__str__ = lambda _self, i=i: f"addr{i}"
            syms.append(sym)
        ctx = MagicMock()
        ctx.get_program.return_value.program.getSymbolTable.return_value \
            .getAllSymbols.return_value = syms
        return ctx

    def test_exact_names_come_first(self):
        ctx = self._symbols("_ZN3Net4openEv", "openssl_init", "Net::Conn::open", "do_open",
                            "open::helper", "open")
        found = _handle_search_symbols(ctx, {"query": "Open"})
        assert [s["name"] for s in found["symbols"]] == [
            "open", "Net::Conn::open", "openssl_init", "_ZN3Net4openEv", "do_open", "open::helper"]
        assert set(found["symbols"][0]) == {"name", "address", "type"}

    def test_pages_do_not_overlap_when_names_repeat(self):
        ctx = self._symbols(*["dup"] * 5)
        pages = [_handle_search_symbols(ctx, {"query": "dup", "limit": 2, "offset": o})["symbols"]
                 for o in (0, 2, 4)]
        assert [s["address"] for page in pages for s in page] == [f"addr{i}" for i in range(5)]

    @pytest.mark.parametrize("matches, truncated", [(2, False), (3, False), (4, True)])
    def test_find_bytes_is_truncated_only_past_the_limit(self, matches, truncated):
        ctx = MagicMock()
        ctx.get_program.return_value.flat_api.findBytes.side_effect = \
            lambda start, regex, limit: [MagicMock() for _ in range(min(matches, limit))]
        result = _handle_find_bytes(ctx, {"pattern": "90", "limit": 3})
        assert (result["count"], result["truncated"]) == (min(matches, 3), truncated)


# ── set_function_signature read-back ──────────────────────────────────────────

class _Type:
    def __init__(self, name):
        self.name = name

    def isEquivalent(self, other):
        return self.name == other.name


def _sig(ret, *params, varargs=False):
    """Fake FunctionSignature; each param is "type name" or just "type"."""
    def arg(text):
        type_, _, name = text.partition(" ")
        return types.SimpleNamespace(getDataType=lambda: _Type(type_), getName=lambda: name)
    args = [arg(p) for p in params]
    return types.SimpleNamespace(getReturnType=lambda: _Type(ret), getArguments=lambda: args,
                                 hasVarArgs=lambda: varargs)


class TestSignatureMatches:
    @pytest.mark.parametrize("requested, actual, expected", [
        (_sig("int", "char* s"), _sig("int", "char* s"), True),
        (_sig("int", "char*"), _sig("int", "char* param_1"), True),   # unnamed
        (_sig("int", "char* s"), _sig("int", "char* t"), False),
        (_sig("int", "char* s"), _sig("int", "void* s"), False),
        (_sig("int"), _sig("void"), False),
        (_sig("int", "int a"), _sig("int", "int a", "int b"), False),
        (_sig("int", "int a", varargs=True), _sig("int", "int a"), False),
    ])
    def test_compares_types_names_and_varargs(self, requested, actual, expected):
        assert _signature_matches(requested, actual) is expected


# ── goto (GUI-only) ───────────────────────────────────────────────────────────

class TestGotoHeadless:
    def test_headless_context_gets_a_clear_gui_only_error(self):
        headless = types.SimpleNamespace()   # HeadlessContext has no `goto`
        with pytest.raises(RuntimeError, match="only available in GUI mode"):
            _handle_goto(headless, {"binary": "bin", "target": "main"})

    def test_missing_target_is_rejected_first(self):
        gui = MagicMock()
        with pytest.raises(ValueError, match="target"):
            _handle_goto(gui, {"binary": "bin"})
        gui.goto.assert_not_called()

    def test_gui_context_receives_the_request(self):
        gui = MagicMock()
        gui.goto.return_value = {"navigated": True}
        assert _handle_goto(gui, {"binary": "bin", "target": "main"}) == {"navigated": True}
        gui.goto.assert_called_once_with("bin", "main", "function")

    def test_target_type_is_forwarded(self):
        gui = MagicMock()
        _handle_goto(gui, {"binary": "bin", "target": "0x1000", "target_type": "address"})
        gui.goto.assert_called_once_with("bin", "0x1000", "address")
