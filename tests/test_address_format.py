"""Unit tests for the shared address formatter/parser and _find_function's
address handling, using fake Ghidra objects -- no real Ghidra/JVM needed.
Round-tripping against real AddressFactory spaces is covered by
tests/test_integration.py.
"""

from __future__ import annotations

import sys
import types
from unittest.mock import MagicMock

import pytest

from ghidra_rpc.server.context import _fmt_address, _looks_like_address


class _FakeSpace:
    def __init__(self, stack=False, name="ram"):
        self._stack, self._name = stack, name

    def getName(self):
        return self._name

    def isStackSpace(self):
        return self._stack


class _FakeAddress:
    """Stand-in for a Ghidra Address: str() is the space-qualified form,
    toString(False) the bare offset, mirroring GenericAddress."""

    def __init__(self, full, offset, stack=False, space="ram"):
        self._full, self._offset, self._space = full, offset, _FakeSpace(stack, space)

    def getAddressSpace(self):
        return self._space

    def toString(self, show_space):
        return self._offset

    def __str__(self):
        return self._full


class TestFmtAddress:
    def test_default_space(self):
        assert _fmt_address(_FakeAddress("00101139", "00101139")) == "0x00101139"

    def test_non_default_space(self):
        addr = _FakeAddress("register:00000020", "00000020")
        assert _fmt_address(addr) == "register:0x00000020"

    def test_overlay_space(self):
        addr = _FakeAddress("ov1::00001000", "00001000")
        assert _fmt_address(addr) == "ov1::0x00001000"

    def test_stack_unchanged(self):
        addr = _FakeAddress("Stack[-0x10]", "Stack[-0x10]", stack=True)
        assert _fmt_address(addr) == "Stack[-0x10]"

    def test_special_address_is_not_given_a_0x_prefix(self):
        """Address.EXT_FROM_ADDRESS prints its space's name either way."""
        assert _fmt_address(_FakeAddress(
            "Entry Point", "Entry Point", space="Entry Point")) == "Entry Point"

    def test_none(self):
        assert _fmt_address(None) is None


class TestLooksLikeAddress:
    @pytest.mark.parametrize("s", [
        "0x00101139", "0X401000", "register:0x20", "ov1::0x00001000",
        "EXTERNAL:0x00000001", " 0x10 ",
    ])
    def test_addresses(self, s):
        assert _looks_like_address(s)

    @pytest.mark.parametrize("s", [
        "00101139", "main", "FUN_00101139", "Foo::bar", "deadbeef",
        "0x", "0xZZ", "ov1::00001000", "Stack[-0x10]",
    ])
    def test_non_addresses(self, s):
        assert not _looks_like_address(s)


# ---------------------------------------------------------------------------
# _find_function
# ---------------------------------------------------------------------------

_DEFAULT, _USER = "DEFAULT", "USER_DEFINED"


@pytest.fixture(autouse=True)
def fake_source_type(monkeypatch):
    """_find_function imports SourceType inside the function (per the "never
    import ghidra.* at module level" rule) -- stub the module chain."""
    names = ["ghidra", "ghidra.program", "ghidra.program.model",
             "ghidra.program.model.symbol"]
    for name in names:
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    sys.modules["ghidra.program.model.symbol"].SourceType = types.SimpleNamespace(
        DEFAULT=_DEFAULT, USER_DEFINED=_USER)


def _func(name, source=_USER):
    f = MagicMock()
    f.getName.return_value = name
    f.getSymbol.return_value.getSource.return_value = source
    f.getEntryPoint.return_value = _FakeAddress("00001000", "00001000")
    return f


def _pi(functions, at=None):
    pi = MagicMock()
    fm = pi.program.getFunctionManager.return_value
    fm.getFunctions.return_value = functions
    fm.getFunctionAt.return_value = at
    fm.getFunctionContaining.return_value = None
    return pi


def _find(pi, target):
    from ghidra_rpc.server.tools.decompiler import _find_function
    return _find_function(pi, target)


class TestFindFunction:
    def test_0x_address_resolves_via_address_factory(self):
        target = _func("FUN_00101139", _DEFAULT)
        pi = _pi([], at=target)
        assert _find(pi, "0x00101139") is target
        pi.program.getAddressFactory.return_value.getAddress.assert_called_with("0x00101139")

    def test_space_qualified_address_is_an_address(self):
        target = _func("FUN_00001000", _DEFAULT)
        pi = _pi([], at=target)
        assert _find(pi, "ov1::0x00001000") is target
        pi.program.getAddressFactory.return_value.getAddress.assert_called_with("ov1::0x00001000")

    def test_address_with_no_function_raises_instead_of_name_matching(self):
        pi = _pi([_func("0x401000_lookalike")], at=None)
        with pytest.raises(ValueError, match="No function at or containing"):
            _find(pi, "0x401000")

    def test_bare_hex_does_not_partial_match_default_names(self):
        pi = _pi([_func("FUN_00101139", _DEFAULT), _func("FUN_00101200", _DEFAULT)])
        with pytest.raises(ValueError, match="0x prefix"):
            _find(pi, "00101139")

    def test_bare_hex_still_partial_matches_user_names(self):
        user = _func("add_numbers")
        pi = _pi([_func("FUN_00add000", _DEFAULT), user])
        assert _find(pi, "add") is user

    def test_ambiguity_error_lists_0x_addresses(self):
        pi = _pi([_func("helper_a"), _func("helper_b")])
        with pytest.raises(ValueError, match=r"@ 0x00001000"):
            _find(pi, "helper")


def _resolve(pi, target):
    from ghidra_rpc.server.tools._common import _resolve_address
    return _resolve_address(pi, target)


def _symbol(name, addr):
    sym = MagicMock()
    sym.getName.return_value = name
    sym.getAddress.return_value = addr
    addr.getAddressSpace.return_value.isExternalSpace.return_value = False
    return sym


class TestResolveAddress:
    """_resolve_address backs set-comment, xrefs-to/from and list-vtable."""

    def test_hex_looking_function_name_is_a_name_not_an_address(self):
        add = _func("add")
        pi = _pi([add])
        assert _resolve(pi, "add") is add.getEntryPoint.return_value
        pi.program.getAddressFactory.return_value.getAddress.assert_not_called()

    def test_0x_address_is_used_exactly(self):
        pi = _pi([_func("add")])
        addr = _resolve(pi, "0x00401005")
        factory = pi.program.getAddressFactory.return_value
        factory.getAddress.assert_called_with("0x00401005")
        assert addr is factory.getAddress.return_value
        # Not snapped to a containing function's entry point.
        pi.program.getFunctionManager.return_value.getFunctionContaining.assert_not_called()

    def test_label_name_falls_back_to_the_symbol(self):
        label_addr = MagicMock()
        pi = _pi([_func("main")])
        pi.program.getSymbolTable.return_value.getAllSymbols.return_value = [
            _symbol("g_config", label_addr)]
        assert _resolve(pi, "g_config") is label_addr

    def test_unresolved_ambiguous_name_keeps_the_candidate_list(self):
        pi = _pi([_func("helper_a"), _func("helper_b")])
        pi.program.getSymbolTable.return_value.getAllSymbols.return_value = []
        with pytest.raises(ValueError, match=r"Ambiguous function name 'helper'.*@ 0x"):
            _resolve(pi, "helper")

    def test_exact_label_beats_a_partial_function_match(self):
        label_addr = MagicMock()
        pi = _pi([_func("init_g_config")])
        pi.program.getSymbolTable.return_value.getAllSymbols.return_value = [
            _symbol("g_config", label_addr)]
        assert _resolve(pi, "g_config") is label_addr

    def test_partial_function_match_is_the_last_resort(self):
        init = _func("init_g_config")
        pi = _pi([init])
        pi.program.getSymbolTable.return_value.getAllSymbols.return_value = []
        assert _resolve(pi, "g_config") is init.getEntryPoint.return_value

    def test_exact_function_name_beats_a_label(self):
        main = _func("main")
        pi = _pi([main])
        pi.program.getSymbolTable.return_value.getAllSymbols.return_value = [
            _symbol("main", MagicMock())]
        assert _resolve(pi, "main") is main.getEntryPoint.return_value

    def _thunk(self, name, entry, target):
        f = _func(name)
        f.getEntryPoint.return_value = entry
        f.isThunk.return_value = True
        f.getThunkedFunction.return_value = target
        return f

    def _real(self, name, entry):
        f = _func(name)
        f.getEntryPoint.return_value = entry
        f.isThunk.return_value = False
        return f

    def test_same_named_overloads_are_ambiguous(self):
        a = self._real("toString", _FakeAddress("00001000", "00001000"))
        b = self._real("toString", _FakeAddress("00002000", "00002000"))
        pi = _pi([a, b])
        pi.program.getSymbolTable.return_value.getAllSymbols.return_value = [
            _symbol("toString", MagicMock())]
        with pytest.raises(ValueError, match="Ambiguous function name 'toString'"):
            _resolve(pi, "toString")

    def test_one_imports_thunk_chain_is_not_ambiguous(self):
        external = self._real("printf", _FakeAddress("EXTERNAL:00000001", "00000001"))
        intermediate = self._thunk("printf", _FakeAddress("00105020", "00105020"), external)
        plt = self._thunk("printf", _FakeAddress("00101050", "00101050"), external)
        plt_addr = MagicMock()
        pi = _pi([plt, intermediate])
        pi.program.getSymbolTable.return_value.getAllSymbols.return_value = [
            _symbol("printf", plt_addr)]
        assert _resolve(pi, "printf") is plt_addr

    def test_label_lookup_scans_functions_once(self):
        label_addr = MagicMock()
        pi = _pi([_func("main")])   # no function matches, even partially
        pi.program.getSymbolTable.return_value.getAllSymbols.return_value = [
            _symbol("g_config", label_addr)]
        assert _resolve(pi, "g_config") is label_addr
        assert pi.program.getFunctionManager.return_value.getFunctions.call_count == 1

    def test_label_uses_the_name_index_before_scanning_every_symbol(self):
        label_addr = MagicMock()
        pi = _pi([_func("init_g_config")])
        st = pi.program.getSymbolTable.return_value
        st.getSymbols.return_value = [_symbol("g_config", label_addr)]
        assert _resolve(pi, "g_config") is label_addr
        st.getSymbols.assert_called_once_with("g_config")
        st.getAllSymbols.assert_not_called()

    def test_label_lookup_falls_back_to_a_case_insensitive_scan(self):
        label_addr = MagicMock()
        pi = _pi([])
        st = pi.program.getSymbolTable.return_value
        st.getSymbols.return_value = []
        st.getAllSymbols.return_value = [_symbol("G_Config", label_addr)]
        assert _resolve(pi, "g_config") is label_addr


def _qualified(make, full, *args):
    """A fake function or symbol whose getName(True) is *full*."""
    fake = make(full.split("::")[-1], *args)
    fake.getName.side_effect = lambda q=False: full if q else full.split("::")[-1]
    return fake


class TestQualifiedNames:
    """`symbols` prints namespace-qualified names; every target accepts them."""

    def _functions(self, *names):
        return [_qualified(_func, name) for name in names]

    def _with_labels(self, pi, *symbols):
        """Serve *symbols* the way SymbolTable does: indexed by the last part."""
        st = pi.program.getSymbolTable.return_value
        st.getSymbols.side_effect = lambda leaf: [s for s in symbols if s.getName() == leaf]
        st.getAllSymbols.return_value = list(symbols)
        return pi

    def test_function_by_its_whole_name(self):
        conn, file = self._functions("Net::Conn::open", "Net::File::open")
        for find in (_find, lambda pi, name: _resolve(pi, name)):
            pi = _pi([conn, file])
            found = find(pi, "net::conn::OPEN")
            assert found in (conn, conn.getEntryPoint.return_value)

    def test_leading_namespaces_can_be_left_out(self):
        conn, other = self._functions("Net::Conn::open", "Net::Conn::openAll")
        assert _find(_pi([conn, other]), "Conn::open") is conn

    def test_a_whole_name_beats_the_end_of_another(self):
        nested, top = self._functions("Net::Conn::open", "Conn::open")
        assert _find(_pi([nested, top]), "Conn::open") is top

    def test_part_of_a_namespace_name_is_not_enough(self):
        """"n::open" must not count as the end of "Net::Conn::open"."""
        conn, plain = self._functions("Net::Conn::open", "n::open")
        assert _find(_pi([conn, plain]), "n::open") is plain

    def test_ambiguity_error_shows_names_that_can_be_passed_back(self):
        pi = _pi(self._functions("Net::Conn::open", "Net::File::open"))
        with pytest.raises(ValueError, match=r"Net::Conn::open @ 0x.*Net::File::open @ 0x"):
            _find(pi, "open")

    def test_label(self):
        a, b = MagicMock(), MagicMock()
        pi = self._with_labels(_pi([]), _qualified(_symbol, "Foo::vftable", a),
                               _qualified(_symbol, "Bar::vftable", b))
        assert _resolve(pi, "Bar::vftable") is b
        assert _resolve(pi, "bar::VFTABLE") is b   # index miss: scans every symbol

    def test_label_whose_own_name_contains_a_separator(self):
        addr = MagicMock()
        sym = _symbol("get<a::b>", addr)
        sym.getName.side_effect = lambda q=False: "ns::get<a::b>" if q else "get<a::b>"
        pi = self._with_labels(_pi([]), sym)
        assert _resolve(pi, "ns::get<a::b>") is addr


class TestDuplicateLabels:
    def _pi(self, *symbols):
        pi = _pi([])
        pi.program.getSymbolTable.return_value.getSymbols.return_value = list(symbols)
        return pi

    def _label(self, full, offset, *, memory=True, external=False):
        addr = MagicMock()
        addr.__str__ = lambda _self: offset
        addr.toString.return_value = offset
        addr.isMemoryAddress.return_value = memory
        sym = _qualified(_symbol, full, addr)
        space = addr.getAddressSpace.return_value
        space.isExternalSpace.return_value = external
        space.isStackSpace.return_value = False
        return sym

    def test_two_addresses_are_an_error_naming_both(self):
        pi = self._pi(self._label("Foo::vftable", "00001000"), self._label("Bar::vftable", "00002000"))
        with pytest.raises(ValueError, match=(
                r"Ambiguous label 'vftable'.*Foo::vftable @ 0x00001000.*Bar::vftable @ 0x00002000")):
            _resolve(pi, "vftable")

    def test_two_labels_at_one_address_are_not_ambiguous(self):
        first = self._label("Foo::x", "00001000")
        pi = self._pi(first, self._label("Bar::x", "00001000"))
        assert _resolve(pi, "x") is first.getAddress()

    def test_variables_and_externals_do_not_count(self):
        label = self._label("buf", "00001000")
        pi = self._pi(self._label("main::buf", "Stack[-0x10]", memory=False),
                      self._label("libc::buf", "00000001", external=True), label)
        assert _resolve(pi, "buf") is label.getAddress()

    def test_long_lists_are_cut(self):
        pi = self._pi(*[self._label("caseD_0", f"{i:08x}") for i in range(12)])
        with pytest.raises(ValueError, match="and 2 more"):
            _resolve(pi, "caseD_0")
