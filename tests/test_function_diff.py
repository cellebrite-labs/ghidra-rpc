"""Tests for the text diff behind function-diff (``server/tools/_diff.py``)."""

from __future__ import annotations

import pytest

from ghidra_rpc.server.tools._diff import Side, diff_functions, label_branch_targets


def _in_image(address: int) -> bool:
    return 0x100000 <= address < 0x200000


def _diff(code1, code2, *, names1=None, names2=None, asm=False):
    return diff_functions(
        Side(code1, _in_image, (names1 or {}).get),
        Side(code2, _in_image, (names2 or {}).get),
        "old", "new", asm=asm)


def _changes(result) -> list[str]:
    """The added/removed lines of the diff, without indentation."""
    return [l[0] + l[1:].strip() for l in result.diff.splitlines()
            if l[:1] in "+-" and l[:3] not in ("+++", "---")]


def _body(expr: str, *, decls: str = "  int iVar1;\n  int iVar2;\n",
          setup: str = "  iVar1 = g();\n  iVar2 = h();\n") -> str:
    return (f"\nint f(int param_1,int param_2)\n\n{{\n{decls}  \n{setup}"
            f"  return {expr};\n}}\n")


class TestDecompiled:
    @pytest.mark.parametrize("old, new", [
        ("iVar1 - iVar2", "iVar2 - iVar1"),
        ("param_1 - param_2", "param_2 - param_1"),
        ("0x1000000", "0x2000000"),
        ("0x1f", "0x20"),
    ])
    def test_real_changes_are_reported_with_their_text(self, old, new):
        result = _diff(_body(old), _body(new))
        assert result.is_identical is False
        assert _changes(result) == [f"-return {old};", f"+return {new};"]

    def test_renumbered_variables_are_identical(self):
        new = (_body("iVar1 - iVar2").replace("iVar1", "iVar9")
               .replace("iVar2", "iVar1"))
        result = _diff(_body("iVar1 - iVar2"), new)
        assert result.is_identical is True, result.diff
        assert result.assumed == []

    def test_changed_variable_type_is_reported(self):
        new = _body("uVar1 < iVar2", decls="  int iVar2;\n  uint uVar1;\n",
                    setup="  uVar1 = g();\n  iVar2 = h();\n")
        assert _changes(_diff(_body("iVar1 < iVar2"), new)) == [
            "-int iVar1;", "+uint iVar1;"]

    def test_inserted_variable_does_not_make_the_rest_noisy(self):
        """The new check takes iVar1 and shifts every later number by one."""
        new = _body("iVar2 - iVar3",
                    decls="  int iVar1;\n  int iVar2;\n  int iVar3;\n",
                    setup="  iVar1 = check();\n  iVar2 = g();\n  iVar3 = h();\n")
        result = _diff(_body("iVar1 - iVar2"), new)
        # iVar1' is the new version's own iVar1, not the old one.
        assert _changes(result) == ["+int iVar1';", "+iVar1' = check();"]

    def test_relocated_code_is_identical_and_lists_what_was_assumed(self):
        old = "void f(void)\n{\n  FUN_00101000(&DAT_00104028,0x00102000);\n  goto LAB_00101010;\n}\n"
        new = "void f(void)\n{\n  FUN_00111000(&DAT_00114028,0x00112000);\n  goto LAB_00111010;\n}\n"
        result = _diff(old, new)
        assert result.is_identical is True, result.diff
        assert result.assumed == [("0x00102000", "0x00112000"),
                                  ("DAT_00104028", "DAT_00114028"),
                                  ("FUN_00101000", "FUN_00111000")]

    def test_same_address_is_still_an_assumption(self):
        """One address can hold different functions in two builds."""
        code = "  FUN_00101000(&DAT_00104028);\n"
        result = _diff(code, code)
        assert result.is_identical is True
        assert result.assumed == [("DAT_00104028", "DAT_00104028"),
                                  ("FUN_00101000", "FUN_00101000")]

    def test_one_function_cannot_stand_for_two(self):
        old = "  FUN_00101000(1);\n  FUN_00101000(2);\n"
        new = "  FUN_00101000(1);\n  FUN_00102000(2);\n"
        assert _changes(_diff(old, new)) == ["-FUN_00101000(2);", "+FUN_00102000(2);"]

    def test_code_moved_into_a_new_block_still_pairs_its_names(self):
        old = "  FUN_00101000(iVar1);\n"
        new = "  if (iVar2 < 0) {\n    FUN_00101000(0);\n  }\n  else {\n    FUN_00102000(iVar1);\n  }\n"
        changes = _changes(_diff(old, new))
        # The new version's FUN_00101000 is not the old one, which moved.
        assert "+FUN_00101000'(0);" in changes and "+FUN_00101000(iVar1);" in changes

    def test_names_inside_strings_are_text(self):
        assert _diff('  puts("iVar1");\n', '  puts("iVar2");\n').is_identical is False

    def test_user_names_are_compared_as_they_are(self):
        assert _diff("  total = 1;\n", "  count = 1;\n").is_identical is False


class TestDisassembly:
    def test_relocated_call_is_identical_but_listed(self):
        result = _diff("CALL 0x00101030", "CALL 0x00111030", asm=True)
        assert result.is_identical is True
        assert result.assumed == [("0x00101030", "0x00111030")]

    def test_same_named_target_is_not_an_assumption(self):
        result = _diff("CALL 0x00101030", "CALL 0x00101050", asm=True,
                       names1={0x101030: "strcpy"}, names2={0x101050: "strcpy"})
        assert (result.is_identical, result.assumed) == (True, [])

    def test_two_targets_sharing_a_name_are_told_apart(self):
        names = {0x101030: "init", 0x101050: "init"}
        result = _diff("CALL 0x00101030\nCALL 0x00101050\nCALL 0x00101030",
                       "CALL 0x00101030\nCALL 0x00101050\nCALL 0x00101050",
                       asm=True, names1=names, names2=names)
        assert result.is_identical is False

    def test_differently_named_target_is_a_change_even_at_one_address(self):
        result = _diff("CALL 0x00101030", "CALL 0x00101030", asm=True,
                       names1={0x101030: "strcpy"}, names2={0x101030: "strncpy"})
        assert _changes(result) == ["-CALL strcpy", "+CALL strncpy"]

    def test_constant_outside_the_image_is_not_an_address(self):
        assert _diff("MOV EAX,0x1000000", "MOV EAX,0x2000000", asm=True).is_identical is False

    def test_retargeted_branch_is_a_change(self):
        def listing(base, target):
            return label_branch_targets([
                (base, "NOP"), (base + 1, "INC EAX"), (base + 3, "DEC EBX"),
                (base + 5, f"JMP 0x{base + target:08x}")])

        assert _diff(listing(0x101000, 1), listing(0x111000, 1), asm=True).is_identical is True
        assert _diff(listing(0x101000, 1), listing(0x101000, 3), asm=True).is_identical is False
