"""Text diff of two versions of a function, for function_diff.  No Ghidra needed.

Auto-generated names (``iVar1``, ``local_18``, ``FUN_00101298``) and addresses
differ between builds even when the code is the same.  Blanking them out would
also hide real changes (``iVar1 - iVar2`` becoming ``iVar2 - iVar1``), so the
second version's names are translated to the first's through a one-to-one mapping
taken from the lines that otherwise agree, and the translated text is diffed.
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from typing import Callable, NamedTuple

_LITERALS = r"'(?:\\.|[^'\\])'|\"(?:\\.|[^\"\\])*\""
_NAMES = (
    r"\b(?:(?P<stack>local_[0-9a-fA-F]+)"
    r"|(?P<var>[a-zA-Z]{1,4}Var[0-9]+)"
    r"|(?P<label>LAB_[0-9a-fA-F]+)"
    r"|(?P<func>FUN_[0-9a-fA-F]+)"
    r"|(?P<data>DAT_[0-9a-fA-F]+)"
)
#: Shorter hex numbers are left alone: they are nearly always plain constants.
_C_TOKENS = re.compile(rf"{_LITERALS}|{_NAMES}|(?P<addr>0x[0-9a-fA-F]{{6,}}))\b")
_ASM_TOKENS = re.compile(rf"{_NAMES}|(?P<addr>(?:0x)?[0-9a-fA-F]{{6,}}))\b")

#: Kinds whose pairing the text alone can't confirm: FUN_a and FUN_b may be one
#: function that moved, or two different ones.
_UNCONFIRMED_KINDS = ("func", "data", "addr")

_DECLARATION = re.compile(r"\s+[^()=]+;\s*")


class Side(NamedTuple):
    """One version of the function."""
    code: str
    #: Whether a number is an address in this program, rather than a constant.
    is_address: Callable[[int], bool]
    #: The real (not auto-generated) name of an address, or None.
    name_of: Callable[[int], "str | None"] = lambda _address: None


class FunctionDiff(NamedTuple):
    is_identical: bool
    diff: str
    #: (name1, name2) pairs taken to be the same thing on position alone.  They
    #: can be spelled alike: one address may hold different things in two builds.
    assumed: list[tuple[str, str]]


def diff_functions(side1: Side, side2: Side, label1: str, label2: str,
                   *, asm: bool = False) -> FunctionDiff:
    pattern = _ASM_TOKENS if asm else _C_TOKENS

    def names_in(side: Side, line: str):
        """(kind, text) for each auto-generated name or address in *line*."""
        return [(m.lastgroup, m.group()) for m in pattern.finditer(line)
                if _is_name(m, side)]

    def rewrite(side: Side, line: str, replace):
        return pattern.sub(
            lambda m: replace((m.lastgroup, m.group())) if _is_name(m, side)
            else m.group(), line)

    def known_name(side: Side, key):
        kind, text = key
        return side.name_of(int(text, 16)) if kind == "addr" else None

    lines1, lines2 = side1.code.splitlines(), side2.code.splitlines()
    decls1 = range(0) if asm else _declaration_lines(lines1)
    decls2 = range(0) if asm else _declaration_lines(lines2)

    # Lines that agree apart from names and indentation (an added `if` around old
    # code shifts it) vote on which name became which.
    # Declarations don't: an inserted variable shifts them against each other.
    votes: Counter = Counter()
    matcher = difflib.SequenceMatcher(
        None,
        [rewrite(side1, l.strip(), lambda key: f"\0{key[0]}\0") for l in lines1],
        [rewrite(side2, l.strip(), lambda key: f"\0{key[0]}\0") for l in lines2],
        autojunk=False,
    )
    for start1, start2, size in matcher.get_matching_blocks():
        for i, j in zip(range(start1, start1 + size), range(start2, start2 + size)):
            if i not in decls1 and j not in decls2:
                votes.update(zip(names_in(side1, lines1[i]), names_in(side2, lines2[j])))

    known = {pair: (known_name(side1, pair[0]), known_name(side2, pair[1]))
             for pair in votes}

    def rank(pair):
        name1, name2 = known[pair]
        return (not (name1 and name1 == name2), -votes[pair], pair[0] != pair[1])

    to_first: dict = {}
    taken = set()
    confirmed: dict = {}  # key -> text to show, where both sides agree on its name
    for pair in sorted(votes, key=rank):
        first, second = pair
        name1, name2 = known[pair]
        if name1 and name2 and name1 != name2:
            continue
        if first not in taken and second not in to_first:
            to_first[second] = first
            taken.add(first)
            if name1 and name1 == name2:
                # Two targets can share a name; only the first is shown by it.
                confirmed[first] = (first[1] if name1 in confirmed.values()
                                    else name1)

    # A name left without a counterpart must not read as a mapped one that is
    # spelled the same, so those get a ' appended.
    def unmapped(side, key):
        name = known_name(side, key)
        if name:
            return name + ("'" if name in confirmed.values() else "")
        return key[1] + ("'" if key in taken else "")

    def show(key):
        return confirmed.get(key, key[1]) if key in taken else unmapped(side1, key)

    def translate(key):
        return show(to_first[key]) if key in to_first else unmapped(side2, key)

    out1 = [rewrite(side1, l, show) for l in lines1]
    out2 = [rewrite(side2, l, translate) for l in lines2]
    for out, decls in ((out1, decls1), (out2, decls2)):
        out[decls.start:decls.stop] = sorted(out[decls.start:decls.stop])

    assumed = [
        (first[1], second[1]) for second, first in to_first.items()
        if first[0] in _UNCONFIRMED_KINDS and first not in confirmed
    ]
    diff = "\n".join(difflib.unified_diff(
        out1, out2, fromfile=label1, tofile=label2, lineterm=""))
    return FunctionDiff(out1 == out2, diff, sorted(assumed))


def label_branch_targets(instructions: list[tuple[int, str]]) -> str:
    """Join (address, text) instructions, turning addresses of instructions in
    the list into ``LAB_`` labels.

    A branch then has to reach the matching instruction in both versions, as
    ``goto`` does in decompiled code.
    """
    own = {address for address, _ in instructions}
    targets = set()

    def label(m):
        if m.lastgroup != "addr" or int(m.group(), 16) not in own:
            return m.group()
        targets.add(int(m.group(), 16))
        return f"LAB_{int(m.group(), 16):08x}"

    labelled = [(address, _ASM_TOKENS.sub(label, text)) for address, text in instructions]
    lines = []
    for address, text in labelled:
        if address in targets:
            lines.append(f"LAB_{address:08x}:")
        lines.append(text)
    return "\n".join(lines)


def _is_name(match: re.Match, side: Side) -> bool:
    kind = match.lastgroup
    if kind == "addr":
        return side.is_address(int(match.group(), 16))
    return kind is not None  # None: a string or character literal


def _declaration_lines(lines: list[str]) -> range:
    """Indices of the local variable declarations that open a decompiled body."""
    if "{" not in lines:
        return range(0)
    start = end = lines.index("{") + 1
    while end < len(lines) and _DECLARATION.fullmatch(lines[end]):
        end += 1
    # Ghidra ends the block with a blank line; without one these are statements.
    if end < len(lines) and not lines[end].strip():
        return range(start, end)
    return range(0)
