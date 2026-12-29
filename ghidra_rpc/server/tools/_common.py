"""Helpers shared by the tool handlers: transactions, committing writes,
and resolving functions, addresses, data types, namespaces and comment
types from user input.

Like every tool module, nothing here imports ``ghidra.*`` at module level
(the JVM may not be running yet); the Ghidra imports live inside the
functions.
"""

from __future__ import annotations

import re
from contextlib import contextmanager

from ghidra_rpc.server.context import _fmt_address, _looks_like_address, _parse_address


# ── Writes ───────────────────────────────────────────────────────────────────

@contextmanager
def ghidra_transaction(program, description: str):
    """Context manager for Ghidra transactions. Ensures proper commit/rollback.

    A short sleep after ``endTransaction`` prevents the intermittent
    ``IllegalStateException: No transaction is open`` that occurs when
    consecutive write commands are issued rapidly.  Ghidra's transaction
    machinery posts commit notifications asynchronously; without the sleep the
    next ``startTransaction`` can race with those notifications.
    """
    import time as _time
    tx_id = program.startTransaction(description)
    committed = False
    try:
        yield
        committed = True
    finally:
        program.endTransaction(tx_id, committed)
        # Brief yield so Ghidra can finish posting commit events before the
        # next transaction opens.  Eliminates the ~20% failure rate seen when
        # back-to-back write commands arrive without any inter-command delay.
        _time.sleep(0.05)


def _maybe_swing(ctx, fn):
    """Run fn on Swing EDT if the context is GUI mode, else run directly."""
    if hasattr(ctx, "run_on_swing"):
        return ctx.run_on_swing(fn)
    return fn()


def _commit(ctx, pi, fn, invalidate: bool = True):
    """Run write *fn* via ``_maybe_swing``, then flush the decompiler cache
    and save the program. Returns *fn*'s result.

    Pass ``invalidate=False`` only for writes the decompiler never reads
    (bookmarks, tags, namespaces).  A helper rather than a decorator so a
    handler can decompile off the EDT before committing.
    """
    result = _maybe_swing(ctx, fn)
    if invalidate:
        pi.decompiler_pool.invalidate_all()
    ctx.save_program(pi)
    return result


# ── Decompiling ──────────────────────────────────────────────────────────────

def _decompile(pi, func, timeout: int):
    """Decompile *func* with a pooled decompiler; returns ``DecompileResults``.

    Callers check ``getErrorMessage()`` themselves, since they differ in
    whether a failure raises, is recorded per function, or is ignored.
    """
    from ghidra.util.task import TaskMonitor

    with pi.decompiler_pool.acquire() as decompiler:
        return decompiler.decompileFunction(func, timeout, TaskMonitor.DUMMY)


def _decompile_high(pi, func, timeout: int):
    """Decompile *func* and return its ``HighFunction``; raises RuntimeError
    if decompilation fails or yields no high function."""
    result = _decompile(pi, func, timeout)

    err = result.getErrorMessage()
    if err and str(err).strip():
        raise RuntimeError(f"Decompilation failed for '{func.getName()}': {err}")

    high_func = result.getHighFunction()
    if high_func is None:
        raise RuntimeError(f"Could not obtain high function for '{func.getName()}'")
    return high_func


# ── Code that was never disassembled ─────────────────────────────────────────
#
# A function can exist with no instructions behind it: loaders create a
# one-byte placeholder function for every function symbol, which `load
# --no-analyze` leaves as is, and `create-function` used to make one on bytes
# that were never disassembled.  The decompiler decodes raw bytes itself, so
# `decompile` still works, but every listing-based command (`disassemble`,
# `xrefs-from`, `basic-blocks`, raw `pcode`) silently comes back empty.

def _no_code_warning(pi, func) -> str | None:
    """A warning for *func* if the listing has no instruction at its entry
    point, else None (also None for external functions, which never have code)."""
    if func.isExternal():
        return None
    entry = func.getEntryPoint()
    if pi.program.getListing().getInstructionAt(entry) is not None:
        return None
    addr = _fmt_address(entry)
    return (
        f"No instructions are defined at {func.getName()}'s entry {addr}: the "
        f"function exists but its bytes were never disassembled (e.g. loaded with "
        f"--no-analyze, or analysis never reached it). Listing-based results "
        f"(disassemble, xrefs-from, basic-blocks, raw pcode) are empty for it; "
        f"decompile reads the raw bytes. Run `define-code {pi.name} {addr}` to "
        f"disassemble it, or `analyze {pi.name}` to analyze the program."
    )


def _define_code(program, start, restrict=None) -> dict:
    """Disassemble from *start*, following flow (Ghidra's "Disassemble"
    action), inside the caller's transaction.

    *restrict* (an AddressSetView, or None) keeps flow from leaving that set.
    Auto-analysis of the new code is not scheduled; run ``analyze`` for that.
    Returns ``{"set": new AddressSet, "instructions": count, "status": Ghidra's
    status message or None, "bad_instructions": error bookmarks added}``.
    """
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.program.model.listing import BookmarkType
    from ghidra.util.task import TaskMonitor

    listing = program.getListing()
    bookmarks = program.getBookmarkManager()
    instructions_before = listing.getNumInstructions()
    errors_before = bookmarks.getBookmarkCount(BookmarkType.ERROR)

    cmd = DisassembleCommand(start, restrict, True)
    cmd.enableCodeAnalysis(False)
    cmd.applyTo(program, TaskMonitor.DUMMY)

    status = cmd.getStatusMsg()
    return {
        "set":              cmd.getDisassembledAddressSet(),
        "instructions":     int(listing.getNumInstructions() - instructions_before),
        "status":           str(status) if status else None,
        "bad_instructions": int(bookmarks.getBookmarkCount(BookmarkType.ERROR) - errors_before),
    }


def _non_executable_block(program, addr):
    """The memory block holding *addr* if it is not executable, else None.

    Programs that mark no block executable (raw images often don't) count as
    all-executable, so this returns None for them.
    """
    memory = program.getMemory()
    block = memory.getBlock(addr)
    if block is None or block.isExecute():
        return None
    if not any(b.isExecute() for b in memory.getBlocks()):
        return None
    return block


def _disassembly_failure(program, addr, status: str | None) -> str:
    """Explain why nothing could be disassembled at *addr*."""
    from ghidra.program.model.listing import BookmarkType

    listing = program.getListing()
    shown = _fmt_address(addr)
    data = listing.getDefinedDataContaining(addr)
    if data is not None:
        return (f"{shown} is defined data ({data.getDataType().getName()} at "
                f"{_fmt_address(data.getAddress())}), not undefined bytes. If it is "
                f"really code, clear it with `clear-data-range` first.")
    block = program.getMemory().getBlock(addr)
    if block is None:
        return f"{shown} is not in any memory block (see `memory-map`)."
    if not block.isInitialized():
        return f"{shown} is in uninitialized block '{block.getName()}': there are no bytes to decode."
    reasons = [str(b.getComment()) for b in program.getBookmarkManager().getBookmarks(addr)
               if str(b.getTypeString()) == str(BookmarkType.ERROR) and b.getComment()]
    detail = "; ".join(reasons) or status or "no instruction could be decoded"
    return (f"Could not disassemble at {shown} ({detail}). The bytes may be data, or "
            f"need another processor mode (on ARM, check `get-processor-context "
            f"--register TMode` and fix it with `set-processor-context`).")


def _fixup_function_bodies(program, new_code, start=None) -> list[dict]:
    """Recompute the body of every function whose entry point is in *new_code*
    (plus the one containing *start*) from control flow; return those whose
    size changed, e.g. a one-byte placeholder that now spans its code."""
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.util.task import TaskMonitor

    fm = program.getFunctionManager()
    funcs = {}
    for func in fm.getFunctions(new_code, True):
        funcs[str(func.getEntryPoint())] = func
    if start is not None:
        containing = fm.getFunctionContaining(start)
        if containing is not None:
            funcs.setdefault(str(containing.getEntryPoint()), containing)

    updated = []
    for func in funcs.values():
        old_size = int(func.getBody().getNumAddresses())
        CreateFunctionCmd.fixupFunctionBody(program, func, TaskMonitor.DUMMY)
        size = int(func.getBody().getNumAddresses())
        if size != old_size:
            updated.append({
                "name":     str(func.getName()),
                "address":  _fmt_address(func.getEntryPoint()),
                "old_size": old_size,
                "size":     size,
            })
    return updated


# ── Resolving user input ─────────────────────────────────────────────────────

def _find_function(pi, name_or_address: str):
    """Resolve a function by name or hex address. Raises ValueError if not found or ambiguous.

    Only 0x-prefixed input (optionally space-qualified, as _fmt_address emits
    it) is treated as an address.  Bare hex is a name query, but never
    partial-matches auto-generated names like FUN_00101139 — that would
    silently pick whichever FUN_ happens to contain the digits.
    """
    prog = pi.program
    fm = prog.getFunctionManager()

    if _looks_like_address(name_or_address):
        addr = _parse_address(prog, name_or_address)
        func = fm.getFunctionAt(addr) or fm.getFunctionContaining(addr)
        if func:
            return func
        raise ValueError(f"No function at or containing address {name_or_address}")

    return _pick_function(name_or_address, *_function_candidates(pi, name_or_address))


def _function_candidates(pi, name: str) -> tuple[list, list]:
    """One pass over the functions: those named exactly *name*, and those whose
    name contains it (case-insensitive).  Bare hex never partial-matches an
    auto-generated (DEFAULT-source) name.

    A *name* with ``::`` is compared with the namespace-qualified names.  Its
    leading namespaces may be left out: ``Conn::open`` counts as exact for
    ``Net::Conn::open`` unless some function's whole name is ``Conn::open``.
    """
    from ghidra.program.model.symbol import SourceType

    name_lower = name.lower()
    qualified = "::" in name
    bare_hex = bool(re.fullmatch(r"[0-9a-f]+", name_lower))
    exact_matches = []
    suffix_matches = []
    partial_matches = []

    for func in pi.program.getFunctionManager().getFunctions(True):
        func_name = str(func.getName(qualified)).lower()
        if func_name == name_lower:
            exact_matches.append(func)
        elif qualified and func_name.endswith("::" + name_lower):
            suffix_matches.append(func)
        elif name_lower in func_name:
            if bare_hex and func.getSymbol().getSource() == SourceType.DEFAULT:
                continue
            partial_matches.append(func)
    return exact_matches or suffix_matches, partial_matches


def _name_at(named, address) -> str:
    """``Name::space::name @ 0x...`` for an ambiguity error; both parts can be
    passed back as a target."""
    return f"{named.getName(True)} @ {_fmt_address(address)}"


def _pick_function(name: str, exact_matches: list, partial_matches: list):
    """The single exact match, else the single partial match; raises
    ValueError (listing candidates) when ambiguous or nothing matches."""
    if len(exact_matches) == 1:
        return exact_matches[0]
    elif len(exact_matches) > 1:
        suggestions = [_name_at(f, f.getEntryPoint()) for f in exact_matches]
        raise ValueError(
            f"Ambiguous function name '{name}'. Matches: {suggestions}"
        )

    if len(partial_matches) == 1:
        return partial_matches[0]
    elif len(partial_matches) > 1:
        suggestions = [_name_at(f, f.getEntryPoint()) for f in partial_matches[:10]]
        raise ValueError(
            f"Ambiguous function name '{name}'. Partial matches: {suggestions}"
        )

    raise ValueError(f"Function '{name}' not found. If '{name}' is an address, pass it with a 0x prefix.")


def _resolve_address(pi, target: str):
    """Resolve a target to a Ghidra Address: a 0x address as-is, else the
    entry of a function with exactly that name, else a symbol (label) with
    exactly that name, else a function whose name contains it.  Names may be
    namespace-qualified (see ``_function_candidates``).

    An address is used exactly (not snapped to its containing function).
    A name that labels several addresses is an error listing them.  If nothing
    matches, the function lookup's error is raised, so an ambiguous name still
    lists its candidates.
    """
    prog = pi.program

    if _looks_like_address(target):
        return _parse_address(prog, target)

    # An exact function name wins; a partial (substring) match only after
    # labels, so "g_config" finds the label, not a function "init_g_config".
    exact, partial = _function_candidates(pi, target)
    if len(exact) == 1:
        return exact[0].getEntryPoint()
    # Several functions with exactly this name are ambiguous, unless they are
    # one import's thunk chain (an ELF PLT thunk and the intermediate thunk
    # both named "printf"), which the symbol scan below handles.
    if len(exact) > 1 and not _one_function_family(exact):
        _pick_function(target, exact, partial)   # raises the ambiguity error

    # Try as symbol — prefer non-external (e.g. PLT thunk) over EXTERNAL space symbols.
    # In ELF binaries an imported function like 'malloc' has both a PLT thunk at a real
    # code address AND an entry in the EXTERNAL address space.  Callers reference the PLT
    # thunk, so we must prefer that address for xref lookups.
    external_fallback = None
    labels = {}   # address -> symbol, in lookup order
    for sym in _symbols_named(prog.getSymbolTable(), target):
        addr = sym.getAddress()
        if addr.getAddressSpace().isExternalSpace():
            if external_fallback is None:
                external_fallback = addr
        elif addr.isMemoryAddress():   # not a parameter, variable or namespace
            labels.setdefault(str(addr), sym)

    if labels:
        # With exact functions left, the labels are that thunk chain's.
        if len(labels) > 1 and not exact:
            shown = [_name_at(sym, sym.getAddress()) for sym in list(labels.values())[:10]]
            more = f" and {len(labels) - 10} more" if len(labels) > 10 else ""
            raise ValueError(
                f"Ambiguous label '{target}'. Matches: {shown}{more}. "
                f"Use the address, or the qualified name if it is unique."
            )
        return next(iter(labels.values())).getAddress()

    if external_fallback is not None:
        return external_fallback
    return _pick_function(target, exact, partial).getEntryPoint()


def _symbols_named(symbol_table, name: str) -> list:
    """The symbols named *name*: from the (case-sensitive) name index, or only
    if it has none, by a case-insensitive scan of every symbol.

    A *name* with ``::`` matches qualified names, as in ``_function_candidates``.
    """
    # The index holds names without their namespace.  Any "::" can be where
    # the namespace ends, since "::" can also be part of a name (a<b::c>).
    parts = name.split("::")
    found = []
    for i in range(len(parts)):
        for sym in symbol_table.getSymbols("::".join(parts[i:])):
            if i == 0 or _is_qualified_as(sym, name):
                found.append(sym)
    if not found:
        name_lower = name.lower()
        for sym in symbol_table.getAllSymbols(False):
            if str(sym.getName()).lower() == name_lower or (
                    len(parts) > 1 and _is_qualified_as(sym, name, ignore_case=True)):
                found.append(sym)
    if len(parts) > 1:
        whole = [sym for sym in found if str(sym.getName(True)).lower() == name.lower()]
        return whole or found
    return found


def _is_qualified_as(sym, name: str, ignore_case: bool = False) -> bool:
    """True if *name* is *sym*'s qualified name, or the end of it."""
    full = str(sym.getName(True))
    if ignore_case:
        full, name = full.lower(), name.lower()
    return f"::{full}".endswith(f"::{name}")


def _one_function_family(funcs) -> bool:
    """True if *funcs* has at most one member once each thunk is followed to
    the function it ultimately forwards to."""
    targets = set()
    for f in funcs:
        final = f.getThunkedFunction(True) if f.isThunk() else f
        targets.add(str((final or f).getEntryPoint()))
    return len(targets) <= 1


def _resolve_data_type(program, type_str: str):
    """Resolve a type-name string to a Ghidra DataType.

    Supports (all work in headless and GUI mode):
    - Built-in aliases: ``byte``, ``char``, ``int``, ``uint``, ``string``, …
    - C spellings: ``unsigned int``, ``long long``, ``uint8_t``, ``size_t``, …;
      ``const``/``volatile`` and a ``struct``/``union``/``enum`` tag are ignored
    - Pointer decoration: ``char *``, ``void *``, ``int **``, …
    - Array decoration:  ``char[11]``, ``int[4]``, ``int[2][3]`` (C order), …
    - DTM lookup by name or full path: any type already in the program's
      data type manager (structs, enums, typedefs, …)

    Note: Ghidra's DataTypeParser requires a GUI DataTypeQueryService so it
    cannot be used in headless mode. This function implements the common cases
    directly via the Ghidra data-model API.
    """
    import re as _re
    t = _strip_c_qualifiers(type_str)
    dtm = program.getDataTypeManager()

    def _built_in(cls_name):
        # clone() binds the type to the program's data organization. Without it
        # a default one applies, where long and pointer are 4 bytes.
        mod = __import__("ghidra.program.model.data", fromlist=[cls_name])
        return getattr(mod, cls_name)().clone(dtm)

    # ---- pointer: strip trailing '*', resolve base recursively ---------------
    if t.endswith("*"):
        base_dt = _resolve_data_type(program, t[:-1].strip())
        from ghidra.program.model.data import PointerDataType
        return PointerDataType(base_dt, dtm)

    # ---- array: e.g. "char[11]", "int [4]" or "int[2][3]" ---------------------
    m = _re.fullmatch(r"(.+?)((?:\s*\[\d+\])+)", t)
    if m:
        from ghidra.program.model.data import ArrayDataType
        dt = _resolve_data_type(program, m.group(1))
        # int[2][3] is two elements of int[3], so build from the last dimension.
        for count in reversed(_re.findall(r"\d+", m.group(2))):
            dt = ArrayDataType(dt, int(count), -1, dtm)
        return dt

    # ---- string / unicode aliases (variable-length, scanned to null) ---------
    if t.lower() in ("string", "cstring", "c_string", "terminated_string"):
        return _built_in("StringDataType")
    if t.lower() in ("unicode", "wstring", "terminated_unicode"):
        return _built_in("TerminatedUnicodeDataType")
    if t.lower() == "unicode32":
        return _built_in("TerminatedUnicode32DataType")

    # ---- simple fixed-length built-ins ----------------------------------------
    _BUILTINS = {
        "byte":    "ByteDataType",
        "char":    "CharDataType",
        "word":    "WordDataType",
        "dword":   "DWordDataType",
        "qword":   "QWordDataType",
        "int":     "IntegerDataType",
        "uint":    "UnsignedIntegerDataType",
        "short":   "ShortDataType",
        "ushort":  "UnsignedShortDataType",
        "long":    "LongDataType",
        "ulong":   "UnsignedLongDataType",
        "float":   "FloatDataType",
        "double":  "DoubleDataType",
        "void":    "VoidDataType",
        "bool":    "BooleanDataType",
        "boolean": "BooleanDataType",
        "pointer": "PointerDataType",
    }
    cls_name = _BUILTINS.get(t.lower()) or _c_integer_type(t)
    if cls_name:
        return _built_in(cls_name)

    # ---- program data-type manager lookup (structs, enums, typedefs, …) ------
    # Exact path match first (e.g. "/MyStruct" or "/POSIX/size_t")
    dt = dtm.getDataType(t if t.startswith("/") else f"/{t}")
    if dt is not None:
        return dt
    # Substring / name search across all categories
    from java.util import ArrayList  # type: ignore
    hits = ArrayList()
    dtm.findDataTypes(t, hits)
    if hits.size() == 1:
        return hits.get(0)
    if hits.size() > 1:
        paths = [str(hits.get(i).getPathName()) for i in range(hits.size())]
        raise ValueError(
            f"Ambiguous type '{t}'. Matches: {paths}. "
            f"Use the full path (e.g. '/SomeDir/{t}') to disambiguate."
        )

    # ---- standard names the program doesn't define itself --------------------
    _FALLBACKS = {
        "wchar_t":     "WideCharDataType",
        "_bool":       "BooleanDataType",
        "long double": "LongDoubleDataType",
        # Ghidra's own names, as it prints them
        "uchar":       "UnsignedCharDataType",
        "schar":       "SignedCharDataType",
        "longlong":    "LongLongDataType",
        "ulonglong":   "UnsignedLongLongDataType",
        "longdouble":  "LongDoubleDataType",
    }
    cls_name = _FALLBACKS.get(t.lower())
    if cls_name:
        return _built_in(cls_name)
    typedef = _standard_typedef(dtm, t)
    if typedef is not None:
        return typedef

    raise ValueError(
        f"Unknown data type '{type_str}'. Use a built-in name (byte, char, int, string, "
        f"char *, char[11], …) or a type defined in the program's data type manager."
    )


def _strip_c_qualifiers(type_str: str) -> str:
    """*type_str* with single spaces and without the outermost ``const``,
    ``volatile``, ``restrict`` and ``struct``/``union``/``enum`` words, which
    Ghidra types don't have.  A ``/path`` is left alone."""
    t = type_str.strip()
    if t.startswith("/"):
        return t
    t = " ".join(t.split())
    while True:
        stripped = re.sub(r"^(?:const|volatile|struct|union|enum) (?=.)", "", t)
        stripped = re.sub(r"(?: |(?<=\*))(?:const|volatile|restrict)$", "", stripped).rstrip()
        if stripped == t:
            return t
        t = stripped


def _c_integer_type(t: str) -> str | None:
    """The Ghidra class for a C integer type spelled with keywords, in any order
    (``unsigned``, ``long unsigned int``, ``signed char``), else None."""
    words = t.lower().split()
    count = {w: words.count(w) for w in ("signed", "unsigned", "char", "short", "int", "long")}
    if not words or sum(count.values()) != len(words):
        return None
    if count["signed"] + count["unsigned"] > 1 or count["int"] > 1 or count["long"] > 2:
        return None
    if count["char"] + count["short"] + bool(count["long"]) > 1 or count["char"] and count["int"]:
        return None
    if count["char"]:
        return ("UnsignedCharDataType" if count["unsigned"]
                else "SignedCharDataType" if count["signed"] else "CharDataType")
    size = "Short" if count["short"] else ("Integer", "Long", "LongLong")[count["long"]]
    return f"{'Unsigned' if count['unsigned'] else ''}{size}DataType"


def _standard_typedef(dtm, name: str):
    """A typedef for a standard C integer name (``uint8_t``, ``size_t``, ...)
    sized for the program, or None if *name* isn't one."""
    m = re.fullmatch(r"(u?)int(8|16|32|64)_t", name)
    if m:
        unsigned, size = bool(m.group(1)), int(m.group(2)) // 8
    elif name in ("size_t", "uintptr_t", "ssize_t", "ptrdiff_t", "intptr_t"):
        unsigned = name in ("size_t", "uintptr_t")
        size = dtm.getDataOrganization().getPointerSize()
    else:
        return None
    from ghidra.program.model.data import (
        AbstractIntegerDataType,
        CategoryPath,
        TypedefDataType,
    )

    base = (AbstractIntegerDataType.getUnsignedDataType(size, dtm) if unsigned
            else AbstractIntegerDataType.getSignedDataType(size, dtm))
    return TypedefDataType(CategoryPath.ROOT, name, base.clone(dtm), dtm)


def _resolve_namespace(program, ns_path: str):
    """Resolve a namespace by name or path. Raises ValueError if not found."""
    st = program.getSymbolTable()
    global_ns = program.getGlobalNamespace()

    # Try the simple case: direct child of global namespace
    ns = st.getNamespace(ns_path, global_ns)
    if ns is not None:
        return ns

    # Try walking a path like "Outer::Inner"
    parts = ns_path.replace("::", "/").split("/")
    current = global_ns
    for part in parts:
        part = part.strip()
        if not part:
            continue
        child = st.getNamespace(part, current)
        if child is None:
            raise ValueError(
                f"Namespace '{ns_path}' not found. "
                f"Could not resolve component '{part}' under '{current.getName(True)}'."
            )
        current = child
    return current


def _comment_types() -> dict:
    """Map comment-type names (plate, pre, post, eol, repeatable) to Ghidra's
    constants: ``CommentType`` on newer Ghidra, ``CodeUnit`` ints on older."""
    try:
        from ghidra.program.model.listing import CommentType
        return {
            "plate":      CommentType.PLATE,
            "pre":        CommentType.PRE,
            "post":       CommentType.POST,
            "eol":        CommentType.EOL,
            "repeatable": CommentType.REPEATABLE,
        }
    except ImportError:
        from ghidra.program.model.listing import CodeUnit
        return {
            "plate":      CodeUnit.PLATE_COMMENT,
            "pre":        CodeUnit.PRE_COMMENT,
            "post":       CodeUnit.POST_COMMENT,
            "eol":        CodeUnit.EOL_COMMENT,
            "repeatable": CodeUnit.REPEATABLE_COMMENT,
        }
