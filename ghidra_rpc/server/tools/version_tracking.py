"""Version Tracking tools: compare binaries, match functions, bulk decompile."""

from __future__ import annotations

import logging
import re
from contextlib import contextmanager

from ghidra_rpc.server import activity
from ghidra_rpc.server.context import _fmt_address
from ghidra_rpc.server.main import register_handler
from ghidra_rpc.server.tools._common import _decompile
from ghidra_rpc.timeouts import DEFAULT_DECOMPILE_TIMEOUT

logger = logging.getLogger("ghidra-rpc.vt")


@contextmanager
def _vt_session(ctx, binary1: str, binary2: str, consumer: str):
    """Yield ``(vt_session, src_prog, dst_prog)`` for a temporary Version
    Tracking session between two loaded binaries.

    It works on the programs the daemon has open.  While the session exists,
    Ghidra ties the destination's transactions to it; releasing it undoes that.
    """
    # Untested on programs that a CodeBrowser has open as well.
    if hasattr(ctx, "run_on_swing"):
        raise RuntimeError(
            "Version tracking is only supported in headless mode."
        )
    from ghidra.feature.vt.api.db import VTSessionDB

    pi_src = ctx.get_program(binary1)
    pi_dst = ctx.get_program(binary2)
    if pi_src is pi_dst:
        raise ValueError(
            f"'{binary1}' and '{binary2}' resolve to the same binary; "
            "version tracking needs two different loaded binaries."
        )

    session = VTSessionDB.createVTSession(
        f"{consumer}-{pi_src.name}-vs-{pi_dst.name}",
        pi_src.program, pi_dst.program, consumer,
    )
    try:
        yield session, pi_src.program, pi_dst.program
    finally:
        session.release(consumer)


# ---------------------------------------------------------------------------
# version_track: run Version Tracking correlators between two loaded binaries
# ---------------------------------------------------------------------------

_CORRELATOR_FACTORIES = [
    "ghidra.feature.vt.api.correlator.program.ExactMatchBytesProgramCorrelatorFactory",
    "ghidra.feature.vt.api.correlator.program.ExactMatchInstructionsProgramCorrelatorFactory",
    "ghidra.feature.vt.api.correlator.program.ExactMatchMnemonicsProgramCorrelatorFactory",
    "ghidra.feature.vt.api.correlator.program.SymbolNameProgramCorrelatorFactory",
    "ghidra.feature.vt.api.correlator.program.ExactDataMatchProgramCorrelatorFactory",
    "ghidra.feature.vt.api.correlator.program.DuplicateFunctionMatchProgramCorrelatorFactory",
    "ghidra.feature.vt.api.correlator.program.FunctionReferenceProgramCorrelatorFactory",
    "ghidra.feature.vt.api.correlator.program.CombinedFunctionAndDataReferenceProgramCorrelatorFactory",
]


def _handle_version_track(ctx, args: dict) -> dict:
    """Run Version Tracking correlators between two loaded binaries.

    Uses Ghidra's built-in correlators (exact bytes, exact instructions,
    exact mnemonics, symbol name, reference, duplicate function, BSim) to
    find matching functions/data between a source and destination binary.

    Returns matched pairs with similarity scores and lists of unmatched
    functions in each binary.
    """
    from ghidra.feature.vt.api.main import VTAssociationType

    binary1 = args.get("source", args.get("binary1", ""))
    binary2 = args.get("destination", args.get("binary2", ""))
    limit = int(args.get("limit", 500))
    include_data = bool(args.get("include_data", False))
    min_similarity = float(args.get("min_similarity", 0.0))
    changed_only = bool(args.get("changed_only", False))

    if not binary1 or not binary2:
        raise ValueError(
            "Missing required arguments: source (binary1) and destination (binary2)"
        )

    with _vt_session(ctx, binary1, binary2, "ghidra-rpc-vt") as (vt_session, src_prog, dst_prog):
        src_addr_set = src_prog.getMemory().getLoadedAndInitializedAddressSet()
        dst_addr_set = dst_prog.getMemory().getLoadedAndInitializedAddressSet()

        # Run each correlator manually
        correlators_run = []
        for factory_class in _CORRELATOR_FACTORIES:
            activity.check_stop()
            ok = _run_single_correlator(
                vt_session, src_prog, dst_prog,
                src_addr_set, dst_addr_set, factory_class,
            )
            if ok:
                correlators_run.append(factory_class.rsplit(".", 1)[-1])

        # Run BSim if available
        activity.check_stop()
        bsim_ran = _run_bsim_correlator(vt_session, src_prog, dst_prog)
        if bsim_ran:
            correlators_run.append("BSimProgramCorrelatorFactory")

        # Collect matches from all match sets
        matched = []
        matched_src_addrs = set()
        matched_dst_addrs = set()

        for match_set in vt_session.getMatchSets():
            correlator_info = match_set.getProgramCorrelatorInfo()
            correlator_name = str(correlator_info.getName()) if correlator_info else "unknown"
            for match in match_set.getMatches():
                assoc = match.getAssociation()
                assoc_type = assoc.getType()

                if assoc_type == VTAssociationType.DATA and not include_data:
                    continue

                similarity = match.getSimilarityScore().getScore()
                confidence = match.getConfidenceScore().getScore()

                if similarity < min_similarity:
                    continue

                src_addr = _fmt_address(match.getSourceAddress())
                dst_addr = _fmt_address(match.getDestinationAddress())

                src_func_name = _get_function_name_at(src_prog, match.getSourceAddress())
                dst_func_name = _get_function_name_at(dst_prog, match.getDestinationAddress())

                entry = {
                    "source_name": src_func_name,
                    "source_address": src_addr,
                    "destination_name": dst_func_name,
                    "destination_address": dst_addr,
                    "similarity": round(similarity, 4),
                    "confidence": round(confidence, 4),
                    "type": str(assoc_type),
                    "status": str(assoc.getStatus()),
                    "correlator": correlator_name,
                }
                matched.append(entry)
                matched_src_addrs.add(src_addr)
                matched_dst_addrs.add(dst_addr)

        # Deduplicate: per source address, keep only the single best-scoring
        # destination.  Many-to-many correlators (e.g. DuplicateFunctionMatch)
        # can produce N entries for every stub function, exhausting the limit
        # budget before better BSim/reference matches are emitted.  Keying on
        # source address bounds the result count to the number of unique source
        # functions and ensures important low-similarity BSim matches survive.
        seen: dict = {}
        for entry in matched:
            key = entry["source_address"]
            prev = seen.get(key)
            if (
                prev is None
                or entry["similarity"] > prev["similarity"]
                or (
                    entry["similarity"] == prev["similarity"]
                    and entry["confidence"] > prev["confidence"]
                )
            ):
                seen[key] = entry
        matched = sorted(seen.values(), key=lambda x: -x["similarity"])

        # Rebuild matched address sets from deduplicated results
        matched_src_addrs = {e["source_address"] for e in matched}
        matched_dst_addrs = {e["destination_address"] for e in matched}

        # Compute change stats against the full pre-limit, post-dedup set so
        # summary counts are accurate even when --limit truncates the output.
        total_matched = len(matched)
        changed_count = sum(1 for e in matched if e["similarity"] < 1.0)
        identical_count = total_matched - changed_count

        # Apply --changed-only filter before limit
        if changed_only:
            matched = [e for e in matched if e["similarity"] < 1.0]

        if limit and len(matched) > limit:
            matched = matched[:limit]

        # Get unmatched functions
        unmatched_source = _get_unmatched_functions(src_prog, matched_src_addrs)
        unmatched_dest = _get_unmatched_functions(dst_prog, matched_dst_addrs)

        return {
            "matched": matched,
            "unmatched_source": unmatched_source,
            "unmatched_destination": unmatched_dest,
            "summary": {
                "source_functions_total": total_matched + len(unmatched_source),
                "source_functions_matched": total_matched,
                "source_functions_unmatched": len(unmatched_source),
                "changed_functions": changed_count,
                "identical_functions": identical_count,
                "destination_functions_unmatched": len(unmatched_dest),
                "bsim_used": bsim_ran,
                "correlators_run": correlators_run,
            },
        }


def _run_single_correlator(
    vt_session, src_prog, dst_prog, src_addr_set, dst_addr_set,
    factory_class_name: str,
) -> bool:
    """Run one correlator factory. Returns True on success."""
    from ghidra.util.task import TaskMonitor

    try:
        parts = factory_class_name.rsplit(".", 1)
        mod = __import__(parts[0], fromlist=[parts[1]])
        cls = getattr(mod, parts[1])
        factory = cls()

        options = factory.createDefaultOptions()
        correlator = factory.createCorrelator(
            src_prog, src_addr_set, dst_prog, dst_addr_set, options
        )

        txn = vt_session.startTransaction(f"correlator-{factory.getName()}")
        try:
            correlator.correlate(vt_session, TaskMonitor.DUMMY)
            vt_session.endTransaction(txn, True)
        except Exception:
            vt_session.endTransaction(txn, False)
            raise

        logger.info("Correlator %s completed", factory.getName())
        return True
    except Exception as e:
        logger.debug("Correlator %s failed: %s", factory_class_name, e)
        return False


def _run_bsim_correlator(vt_session, src_prog, dst_prog) -> bool:
    """Run BSim correlator on the VT session. Returns True if successful."""
    try:
        from ghidra.feature.vt.api import BSimProgramCorrelatorFactory
        from ghidra.util.task import TaskMonitor

        factory = BSimProgramCorrelatorFactory()
        options = factory.createDefaultOptions()

        src_addr_set = src_prog.getMemory().getLoadedAndInitializedAddressSet()
        dst_addr_set = dst_prog.getMemory().getLoadedAndInitializedAddressSet()

        correlator = factory.createCorrelator(
            src_prog, src_addr_set, dst_prog, dst_addr_set, options
        )

        txn = vt_session.startTransaction("BSim correlator")
        try:
            correlator.correlate(vt_session, TaskMonitor.DUMMY)
            vt_session.endTransaction(txn, True)
        except Exception:
            vt_session.endTransaction(txn, False)
            raise

        logger.info("BSim correlator completed successfully")
        return True
    except ImportError:
        logger.info("BSim correlator not available (VersionTrackingBSim not loaded)")
        return False
    except Exception as e:
        logger.warning("BSim correlator failed: %s", e)
        return False


def _get_function_name_at(program, addr) -> str:
    """Get the function name at a given address, or '(none)' if no function."""
    fm = program.getFunctionManager()
    func = fm.getFunctionAt(addr)
    if func is None:
        func = fm.getFunctionContaining(addr)
    return str(func.getName()) if func else "(none)"


def _get_unmatched_functions(program, matched_addrs: set) -> list[dict]:
    """Get functions not in the matched address set."""
    fm = program.getFunctionManager()
    unmatched = []
    for func in fm.getFunctions(True):
        if func.isExternal() or func.isThunk():
            continue
        addr_str = _fmt_address(func.getEntryPoint())
        if addr_str not in matched_addrs:
            unmatched.append({
                "name": str(func.getName()),
                "address": addr_str,
            })
    return unmatched


# ---------------------------------------------------------------------------
# match_function: find the best match for a specific function in another binary
# ---------------------------------------------------------------------------

def _handle_match_function(ctx, args: dict) -> dict:
    """Find matching functions for a specific function in another binary.

    Uses BSim (if available), exact-instruction, and other correlators to
    find candidate matches for a single function from source_binary in
    target_binary.
    """
    source_binary = args.get("source_binary", "")
    func_name = args.get("func", "")
    target_binary = args.get("target_binary", "")
    threshold = float(args.get("threshold", 0.0))

    if not source_binary or not func_name or not target_binary:
        raise ValueError(
            "Missing required arguments: source_binary, func, target_binary"
        )

    # Resolve the source function using the daemon's reference (for name lookup)
    from ghidra_rpc.server.tools._common import _find_function
    pi_src_daemon = ctx.get_program(source_binary)
    src_func = _find_function(pi_src_daemon, func_name)
    src_func_name = str(src_func.getName())
    src_addr_str = _fmt_address(src_func.getEntryPoint())

    with _vt_session(ctx, source_binary, target_binary,
                     "ghidra-rpc-match") as (vt_session, src_prog, dst_prog):
        src_addr_set = src_prog.getMemory().getLoadedAndInitializedAddressSet()
        dst_addr_set = dst_prog.getMemory().getLoadedAndInitializedAddressSet()

        # Run correlators and collect candidates
        candidates = []

        for factory_class in _CORRELATOR_FACTORIES:
            activity.check_stop()
            _run_correlator_and_collect(
                vt_session, src_prog, dst_prog, src_addr_set, dst_addr_set,
                src_addr_str, candidates, factory_class,
            )

        # Try BSim
        activity.check_stop()
        try:
            from ghidra.feature.vt.api import BSimProgramCorrelatorFactory
            _run_correlator_and_collect(
                vt_session, src_prog, dst_prog, src_addr_set, dst_addr_set,
                src_addr_str, candidates,
                None,
                factory_instance=BSimProgramCorrelatorFactory(),
            )
        except ImportError:
            pass

        # Deduplicate by destination address, keep highest similarity
        by_dst = {}
        for c in candidates:
            key = c["address"]
            if key not in by_dst or c["similarity"] > by_dst[key]["similarity"]:
                by_dst[key] = c

        result_candidates = sorted(by_dst.values(), key=lambda x: -x["similarity"])

        if threshold > 0:
            result_candidates = [c for c in result_candidates if c["similarity"] >= threshold]

        return {
            "source": {
                "name": src_func_name,
                "address": src_addr_str,
            },
            "candidates": result_candidates,
            "count": len(result_candidates),
        }


def _run_correlator_and_collect(
    vt_session, src_prog, dst_prog, src_addr_set, dst_addr_set,
    src_addr_str, candidates, factory_class_name, *, factory_instance=None,
):
    """Run a single correlator and collect matches for the source address."""
    from ghidra.util.task import TaskMonitor

    try:
        if factory_instance is None:
            parts = factory_class_name.rsplit(".", 1)
            mod = __import__(parts[0], fromlist=[parts[1]])
            cls = getattr(mod, parts[1])
            factory_instance = cls()

        options = factory_instance.createDefaultOptions()
        correlator = factory_instance.createCorrelator(
            src_prog, src_addr_set, dst_prog, dst_addr_set, options
        )

        txn = vt_session.startTransaction(f"correlator-{factory_instance.getName()}")
        try:
            match_set = correlator.correlate(vt_session, TaskMonitor.DUMMY)
            vt_session.endTransaction(txn, True)
        except Exception:
            vt_session.endTransaction(txn, False)
            raise

        correlator_name = str(factory_instance.getName())
        for match in match_set.getMatches():
            if _fmt_address(match.getSourceAddress()) == src_addr_str:
                dst_addr = match.getDestinationAddress()
                dst_func_name = _get_function_name_at(dst_prog, dst_addr)
                similarity = match.getSimilarityScore().getScore()
                confidence = match.getConfidenceScore().getScore()
                candidates.append({
                    "name": dst_func_name,
                    "address": _fmt_address(dst_addr),
                    "similarity": round(similarity, 4),
                    "confidence": round(confidence, 4),
                    "correlator": correlator_name,
                })
    except Exception as e:
        logger.debug("Correlator %s failed: %s",
                     factory_class_name or factory_instance, e)


# ---------------------------------------------------------------------------
# decompile_all: bulk decompile all functions in a binary
# ---------------------------------------------------------------------------

def _handle_decompile_all(ctx, args: dict) -> dict:
    """Decompile all functions in a binary and return their pseudo-C code.

    Returns a list of {name, address, signature, c_code} dicts, one per
    function.  Skips external and thunk functions.
    """
    binary = args.get("binary", "")
    timeout = int(args.get("timeout", DEFAULT_DECOMPILE_TIMEOUT))
    limit = args.get("limit")
    if limit is not None:
        limit = int(limit)
    offset = int(args.get("offset", 0))

    if not binary:
        raise ValueError("Missing required argument: binary")

    pi = ctx.get_program(binary)
    fm = pi.program.getFunctionManager()

    # Collect non-external, non-thunk functions
    all_funcs = []
    for func in fm.getFunctions(True):
        if func.isExternal() or func.isThunk():
            continue
        all_funcs.append(func)

    total = len(all_funcs)

    # Apply offset/limit
    funcs_to_decompile = all_funcs[offset:]
    if limit is not None:
        funcs_to_decompile = funcs_to_decompile[:limit]

    results = []
    errors = 0

    for func in funcs_to_decompile:
        activity.check_stop()
        try:
            result = _decompile(pi, func, timeout)

            error_msg = result.getErrorMessage()
            if error_msg and error_msg.strip():
                results.append({
                    "name": str(func.getName()),
                    "address": _fmt_address(func.getEntryPoint()),
                    "signature": str(func.getSignature()),
                    "c_code": None,
                    "error": str(error_msg),
                })
                errors += 1
                continue

            decompiled = result.getDecompiledFunction()
            c_code = str(decompiled.getC()) if decompiled else ""

            results.append({
                "name": str(func.getName()),
                "address": _fmt_address(func.getEntryPoint()),
                "signature": str(decompiled.getSignature()) if decompiled else str(func.getSignature()),
                "c_code": c_code,
            })
        except Exception as e:
            results.append({
                "name": str(func.getName()),
                "address": _fmt_address(func.getEntryPoint()),
                "signature": str(func.getSignature()),
                "c_code": None,
                "error": str(e),
            })
            errors += 1

    return {
        "functions": results,
        "count": len(results),
        "total": total,
        "offset": offset,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# function_diff: decompile two functions and produce a unified diff
# ---------------------------------------------------------------------------

def _handle_function_diff(ctx, args: dict) -> dict:
    """Diff two functions from two binaries.

    Supports two modes:
    - "decompile" (default): decompile to pseudo-C, then unified diff.  Best for
      semantic analysis.
    - "disassembly": instruction mnemonics+operands, then unified diff.  Best for
      byte-level or obfuscated-code analysis.

    Auto-generated names and addresses in the second function are translated to
    the first one's before diffing (see ``_diff.py``).  Pairs that had to be
    assumed equal, such as two ``FUN_`` callees, are listed in ``assumed_equal``.
    """
    from ghidra_rpc.server.tools._diff import (
        Side,
        diff_functions,
        label_branch_targets,
    )

    binary1 = args.get("binary1", "")
    func1 = args.get("func1", "")
    binary2 = args.get("binary2", "")
    func2 = args.get("func2", "")
    timeout = int(args.get("timeout", DEFAULT_DECOMPILE_TIMEOUT))
    mode = args.get("mode", "decompile")

    if mode not in ("decompile", "disassembly"):
        raise ValueError(
            f"Invalid mode '{mode}'. Use 'decompile' or 'disassembly'."
        )

    if not binary1 or not func1 or not binary2 or not func2:
        raise ValueError(
            "Missing required arguments: binary1, func1, binary2, func2"
        )

    from ghidra_rpc.server.tools._common import _find_function

    pi1 = ctx.get_program(binary1)
    pi2 = ctx.get_program(binary2)

    f1 = _find_function(pi1, func1)
    f2 = _find_function(pi2, func2)

    asm = mode == "disassembly"
    if asm:
        insns1, insns2 = _function_instructions(pi1, f1), _function_instructions(pi2, f2)
        code1, code2 = ("\n".join(text for _, text in i) for i in (insns1, insns2))
        text1, text2 = label_branch_targets(insns1), label_branch_targets(insns2)
    else:
        text1, text2 = code1, code2 = _diff_decompile(pi1, f1, pi2, f2, timeout)

    result = diff_functions(
        Side(text1, *_address_lookups(pi1.program)),
        Side(text2, *_address_lookups(pi2.program)),
        f"{binary1}::{func1}", f"{binary2}::{func2}", asm=asm,
    )

    # The two functions being compared are the same one by request.
    own = tuple(f"FUN_{f.getEntryPoint()}" for f in (f1, f2))
    assumed = [{"name1": n1, "name2": n2} for n1, n2 in result.assumed
               if (n1, n2) != own
               and not (n1 == n2 and _same_content(pi1, pi2, n1))]

    return {
        "binary1": binary1,
        "func1": str(f1.getName()),
        "func1_address": _fmt_address(f1.getEntryPoint()),
        "binary2": binary2,
        "func2": str(f2.getName()),
        "func2_address": _fmt_address(f2.getEntryPoint()),
        "mode": mode,
        "is_identical": result.is_identical,
        "assumed_equal": assumed,
        "diff": result.diff or "(functions are identical after normalisation)",
        "raw_code1": code1,
        "raw_code2": code2,
    }


def _diff_decompile(pi1, f1, pi2, f2, timeout: int):
    """Decompile both functions and return (code1, code2)."""
    def _decompile_c(pi, func):
        result = _decompile(pi, func, timeout)
        error_msg = result.getErrorMessage()
        if error_msg and error_msg.strip():
            raise RuntimeError(
                f"Decompilation failed for {func.getName()}: {error_msg}"
            )
        df = result.getDecompiledFunction()
        return str(df.getC()) if df else ""

    return _decompile_c(pi1, f1), _decompile_c(pi2, f2)


def _function_instructions(pi, func) -> list[tuple[int, str]]:
    """(address, ``MNEMONIC  OPERANDS``) for each instruction in a function's body."""
    listing = pi.program.getListing()
    instructions = []
    for instr in listing.getInstructions(func.getBody(), True):
        mnemonic = str(instr.getMnemonicString())
        ops = []
        for op_idx in range(instr.getNumOperands()):
            try:
                ops.append(str(instr.getDefaultOperandRepresentation(op_idx)))
            except Exception:
                pass
        operands = ", ".join(ops)
        instructions.append((
            int(instr.getAddress().getOffset()),
            f"{mnemonic:<8} {operands}" if operands else mnemonic,
        ))
    return instructions


def _same_content(pi1, pi2, name: str) -> bool:
    """Whether the address in *name* (``FUN_00101298``, ``0x102004``) holds the
    same function body or data bytes in both programs."""
    offset = int(re.sub(r"^[A-Z]+_", "", name), 16)

    def content(pi):
        program = pi.program
        addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(f"{offset:x}")
        func = program.getFunctionManager().getFunctionAt(addr)
        unit = program.getListing().getCodeUnitContaining(addr)
        if func is not None:
            ranges = [(r.getMinAddress(), int(r.getLength())) for r in func.getBody()]
        elif unit is not None:
            ranges = [(unit.getMinAddress(), unit.getLength())]
        else:
            ranges = []
        found = []
        for start, length in ranges:
            initialized = program.getMemory().getBlock(start).isInitialized()
            found.append((
                str(start), length,
                bytes(b & 0xFF for b in pi.flat_api.getBytes(start, length))
                if initialized else None))
        return func is not None, found

    return content(pi1) == content(pi2)


def _address_lookups(program):
    """The ``is_address`` and ``name_of`` callables ``_diff.Side`` needs."""
    from ghidra.program.model.symbol import SourceType

    space = program.getAddressFactory().getDefaultAddressSpace()
    limit = int(str(space.getMaxAddress().getOffsetAsBigInteger()))

    def address(offset: int):
        if offset > limit:
            return None
        addr = space.getAddress(f"{offset:x}")
        return addr if program.getMemory().contains(addr) else None

    def is_address(offset: int) -> bool:
        return address(offset) is not None

    def name_of(offset: int):
        addr = address(offset)
        if addr is None:
            return None
        func = program.getFunctionManager().getFunctionAt(addr)
        if func is not None:
            name = str(func.getName())
            return None if re.match(r"(thunk_)?FUN_", name) else name
        symbol = program.getSymbolTable().getPrimarySymbol(addr)
        # Analysis-made data labels embed the address, so they aren't stable.
        if symbol is not None and symbol.getSource() in (
                SourceType.USER_DEFINED, SourceType.IMPORTED):
            return str(symbol.getName())
        return None

    return is_address, name_of


register_handler("version_track", _handle_version_track)
register_handler("match_function", _handle_match_function)
register_handler("decompile_all", _handle_decompile_all)
register_handler("function_diff", _handle_function_diff)
