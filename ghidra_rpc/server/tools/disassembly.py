"""Disassembly and assembly tools.

Disassembly: raw instruction listing for an address range.
Assembly: assemble instruction text at an address using Ghidra's SLEIGH assembler.
"""

from __future__ import annotations

from ghidra_rpc.server.context import _fmt_address
from ghidra_rpc.server.main import register_handler

_DEFAULT_COUNT = 20
_MAX_COUNT = 1000


def _handle_disassemble(ctx, args: dict) -> dict:
    """Return an assembly listing for a range of instructions.

    Args (in ``args`` dict):
        binary            -- program name / key
        address           -- start address (hex, e.g. ``0x101159`` or ``101159``)
        count             -- number of instructions to list (default 20, max 1000)
        with_instructions -- if true, also return the structured per-instruction
                             array (default false; ``listing`` alone carries the
                             same information at roughly a quarter the size)

    Returns a dict with:
        address      -- canonical start address
        count        -- number of instructions returned
        listing      -- formatted human-readable assembly listing string
        instructions -- (only when with_instructions is true) list of dicts, one per instruction:
                          address   -- instruction address
                          bytes     -- hex bytes (e.g. ``"4889e5"``)
                          mnemonic  -- opcode mnemonic (e.g. ``"MOV"``)
                          operands  -- operand string  (e.g. ``"RBP,RSP"``)
                          length    -- byte length of instruction
                          comment   -- EOL comment if set, else null
    """
    from ghidra_rpc.server.context import _parse_address

    binary            = args.get("binary", "")
    address_str       = args.get("address", "")
    count             = int(args.get("count", _DEFAULT_COUNT))
    with_instructions = bool(args.get("with_instructions", False))

    if not address_str:
        raise ValueError("Missing required argument: address")
    if count < 1:
        raise ValueError("count must be >= 1")
    if count > _MAX_COUNT:
        raise ValueError(f"count must be <= {_MAX_COUNT} (requested {count})")

    pi      = ctx.get_program(binary)
    addr    = _parse_address(pi.program, address_str)
    listing = pi.program.getListing()

    # Start at the instruction at addr.  If addr is mid-instruction, start
    # from the next one and warn the caller.  Anything else (undefined bytes,
    # data, no memory) is an error: skipping ahead to whatever code comes next
    # would show unrelated instructions.
    instr        = listing.getInstructionAt(addr)
    actual_start = None  # set when we fall back to a different address
    if instr is None:
        containing = listing.getInstructionContaining(addr)
        if containing is None:
            raise ValueError(_no_instruction_message(pi, addr, address_str))
        instr = containing.getNext()
        if instr is None:
            raise ValueError(f"No instruction follows {address_str}.")
        actual_start = _fmt_address(instr.getAddress())

    try:
        from ghidra.program.model.listing import CommentType
        _eol = CommentType.EOL
    except Exception:
        _eol = None  # fall back gracefully; comment will be None

    instructions = []
    for _ in range(count):
        if instr is None:
            break

        # Raw bytes
        raw = bytes(b & 0xFF for b in instr.getBytes())

        # Operands: join all operand representations with ", "
        # Resolve equates (named scalar constants) for each operand index.
        ops = []
        equate_table = pi.program.getEquateTable()
        for op_idx in range(instr.getNumOperands()):
            try:
                op_repr = str(instr.getDefaultOperandRepresentation(op_idx))
                # Check for equates applied to this operand.
                eqs = list(equate_table.getEquates(instr.getAddress(), op_idx))
                if eqs:
                    op_repr = str(eqs[0].getName())
                ops.append(op_repr)
            except Exception:
                pass
        operand_str = ",".join(ops)

        # EOL comment (new API: getComment(CommentType))
        comment = None
        if _eol is not None:
            try:
                c = instr.getComment(_eol)
                if c:
                    comment = str(c)
            except Exception:
                pass

        instructions.append({
            "address":  _fmt_address(instr.getAddress()),
            "bytes":    raw.hex(),
            "mnemonic": str(instr.getMnemonicString()),
            "operands": operand_str,
            "length":   instr.getLength(),
            "comment":  comment,
        })

        instr = instr.getNext()

    result = {
        "address": _fmt_address(addr),
        "count":   len(instructions),
        "listing": _format_listing(instructions),
    }
    if with_instructions:
        result["instructions"] = instructions
    if actual_start:
        result["warning"] = (
            f"{address_str} is inside the instruction at "
            f"{_fmt_address(containing.getAddress())}; disassembly started from "
            f"the next instruction at {actual_start}."
        )
    return result


def _no_instruction_message(pi, addr, address_str: str) -> str:
    """Say what is at *addr* instead of an instruction, and what to do."""
    program = pi.program
    block = program.getMemory().getBlock(addr)
    if block is None:
        return (f"Address {address_str} is not in any memory block; use "
                f"'memory-map' to list the mapped ranges.")
    listing = program.getListing()
    data = listing.getDefinedDataContaining(addr)
    if data is not None:
        return (f"Address {address_str} is defined data "
                f"({data.getDataType().getName()} at {_fmt_address(data.getAddress())}), "
                f"not code. Use 'read-bytes' to inspect it; if it is really code, "
                f"'clear-data-range' it and then 'define-code'.")
    block_name = str(block.getName())
    if not block.isInitialized():
        return (f"Address {address_str} is in uninitialized block '{block_name}'; "
                f"there are no bytes there.")
    next_instr = listing.getInstructionAfter(addr)
    following = (f" The next defined instruction is at {_fmt_address(next_instr.getAddress())}."
                 if next_instr is not None else " No instruction is defined after it.")
    kind = "executable" if block.isExecute() else "non-executable"
    return (f"No instruction at {address_str}: the bytes in {kind} block "
            f"'{block_name}' are undefined (never disassembled).{following} "
            f"If they are code, run 'define-code {pi.name} {address_str}' to "
            f"disassemble them; 'read-bytes' shows the raw bytes.")


def _handle_define_code(ctx, args: dict) -> dict:
    """Disassemble undefined bytes into instructions (Ghidra's "Disassemble").

    Starts at ``address`` and follows control flow, like pressing D in the
    Ghidra GUI.  With ``end``, flow never leaves ``[address, end]`` (bytes in
    that range that no flow reaches, such as literal pools, stay undefined).
    Functions whose entry point lands in the new code (and the function
    containing ``address``) get their bodies recomputed, which turns a
    one-byte placeholder function into a real one.  Auto-analysis is not run;
    ``analyze`` with an address range does that.

    Args (in ``args`` dict):
        binary  -- program name / key
        address -- where to start disassembling
        end     -- optional inclusive end address bounding the flow

    Returns a dict with:
        address           -- start address
        end               -- the bound, or null
        instructions      -- number of instructions created
        ranges            -- disassembled address ranges ("min-max"), at most 50
        range_count       -- total number of disassembled ranges
        functions_updated -- [{name, address, old_size, size}] bodies that changed
        bad_instructions  -- decode errors hit while following flow (Ghidra
                             marks each with an "Error" bookmark)
        already_code      -- true when ``address`` was already an instruction
        warning           -- present when ``address`` is in a non-executable
                             block or flow hit undecodable bytes
    """
    from ghidra_rpc.server.context import _parse_address
    from ghidra_rpc.server.tools._common import (
        _commit, _define_code, _disassembly_failure, _fixup_function_bodies,
        _non_executable_block, ghidra_transaction,
    )

    binary      = args.get("binary", "")
    address_str = args.get("address", "")
    end_str     = args.get("end", "")
    if not address_str:
        raise ValueError("Missing required argument: address")

    pi = ctx.get_program(binary)
    program = pi.program
    addr = _parse_address(program, address_str)
    end = _parse_address(program, end_str) if end_str else None
    if end is not None and end.compareTo(addr) < 0:
        raise ValueError(f"end {end_str} is before address {address_str}")

    result = {"address": _fmt_address(addr), "end": _fmt_address(end) if end else None}
    if program.getListing().getInstructionAt(addr) is not None:
        return {**result, "instructions": 0, "ranges": [], "range_count": 0,
                "functions_updated": [], "bad_instructions": 0, "already_code": True}

    def do_define():
        from ghidra.program.model.address import AddressSet

        restrict = AddressSet(addr, end) if end is not None else None
        with ghidra_transaction(program, f"ghidra-rpc: define code @ {addr}"):
            done = _define_code(program, addr, restrict)
            if done["set"].isEmpty():
                raise ValueError(_disassembly_failure(program, addr, done["status"]))
            updated = _fixup_function_bodies(program, done["set"], addr)
        ranges = [f"{_fmt_address(r.getMinAddress())}-{_fmt_address(r.getMaxAddress())}"
                  for r in done["set"].getAddressRanges()]
        out = {
            **result,
            "instructions":      done["instructions"],
            "ranges":            ranges[:50],
            "range_count":       len(ranges),
            "functions_updated": updated,
            "bad_instructions":  done["bad_instructions"],
            "already_code":      False,
        }
        warnings = []
        block = _non_executable_block(program, addr)
        if block is not None:
            warnings.append(f"{_fmt_address(addr)} is in non-executable block "
                            f"'{block.getName()}'; check this really is code (undo "
                            f"with clear-data-range).")
        if done["bad_instructions"]:
            warnings.append(f"Flow ran into {done['bad_instructions']} undecodable "
                            f"location(s), marked with Error bookmarks "
                            f"(list-bookmarks --type Error).")
        if warnings:
            out["warning"] = " ".join(warnings)
        return out

    return _commit(ctx, pi, do_define)


def _format_listing(instructions: list) -> str:
    """Format instructions as a human-readable assembly listing.

    Example::

        0x00101159  55                PUSH    RBP
        0x0010115a  4889e5            MOV     RBP,RSP
        0x0010115d  53                PUSH    RBX
    """
    if not instructions:
        return ""

    # Determine column widths from actual data
    max_bytes_len = max(len(i["bytes"]) for i in instructions)
    max_bytes_len = max(max_bytes_len, 2)  # at least 1 byte column
    # Display bytes as space-separated pairs: "48 89 e5" (3 bytes → 8 chars)
    bytes_col = max(max_bytes_len // 2 * 3 - 1, 8)

    lines = []
    for i in instructions:
        addr    = i["address"]
        raw     = i["bytes"]
        mnem    = i["mnemonic"]
        ops     = i["operands"]
        comment = i["comment"]

        # Format bytes as space-separated hex pairs
        hex_pairs = " ".join(raw[j:j+2] for j in range(0, len(raw), 2))
        hex_col   = hex_pairs.ljust(bytes_col)

        instr_str = f"{mnem:<8} {ops}" if ops else mnem
        line = f"{addr}  {hex_col}  {instr_str}"
        if comment:
            line += f"  ; {comment}"
        lines.append(line)

    return "\n".join(lines)


register_handler("disassemble", _handle_disassemble)
register_handler("define_code", _handle_define_code)


def _handle_assemble(ctx, args: dict) -> dict:
    """Assemble instruction text at an address using Ghidra's SLEIGH assembler.

    Args (in ``args`` dict):
        binary       -- program name / key
        address      -- hex address where assembly starts
        instructions -- list of instruction strings (e.g. ["MOV EAX, 0", "NOP", "RET"])

    Returns a dict with:
        address      -- canonical start address
        bytes_written -- total bytes written
        hex          -- hex string of assembled bytes
        instructions -- list of resulting instructions (same format as disassemble)
        warning      -- present when the new code ends inside an old instruction,
                        whose remaining bytes are now undefined
    """
    from ghidra_rpc.server.context import _parse_address
    from ghidra_rpc.server.tools._common import (
        _commit,
        ghidra_transaction,
    )

    binary       = args.get("binary", "")
    address_str  = args.get("address", "")
    instr_lines  = args.get("instructions", [])

    if not address_str:
        raise ValueError("Missing required argument: address")
    if not instr_lines:
        raise ValueError("Missing required argument: instructions (list of asm strings)")
    if not isinstance(instr_lines, (list, tuple)):
        raise ValueError("'instructions' must be a list of strings")

    pi = ctx.get_program(binary)
    addr = _parse_address(pi.program, address_str)

    def do_assemble():
        from ghidra.app.plugin.assembler import Assemblers

        asm = Assemblers.getAssembler(pi.program)
        listing = pi.program.getListing()

        # Patching clears every instruction it touches, whole.
        clobbered = listing.getInstructionContaining(addr)
        if clobbered is not None and not clobbered.getAddress().equals(addr):
            raise ValueError(
                f"{_fmt_address(addr)} is inside the instruction '{clobbered}' "
                f"at {_fmt_address(clobbered.getAddress())}, which assembling "
                f"here would destroy. Assemble from its start, or "
                f"clear-data-range it first."
            )
        old_extents = _instruction_extents(listing, addr, 16 * len(instr_lines))

        with ghidra_transaction(
            pi.program, f"ghidra-rpc: assemble {len(instr_lines)} instr @ {addr}"
        ):
            # assemble() takes Address and varargs of String lines.
            # It returns an InstructionBlock; errors raise
            # AssemblySyntaxException or AssemblySemanticException.
            try:
                result_block = asm.assemble(addr, *instr_lines)
            except Exception as e:
                error_msg = str(e)
                # Surface assembly errors clearly
                raise ValueError(
                    f"Assembly failed at {_fmt_address(addr)}: {error_msg}"
                ) from e

        # Read back the assembled instructions
        instructions = []
        current = listing.getInstructionAt(addr)
        total_bytes = 0
        all_hex = []

        for _ in range(len(instr_lines) + 10):  # generous limit
            if current is None:
                break
            # Stop if we've moved past the assembled region
            if instructions and total_bytes > 0:
                # Check if this instruction was part of our assembly
                pass

            raw = bytes(b & 0xFF for b in current.getBytes())
            all_hex.append(raw.hex())

            ops = []
            for op_idx in range(current.getNumOperands()):
                try:
                    ops.append(str(current.getDefaultOperandRepresentation(op_idx)))
                except Exception:
                    pass

            instructions.append({
                "address":  _fmt_address(current.getAddress()),
                "bytes":    raw.hex(),
                "mnemonic": str(current.getMnemonicString()),
                "operands": ",".join(ops),
                "length":   current.getLength(),
            })
            total_bytes += current.getLength()
            current = current.getNext()

            # Once we've got at least as many instructions as we assembled, stop
            if len(instructions) >= len(instr_lines):
                break

        result = {
            "address":       _fmt_address(addr),
            "bytes_written": total_bytes,
            "hex":           "".join(all_hex),
            "instructions":  instructions,
        }
        # The old instruction that the new code ends inside of, if any.
        end = next((e for s, e in old_extents if s < total_bytes < e), None)
        if end is not None:
            result["warning"] = (
                f"The new code ends inside an old instruction: "
                f"{end - total_bytes} leftover byte(s) at "
                f"{_fmt_address(addr.add(total_bytes))} are now undefined. "
                f"Pad with NOPs, or define-code there."
            )
        return result

    return _commit(ctx, pi, do_assemble)


def _instruction_extents(listing, addr, span: int) -> list[tuple[int, int]]:
    """(start, end) offsets from *addr* of the instructions that start within
    *span* bytes of it."""
    extents = []
    for insn in listing.getInstructions(addr, True):
        if not insn.getAddress().hasSameAddressSpace(addr):
            break
        start = int(insn.getAddress().subtract(addr))
        if start >= span:
            break
        extents.append((start, start + insn.getLength()))
    return extents


register_handler("assemble", _handle_assemble)
