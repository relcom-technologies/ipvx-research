"""Serialized offline calls into trusted local freestanding ELF builds only.

All frame processing, registration, SHA-256 and Ed25519 run in the guest.
Host SHA-256 is only for file pins and reporting. No hooks, tracing, host
services or executable inputs from the exercise. This is not a sandbox.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from stat import S_ISREG
import sys

from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn.arm64_const import UC_ARM64_REG_CPACR_EL1

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    from device_cpu import Cpu, TARGETS
finally:
    sys.path.pop(0)

TASK_ID = "be68dc5ec6cb9613d1a3553e73ddbc054a57f93d11e3f6294d7a02b712d0467b"
TASK_SHA256 = "dd8281529fda535d79e6e9e20b7315395d9b86ac21cc2803a1b0628e5b7ef8f9"
ARCH = {uc.UC_ARCH_ARM: ("EM_ARM", 32), uc.UC_ARCH_RISCV: ("EM_RISCV", 32),
        uc.UC_ARCH_ARM64: ("EM_AARCH64", 64)}
RETURN, STACK_BASE, STACK = 0x100000, 0x200000, 0x220000
R, RX, RW = uc.UC_PROT_READ, uc.UC_PROT_READ | uc.UC_PROT_EXEC, uc.UC_PROT_READ | uc.UC_PROT_WRITE
WINDOWS = {RX: (0x10000, RETURN), R: (0x110000, 0x180000), RW: (0x190000, 0x1b0000)}
FUNCTIONS = ("area", "measure", "provision", "reset", "process_record")
TIMEOUT_US = 120_000_000


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def load(machine, cpu, elf):
    check(elf.little_endian and elf["e_type"] == "ET_EXEC" and
          (elf["e_machine"], elf.elfclass) == ARCH[cpu.arch], "wrong ELF type or target")
    for segment in elf.iter_segments():
        check(segment["p_type"] not in ("PT_INTERP", "PT_DYNAMIC"), "dynamic ELF")
        if segment["p_type"] == "PT_LOAD":
            check(segment["p_flags"] & 3 != 3, "writable executable load segment")
    # Map by section permissions. PT_LOAD padding can span holes in this layout.
    for prot, (start, end) in WINDOWS.items():
        machine.mem_map(start, end - start, prot)
    machine.mem_map(RETURN, 4096, RX)
    code, image = sha256(), sha256()
    sizes = dict(code_bytes=0, rodata_bytes=0, data_bytes=0, bss_bytes=0)
    ranges = {prot: [] for prot in WINDOWS}
    last = 0
    for section in sorted(elf.iter_sections(), key=lambda s: s["sh_addr"]):
        flags, start, size = (section[k] for k in ("sh_flags", "sh_addr", "sh_size"))
        if not flags & SH_FLAGS.SHF_ALLOC or not size:
            continue
        end = start + size
        kind = section["sh_type"]
        bad = f"invalid section {section.name} at {start:#x} size {size}"
        check(start >= last and kind in ("SHT_PROGBITS", "SHT_ARM_EXIDX", "SHT_NOBITS"), bad)
        if flags & SH_FLAGS.SHF_EXECINSTR:
            check(not flags & SH_FLAGS.SHF_WRITE and kind == "SHT_PROGBITS", bad)
            prot, group = RX, "code_bytes"
        elif flags & SH_FLAGS.SHF_WRITE:
            prot, group = RW, "bss_bytes" if kind == "SHT_NOBITS" else "data_bytes"
        else:
            prot, group = R, "rodata_bytes"
        lower, upper = WINDOWS[prot]
        check(lower <= start < end <= upper, bad)
        raw = bytes(size) if kind == "SHT_NOBITS" else section.data()
        check(len(raw) == size, bad)
        machine.mem_write(start, raw)
        image.update(start.to_bytes(4, "big") + size.to_bytes(4, "big") + bytes([prot]) + raw)
        if prot == RX:
            code.update(raw)
        ranges[prot].append((start, end))
        sizes[group] += size
        last = end

    symbols = elf.get_section_by_name(".symtab")
    check(symbols is not None, "missing ELF symbol table")
    functions = {}
    for name in FUNCTIONS:
        found = symbols.get_symbol_by_name(name) or []
        check(len(found) == 1, f"missing or ambiguous function {name}")
        sym = found[0]
        address = sym["st_value"]
        thumb = cpu.arch == uc.UC_ARCH_ARM
        pc = address & ~1
        check(sym["st_info"]["type"] == "STT_FUNC" and address & 1 == int(thumb) and
              any(lo <= pc and pc + max(1, sym["st_size"]) <= hi for lo, hi in ranges[RX]),
              f"invalid function {name} at {address:#x}")
        functions[name] = address
    check(elf["e_entry"] == functions["area"], "ELF entry is not area")
    report = dict(**sizes, rw_bytes=sizes["data_bytes"] + sizes["bss_bytes"],
                  code_sha256=code.hexdigest(), image_sha256=image.hexdigest())
    return functions, ranges[RW], report


def run(build, target, cpu: Cpu, task, sections):
    machine = uc.Uc(cpu.arch, cpu.mode)
    if cpu.arch == uc.UC_ARCH_ARM64:
        machine.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)  # Enable FP/SIMD.
    with (build / (target + ".elf")).open("rb") as file:
        functions, writable, report = load(machine, cpu, ELFFile(file))
    # No mapping on either side of the stack. Initialize it once, as on a
    # single serialized worker, and require every call to restore the same SP.
    machine.mem_map(STACK_BASE, STACK - STACK_BASE, RW)
    machine.mem_write(STACK_BASE, b"\xa5" * (STACK - STACK_BASE))
    machine.reg_write(cpu.stack, STACK)
    where = f"{target} setup"

    def call(name, arg=0):
        machine.reg_write(cpu.args[0], arg)
        machine.reg_write(cpu.link, RETURN | int(cpu.arch == uc.UC_ARCH_ARM))
        try:
            # Native wall time limit avoids instruction counting in the crypto loops.
            machine.emu_start(functions[name], RETURN, timeout=TIMEOUT_US)
        except uc.UcError as error:
            raise ValueError(f"{where} {name} pc={machine.reg_read(cpu.pc):#x}: {error}") from error
        pc, sp = machine.reg_read(cpu.pc), machine.reg_read(cpu.stack)
        check(pc == RETURN and sp == STACK, f"{where} {name} timeout or bad return pc={pc:#x} sp={sp:#x}")
        return machine.reg_read(cpu.args[0])

    obs, policy, reg, *initial = (call("measure", i) for i in range(6))
    check(obs > 0 and policy == 4761 and reg == 1488 and initial == [0, 0, 0], "unexpected ABI or counters")
    areas = []
    for i, size in enumerate((2688, 1522, 201, obs, reg)):
        start = call("area", i)
        end = start + size
        check(any(a <= start < end <= b for a, b in writable) and
              all(end <= a or b <= start for a, b in areas), f"invalid or overlapping area {i} at {start:#x}")
        areas.append((start, end))
    roster, source, output, _, registry = (a for a, _ in areas)
    pos = 64
    answer = bytearray(task[:32])
    kinds, decisions = Counter(), Counter()
    boots = records = 0

    def take(size):
        nonlocal pos
        check(pos + size <= len(task), f"{where} incomplete input at byte {pos}")
        pos += size
        return task[pos-size:pos]

    for section in range(sections):
        where = f"{target} section {section}"
        keys = take(2688)
        machine.mem_write(roster, keys)
        status = call("provision")
        check(status == 0, f"{where} provision returned {status}")
        snapshot = machine.mem_read(registry, reg)
        check(snapshot[:32] == task[32:64], f"{where} registry profile")
        for node in (7, 13):
            where = f"{target} section {section} node {node}"
            count = int.from_bytes(take(2), "big")
            check(1 <= count <= 1024, f"{where} bad record count")
            status = call("reset", node)
            check(status == 0, f"{where} reset returned {status}")
            for local in range(count):
                where = f"{target} section {section} node {node} event {local} row {records} byte {pos}"
                header = take(8)
                length = int.from_bytes(header[6:], "big")
                check(length <= 1514 and header[4] <= 3, f"{where} record dimensions")
                record = header + take(length)
                if header[4] < 2:
                    check(length == 0, f"{where} boot body")
                    boots += 1
                else:
                    check(length > 20 and 1 <= record[28] <= 6, f"{where} frame kind")
                    kinds[record[28]] += 1
                machine.mem_write(source, record)
                machine.mem_write(output, b"\xff" * 201)
                status = call("process_record", len(record))
                check(status == 0, f"{where} check returned {status}")
                check(machine.mem_read(source, len(record)) == record and
                      machine.mem_read(roster, len(keys)) == keys and
                      machine.mem_read(registry, reg) == snapshot, f"{where} changed input")
                row = machine.mem_read(output, 201)
                decisions[row[0]] += 1
                answer.extend(row)
                records += 1
        print(f"{target} section {section + 1}/{sections} complete, {records} rows", file=sys.stderr, flush=True)

    if sections == 41:
        check(pos == len(task) and records == 3989 and boots == 136 and sum(kinds.values()) == 3853,
              "incomplete full task")
    verified, verifies, hashes = (call("measure", i) for i in (3, 4, 5))
    if sections == 41:
        check((verified, verifies, hashes) == (10113, 10113, 3345), "wrong provider counts")
    stack = machine.mem_read(STACK_BASE, STACK - STACK_BASE)
    check(stack[:64] == b"\xa5" * 64, f"{target} stack guard overwritten")
    # Only the deepest byte differing from the initial fill is observable.
    report.update(target=target, sections=sections, histories=2*sections, task_id=TASK_ID,
                  task_sha256=TASK_SHA256, records=records, boots=boots, frames=sum(kinds.values()),
                  frames_by_kind=kinds, decisions=decisions, observer_bytes=obs, policy_bytes=policy,
                  registry_bytes=reg, stack_reserved=len(stack), stack_write_span=len(stack.lstrip(b"\xa5")),
                  verified=verified, verify_calls=verifies, frame_sha256_calls=hashes,
                  answer_sha256=sha256(answer).hexdigest())
    return answer, report


def main(build, path, dest, target, sections="1"):
    sections = int(sections)
    check(target in TARGETS and 1 <= sections <= 41, "unexpected target or section count")
    check(not dest.exists() and not dest.is_symlink(), "destination must be new")
    info = path.stat()
    check(not path.is_symlink() and S_ISREG(info.st_mode) and 64 < info.st_size <= 8 << 20, "bad task file")
    with path.open("rb") as file:
        task = file.read((8 << 20) + 1)
    check(task[:32].hex() == TASK_ID and sha256(task).hexdigest() == TASK_SHA256, "wrong task pin")
    answer, report = run(build, target, TARGETS[target], task, sections)
    dest.mkdir(mode=0o700)
    partial = dest / "answer.partial"
    with partial.open("xb") as file:
        file.write(answer)
    partial.rename(dest / "answer.bin")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6):
        sys.exit("usage: portable_cpu.py TRUSTED_BUILD TASK_BIN NEW_DEST TARGET [SECTIONS]")
    main(*map(Path, sys.argv[1:4]), *sys.argv[4:])
