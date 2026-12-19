"""Cross-build the local two-port C implementation and replay its public records."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
import unicorn as uc

# Isolated Python (-I) omits this script's directory. Resolve the project
# definitions here, never from the task or the caller's working directory.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    from device_cpu import Cpu, TARGETS
finally:
    sys.path.pop(0)

PAGE = 4096
TEXT, CONST, DATA = 0x10000, 0x30000, 0x50000
WINDOW = 16 * PAGE
RETURN = TEXT + WINDOW - 16
STATE_PAGE, INPUT_PAGE, OUTPUT_PAGE, STACK_BASE = 0x70000, 0x72000, 0x74000, 0x76000
STATE_SIZE, ANSWER_SIZE = 512, 201
STATE = STATE_PAGE + PAGE - STATE_SIZE
OUTPUT = OUTPUT_PAGE + PAGE - ANSWER_SIZE
STACK_SIZE = 4 * PAGE
STACK = STACK_BASE + STACK_SIZE
ENTRY = "ipvx_links_record"

# Place every allocated section in a separate permission class. The loader
# below also checks the final ELF addresses, including any linker orphans.
SCRIPT = """
SECTIONS {
  . = 0x10000;
  .text : { *(.text .text.*) }
  . = 0x30000;
  .rodata : { *(.rodata .rodata.* .srodata .srodata.* .ARM.extab*) }
  .ARM.exidx : { *(.ARM.exidx*) }
  . = 0x50000;
  .data : { *(.data .data.* .sdata .sdata.*) }
  .bss : { *(.bss .bss.* .sbss .sbss.* COMMON) }
}
"""

# Clang may lower aggregate initialization and assignment to library calls
# even in a freestanding build. The linker drops unused helpers.
HELPERS = """
#include <stddef.h>

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = dst;
    const unsigned char *s = src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = dst;
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)c;
    return dst;
}

#if defined(__arm__)
#define ARM_HELPERS(suffix) \\
    void __aeabi_memcpy##suffix(void *d, const void *s, size_t n) { memcpy(d, s, n); } \\
    void __aeabi_memclr##suffix(void *d, size_t n) { memset(d, 0, n); } \\
    void __aeabi_memset##suffix(void *d, size_t n, int c) { memset(d, c, n); }
ARM_HELPERS()
ARM_HELPERS(4)
ARM_HELPERS(8)
#endif
"""


def build(target, machine, *, extra=(), helpers="", entry=ENTRY, inspect=None):
    """Compile repository sources plus trusted harness adapters."""
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        helper, script, image = root / "memory.c", root / "layout.ld", root / "links.elf"
        helper.write_text(HELPERS + helpers, encoding="ascii")
        script.write_text(SCRIPT, encoding="ascii")
        objects = []
        for source in (HERE / "link.c", HERE / "attempt.c", HERE.parent / "wire-001/ipvx.c", *extra, helper):
            obj = root / (source.stem + ".o")
            subprocess.run(["clang", "--target=" + target, "-std=c99", "-O2", "-Wall",
                            "-Wextra", "-Werror", "-pedantic", "-ffreestanding", "-fno-builtin",
                            "-ffunction-sections", "-fdata-sections", "-c", source, "-o", obj],
                           check=True)
            objects.append(obj)
        subprocess.run([sys.executable, "-I", "-B", "-m", "ziglang", "ld.lld",
                        "--gc-sections", "--no-undefined", "-T", script, "-e", entry,
                        *objects, "-o", image], check=True)
        with image.open("rb") as stream:
            elf = ELFFile(stream)
            if inspect is not None:
                inspect(elf)
            return load(machine, elf)


def load(machine, elf):
    """Load all linked, allocated bytes and zero-fill NOBITS. Reject W+X."""
    flags = SH_FLAGS
    permissions = {TEXT: uc.UC_PROT_READ | uc.UC_PROT_EXEC,
                   CONST: uc.UC_PROT_READ, DATA: uc.UC_PROT_READ | uc.UC_PROT_WRITE}
    for base, prot in permissions.items():
        machine.mem_map(base, WINDOW, prot)
    entry = elf.header["e_entry"]
    in_code = False
    sizes = dict(code_bytes=0, rodata_bytes=0, data_bytes=0, bss_bytes=0)
    ranges = []
    code, image = sha256(), sha256()
    for section in sorted(elf.iter_sections(), key=lambda s: s["sh_addr"]):
        start, size, mode = (section[k] for k in ("sh_addr", "sh_size", "sh_flags"))
        if not (mode & flags.SHF_ALLOC) or not size:
            continue
        end = start + size
        if mode & flags.SHF_EXECINSTR:
            base, category = TEXT, "code_bytes"
            if mode & flags.SHF_WRITE or end > RETURN:
                raise ValueError("invalid code layout")
            in_code |= start <= (entry & ~1) < end
        elif mode & flags.SHF_WRITE:
            base = DATA
            category = "bss_bytes" if section["sh_type"] == "SHT_NOBITS" else "data_bytes"
        else:
            base, category = CONST, "rodata_bytes"
        if not base <= start < end <= base + WINDOW or (ranges and start < ranges[-1][1]):
            raise ValueError("invalid allocated section " + section.name)
        if section["sh_type"] not in ("SHT_PROGBITS", "SHT_ARM_EXIDX", "SHT_NOBITS"):
            raise ValueError("unsupported allocated section " + section.name)
        content = bytes(size) if section["sh_type"] == "SHT_NOBITS" else section.data()
        if len(content) != size:
            raise ValueError("invalid section contents")
        machine.mem_write(start, content)
        sizes[category] += size
        ranges.append((start, end))
        if base == TEXT:
            code.update(content)
        # Bind addresses, lengths and permissions as well as payloads.
        image.update(start.to_bytes(4, "big") + size.to_bytes(4, "big"))
        image.update(bytes([permissions[base]]) + content)
    if not in_code:
        raise ValueError("entry outside code")
    return entry, dict(**sizes, code_sha256=code.hexdigest(), image_sha256=image.hexdigest())


def records(task):
    pos = 64
    while pos < len(task):
        if len(task) - pos < 4:
            raise ValueError("partial record header")
        length = int.from_bytes(task[pos + 2:pos + 4], "big")
        end = pos + 4 + length
        if length > 1514 or end > len(task):
            raise ValueError("invalid record length")
        if pos == 64 and (task[pos] not in (0, 1) or task[pos + 1] > 3 or length):
            raise ValueError("missing initial reset")
        # Pass even unsupported operations and refused frames through to C.
        yield task[pos:end]
        pos = end


def run(target: str, cpu: Cpu, task: bytes):
    machine = uc.Uc(cpu.arch, cpu.mode)
    entry, metrics = build(target, machine)
    writable = uc.UC_PROT_READ | uc.UC_PROT_WRITE
    # Guard pages above each object catch overruns. Prefix sentinels detect
    # writes below the state or output. The stack has guards on both sides.
    machine.mem_map(INPUT_PAGE, PAGE, uc.UC_PROT_READ)
    machine.mem_map(STATE_PAGE, PAGE, writable)
    machine.mem_map(OUTPUT_PAGE, PAGE, writable)
    machine.mem_map(STACK_BASE, STACK_SIZE, writable)
    state_prefix = b"\xa5" * (PAGE - STATE_SIZE)
    out_prefix = b"\x5a" * (PAGE - ANSWER_SIZE)
    machine.mem_write(STATE_PAGE, state_prefix)
    machine.mem_write(OUTPUT_PAGE, out_prefix)
    machine.mem_write(STATE, task[32:64] + bytes(STATE_SIZE - 32))
    machine.reg_write(cpu.stack, STACK)
    answer = bytearray(task[:32])
    for index, record in enumerate(records(task), 1):
        source = INPUT_PAGE + PAGE - len(record)
        machine.mem_write(source, record)
        machine.mem_write(OUTPUT, b"\xff" * ANSWER_SIZE)
        for register, value in zip(cpu.args, (STATE, source, OUTPUT), strict=True):
            machine.reg_write(register, value)
        machine.reg_write(cpu.link, RETURN | int(cpu.arch == uc.UC_ARCH_ARM))
        try:
            machine.emu_start(entry, RETURN, count=250_000)
        except uc.UcError as error:
            raise ValueError(f"{target} record {index}: {error}") from error
        if machine.reg_read(cpu.pc) != RETURN or machine.reg_read(cpu.stack) != STACK:
            raise ValueError(f"{target} record {index}: abnormal return or stack")
        if (machine.mem_read(STATE_PAGE, len(state_prefix)) != state_prefix or
                machine.mem_read(OUTPUT_PAGE, len(out_prefix)) != out_prefix or
                machine.mem_read(STATE, 32) != task[32:64]):
            raise ValueError(f"{target} record {index}: guard or profile changed")
        answer.extend(machine.mem_read(OUTPUT, ANSWER_SIZE))
    return answer, dict(target=target, **metrics, answer_sha256=sha256(answer).hexdigest())


def main(folder, output):
    task = (folder / "task.bin").read_bytes()
    if len(task) <= 64 or task[:32] != sha256((folder / "START.md").read_bytes() + task[32:]).digest():
        raise ValueError("bad task length or exercise identifier")
    count = sum(1 for _ in records(task))
    output.mkdir(mode=0o700)
    summary = []
    for target, cpu in TARGETS.items():
        answer, result = run(target, cpu, task)
        with (output / (target + ".bin")).open("xb") as file:
            file.write(answer)
        summary.append(result)
    print(json.dumps(dict(exercise=task[:32].hex(), records=count, state_reserved=STATE_SIZE,
                          stack_reserved=STACK_SIZE, targets=summary), sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: link_cpu.py EXERCISE_DIRECTORY NEW_OUTPUT_DIRECTORY")
    main(Path(sys.argv[1]), Path(sys.argv[2]))
