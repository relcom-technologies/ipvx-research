"""Run the four local C99 slot functions on emulated CPUs using the public task."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as arm, arm64_const as arm64, riscv_const as rv

HERE = Path(__file__).resolve().parent
TEXT = 0x10000
RETURN = TEXT + 0xff0
SLOTS = 0x20000
TOKEN = SLOTS + 0x100
STACK = SLOTS + 0x1000


@dataclass(frozen=True)
class Cpu:
    arch: int
    mode: int
    args: tuple
    stack: int
    link: int
    pc: int


TARGETS = {
    "armv7m-none-eabi": Cpu(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_MCLASS,
                           (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2),
                           arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_PC),
    "riscv32-none-elf": Cpu(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV32,
                           (rv.UC_RISCV_REG_A0, rv.UC_RISCV_REG_A1, rv.UC_RISCV_REG_A2),
                           rv.UC_RISCV_REG_SP, rv.UC_RISCV_REG_RA, rv.UC_RISCV_REG_PC),
    "aarch64-none-elf": Cpu(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM,
                            (arm64.UC_ARM64_REG_X0, arm64.UC_ARM64_REG_X1, arm64.UC_ARM64_REG_X2),
                            arm64.UC_ARM64_REG_SP, arm64.UC_ARM64_REG_LR, arm64.UC_ARM64_REG_PC),
}


def compile_rule(target):
    # Compile only this checkout's slot implementation. The exercise carries
    # bytes for calls, never executable code or addresses.
    with tempfile.TemporaryDirectory() as work:
        obj, image = Path(work) / "attempt.o", Path(work) / "attempt.elf"
        subprocess.run(["clang", "--target=" + target, "-std=c99", "-O2", "-Wall", "-Wextra",
                        "-Werror", "-pedantic", "-ffreestanding", "-fno-builtin",
                        "-c", HERE / "attempt.c", "-o", obj], check=True)
        subprocess.run([sys.executable, "-I", "-m", "ziglang", "ld.lld", "-Ttext=" + hex(TEXT),
                        "-e", "ipvx_attempt_start", obj, "-o", image], check=True)
        with image.open("rb") as file:
            elf = ELFFile(file)
            code = elf.get_section_by_name(".text")
            if code["sh_addr"] != TEXT or code.data_size > RETURN - TEXT:
                raise ValueError("unexpected code layout")
            symbols = elf.get_section_by_name(".symtab")
            names = ("clear", "start", "matches", "complete")
            functions = [symbols.get_symbol_by_name("ipvx_attempt_" + name)[0]["st_value"]
                         for name in names]
            return code.data(), functions


def run(target, cpu, task):
    code, functions = compile_rule(target)
    machine = uc.Uc(cpu.arch, cpu.mode)
    machine.mem_map(TEXT, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    machine.mem_write(TEXT, code)
    machine.mem_map(SLOTS, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    machine.reg_write(cpu.stack, STACK)

    def call(op, slot, kind):
        for register, value in zip(cpu.args, (slot, kind, TOKEN), strict=True):
            machine.reg_write(register, value)
        machine.reg_write(cpu.link, RETURN | int(cpu.arch == uc.UC_ARCH_ARM))
        machine.emu_start(functions[op], RETURN, count=2048)
        if machine.reg_read(cpu.pc) != RETURN or machine.reg_read(cpu.stack) != STACK:
            raise ValueError("slot function did not return normally")
        return machine.reg_read(cpu.args[0])

    answer = bytearray(task[:32])
    count = 0
    for pos in range(32, len(task), 35):
        op, port, kind = task[pos:pos + 3]
        if op == 0:
            if not 1 <= port <= 4:
                raise ValueError("port count")
            count = port
            for index in range(4):
                call(0, SLOTS + 33 * index, 0)
            result = 1
        else:
            if op > 3 or not count:
                raise ValueError("unexpected operation")
            machine.mem_write(TOKEN, task[pos + 3:pos + 35])
            result = call(op, SLOTS + 33 * port if port < count else 0, kind)
        answer.append(result)
        answer.extend(machine.mem_read(SLOTS, 4 * 33))
    return answer, sha256(code).hexdigest()


def main(folder, output):
    task = (folder / "task.bin").read_bytes()
    if not 32 < len(task) <= 1024 * 1024 or (len(task) - 32) % 35:
        raise ValueError("unexpected task size")
    if task[:32] != sha256((folder / "START.md").read_bytes() + task[32:]).digest():
        raise ValueError("exercise ID")
    output.mkdir(mode=0o700)
    for target, cpu in TARGETS.items():
        answer, code_hash = run(target, cpu, task)
        (output / (target + ".bin")).write_bytes(answer)
        print(json.dumps(dict(target=target, code_sha256=code_hash,
                              answer_sha256=sha256(answer).hexdigest()), sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: device_cpu.py EXERCISE_DIRECTORY NEW_OUTPUT_DIRECTORY")
    main(Path(sys.argv[1]), Path(sys.argv[2]))
