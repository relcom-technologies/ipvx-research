"""Replay signed transit events on three CPUs with host cryptographic services."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import unicorn as uc
from unicorn import arm_const as arm, arm64_const as arm64, riscv_const as rv

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import link_cpu as base
    from evidence_fixture import load_task
finally:
    sys.path.pop(0)

PAGE = base.PAGE
POLICY, REGISTRY, OBSERVER = 0x90000, 0x94000, 0x96000
POLICY_SIZE, REGISTRY_SIZE = 4761, 1488
RESERVE, STACK_SIZE = 4 * PAGE, 8 * PAGE
STACK = base.STACK_BASE + STACK_SIZE
FOURTH = {uc.UC_ARCH_ARM: arm.UC_ARM_REG_R3, uc.UC_ARCH_RISCV: rv.UC_RISCV_REG_A3,
          uc.UC_ARCH_ARM64: arm64.UC_ARM64_REG_X3}
LAYOUT = ("observer_bytes", "device_bytes", "proofs_bytes", "node_offset",
          "policy_bytes", "registry_bytes")

# Each stub has a symbol in the linked image. Before its first instruction
# the hook replaces the first argument with status 0 or 1. Without the hook
# the real buffer address cannot equal 1. Native instructions return to the
# caller, preserving the target's ABI and Thumb mode.
ADAPTER = """
#include "evidence.h"

int ipvx_verify(const uint8_t key[32], const uint8_t sig[64],
                const uint8_t *msg, size_t length) {
    (void)sig; (void)msg; (void)length;
    return (uintptr_t)key == 1;
}

int ipvx_sha256(const uint8_t *data, size_t length, uint8_t digest[32]) {
    (void)length; (void)digest;
    return (uintptr_t)data == 1;
}

uint32_t ipvx_cpu_record(struct ipvx_observer *obs, const uint8_t *record, size_t length) {
    if (!record) {
        static const uint32_t layout[] = {
            sizeof *obs, sizeof obs->device, sizeof obs->ports,
            offsetof(struct ipvx_observer, node),
            sizeof(struct ipvx_policy), sizeof(struct ipvx_registry)
        };
        return length < sizeof layout / sizeof layout[0] ? layout[length] : 0;
    }
    return ipvx_checked_record(obs, (const struct ipvx_registry *)REGISTRY_ADDRESS,
                               (const struct ipvx_policy *)POLICY_ADDRESS, record,
                               length, (uint8_t *)OUTPUT_ADDRESS);
}
""".replace('"evidence.h"', json.dumps(str(HERE / "evidence.h"))).replace(
    "REGISTRY_ADDRESS", hex(REGISTRY)).replace("POLICY_ADDRESS", hex(POLICY)).replace(
    "OUTPUT_ADDRESS", hex(base.OUTPUT))


class Services:
    """Expose only two entry points in the trusted local ELF."""
    def __init__(self, machine, cpu):
        self.machine, self.cpu = machine, cpu
        self.signatures = self.hashes = 0

    def attach(self, elf):
        symbols, text = elf.get_section_by_name(".symtab"), elf.get_section_by_name(".text")
        handlers = {}
        for name, handler in (("ipvx_sha256", self.hash), ("ipvx_verify", self.verify)):
            symbol, = symbols.get_symbol_by_name(name)
            pc = symbol["st_value"] & ~1  # ELF marks Thumb functions with bit 0.
            if (symbol["st_info"]["type"] != "STT_FUNC" or pc in handlers or
                    not text["sh_addr"] <= pc < text["sh_addr"] + text["sh_size"]):
                raise ValueError("invalid host service symbol")
            handlers[pc] = handler
        for pc, handler in handlers.items():
            self.machine.hook_add(uc.UC_HOOK_CODE, self.invoke, (pc, handler), begin=pc, end=pc)

    def invoke(self, machine, address, size, service):
        pc, handler = service
        if pc != address or not base.STACK_BASE <= machine.reg_read(self.cpu.stack) <= STACK:
            raise ValueError("unexpected host service entry")
        args = [machine.reg_read(reg) for reg in self.cpu.args]
        machine.reg_write(self.cpu.args[0], handler(*args))

    def read(self, address, length):
        if not 0 < length <= 2048:
            raise ValueError("host input length")
        return bytes(self.machine.mem_read(address, length))

    def hash(self, data, length, output):
        # A host write bypasses guest page protections, so confine it explicitly.
        if not base.STACK_BASE <= output <= STACK - 32:
            raise ValueError("digest outside guest stack")
        self.machine.mem_write(output, sha256(self.read(data, length)).digest())
        self.hashes += 1
        return 1

    def verify(self, key, signature, message):
        size = self.machine.reg_read(FOURTH[self.cpu.arch])
        public = Ed25519PublicKey.from_public_bytes(self.read(key, 32))
        try:
            public.verify(self.read(signature, 64), self.read(message, size))
        except InvalidSignature:
            return 0
        self.signatures += 1
        return 1


def run(target, cpu, token, policy, sections):
    machine = uc.Uc(cpu.arch, cpu.mode)
    services = Services(machine, cpu)
    entry, metrics = base.build(target, machine, extra=(HERE / "evidence.c",), helpers=ADAPTER,
                                entry="ipvx_cpu_record", inspect=services.attach)
    writable = uc.UC_PROT_READ | uc.UC_PROT_WRITE
    for start, size in ((POLICY, 2 * PAGE), (REGISTRY, PAGE), (base.INPUT_PAGE, PAGE)):
        machine.mem_map(start, size, uc.UC_PROT_READ)
    for start, size in ((OBSERVER, RESERVE), (base.OUTPUT_PAGE, PAGE), (base.STACK_BASE, STACK_SIZE)):
        machine.mem_map(start, size, writable)
    machine.reg_write(cpu.stack, STACK)

    def call(observer, record, length):
        for reg, value in zip(cpu.args, (observer, record, length), strict=True):
            machine.reg_write(reg, value)
        machine.reg_write(cpu.link, base.RETURN | int(cpu.arch == uc.UC_ARCH_ARM))
        machine.emu_start(entry, base.RETURN, count=500_000)
        if machine.reg_read(cpu.pc) != base.RETURN or machine.reg_read(cpu.stack) != STACK:
            raise ValueError("instruction limit or abnormal return")
        return machine.reg_read(cpu.args[0])

    layout = {key: call(0, 0, i) for i, key in enumerate(LAYOUT)}
    size, offset = layout["observer_bytes"], layout["node_offset"]
    if (not 0 < offset < size <= RESERVE or layout["policy_bytes"] != POLICY_SIZE
            or layout["registry_bytes"] != REGISTRY_SIZE or len(policy) != POLICY_SIZE):
        raise ValueError("unexpected C layout")
    # Objects end at unmapped guard pages. The observer survives device boots.
    obs = OBSERVER + RESERVE - size
    prefix = b"\x5a" * (RESERVE - size)
    guard = b"\xa5" * (PAGE - base.ANSWER_SIZE)
    machine.mem_write(base.OUTPUT_PAGE, guard)
    machine.mem_write(base.STACK_BASE, b"\xa5" * STACK_SIZE)
    machine.mem_write(POLICY, policy)
    answer = bytearray(token)
    count = 0
    for registry, histories in sections:
        if len(registry) != REGISTRY_SIZE:
            raise ValueError("wrong registry size")
        machine.mem_write(REGISTRY, registry)
        for node, records in histories:
            if node not in (7, 13):
                raise ValueError("unexpected transit position")
            machine.mem_write(OBSERVER, prefix + bytes(size))
            machine.mem_write(obs + offset, bytes([node]))
            for record in records:
                count += 1
                if not 8 <= len(record) <= 1522:
                    raise ValueError("event size")
                ptr = base.INPUT_PAGE + PAGE - len(record)
                machine.mem_write(ptr, record)
                machine.mem_write(base.OUTPUT, b"\xff" * base.ANSWER_SIZE)
                try:
                    status = call(obs, ptr, len(record))
                except (uc.UcError, ValueError) as error:
                    raise ValueError(f"{target} record {count}: {error}") from error
                if status:
                    raise ValueError(f"{target} record {count}: check {status}")
                if (machine.mem_read(OBSERVER, len(prefix)) != prefix or
                        machine.mem_read(base.OUTPUT_PAGE, len(guard)) != guard or
                        machine.mem_read(obs + offset, 1) != bytes([node])):
                    raise ValueError(f"{target} record {count}: object guard or identity changed")
                answer.extend(machine.mem_read(base.OUTPUT, base.ANSWER_SIZE))

    # Extent of observed writes below initial SP, not a proof of maximum stack use.
    touched = len(machine.mem_read(base.STACK_BASE, STACK_SIZE).lstrip(b"\xa5"))
    return answer, dict(target=target, records=count, **metrics, **layout,
                        stack_write_span=touched, host_ed25519_verified=services.signatures,
                        host_sha256_calls=services.hashes, answer_sha256=sha256(answer).hexdigest())


def main(folder, output):
    token, policy, sections = load_task(folder)
    output.mkdir(mode=0o700)
    summary = []
    for target, cpu in base.TARGETS.items():
        answer, result = run(target, cpu, token, policy, sections)
        with (output / (target + ".bin")).open("xb") as file:
            file.write(answer)
        summary.append(result)
    print(json.dumps(dict(exercise=token.hex(), observer_reserved=RESERVE,
                          stack_reserved=STACK_SIZE, targets=summary), sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: evidence_cpu.py EXERCISE_DIRECTORY NEW_OUTPUT_DIRECTORY")
    main(Path(sys.argv[1]), Path(sys.argv[2]))
