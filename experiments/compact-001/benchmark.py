"""Local relay input benchmark. Report the full timing samples, no network I/O."""
import json
from pathlib import Path
import statistics
import sys
import time

from bcp import build
from bcp.wire import decode, digest, ethernet
from compact import Context, Receiver

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "bcp"))
from fixtures import BY_ID, MONO, NOW, PROFILE, core_for, encryption, signing

CLOCK = dict(now=NOW, monotonic=MONO, clock_trusted=True)
VECTOR = BY_ID["V06-DATA-A-R"]
MAC = bytes.fromhex(VECTOR["ethernet_hex"])[6:12]
COUNT = 256


def prepare():
    core = core_for(VECTOR)
    try:
        s = core.state.packet
        f = decode(bytes.fromhex(VECTOR["bcp_hex"]), PROFILE).fields
        packets = []
        for i in range(1, COUNT+1):
            message = digest(b"message" + i.to_bytes(4, "big"))
            packet = digest(b"packet" + i.to_bytes(4, "big"))
            frame = build.packet(PROFILE, 5, s.checkpoint, s.nodes[1], s.nodes[2], s.connections[f["rule"]],
                                 message, packet, message*4, f["path"], f["edges"], f["session"], i, 0,
                                 signing(1), signing(1), encryption(2).public_key(), issued=NOW, expires=NOW+60)
            packets.append(frame.encode())
        context = Context.from_frame(decode(packets[0], PROFILE))
        return packets, [packets[0]] + [context.pack(p) for p in packets[1:]]
    finally:
        core.journal.close()


def run(originals, records, compact):
    core = core_for(VECTOR)
    receiver = Receiver(core)
    try:
        begin = time.perf_counter_ns()
        started = time.process_time_ns()
        for i, record in enumerate(records):
            if compact:
                receive = receiver.receive if i else receiver.full
                decision = receive(MAC, record, **CLOCK)
            else:
                decision = core.receive(ethernet(core.local_mac, MAC, record), **CLOCK)
            if decision.action != "FORWARD" or decision.frame.encode() != originals[i]:
                raise ValueError("incorrect forwarding result")
        cpu = time.process_time_ns()-started
        wall = time.perf_counter_ns()-begin
        return dict(cpu_ns=cpu, wall_ns=wall)
    finally:
        core.journal.close()


def compare():
    full, packed = prepare()
    data = {"full": full, "compact": packed}
    result = {}
    for mode, inputs in data.items():
        run(full, inputs, mode == "compact")
        result[mode] = dict(input_bytes=sum(map(len, inputs)), samples=[])
    for i in range(8):
        for mode in (("compact", "full") if i % 2 else ("full", "compact")):
            result[mode]["samples"].append(run(full, data[mode], mode == "compact"))
    for item in result.values():
        median = lambda k: statistics.median(sample[k] for sample in item["samples"])
        item.update(cpu_us_per_frame=round(median("cpu_ns")/COUNT/1000, 3),
                    median_batch_ms=round(median("wall_ns")/1e6, 3),
                    frames_per_s=round(COUNT*1e9/median("wall_ns")))
    return dict(packets=COUNT, plaintext_bytes_each=128, path_nodes=3, rounds=8,
                measured="local relay receive through FORWARD, no link I/O", results=result)


if __name__ == "__main__":
    print(json.dumps(compare(), indent=2))
