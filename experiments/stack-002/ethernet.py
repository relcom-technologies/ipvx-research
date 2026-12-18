"""Exercise the local four-node test over private, non-IP Linux virtual Ethernet."""
from collections import Counter
from contextlib import ExitStack
import csv
from hashlib import sha256
import json
from pathlib import Path
import platform
from struct import pack
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from links import HERE, PAIRS, PEERS, channel, check, check_no_ip, incoming, ip, isolated_links, name
from network import A, B, R, PROFILE
from exercise import Lab


def stats():
    columns = ("tx_packets", "tx_bytes", "rx_packets", "rx_bytes", "tx_dropped", "rx_dropped")
    rows = {}
    for pair in PAIRS:
        directory = Path("/sys/class/net") / name(*pair) / "statistics"
        rows[pair] = [int((directory / key).read_text()) for key in columns]
    return rows


def inspect_capture(path, profile=PROFILE):
    # The C reader consumes an independent copy from the receiving interface.
    result = subprocess.check_output(["/usr/local/bin/capture", profile.hex(), str(path)],
                                     timeout=20, text=True)
    counts, octets = Counter(), 0
    for i, row in enumerate(csv.DictReader(result.splitlines()), 1):
        check(int(row["index"]) == i and int(row["parse_status"]) == 0, "C decoder rejected capture")
        counts[int(row["kind"])] += 1
        octets += int(row["bytes"])
    return counts, octets


class EthernetLab(Lab):
    program = HERE / "actor.py"
    profile = PROFILE

    def extra_args(self, n, ports):
        return []

    def command(self, n):
        return [sys.executable, "-I", "-B", str(self.program), str(n)]

    def capture_time(self):
        return divmod(time.time_ns() // 1000, 1_000_000)

    def __init__(self, path, stack):
        super().__init__()
        self.taps = {pair: stack.enter_context(channel(*pair)) for pair in PAIRS}
        self.sink = stack.enter_context(path.open("xb"))
        self.sink.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        self.frames, self.octets, self.kinds = Counter(), Counter(), Counter()
        self.before = stats()
        self.fault = False
        self.trust, self.endpoints = {}, {}

    def ask(self, n, op, **kwargs):
        response = super().ask(n, op, **kwargs)
        if op == "install":
            label = "initial" if "keys" in kwargs else "withdrawal"
            if label == "initial":
                check(self.trust.setdefault("witnesses", kwargs["keys"]) == kwargs["keys"], "different pins")
            check(self.trust.setdefault(label, kwargs["bundle"]) == kwargs["bundle"], "different states")
        elif op in ("start", "result"):
            self.endpoints[op] = dict(nft=n, stream=response["stream"], signature=response["signature"])
            return response["value"]
        return response

    def __enter__(self):
        try:
            for n in PEERS:
                with ExitStack() as ports:
                    descriptors = {b: ports.enter_context(channel(a, b)).fileno() for a, b in PAIRS if a == n}
                    extra = self.extra_args(n, ports)
                    self.processes[n] = subprocess.Popen(
                        [*self.command(n), *map(str, extra),
                         *(f"{p}={fd}" for p, fd in descriptors.items())],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        pass_fds=tuple(descriptors.values())+tuple(extra), env={})
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def stop(self, n):
        code = super().stop(n)
        if n == R and self.fault:
            for target in (A, B):
                ip("link", "set", "dev", name(R, target), "down")
            self.fault = False
        return code

    def __exit__(self, *exc):
        self.fault = False
        super().__exit__(*exc)

    def hop(self, source, wire, *, expected, action, rejection=None):
        check(set(wire) == {"to", "ticket", "length", "kind"} and wire["to"] == expected, "metadata only")
        pair = source, expected
        check(pair in PAIRS, "wrong hop")
        length = self.ask(source, "send", ticket=wire["ticket"])
        raw = incoming(self.taps[expected, source], expected, source)
        check(14 < length == wire["length"] == len(raw) and raw[20] == wire["kind"], "tap mismatch")
        sec, micros = self.capture_time()
        self.sink.write(pack("<IIII", sec, micros, length, length) + raw)
        self.frames[pair] += 1
        self.octets[pair] += length
        self.kinds[wire["kind"]] += 1
        self.counts["full"] += 1
        self.sizes["full"] += length - 14
        reply = self.ask(expected, "receive", peer=source, rejection=rejection)
        if rejection is None:
            check(reply["action"] == action and reply["kind"] == wire["kind"], "unexpected action")
        return reply

    def verify(self, path):
        check(not self.fault, "missing relay exit")
        check_no_ip()
        self.sink.flush()
        kinds, size = inspect_capture(path, self.profile)
        check(kinds == self.kinds and size == sum(self.octets.values()), "capture mismatch")
        return self.verified_counters(path, kinds, size)

    def verified_counters(self, path, kinds, size):
        differences = {}
        for (src, dst), values in stats().items():
            delta = [v - old for v, old in zip(values, self.before[src, dst])]
            expected = [self.frames[src, dst], self.octets[src, dst],
                        self.frames[dst, src], self.octets[dst, src], 0, 0]
            check(delta == expected, f"veth {src}->{dst} counters {delta} expected {expected}")
            differences[name(src, dst)] = delta
        with path.open("rb") as source:
            checksum = sha256()
            for chunk in iter(lambda: source.read(65536), b""):
                checksum.update(chunk)
        return dict(ethernet_octets=size, c99_kinds=dict(kinds), pcap_sha256=checksum.hexdigest(),
                    test_trust=self.trust, endpoint_statements=self.endpoints,
                    link_deltas=differences)


def run(source, size):
    path = Path("/tmp/fixture.pcap")
    with isolated_links(), ExitStack() as stack, EthernetLab(path, stack) as lab:
        lab.fault = True
        result = lab.exercise(source, size, False)
        result.update(lab.verify(path))
    result.update(scope="isolated Linux veth, one namespace, synthetic registry and clock",
                  profile=PROFILE.hex(), machine=platform.machine(), kernel=platform.release(),
                  python=platform.python_version(), links_removed=True)
    return result


if __name__ == "__main__":
    check(len(sys.argv) == 3 and sys.argv[1] in ("A", "B") and sys.argv[2] in ("8193", "1000000"),
          "choose A or B and one bounded test size")
    print(json.dumps(run(A if sys.argv[1] == "A" else B, int(sys.argv[2])), indent=2))
