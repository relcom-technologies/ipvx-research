"""INTEROP-008 on private Linux veth pairs. Only the supervisor opens sockets."""
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1]/"route-003")]
import fabric
from mesh import drop
from topology import PAIRS, mac
from exercise import trial
from fixture import CASES, PACKET, PCAP, ROUTES, require
from check_frames import check


OUTPUT = Path("/tmp/output")
TOOLS = Path("/opt/stream/peer"), Path("/opt/stream/relay.so")
TYPE = 0x88B6
EDGES = tuple(pair for path in ROUTES for a, b in zip(path, path[1:])
              for pair in ((a, b), (b, a)))


def us():
    return time.monotonic_ns() // 1000


def receive(sock, a, b):
    raw, addr = sock.recvfrom(1515)
    require(addr[:3] == (fabric.name(b, a), TYPE, socket.PACKET_HOST), "unexpected ingress")
    return raw


def worker(mode, index, reply, fds):
    drop()
    require(0 <= index < len(CASES) and len(fds) == 56 and len(set(fds)) == 56,
            "inherited ports")
    source, fault = CASES[index]
    tempfile.tempdir = str(OUTPUT)
    with ExitStack() as stack:
        pipe = stack.enter_context(os.fdopen(reply, "wb"))
        os.set_inheritable(reply, False)
        ports, taps = {}, {}
        order = ((group, edge) for group in (ports, taps) for edge in EDGES)
        for (group, edge), fd in zip(order, fds, strict=True):
            sock = stack.enter_context(socket.socket(fileno=fd))
            sock.set_inheritable(False)
            require(sock.family == socket.AF_PACKET and sock.type == socket.SOCK_RAW and
                    sock.getsockname()[:2] == (fabric.name(*edge), TYPE), "unexpected descriptor")
            sock.settimeout(3)
            group[edge] = sock

        # Compare the passive ingress stream, in order, to the PCAP in the supervisor.
        tapped = sha256()

        def hop(a, b, raw):
            require(138 <= len(raw) <= 1418 and raw[:14] == mac(b)+mac(a)+TYPE.to_bytes(2, "big"),
                    "invalid Ethernet frame")
            require(ports[a, b].send(raw) == len(raw), "short Ethernet write")
            tap = receive(taps[b, a], a, b)
            incoming = receive(ports[b, a], a, b)
            require(tap == incoming == raw, "ingress mismatch")
            tapped.update(len(tap).to_bytes(2, "big")+tap)
            return incoming

        sockets = [*ports.values(), *taps.values()]
        fabric.quiet(sockets)
        if mode == "clock":
            from clock_trial import trial as run_trial
        elif mode == "outage":
            from outage import trial as run_trial
        else:
            run_trial = trial
        row = run_trial(TOOLS, source, fault, OUTPUT, hop=hop)
        fabric.quiet(sockets)
        message = json.dumps([row, tapped.hexdigest()]).encode()
        require(len(message) <= 4096 and pipe.write(message) == len(message), "trial summary")


def execute(mode, index):
    with ExitStack() as ports:
        fds = []
        for edge in EDGES * 2:
            sock = ports.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                    socket.htons(TYPE)))
            sock.bind((fabric.name(*edge), TYPE))
            fds.append(sock.fileno())
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as summary:
            ports.enter_context(os.fdopen(writer, "wb"))
            cmd = [sys.executable, "-I", "-B", str(HERE/"linux_driver.py"), mode, "--worker",
                   str(index), str(writer), *map(str, fds)]
            with subprocess.Popen(cmd, pass_fds=(writer, *fds), env={}, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL) as child:
                try:
                    ports.close()
                    require(child.wait(timeout=25) == 0, "exchange failed")
                except BaseException:
                    child.kill()
                    raise
            return json.loads(summary.read(4097))


def snapshot():
    stats = fabric.counters()
    keys = ("tx_packets", "tx_bytes", "rx_packets", "rx_bytes", "tx_dropped", "rx_dropped")
    stats["lo"] = [int((fabric.NET/"lo"/"statistics"/k).read_text()) for k in keys]
    return stats


def audit(directory, source, fault, trace, tap_digest, before, after):
    with (directory/f"{source}-{fault}.pcap").open("rb") as stream:
        raw = stream.read(500_000)
    require(len(raw) < 500_000 and sha256(raw).hexdigest() == trace["pcap_sha256"], "capture digest")
    data = BytesIO(raw)
    require(data.read(len(PCAP)) == PCAP, "capture header")
    expected = {fabric.name(*edge): [0]*6 for edge in PAIRS}
    frames = octets = 0
    tapped = sha256()
    while data.tell() < len(raw):
        _, _, size, original = PACKET.unpack(data.read(PACKET.size))
        require(138 <= size == original <= 1418, "capture size")
        frame = data.read(size)
        require(len(frame) == size, "truncated capture")
        a, b = frame[11], frame[5]
        require((a, b) in EDGES and frame[:14] == mac(b)+mac(a)+TYPE.to_bytes(2, "big"),
                "capture direction")
        tapped.update(size.to_bytes(2, "big")+frame)
        sent, received = expected[fabric.name(a, b)], expected[fabric.name(b, a)]
        sent[0] += 1
        sent[1] += size
        received[2] += 1
        received[3] += size
        frames += 1
        octets += size
    require(tapped.hexdigest() == tap_digest, "passive capture differs")
    require((frames, octets) == (trace["edges"], trace["octets"]), "capture counts")
    deltas = {dev: [y-x for x, y in zip(v, after[dev], strict=True)] for dev, v in before.items()}
    local = deltas.pop("lo")
    require(local == [0]*6 and deltas.keys() == expected.keys(), "loopback or interface change")
    for dev, counts in deltas.items():
        require(counts == expected[dev], f"kernel counters {dev} {counts}")
    return dict(sender=source, fault=fault, pcap_sha256=trace["pcap_sha256"],
                frames=frames, octets=octets, link_deltas=deltas, loopback_delta=local)


def store(name, value, compact=False):
    with (OUTPUT/name).open("x") as stream:
        if compact:
            print(json.dumps(value, sort_keys=True, separators=(",", ":")), file=stream)
        else:
            print(json.dumps(value, sort_keys=True, indent=2 if name == "results.json" else None),
                  file=stream)


def supervise(mode):
    start = us()
    require(len(EDGES) == len(set(EDGES)) == 28 and set(EDGES) <= set(PAIRS), "port map")
    require(not OUTPUT.exists() and not OUTPUT.is_symlink(), "existing output")
    rows, trials = [], []
    with fabric.fabric():
        OUTPUT.mkdir(mode=0o700)
        peer, relay = (sha256(tool.read_bytes()).hexdigest() for tool in TOOLS)
        before = snapshot()
        for index, (source, fault) in enumerate(CASES):
            began = us()
            row, digest = execute(mode, index)
            require((row["sender"], row["fault"]) == (source, fault), "unexpected trial")
            fabric.verify_links()
            after = snapshot()
            metrics = audit(OUTPUT, source, fault, row["trace"], digest, before, after)
            metrics["elapsed_us"] = us()-began
            trials.append(metrics)
            rows.append(row)
            before = after
        require(snapshot() == before, "extra traffic")
    store("results.json", rows, compact=mode == "clock")
    if mode == "clock":
        from check_clock import check as verify
        schema, totals = "INTEROP-008/clock/1", (1190, 1_446_662)
    elif mode == "outage":
        from check_outage import check as verify
        schema, totals = "INTEROP-008/outage/1", (1190, 1_446_662)
    else:
        verify, schema, totals = check, "INTEROP-008/veth/1", (1204, 1_457_778)
    frames = verify(OUTPUT)
    octets = sum(t["octets"] for t in trials)
    require((frames, octets) == totals, "incomplete capture set")
    elapsed = us()-start
    require(0 < elapsed <= 100_000_000, "lab budget")
    store("links.json", dict(schema=schema, peer_sha256=peer, relay_sha256=relay,
                             no_ip=True, all_carrier=True, links_removed=True, elapsed_us=elapsed,
                             frames=frames, octets=octets, trials=trials))


if __name__ == "__main__":
    require(sys.platform == "linux" and Path.cwd() == Path("/tmp"), "Linux lab required")
    require(len(sys.argv) >= 2 and sys.argv[1] in ("boundary", "outage", "clock"),
            "unknown experiment")
    if len(sys.argv) == 2:
        supervise(sys.argv[1])
    else:
        require(len(sys.argv) == 61 and sys.argv[2] == "--worker", "invalid worker arguments")
        worker(sys.argv[1], int(sys.argv[3]), int(sys.argv[4]), list(map(int, sys.argv[5:])))
