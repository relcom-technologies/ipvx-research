"""Supervise one CONTENT-003 request in the disposable Linux fixture."""
from contextlib import ExitStack, suppress
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import signal
import stat
from struct import pack, unpack
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("stack-013", "bootstrap-002")]
from wire_lab import (PAIRS, S, channel, check, check_no_ip, inspect_capture,
                      isolated_links, name, quiet, stats)
import boot_links as boot
from link_record import unwrap

SLOTS = (1, 2, S)


def issuer_input(stack):
    # Only the disposable tmpfs copy can be removed. No host files or mounts.
    base = Path("/tmp")
    path = base/"experiments/interop-004/cases.json"
    mounts = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    check(Path("/.dockerenv").is_file() and Path.cwd() == base and
          HERE == base/"experiments/content-003" and path.resolve(strict=True) == path and
          any(m[4] == "/tmp" and m[-3] == "tmpfs" for m in mounts) and
          not any(m[4].startswith("/tmp/") for m in mounts), "private fixture required")
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
          info.st_dev == base.stat().st_dev and 0 < info.st_size <= 1_000_000, "issuer input")
    source = stack.enter_context(path.open("rb"))
    check(os.path.samestat(info, os.fstat(source.fileno())) and os.path.samestat(info, path.lstat()),
          "issuer input changed")
    path.unlink()
    return source


def stop(child):
    if child.poll() is None:
        with suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGKILL)
        child.wait(timeout=2)
    child.stdout.close()


def actors(worker, case, request, resource, devices, issuer):
    with ExitStack() as stack:
        source = issuer_input(stack)
        reader = writer = -1
        if case == "cut":
            reader, writer = os.pipe()
            read_end = stack.enter_context(os.fdopen(reader, "rb"))
            write_end = stack.enter_context(os.fdopen(writer, "wb"))

        def launch(script, args, marker, sockets, stdin):
            fds = tuple(sock.fileno() for sock in sockets)
            command = [sys.executable, "-I", "-B", HERE/script, *args, str(marker), *map(str, fds)]
            keep = fds if marker == -1 else (*fds, marker)
            child = subprocess.Popen(command, stdin=stdin, stdout=subprocess.PIPE, env={},
                                     pass_fds=keep, start_new_session=True)
            stack.callback(stop, child)
            return child

        authority = launch("issuer.py", [case], reader, issuer, source)
        source.close()
        peer = launch("cold_peer.py", [worker, case, request, resource], writer, devices,
                      subprocess.DEVNULL)
        if case == "cut":
            read_end.close()
            write_end.close()
        result, _ = peer.communicate(timeout=25)
        check(peer.returncode == 0, "peer failed")
        sent, _ = authority.communicate(timeout=3)
        check(authority.returncode == 0 and sent == {"bad": b"8\n", "page": b"12\n", "cut": b"13\n"}[case],
              "issuer failed or unexpected frame count")
        return json.loads(result)


def deltas(before, after):
    return {p: [end-start for start, end in zip(before[p], after[p], strict=True)] for p in before}


def bootstrap(case, delta):
    raw = Path("boot.pcap").read_bytes()
    stream = BytesIO(raw)
    check(stream.read(24) == pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1), "boot header")
    slots = SLOTS[:2] if case == "bad" else SLOTS
    order = [(n, k) for n in slots for k in (b"IXQ2", b"IXE2", b"IXU2", b"IXR4", b"IXU2")]
    if case == "cut":
        order.append((S, b"IXR4"))
    counts = {dev: [0]*6 for dev, _ in boot.devices()}
    times, octets = [], 0
    for n, kind in order:
        sec, us, size, original = unpack("<IIII", stream.read(16))
        stamp = sec*1_000_000+us
        check(sec > 0 and us < 1_000_000 and (not times or stamp > times[-1]), "boot time")
        times.append(stamp)
        check(60 <= size == original <= 1514, "boot size")
        frame = stream.read(size)
        reply = kind == b"IXE2"
        check(len(frame) == size and unwrap(n, frame, reply=reply)[:4] == kind, "boot record")
        tx, rx = counts[boot.device(n, not reply)], counts[boot.device(n, reply)]
        tx[0] += 1
        tx[1] += size
        rx[2] += 1
        rx[3] += size
        octets += size
    check(not stream.read(1) and counts == delta, "bootstrap counters")
    return dict(sha256=sha256(raw).hexdigest(), frames=len(order), octets=octets,
                link_deltas=delta, first_us=times[0], last_us=times[-1])


def cases(case, request, reply, delta):
    rows, decision = reply["frames"], reply["decisions"]
    output = Path("received.html")
    captures = {Path("boot.pcap")}
    if case != "bad":
        captures.add(Path(case+".pcap"))
    check(set(Path(".").glob("*.pcap")) == captures, "unexpected captures")
    if case != "page":
        check(not os.path.lexists(output), "unexpected publication")
    for a, b in PAIRS:
        tx = [n for x, y, n in rows if (x, y) == (a, b)]
        rx = [n for x, y, n in rows if (x, y) == (b, a)]
        check(delta[a, b] == [len(tx), sum(tx), len(rx), sum(rx), 0, 0], "data counters")
    if case == "bad":
        check(rows == [] and decision is None, "data after invalid proof")
        return {}
    page = (HERE.parent/"content-001/page.html").read_bytes()
    check(decision["case"] == case and decision["request"] == request and
          decision["sha256"] == sha256(page).hexdigest() and decision["published"] is (case == "page"),
          "unexpected request or result")
    if case == "page":
        check(output.is_file() and not output.is_symlink() and output.read_bytes() == page, "page content")
    path = Path(case+".pcap")
    kinds, size = inspect_capture(path, bytes.fromhex(reply["profile"]))
    check(sum(kinds.values()) == len(rows) and sum(r[2] for r in rows) == size, "C totals")
    return {case: dict(decisions=decision, sha256=sha256(path.read_bytes()).hexdigest(),
                       frames=len(rows), octets=size, c99_kinds=dict(kinds),
                       link_deltas={name(*p): delta[p] for p in PAIRS})}


def run(worker, case, request, resource):
    check(Path.cwd() == Path("/tmp") and worker in ("python", "go") and
          case in ("page", "cut", "bad") and resource == "one.lab/" and
          re.fullmatch("[0-9a-f]{32}", request) and request != "0"*32, "test context")
    port = (HERE.parent/"bootstrap-006/recovery_worker.py" if worker == "python"
            else Path("/usr/local/bin/portlab"))
    report = dict(worker=worker, port_sha256=sha256(port.read_bytes()).hexdigest(),
                  rejection="ROOT_MISMATCH" if case == "bad" else "",
                  independent_operators=False, live_finality=False)
    with isolated_links(), boot.boot_links(), ExitStack() as stack:
        devices = [stack.enter_context(channel(*p)) for p in PAIRS if S in p]
        devices.extend(stack.enter_context(channel(*p)) for p in PAIRS)
        devices.extend(stack.enter_context(boot.channel(n)) for n in SLOTS)
        devices.extend(stack.enter_context(boot.channel(n, side))
                       for n in boot.PEERS for side in (False, True))
        issuer = [stack.enter_context(boot.channel(n, True)) for n in SLOTS]
        quiet(devices+issuer)
        boot.audit_links()
        before, initial = stats(), boot.counters()
        reply = actors(worker, case, request, resource, devices, issuer)
        quiet(devices+issuer)
        check_no_ip()
        boot.audit_links()
        check(re.fullmatch("[0-9a-f]{64}", reply["profile"]), "profile")
        report.update(profile=reply["profile"], bootstrap=bootstrap(case, deltas(initial, boot.counters())),
                      cases=cases(case, request, reply, deltas(before, stats())))
    report.update(links_removed=True, no_ip=True)
    with Path("progress.jsonl").open("x") as out:
        print(json.dumps(report["cases"], sort_keys=True), file=out)
    with Path("report.json").open("x") as out:
        print(json.dumps(report, indent=2, sort_keys=True), file=out)


if __name__ == "__main__":
    run(*sys.argv[1:])
