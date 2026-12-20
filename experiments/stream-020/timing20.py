"""Reconcile STREAM-020 worker clocks, group boundaries and the driver's stop."""
from base64 import b64decode


CHUNK = 1280
BATCH = 8*CHUNK
GROUP = 32*BATCH
SECOND = 1_000_000


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _integer(value):
    return type(value) is int and value >= 0


def _events(row, names):
    events = row["events"]
    _check(type(events) is dict and events.keys() == set(names) and
           all(_integer(v) for v in events.values()), "worker event fields")
    return events


def _workers(rows, run, source, total, mode):
    fault = mode != "control"
    done = run["done_us"]
    _check(_integer(done) and done < 178*SECOND and run["complete"] is True and
           type(run["source"]) is int and run["source"] == source and run["mode"] == mode and
           type(run["total"]) is int and type(run["size"]) is int and
           run["total"] == run["size"] == total, "driver completion")
    stop = {"killed", "killed_us", "signal"}
    _check((stop & run.keys()) == (stop if fault else set()), "driver stop fields")
    if fault:
        _check(type(run["killed"]) is int and run["killed"] == 7 and
               run["signal"] == "SIGKILL" and _integer(run["killed_us"]), "relay stop")
    for node, row in rows.items():
        start, end = row["start_us"], row["end_us"]
        _check(type(node) is int and _integer(start) and _integer(end) and start <= end <= done,
               "worker lifetime")
        _check(("groups" in row) == (node == source), "group recorder")
        count = {"control": 0, "prefix7": 7, "ackgroup": 256}[mode] if node == 3-source else 0
        _check(_integer(row["duplicates"]) and row["duplicates"] == count, "duplicate chunks")
        if node in (1, 2):
            _check(row["status"] == ("sent" if node == source else "received") and
                   type(row["bytes"]) is int and row["bytes"] == total and
                   row["digest"] == run["reopened"], "endpoint completion")
        elif node == 7 and fault:
            _check(row["status"] == "held", "relay hold")
        else:
            # The driver requests normal relay shutdown after both endpoints exit.
            _check(row["status"] == "stopped" and
                   end >= max(rows[1]["end_us"], rows[2]["end_us"]), "relay shutdown")
        if not fault or node not in (1, 2, 7):
            _events(row, ())


def _schedule(sender, total, failed):
    groups = sender["groups"]
    count = (total+GROUP-1)//GROUP + int(failed is not None)
    _check(type(groups) is list and len(groups) == count, "attempt count")
    pending = iter(groups)
    last = sender["start_us"]
    maximum = retry = recovery = 0
    for first in range(0, total, GROUP):
        end = min(first+GROUP, total)
        # A burst of 16 DATA starts every 500 us. Only the aggregate
        # lower bound can be checked without per-write sender timestamps.
        earliest = (end-first-1)//(16*CHUNK)*500
        repeat = first == failed
        for attempt in range(1+int(repeat)):
            row = next(pending)
            _check(type(row) is list and len(row) == 7 and all(map(_integer, row)), "attempt fields")
            lane = int(failed is not None and (first > failed or attempt == 1))
            _check(row[:3] == [lane, first, end], "group offsets or lane")
            start, sent, ack, final = row[3:]
            _check(last <= start and start+earliest <= sent <= sender["end_us"], "submission time")
            if attempt == 0:
                origin = start
            if repeat and attempt == 0:
                _check(ack == final == 0 and sent < origin+SECOND, "failed group")
                last = sent
                continue
            limit = (2 if repeat else 5 if end == total else 1)*SECOND
            _check(sent <= ack <= final <= sender["end_us"] and final < origin+limit, "ACK deadline")
            if repeat:
                _check(start >= origin+SECOND, "premature retry")
                retry, recovery = start-origin, ack-origin
                _check(_events(sender, ("attempt", "retry", "recovered", "offset")) ==
                       dict(attempt=origin, retry=start, recovered=ack, offset=first), "sender events")
            last = final
            maximum = max(maximum, last-origin)
    return dict(duration_us=last-groups[0][3], retry_us=retry, recovery_us=recovery,
                max_group_us=maximum)


def _samples(row):
    # trace20 separately authenticates these ingress bytes, per-link sequence
    # and routing. Here they anchor local event times on the same worker.
    samples = row["samples"]
    _check(type(samples) is list and len(samples) <= 1024, "sample count")
    previous = row["start_us"]
    for sample in samples:
        at, text = sample["us"], sample["raw"]
        _check(_integer(at) and previous <= at <= row["end_us"] and
               type(text) is str and len(text) <= 1892, "sample time or length")
        raw = b64decode(text, validate=True)
        _check(138 <= len(raw) <= 1418 and raw[14:18] == b"IXB2", "sample frame")
        previous = at
        yield at, raw[18], int.from_bytes(raw[54:62], "big"), int.from_bytes(raw[62:70], "big")


def _loss(rows, run, source, total, mode, cut):
    sender, receiver, relay = rows[source], rows[3-source], rows[7]
    sent = sender["events"]
    halt = _events(relay, ("hold", "held"))
    switch = _events(receiver, ("first", "frontier", "switch_us"))
    frontier = cut + (7*CHUNK if mode == "prefix7" else GROUP)
    _check(switch["first"] == cut and switch["frontier"] == frontier, "receiver prefix")
    _check(sent["attempt"] <= halt["hold"] <= halt["held"] <= relay["end_us"] <=
           run["killed_us"] < sent["attempt"]+SECOND <= sent["retry"] <=
           switch["switch_us"] <= sent["recovered"], "stop and recovery order")

    middle = list(_samples(relay))
    if mode == "prefix7":
        held = [i for i, (_, kind, _, pos) in enumerate(middle)
                if kind == 1 and frontier <= pos < cut+GROUP]
        wanted = 249 if total == 706561 else 9
    else:
        held = [i for i, (_, kind, first, _) in enumerate(middle)
                if kind == 2 and cut <= first < cut+GROUP]
        wanted = 32 if total == 706561 else 2
    _check(len(held) == wanted and held[-1] == len(middle)-1 and
           middle[held[0]][0] <= halt["hold"] <= middle[held[0]+1][0] and
           middle[held[-1]][0] <= halt["held"], "relay event anchors")

    # The first batch of the interrupted group is retained on both paths.
    # Its first two backup chunks bracket the receiver's switch.
    ingress = [(at, pos) for at, kind, first, pos in _samples(receiver)
               if kind == 1 and first == cut]
    before = 7 if mode == "prefix7" else 8
    _check(len(ingress) == before+8 and ingress[before][1] == cut and
           ingress[before+1][1] == cut+CHUNK and
           sent["retry"] <= ingress[before][0] <= switch["switch_us"] <= ingress[before+1][0],
           "receiver event anchors")
    if source == 1:  # Python records the sample's timestamp directly.
        _check(switch["switch_us"] == ingress[before][0], "Python switch sample")


def timing(rows, run, source, total, mode):
    _check(type(rows) is dict and type(run) is dict and type(source) is int and source in (1, 2)
           and type(total) is int and total in (706561, 1_000_000_000)
           and mode in ("control", "prefix7", "ackgroup"), "timing case")
    try:
        _workers(rows, run, source, total, mode)
        failed = None if mode == "control" else total//2//GROUP*GROUP
        result = _schedule(rows[source], total, failed)
        if failed is not None:
            _loss(rows, run, source, total, mode, failed)
        return result
    except (KeyError, TypeError, IndexError, StopIteration) as exc:
        raise ValueError("invalid timing record") from exc
