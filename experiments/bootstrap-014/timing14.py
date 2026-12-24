"""Reconcile one BOOTSTRAP-014 monotonic timeline. No clock or I/O needed.

The caller authenticates the records and checks the state transitions. All
reported times are integer offsets from one common origin. A refusal is
observed at the end of a probe, a send at insertion into the local sink.
"""

MS = 1_000_000
LIMIT = 4400*MS
DELAYS = {"full": (0,), "wait": (700,), "push": (0, 200, 700), "retry": (200, 700)}
DELAYS.update(cached=(0,), notice=(0, 700), empty=(0, 700))


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _ns(record, key):
    value = record[key]
    _require(type(value) is int and 0 < value <= LIMIT, key)
    return value


def metrics(doc, source, mode):
    """Return checked durations and sampled outcomes for one relay copy."""
    _require(type(source) is int and source in (1, 2) and type(mode) is str and mode in DELAYS,
             "timing scenario")
    request, certified = _ns(doc, "request_ns"), _ns(doc, "certified_ns")
    _require(1000*MS <= request < certified, "issuance order")
    sends, controls = doc["dispatch"], doc["controls"]
    delays = DELAYS[mode]
    _require(type(sends) is list and type(controls) is list
             and len(sends) == len(controls) == len(delays), "control count")
    sent = handled = 0
    for delay, tx, rx in zip(delays, sends, controls):
        begin, end = _ns(tx, "start_ns"), _ns(tx, "end_ns")
        received, verified, done = (_ns(rx, key) for key in ("received_ns", "verified_ns", "done_ns"))
        _require(max(certified+delay*MS, sent) <= begin <= end, "dispatch order")
        # A concurrent reader can consume a written frame before the writer
        # has recorded the time at which its call returned.
        _require(max(begin, handled) <= received <= verified <= done, "receive order")
        _require(tx["frame"] == rx["frame"], "control pairing")
        sent, handled = end, done

    first, installed = controls[0]["verified_ns"], controls[-1]["verified_ns"]
    samples, probes = doc["samples"], doc["path"]["probes"]
    _require(type(samples) is list and type(probes) is list and len(samples) == len(probes) == 76,
             "sample count")
    before, after, late = set(), set(), []
    refusal = None
    lag = blocked = previous = j = 0
    for i, (sample, probe) in enumerate(zip(samples, probes)):
        start, stop = _ns(sample, "start_ns"), _ns(sample, "done_ns")
        scheduled = (50+100*(i//2))*MS
        _require(max(previous, scheduled) <= start <= stop, "sample order")
        previous = stop
        lag = max(lag, start-scheduled)
        if i % 2 == 0:
            while j < len(controls) and controls[j]["done_ns"] <= start:
                j += 1
        # Do not advance j inside a pair. This also excludes an update
        # that fits entirely into the interval between the two probes.
        _require(j == len(controls) or stop <= controls[j]["received_ns"], "control inside pair")
        src, result = probe["src"], probe["outcome"]
        _require(type(src) is int and src == 1+i%2 and type(probe["ms"]) is int
                 and probe["ms"] == 3000+start//MS, "probe clock or direction")
        if result == "SENT":
            sink = _ns(sample, "sink_ns")
            _require(start <= sink <= stop, "sink order")
            if src == source:
                _require(sink < first, "withdrawn send after verification")
                if sink >= certified:
                    late.append(sink-certified)
            if stop < request:
                before.add(src)
        else:
            _require(sample["sink_ns"] is None, "sink on refusal")
            if src == source and refusal is None:
                refusal = stop
            if src != source and j:
                blocked += 1

        if j == len(controls):
            _require(result == ("POLICY_DENIED" if src == source else "SENT"), "installed policy")
            after.add(src)
        else:
            _require(result == ("UNAVAILABLE" if j else "SENT"), "pending policy")

    _require(before == after == {1, 2} and refusal is not None, "missing control probes")
    _require(len(controls) == 1 or (blocked and first < installed), "unobserved pause")
    return dict(request_to_certificate_ns=certified-request,
                certificate_to_dispatch_ns=sends[0]["start_ns"]-certified,
                certificate_to_receipt_ns=controls[0]["received_ns"]-certified,
                certificate_to_verified_ns=first-certified,
                certificate_to_install_ns=installed-certified,
                request_to_refusal_ns=refusal-request,
                certificate_to_refusal_ns=refusal-certified,
                verified_to_refusal_ns=refusal-first,
                max_probe_lag_ns=lag, pause_ns=installed-first,
                late_offsets_ns=late, reverse_blocked=blocked)
