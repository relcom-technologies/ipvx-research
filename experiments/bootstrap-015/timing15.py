"""Reconcile one BOOTSTRAP-015 relay timeline using integer monotonic offsets.

The caller checks the signed bytes, provider events and installed state.
A send is observed at the memory sink and a refusal at the end of a probe.
"""

MS = 1_000_000
LIMIT = 4400 * MS
ATTEMPTS = {"full": 0, "cached": 0, "pull": 1, "request-loss": 2, "reply-loss": 2, "silent": 3}


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _ns(record, key):
    value = record.get(key)
    _require(type(value) is int and 0 < value <= LIMIT, key)
    return value


def _events(doc, mode, certified):
    sends, controls, queries = doc["dispatch"], doc["controls"], doc["queries"]
    count = 1 if mode in ("full", "cached", "silent") else 2
    _require(type(sends) is list and type(controls) is list
             and len(sends) == len(controls) == count, "control count")
    _require(type(queries) is list and len(queries) == ATTEMPTS[mode], "query count")
    sent, handled = certified, 0
    for tx, rx in zip(sends, controls):
        begin, end = _ns(tx, "start_ns"), _ns(tx, "end_ns")
        received, verified, done = (_ns(rx, key) for key in ("received_ns", "verified_ns", "done_ns"))
        _require(sent <= begin <= end, "dispatch order")
        # A concurrent receiver can finish before the writer records its return.
        _require(max(begin, handled) <= received <= verified <= done, "receive order")
        _require(tx["frame"] == rx["frame"], "control pairing")
        sent, handled = end, done

    times = []
    earliest = controls[0]["done_ns"]
    latest = controls[1]["received_ns"] if count == 2 else LIMIT
    for query in queries:
        _require(type(query) is dict and query.keys() == {"sent_ns", "frame"}, "query fields")
        t = _ns(query, "sent_ns")
        _require(earliest <= t <= latest, "query order or retry interval")
        times.append(t)
        earliest = t + 250 * MS
    return times


def metrics(doc, source, mode):
    """Check all 38 pairs and report durations for one path, without I/O."""
    _require(type(source) is int and source in (1, 2) and type(mode) is str and mode in ATTEMPTS,
             "timing scenario")
    request, certified = _ns(doc, "request_ns"), _ns(doc, "certified_ns")
    _require(1000 * MS <= request < certified, "issuance order")
    queries = _events(doc, mode, certified)
    controls = doc["controls"]
    first = controls[0]["verified_ns"]
    installed = None if mode == "silent" else controls[-1]["verified_ns"]
    final = queries[-1] if installed is None else controls[-1]["done_ns"]
    samples, probes = doc["samples"], doc["path"]["probes"]
    _require(type(samples) is list and type(probes) is list and len(samples) == len(probes) == 76,
             "sample count")
    before = after = False
    refusal = last = None
    lag = blocked = previous = during = 0
    late = []
    for i in range(0, 76, 2):
        start = _ns(samples[i], "start_ns")
        stop = _ns(samples[i+1], "done_ns")
        # The whole pair shares a single policy view, including any gap
        # between the two probes. The provider may operate concurrently.
        for rx in controls:
            _require(rx["done_ns"] <= start or rx["received_ns"] >= stop, "control inside pair")
        _require(all(t <= start or t >= stop for t in queries), "query inside pair")
        before |= stop < request
        after |= start >= final
        known = start >= controls[0]["done_ns"]
        active = installed is not None and start >= final
        due = (50 + 100 * (i // 2)) * MS
        for src in (1, 2):
            sample, probe = samples[i+src-1], probes[i+src-1]
            begin, end = _ns(sample, "start_ns"), _ns(sample, "done_ns")
            _require(max(previous, due) <= begin <= end, "sample order")
            previous = end
            lag = max(lag, begin - due)
            _require(type(probe["src"]) is int and probe["src"] == src
                     and type(probe["ms"]) is int and probe["ms"] == 3000 + begin // MS,
                     "probe clock or direction")
            result = probe["outcome"]
            if result == "SENT":
                sink = _ns(sample, "sink_ns")
                _require(begin <= sink <= end, "sink order")
                if src == source:
                    _require(sink < first, "withdrawn send after verification")
                    last = sink
                    during += request <= sink < certified
                    if sink >= certified:
                        late.append(sink - certified)
            else:
                _require(sample.get("sink_ns", False) is None, "sink on refusal")
                if src == source and refusal is None:
                    refusal = end
                if src != source:
                    blocked += 1
            if active:
                _require(result == ("POLICY_DENIED" if src == source else "SENT"), "installed policy")
            else:
                _require(result == ("UNAVAILABLE" if known else "SENT"), "pending policy")

    _require(before and after and refusal is not None and last is not None, "missing control probes")
    if mode in ("request-loss", "reply-loss"):
        _require(blocked > 0, "unobserved pause")
    return dict(request_to_certificate_ns=certified-request,
                certificate_to_dispatch_ns=doc["dispatch"][0]["start_ns"]-certified,
                certificate_to_receipt_ns=controls[0]["received_ns"]-certified,
                certificate_to_verified_ns=first-certified,
                certificate_to_install_ns=None if installed is None else installed-certified,
                request_to_refusal_ns=refusal-request,
                certificate_to_refusal_ns=refusal-certified,
                verified_to_refusal_ns=refusal-first,
                max_probe_lag_ns=lag, pause_ns=None if installed is None else installed-first,
                late_offsets_ns=late, reverse_blocked=blocked, during_issuance=during,
                last_withdrawn_send_from_request_ns=last-request)
