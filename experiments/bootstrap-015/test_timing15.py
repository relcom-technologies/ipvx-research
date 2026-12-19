"""Synthetic BOOTSTRAP-015 clocks. No signing, processes, devices or live traffic."""
from copy import deepcopy
from pathlib import Path
import runpy
import unittest

metrics = runpy.run_path(str(Path(__file__).resolve().with_name("timing15.py")))["metrics"]

MS = 1_000_000
COUNTS = {"full": 0, "cached": 0, "pull": 1, "request-loss": 2, "reply-loss": 2, "silent": 3}


def trace(mode="pull", source=1, *, reply=None, skip_pause=False):
    """The simulated reader finishes each control before the writer returns."""
    doc = dict(request_ns=1000*MS, certified_ns=1200*MS, dispatch=[], controls=[],
               queries=[], service=[], samples=[], path=dict(probes=[]))
    for i in range(COUNTS[mode]):
        doc["queries"].append(dict(sent_ns=(1205+250*i)*MS, frame="ab"))
    offsets = [1200]
    if mode in ("pull", "request-loss", "reply-loss"):
        offsets.append(reply if reply is not None else (1210 if mode == "pull" else 1460))
    for i, t in enumerate(offsets):
        frame = "01" if i == 0 else "02"
        doc["dispatch"].append(dict(start_ns=t*MS, end_ns=(t+6)*MS, frame=frame))
        doc["controls"].append(dict(received_ns=(t+1)*MS, verified_ns=(t+3)*MS,
                                    done_ns=(t+4)*MS, frame=frame))
    for pair in range(38):
        ms = 50 + pair*100
        if skip_pause and 12 <= pair <= 14:
            ms = 1470 + (pair-12)*2
        for src in (1, 2):
            start = (ms+src-1)*MS
            result = "SENT"
            if ms >= 1204:
                if mode == "silent" or ms < offsets[-1]+4:
                    result = "UNAVAILABLE"
                elif src == source:
                    result = "POLICY_DENIED"
            doc["samples"].append(dict(start_ns=start, done_ns=start+800_000,
                                       sink_ns=start+300_000 if result == "SENT" else None))
            doc["path"]["probes"].append(dict(ms=3000+ms+src-1, src=src, outcome=result))
    return doc


class Timings(unittest.TestCase):
    def test_exact_metrics_and_no_mutation(self):
        for mode, install, blocked in (("full", 3, 0), ("cached", 3, 0), ("pull", 13, 0),
                                       ("request-loss", 263, 3), ("reply-loss", 263, 3),
                                       ("silent", None, 26)):
            for source in (1, 2):
                with self.subTest(mode=mode, source=source):
                    doc = trace(mode, source)
                    original = deepcopy(doc)
                    refusal = (50+source-1)*MS + 800_000
                    result = metrics(doc, source, mode)
                    self.assertEqual(doc, original)
                    self.assertEqual(result, dict(
                        request_to_certificate_ns=200*MS, certificate_to_dispatch_ns=0,
                        certificate_to_receipt_ns=MS, certificate_to_verified_ns=3*MS,
                        certificate_to_install_ns=None if install is None else install*MS,
                        request_to_refusal_ns=200*MS+refusal, certificate_to_refusal_ns=refusal,
                        verified_to_refusal_ns=refusal-3*MS, max_probe_lag_ns=MS,
                        pause_ns=None if install is None else (install-3)*MS,
                        late_offsets_ns=[], reverse_blocked=blocked, during_issuance=2,
                        last_withdrawn_send_from_request_ns=(150+source-1)*MS+300_000))

    def test_sink_time_boundaries(self):
        doc = trace("full")
        doc["request_ns"] = 1150*MS + 300_001
        result = metrics(doc, 1, "full")
        self.assertEqual((result["during_issuance"], result["last_withdrawn_send_from_request_ns"]),
                         (0, -1))
        doc["request_ns"] -= 1
        self.assertEqual(metrics(doc, 1, "full")["during_issuance"], 1)
        doc.update(request_ns=1000*MS, certified_ns=1050*MS+300_000)
        result = metrics(doc, 1, "full")
        self.assertEqual((result["late_offsets_ns"], result["during_issuance"]), ([0, 100*MS], 0))

    def test_loss_requires_observed_pause_and_recovery(self):
        for mode in ("request-loss", "reply-loss"):
            with self.assertRaisesRegex(ValueError, "unobserved pause"):
                metrics(trace(mode, skip_pause=True), 1, mode)
        self.assertEqual(metrics(trace(reply=1300), 1, "pull")["reverse_blocked"], 1)
        with self.assertRaisesRegex(ValueError, "missing control probes"):
            metrics(trace(reply=3800), 1, "pull")
        doc = trace("silent")
        doc["queries"][-1]["sent_ns"] = 3800*MS
        with self.assertRaisesRegex(ValueError, "missing control probes"):
            metrics(doc, 1, "silent")

    def test_missing_extra_or_invalid_events(self):
        for mode in COUNTS:
            for field in ("queries", "controls", "dispatch", "samples"):
                with self.subTest(mode=mode, field=field):
                    doc = trace(mode)
                    if doc[field]:
                        doc[field].pop()
                    else:
                        doc[field].append(dict(sent_ns=1205*MS, frame="ab"))
                    with self.assertRaises(ValueError):
                        metrics(doc, 1, mode)
        for source, mode in ((True, "pull"), (3, "full"), (1, "other")):
            with self.assertRaises(ValueError):
                metrics(trace(), source, mode)
        doc = trace()
        doc["queries"][0]["extra"] = 0
        with self.assertRaisesRegex(ValueError, "query fields"):
            metrics(doc, 1, "pull")

    def test_boundaries_and_ordering(self):
        for location, value in [
                ("request_ns", 1000*MS-1), ("certified_ns", 1000*MS),
                ("dispatch/0/start_ns", 1200*MS-1), ("dispatch/0/end_ns", 1460*MS+1),
                ("dispatch/1/end_ns", 1460*MS-1), ("dispatch/1/frame", "ac"),
                ("controls/0/received_ns", 1200*MS-1), ("controls/1/verified_ns", 1460*MS),
                ("controls/1/done_ns", 1462*MS), ("queries/0/sent_ns", 1204*MS-1),
                ("queries/1/sent_ns", 1455*MS-1), ("queries/1/sent_ns", 1461*MS+1),
                ("queries/0/sent_ns", True), ("controls/0/verified_ns", 1203.0*MS),
                ("samples/0/start_ns", 50*MS-1), ("samples/1/start_ns", 50*MS),
                ("samples/0/sink_ns", 51*MS), ("samples/0/sink_ns", False),
                ("samples/0/done_ns", 50*MS-1), ("samples/24/sink_ns", 1250*MS),
                ("samples/75/done_ns", 4400*MS+1), ("path/probes/1/src", 1),
                ("path/probes/0/src", True), ("path/probes/0/ms", 3050.0),
                ("path/probes/0/ms", 3051)]:
            with self.subTest(location=location, value=value):
                doc = row = trace("request-loss")
                *path, key = location.split("/")
                for step in path:
                    row = row[int(step)] if step.isdigit() else row[step]
                row[key] = value
                with self.assertRaises(ValueError):
                    metrics(doc, 1, "request-loss")

    def test_pair_is_atomic_across_a_scheduler_gap(self):
        doc = trace(reply=1300)
        doc["queries"][0]["sent_ns"] = 1250*MS+900_000
        with self.assertRaisesRegex(ValueError, "query inside pair"):
            metrics(doc, 1, "pull")
        doc = trace(reply=1249)
        doc["controls"][1].update(received_ns=1250*MS+810_000, verified_ns=1250*MS+820_000,
                                   done_ns=1250*MS+830_000)
        with self.assertRaisesRegex(ValueError, "control inside pair"):
            metrics(doc, 1, "pull")

    def test_no_old_policy_or_spurious_delivery(self):
        for mode, i, result, reason in [
                ("full", 24, "SENT", "withdrawn send"), ("cached", 75, "UNAVAILABLE", "installed policy"),
                ("pull", 74, "UNAVAILABLE", "installed policy"),
                ("reply-loss", 24, "POLICY_DENIED", "pending policy"),
                ("request-loss", 25, "SENT", "pending policy"),
                ("silent", 74, "SENT", "withdrawn send"), ("silent", 75, "SENT", "pending policy")]:
            with self.subTest(mode=mode, i=i):
                doc = trace(mode)
                doc["path"]["probes"][i]["outcome"] = result
                sample = doc["samples"][i]
                sample["sink_ns"] = sample["start_ns"] if result == "SENT" else None
                with self.assertRaisesRegex(ValueError, reason):
                    metrics(doc, 1, mode)


if __name__ == "__main__":
    unittest.main()
