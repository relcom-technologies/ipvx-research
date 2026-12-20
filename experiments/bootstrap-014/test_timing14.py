"""Synthetic timing-only checks. No keys, devices, clocks or child processes."""
import unittest

from timing14 import metrics

MS = 1_000_000


def trace(source=1, mode="push", events=None):
    """All offsets are relative to the origin. Receipt precedes sender return."""
    doc = dict(request_ns=1000*MS, certified_ns=1200*MS, dispatch=[], controls=[],
               samples=[], path=dict(probes=[]))
    if events is None:
        events = {"push": [1200, 1400, 1900], "retry": [1400, 1900],
                  "full": [1200], "wait": [1900]}[mode]
    for k, offset in enumerate(events):
        frame = "01" if k+1 < len(events) else "02"
        doc["dispatch"].append(dict(start_ns=offset*MS, end_ns=(offset+2)*MS, frame=frame))
        doc["controls"].append(dict(received_ns=(offset+1)*MS, verified_ns=(offset+3)*MS,
                                    done_ns=(offset+4)*MS, frame=frame))
    for pair in range(38):
        for src in (1, 2):
            ms = 50+pair*100+src-1
            start = ms*MS
            outcome = "SENT"
            if events[0]+4 <= ms < events[-1]+4:
                outcome = "UNAVAILABLE"
            elif ms >= events[-1]+4 and src == source:
                outcome = "POLICY_DENIED"
            doc["samples"].append(dict(start_ns=start, done_ns=start+800_000,
                                       sink_ns=start+300_000 if outcome == "SENT" else None))
            doc["path"]["probes"].append(dict(ms=3000+ms, src=src, outcome=outcome))
    return doc


class Timings(unittest.TestCase):
    def test_exact_metrics_in_both_directions(self):
        for mode, delay, install in [("full", 0, 0), ("wait", 700, 700),
                                     ("push", 0, 700), ("retry", 200, 700)]:
            for source in (1, 2):
                with self.subTest(mode=mode, source=source):
                    refusal = (delay+50+source-1)*MS+800_000
                    late = [(50+i*100+source-1)*MS+300_000 for i in range(delay//100)]
                    self.assertEqual(metrics(trace(source, mode), source, mode),
                                     dict(request_to_certificate_ns=200*MS,
                                          certificate_to_dispatch_ns=delay*MS,
                                          certificate_to_receipt_ns=(delay+1)*MS,
                                          certificate_to_verified_ns=(delay+3)*MS,
                                          certificate_to_install_ns=(install+3)*MS,
                                          request_to_refusal_ns=200*MS+refusal,
                                          certificate_to_refusal_ns=refusal,
                                          verified_to_refusal_ns=refusal-(delay+3)*MS,
                                          max_probe_lag_ns=MS, pause_ns=(install-delay)*MS,
                                          late_offsets_ns=late, reverse_blocked=(install-delay)//100))

    def test_correct_edge_for_late_send(self):
        doc = trace(mode="full", events=[1260])
        doc["certified_ns"] = 1250*MS+300_000
        self.assertEqual(metrics(doc, 1, "full")["late_offsets_ns"], [0])
        doc["certified_ns"] += 1
        self.assertEqual(metrics(doc, 1, "full")["late_offsets_ns"], [])

    def test_reject_bad_local_time_and_inverted_intervals(self):
        cases = [
            ("request_ns", 999*MS), ("certified_ns", 1000*MS),
            ("dispatch/0/start_ns", 1200*MS-1), ("dispatch/1/start_ns", 1400*MS-1),
            ("dispatch/2/start_ns", 1900*MS-1), ("dispatch/0/end_ns", 1401*MS),
            ("dispatch/1/end_ns", 1399*MS), ("controls/0/received_ns", 1200*MS-1),
            ("controls/0/verified_ns", 1200*MS), ("controls/0/done_ns", 1201*MS),
            ("controls/1/frame", "ff"), ("samples/0/start_ns", 50*MS-1),
            ("samples/1/start_ns", 50*MS), ("samples/2/done_ns", 149*MS),
            ("samples/0/sink_ns", 51*MS), ("samples/0/sink_ns", None),
            ("samples/25/sink_ns", 1251*MS), ("samples/75/done_ns", 4400*MS+1),
            ("path/probes/0/ms", 3051), ("path/probes/1/src", 1),
            ("path/probes/0/src", True), ("path/probes/0/ms", 3050.0),
        ]
        for key in ("request_ns", "certified_ns", "dispatch/0/start_ns", "dispatch/0/end_ns",
                    "controls/0/received_ns", "controls/0/verified_ns", "controls/0/done_ns",
                    "samples/0/start_ns", "samples/0/done_ns", "samples/0/sink_ns"):
            cases.append((key, True))
        for location, value in cases:
            with self.subTest(location=location, value=value):
                doc = row = trace()
                *path, name = location.split("/")
                for step in path:
                    row = row[int(step)] if step.isdigit() else row[step]
                row[name] = value
                with self.assertRaises(ValueError):
                    metrics(doc, 1, "push")
        for source, mode in [(True, "push"), (1, "unknown")]:
            with self.assertRaises(ValueError):
                metrics(trace(), source, mode)

    def test_pair_is_atomic_even_during_a_scheduler_gap(self):
        doc = trace(mode="full")
        # A control could fit between the two probes, but the path must
        # serialize it outside the pair.
        doc["controls"][0].update(received_ns=1250*MS+810_000, verified_ns=1250*MS+820_000,
                                  done_ns=1250*MS+830_000)
        doc["path"]["probes"][24]["outcome"] = "SENT"
        doc["samples"][24]["sink_ns"] = 1250*MS+300_000
        with self.assertRaisesRegex(ValueError, "control inside pair"):
            metrics(doc, 1, "full")

    def test_required_coverage_and_no_release_after_notice(self):
        with self.assertRaisesRegex(ValueError, "unobserved pause"):
            metrics(trace(events=[1900, 1910, 1920]), 1, "push")
        with self.assertRaisesRegex(ValueError, "missing control probes"):
            metrics(trace(mode="wait", events=[3800]), 1, "wait")
        doc = trace()
        doc["path"]["probes"][24]["outcome"] = "SENT"
        doc["samples"][24]["sink_ns"] = 1250*MS+300_000
        with self.assertRaisesRegex(ValueError, "withdrawn send"):
            metrics(doc, 1, "push")
        doc = trace()
        doc["path"]["probes"][75]["outcome"] = "UNAVAILABLE"
        doc["samples"][75]["sink_ns"] = None
        with self.assertRaisesRegex(ValueError, "installed policy"):
            metrics(doc, 1, "push")
        for field in ("controls", "dispatch", "samples"):
            doc = trace()
            doc[field].pop()
            with self.assertRaises(ValueError):
                metrics(doc, 1, "push")


if __name__ == "__main__":
    unittest.main()
