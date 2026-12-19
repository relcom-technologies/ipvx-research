package main

import "testing"

func TestRepairWindow(t *testing.T) {
	const queued, due = 17_000, 267_000
	for _, mode := range []string{"keep", "data", "ack"} {
		gate, records := noticeTest(t, 1)
		if _, err := gate.Install(records["base"]); err != nil {
			t.Fatal(err)
		}
		window := repairWindow{queued: queued}
		if window.release(gate, queued) {
			t.Fatal("opening permission cannot release a queue")
		}
		if _, err := gate.Install(records[mode]); err != nil {
			t.Fatal(err)
		}
		if window.release(gate, due-1) != (mode == "keep") || window.expired {
			t.Fatalf("unexpected decision with one microsecond left for %s", mode)
		}
		for _, at := range []uint64{due, due + 1} {
			r := repairWindow{queued: queued}
			if r.release(gate, at) || !r.expired || r.live(due-1) {
				t.Fatalf("timeout at %d not latched for %s", at, mode)
			}
		}
	}
}
