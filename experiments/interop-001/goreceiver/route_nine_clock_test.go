//go:build stacklab && clock9

package main

import (
	"fmt"
	"maps"
	"testing"
)

// Exercise the active queue with locally generated records and no sockets.
func nineClockPair(t *testing.T) (*nineRouter, *nineRouter, *nineRouter, [][]string) {
	t.Helper()
	a := nineTransit(7, []int{4}, []int{13})
	b := nineTransit(13, []int{7}, []int{19})
	right := nineTransit(19, []int{13, 14}, []int{22})
	roster := make([][]string, 42)
	roster[6], roster[12], roster[18] = a.registration(), b.registration(), right.registration()
	for i := range roster {
		if roster[i] == nil {
			roster[i] = nineTransit(i+1, nil, nil).registration()
		}
	}
	a.boot(t, roster, false)
	b.boot(t, roster, false)
	return a, b, right, roster
}

func nineClockSend(t *testing.T, r *nineRouter, peer int, at uint64, raw string, want byte) string {
	t.Helper()
	op := "rx"
	if raw == "" {
		op = "hello"
	}
	got := r.step(nineEvent{Op: op, Node: r.n, Peer: peer, US: at, Frame: raw})
	if got.Disposition != "" || got.Code != "" {
		t.Fatalf("node %d at %d: %s %s", r.n, at, got.Disposition, got.Code)
	}
	if want == 0 && len(got.Frames) == 0 {
		return ""
	}
	if len(got.Frames) != 1 || got.Frames[0].Peer != peer || unhex(got.Frames[0].Frame)[20] != want {
		t.Fatalf("node %d at %d: expected output kind %d to %d", r.n, at, want, peer)
	}
	return got.Frames[0].Frame
}

func nineClockRefusal(t *testing.T, r *nineRouter, peer int, at uint64, raw, disposition, code string) {
	t.Helper()
	before, counts, changes, ready := r.snapshot(), r.counts, r.transitions, r.ready()
	credit := min(uint64(32_000_000), r.credit+16*(at-r.lastControl)) - 1_000_000
	result := r.step(nineEvent{Op: "rx", Node: r.n, Peer: peer, US: at, Frame: raw})
	if result.Disposition != disposition || result.Code != code || len(result.Frames) != 0 {
		t.Fatalf("got %q/%q and %d outputs, expected %q/%q and none",
			result.Disposition, result.Code, len(result.Frames), disposition, code)
	}
	if !maps.Equal(before, r.snapshot()) || r.counts != counts || r.transitions != changes ||
		result.Ready != ready || r.credit != credit || r.lastControl != at {
		t.Fatal("refusal changed a port, output, or control credit incorrectly")
	}
}

func TestRouteNineReplyClock(t *testing.T) {
	for _, kind := range []byte{2, 3} {
		for _, offset := range []uint64{0, 1, 500, 999} {
			for _, age := range []uint64{4_999_999, 5_000_000, 5_000_001, 5_001_000} {
				t.Run(fmt.Sprintf("kind%d/start%d/age%d", kind, offset, age), func(t *testing.T) {
					a, b, _, _ := nineClockPair(t)
					start := 2_000_000 + offset
					at := start
					if kind == 3 {
						at -= 100 // CHALLENGE is queued exactly at start.
					}
					h := nineClockSend(t, a, b.n, at, "", 1)
					raw := nineClockSend(t, b, a.n, at+100, h, 2)
					target, peer, output := a, b.n, byte(3)
					if kind == 3 {
						raw = nineClockSend(t, a, b.n, at+200, raw, 3)
						target, peer, output = b, a.n, 0
					}
					if target.ports[peer].startedUS != start {
						t.Fatal("wrong predecessor time")
					}
					if age > 5_000_000 {
						bad := unhex(raw)
						bad[len(bad)-1] ^= 1
						nineClockRefusal(t, target, peer, start+age, hx(bad), "reject", auth)
						nineClockRefusal(t, target, peer, start+age, raw, "superseded", "")
						return
					}
					nineClockSend(t, target, peer, start+age, raw, output)
					f, code := decode(unhex(raw), target.view.profile)
					if code != "" || target.links[peer].id != f.session || target.ports[peer].startedUS != 0 {
						t.Fatal("expected current session and retired clock")
					}
				})
			}
		}
	}
}

func TestRouteNineReplyClockReplacement(t *testing.T) {
	a, b, right, roster := nineClockPair(t)
	right.boot(t, roster, false)
	h := nineClockSend(t, a, b.n, 1_000_000, "", 1)
	c := nineClockSend(t, b, a.n, 1_000_100, h, 2)
	f := nineClockSend(t, a, b.n, 1_000_200, c, 3)
	nineClockSend(t, b, a.n, 1_000_300, f, 0)
	old := b.links[a.n].id
	if old == (id{}) || a.links[b.n].id != old {
		t.Fatal("missing initial session")
	}

	// Restart the initiator from its saved registration and checkpoint.
	fresh := &actor{n: a.n, key: a.key, public: a.public}
	a = &nineRouter{nineLinks: &nineLinks{actor: fresh}, left: a.left, right: a.right, checkpoint: a.checkpoint}
	a.boot(t, roster, true)
	h = nineClockSend(t, a, b.n, 3_000_400, "", 1)
	c = nineClockSend(t, b, a.n, 3_000_500, h, 2)
	f = nineClockSend(t, a, b.n, 3_000_600, c, 3)
	// Keep another port pending while the first candidate expires.
	other := nineClockSend(t, right, b.n, 5_500_000, "", 1)
	nineClockSend(t, b, right.n, 5_500_100, other, 2)
	nineClockRefusal(t, b, a.n, 8_000_501, f, "superseded", "")
	if b.links[a.n].id != old {
		t.Fatal("expired candidate replaced active link")
	}

	// A new send starts a new interval. The old session retires once.
	h = nineClockSend(t, a, b.n, 9_000_100, "", 1)
	c = nineClockSend(t, b, a.n, 9_000_200, h, 2)
	f = nineClockSend(t, a, b.n, 9_000_300, c, 3)
	ret := nineClockSend(t, b, a.n, 14_000_200, f, 4)
	nineClockSend(t, a, b.n, 14_000_300, ret, 0)
	if b.links[a.n].id == old || a.links[b.n].id != b.links[a.n].id ||
		b.transitions.Replacements != 1 || a.ports[b.n].provisional != (id{}) {
		t.Fatal("expected one replacement and agreement after return")
	}
}
