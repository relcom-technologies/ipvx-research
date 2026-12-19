//go:build stacklab

package main

import (
	"maps"
	"slices"
	"testing"
)

// Use the single-restart clock on link 7–13. Each case delivers one old
// answer exactly once. Only the negative controls change its signature.
func TestRouteNineLateReply(t *testing.T) {
	for kind, name := range map[byte]string{2: "challenge", 3: "confirm"} {
		for _, phase := range []string{"pending", "installed"} {
			for _, signature := range []string{"valid", "invalid"} {
				t.Run(name+"/"+phase+"/"+signature, func(t *testing.T) {
					nineLateReply(t, kind, phase, signature)
				})
			}
		}
	}
}

func nineLateReply(t *testing.T, kind byte, phase, signature string) {
	left := nineTransit(4, []int{3}, []int{7, 8})
	a := nineTransit(7, []int{4}, []int{13})
	b := nineTransit(13, []int{7}, []int{19})
	right := nineTransit(19, []int{13, 14}, []int{22})
	routers := []*nineRouter{left, a, b, right}
	roster := make([][]string, 42)
	for _, r := range routers {
		roster[r.n-1] = r.registration()
	}
	for i := range roster {
		if roster[i] == nil {
			roster[i] = nineTransit(i+1, nil, nil).registration()
		}
	}
	for _, r := range routers {
		r.boot(t, roster, false)
	}
	// All input comes from the same signed frame builders as the mixed mesh.
	step := func(r, peer *nineRouter, us uint64, frame string, want byte) string {
		t.Helper()
		op := "rx"
		if frame == "" {
			op = "hello"
		}
		got := r.step(nineEvent{Op: op, Node: r.n, Peer: peer.n, US: us, Frame: frame})
		if got.Disposition != "" || got.Code != "" {
			t.Fatalf("router %d at %d: %s %s", r.n, us, got.Disposition, got.Code)
		}
		if want == 0 && len(got.Frames) == 0 {
			return ""
		}
		if len(got.Frames) != 1 || got.Frames[0].Peer != peer.n || unhex(got.Frames[0].Frame)[20] != want {
			t.Fatalf("router %d at %d: expected output kind %d to %d", r.n, us, want, peer.n)
		}
		return got.Frames[0].Frame
	}
	connect := func(src, dst *nineRouter, at uint64) {
		hello := step(src, dst, at, "", 1)
		challenge := step(dst, src, at+100, hello, 2)
		confirm := step(src, dst, at+200, challenge, 3)
		step(dst, src, at+300, confirm, 0)
	}
	connect(left, a, 1_000_000)
	connect(a, b, 2_000_000)
	connect(right, b, 3_200_000)
	a.boot(t, roster, false)
	a.step(nineEvent{Op: "boot", Node: a.n, US: 20_100_500})

	// Restore the other port as well so every snapshot covers a live neighbour.
	first := uint64(20_500_500)
	h4 := step(a, left, first, "", 1)
	h1 := step(a, b, first, "", 1)
	c4 := step(left, a, first+100, h4, 2)
	old := step(b, a, first+100, h1, 2)
	f4 := step(a, left, first+200, c4, 3)
	target, peer := a, b
	if kind == 3 {
		old = step(a, b, first+200, old, 3)
		target, peer = b, a
	}
	return4 := step(left, a, first+300, f4, 4)
	step(a, left, first+400, return4, 0)

	deliver := func(us uint64) {
		t.Helper()
		before := target.snapshot()
		slot := before[peer.n].slot
		if (phase == "pending" && slot[0] != kind) || (phase == "installed" && (slot[0] != 0 || !target.idle())) {
			t.Fatal("wrong delivery phase")
		}
		want, code := "superseded", ""
		if signature == "invalid" {
			raw := unhex(old)
			raw[len(raw)-1] ^= 1
			old, want, code = hx(raw), "reject", auth
		}
		ready, counts, changes := target.ready(), target.counts, target.transitions
		var probes []int
		for n := range target.ports {
			if target.probeDue(n) {
				probes = append(probes, n)
			}
		}
		credit := min(uint64(32_000_000), target.credit+16*(us-target.lastControl)) - 1_000_000
		got := target.step(nineEvent{Op: "rx", Node: target.n, Peer: peer.n, US: us, Frame: old})
		if got.Disposition != want || got.Code != code || len(got.Frames) != 0 {
			t.Fatalf("got %q/%q and %d frames, want %q/%q without output", got.Disposition, got.Code, len(got.Frames), want, code)
		}
		slices.Sort(probes)
		slices.Sort(got.Probes)
		if !maps.Equal(before, target.snapshot()) || got.Ready != ready || !slices.Equal(probes, got.Probes) ||
			target.counts != counts || target.transitions != changes {
			t.Fatal("late input changed a link, readiness, probes or output counters")
		}
		if target.credit != credit || target.lastControl != us {
			t.Fatal("late input must consume one control credit")
		}
	}
	h2 := step(a, b, 23_700_500, "", 1)
	c2 := step(b, a, 23_700_600, h2, 2)
	if phase == "pending" && kind == 2 {
		deliver(23_700_650)
	}
	f2 := step(a, b, 23_700_700, c2, 3)
	if phase == "pending" && kind == 3 {
		deliver(23_700_750)
	}
	return2 := step(b, a, 23_700_800, f2, 4)
	step(a, b, 23_700_900, return2, 0)
	if phase == "installed" {
		deliver(23_700_950)
	}
	a.finished(t)
	b.finished(t)
	second, code := decode(unhex(c2), a.view.profile)
	if code != "" || a.links[b.n].id != second.session || b.links[a.n].id != second.session {
		t.Fatal("both neighbours must finish on the second session")
	}
}
