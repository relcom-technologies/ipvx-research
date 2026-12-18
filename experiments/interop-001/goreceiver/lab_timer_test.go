//go:build stacklab

package main

import "testing"

// Drive the same endpoint loop without sockets. The real measurements use
// Linux descriptors, two different languages and elapsed monotonic time.
func TestEthernetMidstreamTimeout(t *testing.T) {
	for _, src := range []int{1, 2} {
		dst := 3 - src
		actors := ready(t)
		actors[src].start(8193)
		type transit struct {
			from int
			q    queued
		}
		var writes []transit
		var now int64
		resumed, down := 0, false
		for n, a := range actors {
			activate(a, 8193, func() int64 { return now }, func(q queued) {
				if down && (q.peer == 3 || n == 3) {
					t.Fatal("primary used after loss")
				}
				writes = append(writes, transit{n, q})
			}, func(m meta) {
				if n != src || m["stage"] != "resumed" || !down {
					t.Fatal("unexpected event")
				}
				resumed++
			})
		}
		source := actors[src].live
		drain := func() {
			for len(writes) > 0 {
				tr := writes[0]
				writes = writes[1:]
				if actors[tr.q.peer].live.traffic(tr.from, tr.q.raw) {
					if tr.q.peer != 3 || down || len(writes) != 0 {
						t.Fatal("unexpected stop")
					}
					down = true
				}
			}
		}
		for n := 0; !down && n < 50; n++ {
			source.tick()
			drain()
		}
		if !down || source.stream.base != 4096 || len(source.stream.sent) != 1 || len(actors[dst].stream.data) != 4224 {
			t.Fatal("wrong interrupted prefix")
		}
		for _, ms := range []uint64{999, 1000} {
			now = int64(ms * 1000)
			for _, n := range []int{1, 2, 4} {
				actors[n].advance(ms)
			}
			source.tick()
			if ms == 999 && len(writes) != 0 {
				t.Fatal("early retry")
			}
			if ms == 1000 && (len(writes) != 1 || writes[0].q.peer != 4) {
				t.Fatal("missing alternate")
			}
			drain()
		}
		source.tick()
		if resumed != 1 || !source.paused || len(writes) != 0 || source.stream.base != 4224 ||
			actors[dst].live.counts["DUPLICATE"] != 1 || len(actors[dst].stream.data) != 4224 {
			t.Fatal("retry or pause")
		}
		rejectLab(t, "TIME_UNTRUSTED", func() { source.advance(999) })
		rejectLab(t, "TIME_UNTRUSTED", func() { source.advance(60000) })
		source.advance(5001)
		rejectLab(t, "NO_AUTHORIZED_ROUTE", func() { source.choose(5, 216) })
	}
}

func TestEthernetPromoteRequiresDrainedStream(t *testing.T) {
	a := ready(t)[1]
	a.start(8193)
	l := activate(a, 8193, func() int64 { return 0 }, func(queued) {}, func(meta) {})
	l.source = 1
	l.exclude("carrier")
	l.paused = true
	l.stream.base = l.cut + chunk
	l.stream.sent[0] = flight{1, 1000}
	rejectLab(t, unavailable, l.promote)
	delete(l.stream.sent, 0)
	l.view.outbox = []sent{{}}
	rejectLab(t, unavailable, l.promote)
	l.view.outbox = nil
	l.promote()
	if !l.rebinding || len(l.routes) != 0 || len(l.links) != 1 || l.links[4].id != (id{}) || l.stream.base != 4224 {
		t.Fatal("session reuse or stream loss")
	}
}
