//go:build stacklab

package main

import "testing"

func TestEthernetRenewWhileIdle(t *testing.T) {
	for _, src := range []int{1, 2} {
		nodes := ready(t)
		nodes[src].start(8193)
		type transit struct {
			n int
			q queued
		}
		var writes []transit
		var clock uint64
		for n, a := range nodes {
			l := activate(a, 8193, func() int64 { return int64(clock * 1000) }, func(q queued) { writes = append(writes, transit{n, q}) }, func(meta) { t.Fatal("unexpected signal") })
			l.enableWindowLoss()
			l.enableTimed()
		}
		source := nodes[src].live
		source.tick()
		at := func(ms uint64) {
			clock = ms
			for _, a := range nodes {
				a.advance(ms)
			}
			source.tick()
		}
		drain := func() int {
			ads := 0
			for len(writes) != 0 {
				v := writes[0]
				writes = writes[1:]
				if v.q.raw[20] == 4 {
					ads++
				}
				if nodes[v.q.peer].live.traffic(v.n, v.q.raw) {
					t.Fatal("relay exited")
				}
				if v.q.peer == src {
					source.tick()
				}
			}
			return ads
		}
		if drain() != 0 || source.stream.base != 8*chunk {
			t.Fatal("first burst")
		}
		for _, due := range []uint64{1500, 3000, 4500} {
			at(due - 1)
			if len(writes) != 0 {
				t.Fatal("early renewal")
			}
			at(due)
			if len(writes) != 2 || drain() != 8 || source.timed.waiting || source.stream.base != 8*chunk {
				t.Fatal("round")
			}
		}
		at(5399)
		if len(writes) != 0 || source.choose(5, 216) != 3 {
			t.Fatal("renewal at idle")
		}
		at(5400)
		// After eight acknowledgements steady growth has reached four
		// slots (thresholds 1, 3, 6, 10). Renewal grants no send credit.
		if source.stream.window != 4 || len(writes) != 4 || writes[0].q.raw[20] != 5 {
			t.Fatal("resume")
		}
	}
}

func TestEthernetRenewalRefusals(t *testing.T) {
	create := func() (*liveLoop, *[]queued) {
		a := ready(t)[1]
		a.start(8193)
		var writes []queued
		l := activate(a, 8193, nil, func(q queued) { writes = append(writes, q) }, nil)
		l.enableWindowLoss()
		l.enableTimed()
		return l, &writes
	}
	l, q := create()
	l.advance(1500)
	l.tick()
	if len(*q) != 2 || !l.timed.waiting {
		t.Fatal("no announcement")
	}
	l.advance(1850)
	l.tick()
	if len(*q) != 2 {
		t.Fatal("sent before reply")
	}
	l.advance(1851)
	rejectLab(t, "EXPIRED", l.tick)
	l.advance(5001)
	rejectLab(t, "NO_AUTHORIZED_ROUTE", func() { l.choose(5, 216) })
	if len(*q) != 2 {
		t.Fatal("local send extended lease")
	}

	l, q = create()
	l.advance(1440)
	l.tick()
	l.advance(1500)
	l.tick()
	if len(*q) != 1 || l.timed.waiting {
		t.Fatal("new data while draining")
	}
	l.advance(2440)
	l.tick()
	if len(*q) != 2 || (*q)[1].raw[20] != 5 {
		t.Fatal("retry suppressed")
	}

	l, _ = create()
	p := l.view.policies[ruleKey(1, 2)]
	p.current.Status = 2
	l.view.policies[ruleKey(1, 2)] = p
	rejectLab(t, "NO_AUTHORIZED_ROUTE", func() { l.choose(5, 216) })
}
