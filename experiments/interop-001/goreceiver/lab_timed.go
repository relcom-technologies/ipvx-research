//go:build stacklab

// STACK-009. The renewal clock is independent of the test workload.
// Only a fresh authorized reverse advertisement updates a learned route.
package main

type routeTimer struct {
	due     uint64
	waiting bool
	rounds  [][4]uint64
	pauses  [][4]uint64
}

func (l *liveLoop) enableTimed() {
	demand(l.loss != nil && l.timed == nil && l.ms == 0 && l.renewal == stride, invalid)
	l.timed = &routeTimer{due: 1500}
	l.renewal = maxObject
	l.end = l.recovered()
}

func (l *liveLoop) renewTick() bool {
	t, s := l.timed, l.stream
	if t.waiting {
		demand(l.ms <= t.due+350, "EXPIRED")
		return true
	}
	if l.ms < t.due {
		return false
	}
	if len(s.sent) > 0 {
		// Freeze new work. The flight keeps its original retry schedule.
		return false
	}
	demand(l.ms <= t.due+350 && len(t.rounds) < 40, "EXPIRED")
	demand(len(s.acked) == 0 && len(l.seen) == 0 && len(l.view.outbox) == 0, invalid)
	t.rounds = append(t.rounds, [4]uint64{uint64(l.head.Height), uint64(s.base / chunk), l.ms, 0})
	t.waiting = true
	l.announceAll()
	return true
}

func (l *liveLoop) renewed() {
	t, s := l.timed, l.stream
	if s != nil && s.sender {
		demand(t.waiting && len(s.sent) == 0 && !l.paused && l.ms <= t.due+350, "EXPIRED")
		last := &t.rounds[len(t.rounds)-1]
		demand(last[0] == uint64(l.head.Height) && last[1]*chunk == uint64(s.base), invalid)
		last[3] = l.ms
		t.waiting = false
		t.due = l.ms + 1500
		l.events["timed_rounds"] = t.rounds
		return
	}
	demand(s == nil || len(s.buffered) == 0, invalid)
	l.announceAll()
}

// Application backpressure only. Route renewal neither reads nor resets
// these timers. Keep the final part of each phase available as a burst.
func (l *liveLoop) timedLimit(end int) int {
	t, s := l.timed, l.stream
	if l.ms >= t.due {
		return s.base
	}
	phase := int(l.head.Height)
	stop := l.cut - 24*chunk
	if phase == 2 {
		stop = l.recovered() + 8*chunk
	}
	if s.base < stop {
		return min(end, stop)
	}
	if s.base == stop && (len(t.pauses) < phase || t.pauses[phase-1][3] == 0) {
		demand(len(s.sent) == 0 && len(s.acked) == 0, invalid)
		if len(t.pauses) < phase {
			t.pauses = append(t.pauses, [4]uint64{uint64(phase), uint64(stop / chunk), l.ms, 0})
			l.events["idle"] = t.pauses
		}
		row := &t.pauses[phase-1]
		if l.ms < row[2]+5400 {
			return s.base
		}
		if row[3] == 0 {
			row[3] = l.ms
		}
	}
	return end
}
