//go:build stacklab

// STACK-007. The relay suppresses egress after admission. The endpoints
// act on their own timers, carrier and authenticated application state.
package main

type windowLoss struct {
	data, receipts, lostData, lostReceipts int
	first, retry                           []uint64
}

func (l *liveLoop) enableWindowLoss() {
	demand(l.loss == nil && l.ms == 0 && l.head.Height == 1, invalid)
	l.loss = &windowLoss{}
	l.end = min(l.recovered(), l.renewal)
}

// STACK-008 repeat only. Retain all route, timer and admission limits.
func (l *liveLoop) renewEvery256() {
	demand(l.loss != nil && l.ms == 0 && l.size == maxObject && l.renewal == stride, invalid)
	l.renewal = 256 * chunk
	l.end = min(l.recovered(), l.renewal)
}

func (l *liveLoop) recovered() int {
	if l.loss != nil {
		return l.cut + 8*chunk
	}
	return l.cut + chunk
}

func (l *liveLoop) requireWindow() {
	s := l.stream
	demand(s.base == l.cut && len(s.sent) == 8 && len(s.acked) == 0 && len(l.view.outbox) == 8, invalid)
	for i := l.cut; i < l.recovered(); i += chunk {
		demand(s.sent[i].attempts == 1, invalid)
	}
}

func (l *liveLoop) recordAttempt(pos, attempt int) {
	w := l.loss
	demand(attempt == 1 || attempt == 2, "EXPIRED")
	if attempt == 1 {
		demand(pos == l.cut+len(w.first)*chunk, invalid)
		if len(w.first) == 0 {
			demand(l.stream.base < pos, invalid)
			l.events["first_us"], l.events["prior_base"] = l.elapsed(), l.stream.base
		}
		w.first = append(w.first, l.ms)
		l.events["send_ms"] = w.first
	} else {
		demand(pos == l.cut+len(w.retry)*chunk && len(w.first) == 8 && l.ms >= w.first[len(w.retry)]+1000, invalid)
		w.retry = append(w.retry, l.ms)
		l.events["retry_ms"] = w.retry
	}
}

func (l *liveLoop) suppress(kind byte) bool {
	k := l.cut / chunk
	w := l.loss
	if w == nil {
		return kind == 6 && l.counts["FORWARD"] == 2*(k+1)
	}
	if kind == 5 {
		w.data++
		if w.data <= k+4 {
			return false
		}
		w.lostData++
		l.events["lost_data"] = w.lostData
	} else {
		demand(kind == 6, invalid)
		w.receipts++
		if w.receipts <= k {
			return false
		}
		w.lostReceipts++
		l.events["lost_receipts"] = w.lostReceipts
	}
	demand(w.lostData <= 4 && w.lostReceipts <= 4, invalid)
	return true
}
