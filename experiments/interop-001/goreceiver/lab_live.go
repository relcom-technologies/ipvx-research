//go:build stacklab

// STACK-006. Each actor uses its own clock and received link frames.
// No controller command selects a route, schedules a retry or advances time.
package main

import (
	"crypto/sha256"
)

const stride = 512 * chunk

type liveLoop struct {
	*actor
	size, cut, end, source int
	renewal                int
	timed                  *routeTimer
	rotation               *labRotation
	elapsed                func() int64
	send                   func(queued)
	signal                 func(meta)
	paused, rebinding      bool
	held                   []byte
	previous               *frame
	origins                map[int][]byte
	seen                   map[int]bool
	events                 meta
	counts                 map[string]int
	loss                   *windowLoss
	codec                  *compactPort
	ready                  *readyWire
}

func activate(a *actor, size int, elapsed func() int64, send func(queued), signal func(meta)) *liveLoop {
	demand(a.live == nil && a.view != nil && a.head.Height == 1 && a.ms == 0 &&
		len(a.pending) == 0 && len(a.view.sessions) == 2 && (size == 8193 || size == maxObject), unavailable)
	cut := ((size + chunk - 1) / chunk / 2) * chunk
	counts := map[string]int{}
	l := &liveLoop{actor: a, size: size, cut: cut, renewal: stride, end: min(cut, stride), elapsed: elapsed, send: send, signal: signal,
		origins: map[int][]byte{}, seen: map[int]bool{}, counts: counts, events: meta{"counts": counts, "heads": []string{hx(a.head.Identity[:])}}}
	if a.stream != nil {
		demand(a.stream.sender && a.stream.total == size, invalid)
		l.source = a.n
	}
	a.live = l
	return l
}

func (l *liveLoop) transmit(m meta) {
	if l.rotationClosed() {
		return
	}
	q := l.take(m["ticket"].(uint64))
	demand(!l.stopped && l.head.Withdrawn == 0, denied)
	if l.codec != nil && l.codec.enabled && q.raw[20] >= 5 {
		force := l.codec.full
		if l.n == l.source {
			force = m["retry"] == true
		}
		q.raw = l.codec.encode(q.peer, q.raw, l.view.profile, force)
	} else if l.ready != nil && q.raw[20] >= 5 {
		q.raw = l.encodeNegotiated(q, m["retry"] == true)
	}
	if !l.rotationClosed() {
		l.send(q)
	}
}

func (l *liveLoop) exclude(why string) {
	if l.links[3] != nil {
		l.drop(3)
		if l.codec != nil {
			l.codec.forget(3)
		}
		if l.ready != nil {
			l.ready.discard(3)
		}
		l.events["failure"] = meta{"reason": why, "peer": 3, "at_us": l.elapsed()}
	}
}

func (l *liveLoop) duplicate(peer, pos int) {
	// Only called after checking the source, HPKE, manifest and exact bytes.
	n := l.counts["DUPLICATE"]
	if l.codec != nil && l.head.Height == 2 {
		demand(n == 4 && peer == 4 && pos == l.guardOffset() && len(l.stream.data) == pos+chunk, invalid)
		return
	}
	limit := 1
	if l.loss != nil {
		limit = 4
	}
	demand(l.head.Height == 1 && peer == 4 && n < limit && pos == l.cut+n*chunk && len(l.stream.data) == l.cut+limit*chunk, invalid)
	l.exclude("alternate duplicate")
}

func (l *liveLoop) promote() {
	demand(l.timed == nil || !l.timed.waiting, unavailable)
	demand(l.source != 0 && l.n != 3 && !l.rebinding && len(l.seen) == 0 && len(l.pending) == 0 &&
		len(l.view.outbox) == 0 && l.held == nil, unavailable)
	if l.n <= 2 {
		s := l.stream
		demand(s != nil && s.total == l.size && l.links[3] == nil, denied)
		if s.sender {
			demand(l.paused && s.base == l.recovered() && len(s.sent) == 0 && len(s.acked) == 0, unavailable)
		} else {
			demand(len(s.data) == l.recovered() && len(s.buffered) == 0, unavailable)
		}
	}
	// The stream and byte history survive. No old route or link session does.
	for peer := range l.links {
		l.links[peer] = &sessionLink{}
	}
	l.routes = map[int]routeEntry{}
	if l.codec != nil {
		l.codec.reset()
	}
	if l.ready != nil {
		l.ready.clear()
	}
	l.rebinding = true
	l.end = min(l.size, l.recovered()+l.renewal)
}

func (l *liveLoop) announceAll() {
	for _, peer := range []int{3, 4} {
		if l.links[peer] != nil {
			l.transmit(l.announce(peer, nil))
		}
	}
}

func (l *liveLoop) tick() {
	if l.rotationClosed() {
		return
	}
	s := l.stream
	if s == nil || !s.sender || l.paused || s.base == s.total {
		return
	}
	if l.timed != nil && l.renewTick() {
		return
	}
	if s.base == l.end {
		demand(len(s.sent) == 0 && len(s.acked) == 0, invalid)
		if s.base == l.cut {
			l.end += chunk
		} else {
			l.paused = true
			l.announceAll()
			return
		}
	}
	if f, ok := s.sent[l.cut]; ok && s.base == l.cut && l.ms >= f.due && f.attempts == 1 {
		if l.loss != nil {
			l.requireWindow()
		}
		l.exclude("receipt timeout")
		l.events["retry_us"] = l.elapsed()
	}
	end := l.end
	if l.timed != nil {
		end = l.timedLimit(end)
	}
	if l.codec != nil && l.head.Height == 2 && s.base <= l.guardOffset() {
		end = min(end, l.guardOffset()+chunk)
	}
	for _, m := range l.pollUntil(end)["frames"].([]meta) {
		if l.loss == nil && s.base == l.cut && s.sent[l.cut].attempts == 1 {
			l.events["first_us"] = l.elapsed()
		}
		l.transmit(m)
	}
}

func (l *liveLoop) control(peer int, raw []byte, kind byte) {
	demand(l.rebinding || kind == 4, unavailable)
	if l.rebinding && l.n == 4 && kind == 4 {
		// Do not advance either endpoint before both new sessions exist.
		demand(l.origins[peer] == nil, routeError)
		l.origins[peer] = raw
		if len(l.origins) == 2 {
			for _, n := range []int{l.source, 3 - l.source} {
				m := l.receive(n, l.origins[n])
				l.transmit(m["out"].(meta))
			}
			l.origins = nil
			l.rebinding = false
		}
		return
	}
	m := l.receive(peer, raw)
	if out, ok := m["out"].(meta); ok {
		l.transmit(out)
	}
	if kind <= 3 {
		if kind == 3 {
			l.transmit(l.announce(peer, nil))
		}
		return
	}
	if l.n >= 3 {
		return
	}
	if l.rebinding {
		demand(peer == 4, routeError)
		l.rebinding = false
		if l.stream.sender {
			l.paused = false
			l.events["ready_us"] = l.elapsed()
			if l.timed != nil {
				l.events["timed_origin"] = l.ms
				l.timed.due = l.ms + 1500
			}
		}
		return
	}
	demand(!l.seen[peer] && (l.stream != nil || l.timed != nil), routeError)
	l.seen[peer] = true
	if len(l.seen) < len(l.links) {
		return
	}
	clear(l.seen)
	if l.timed != nil {
		l.renewed()
		return
	}
	if l.stream.sender {
		demand(l.paused && l.stream.base == l.end && len(l.stream.sent) == 0, unavailable)
		l.paused = false
	} else {
		demand(len(l.stream.data) == l.end && len(l.stream.buffered) == 0, invalid)
		l.announceAll()
	}
	limit := l.size
	if l.head.Height == 1 {
		limit = l.cut
		if l.loss != nil {
			limit = l.recovered()
		}
	}
	l.end = min(limit, l.end+l.renewal)
}

var probe = []byte("revocation check")

func (l *liveLoop) traffic(peer int, raw []byte) bool {
	if l.rotationClosed() {
		return false
	}
	if l.ready != nil {
		raw = l.decodeNegotiated(peer, raw)
	}
	if l.codec != nil {
		raw = l.expand(peer, raw)
		if raw == nil {
			return false
		}
	}
	f, code := decode(raw, l.view.profile)
	success(code)
	if f.kind <= 4 {
		l.control(peer, raw, f.kind)
		return false
	}
	demand((f.kind == 5 || f.kind == 6) && !l.rebinding && len(f.path) == 3, routeError)
	if l.n == 4 && f.kind == 5 && id(f.b[240:]) == messageID(probe) {
		demand(l.held == nil && l.head.Height == 2 && peer == l.source, denied)
		// Bounded untrusted bytes. No decision or egress before withdrawal.
		l.held = raw
		l.signal(meta{"stage": "held"})
		return false
	}
	m := l.receive(peer, raw)
	if m["disposition"] == "DUPLICATE_RECEIPT" {
		l.counts["DUPLICATE_RECEIPT"]++
		return false
	}
	if l.codec != nil && l.codec.enabled {
		l.admitted(peer, f)
	} else if l.ready != nil && l.ready.full {
		l.confirmFull(peer, raw, f)
	}
	src := int(f.path[0][31])
	if f.kind == 6 {
		src = 3 - src
	}
	if l.source == 0 {
		l.source = src
	}
	demand(src == l.source && (src == 1 || src == 2), routeError)
	if l.n == 4 && f.kind == 5 {
		l.previous = f
	}
	name := m["action"].(string)
	if disp, ok := m["disposition"].(string); ok {
		name = disp
	}
	l.counts[name]++
	if l.n == 3 && l.suppress(f.kind) {
		l.take(m["out"].(meta)["ticket"].(uint64))
		if l.loss != nil && (l.loss.lostData != 4 || l.loss.lostReceipts != 4) {
			return false
		}
		l.events["stopped_us"] = l.elapsed()
		return true
	}
	if out, ok := m["out"].(meta); ok {
		l.transmit(out)
	}
	if l.n == l.source {
		s := l.stream
		if l.codec != nil && s.base == l.guardOffset()+chunk {
			l.events["guard_ack_us"] = l.elapsed()
		}
		if l.loss != nil && s.base == l.cut+chunk {
			l.events["first_ack_us"] = l.elapsed()
		}
		if s.base == l.recovered() && l.head.Height == 1 {
			l.paused = true
			l.events["resumed_us"] = l.elapsed()
			l.signal(meta{"stage": "resumed"})
		}
		if s.base == s.total {
			l.events["complete_us"] = l.elapsed()
			l.transmit(l.packet(5, probe, messageID(probe), sha256.Sum256(probe)))
		}
	}
	return false
}

func expectDenied(fn func()) (code string) {
	defer func() {
		if v := recover(); v != nil {
			if reason, ok := v.(labFailure); ok {
				code = string(reason)
			} else {
				panic(v)
			}
		}
	}()
	fn()
	return ""
}

func (l *liveLoop) update(raw []byte) bool {
	if l.rotation != nil && !l.rotationUpdate(raw) {
		return false
	}
	demand(l.source != 0 && l.n != 3 && !l.rebinding && len(l.seen) == 0 && len(l.pending) == 0, unavailable)
	l.install(raw, nil)
	h := l.head
	l.events["heads"] = append(l.events["heads"].([]string), hx(h.Identity[:]))
	if h.Withdrawn == 0 {
		l.signal(meta{"stage": "advanced", "digest": hx(h.Identity[:])})
		if l.n == 4 {
			for _, peer := range []int{1, 2} {
				l.transmit(l.hello(peer))
			}
		}
		return false
	}
	demand(int(h.Withdrawn) == l.source, denied)
	complete := h.Height == 3
	if l.n == 4 {
		demand(complete == (l.held != nil) && l.previous != nil, unavailable)
		var code string
		if complete {
			_, code = l.view.receive(l.held)
		} else {
			// Recheck the previously admitted path without replaying its sequence.
			code = l.view.path(l.previous)
		}
		demand(code == denied, "unexpected policy result")
		l.events["refusal"] = code
	} else if l.n == l.source {
		s := l.stream
		demand((s.base == s.total) == complete && len(s.sent) == 0, invalid)
		l.events["prefix"] = s.base
		data := probe
		if !complete {
			data = s.part(s.base)
		}
		reason := expectDenied(func() { l.packet(5, data, messageID(data), sha256.Sum256(data)) })
		demand(reason == "NO_AUTHORIZED_ROUTE" && len(l.pending) == 0, "unexpected source result")
		l.events["refusal"] = reason
	} else {
		s := l.stream
		demand(s != nil && !s.sender && (len(s.data) == s.total) == complete, invalid)
		l.events["prefix"] = len(s.data)
		if complete {
			signed := l.result()
			result := signed["value"].(meta)
			result["signature"], result["stream"] = signed["signature"], signed["stream"]
			l.events["result"] = result
		}
	}
	return true
}
