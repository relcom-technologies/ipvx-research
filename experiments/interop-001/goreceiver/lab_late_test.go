//go:build stacklab

package main

import (
	"crypto/sha256"
	"maps"
	"testing"
)

func TestEthernetRenewalInterval(t *testing.T) {
	setup := func(size int) *liveLoop {
		return activate(ready(t)[1], size, nil, nil, nil)
	}
	l := setup(maxObject)
	rejectLab(t, invalid, l.renewEvery256)
	l.enableWindowLoss()
	if l.end != 512*chunk {
		t.Fatal("baseline interval")
	}
	l.renewEvery256()
	if l.end != 256*chunk || l.renewal != l.end {
		t.Fatal("repeat interval")
	}
	rejectLab(t, invalid, l.renewEvery256)
	short := setup(8193)
	short.enableWindowLoss()
	rejectLab(t, invalid, short.renewEvery256)
}

// Reproduce one possible source of UNKNOWN without assuming it caused the
// unrecorded large-run failure. Keep the two authenticated receipts in FIFO
// order on the same live session. Neither the message nor its bytes change.
func TestEthernetLateCompletion(t *testing.T) {
	nodes := ready(t)
	a, r, b := nodes[1], nodes[3], nodes[2]
	a.start(385)
	attempt := func() queued {
		frames := a.poll()["frames"].([]meta)
		if len(frames) != 1 {
			t.Fatal("request count")
		}
		return a.take(frames[0]["ticket"].(uint64))
	}
	deliver := func(q queued, expected string) queued {
		hop := func(n *actor, peer int, q queued) (meta, queued) {
			if q.peer != n.n {
				t.Fatal("wrong hop")
			}
			decision := n.receive(peer, q.raw)
			return decision, n.take(decision["out"].(meta)["ticket"].(uint64))
		}
		_, data := hop(r, 1, q)
		d, reply := hop(b, 3, data)
		if d["disposition"] != expected {
			t.Fatal("receiver", d["disposition"])
		}
		_, ret := hop(r, 2, reply)
		return ret
	}
	first := deliver(attempt(), "NEW")
	for _, v := range nodes {
		v.advance(999)
	}
	if len(a.poll()["frames"].([]meta)) != 0 {
		t.Fatal("early retry")
	}
	for _, v := range nodes {
		v.advance(1000)
	}
	second := deliver(attempt(), "DUPLICATE")
	if len(b.stream.data) != chunk || len(a.view.outbox) != 1 {
		t.Fatal("extra delivery")
	}
	if a.receive(3, first.raw)["disposition"] != "RECEIPT" || len(a.view.outbox) != 0 {
		t.Fatal("first receipt")
	}
	// Preserve the original reproducer. Without completed history the
	// unmodified one-shot reader still rejects an absent request.
	noHistory := *a.view
	noHistory.floors = maps.Clone(a.view.floors)
	if _, code := noHistory.receive(second.raw); code != "UNKNOWN" {
		t.Fatal("missing history", code)
	}
	// A later request is outstanding when the duplicate arrives.
	frames := a.pollUntil(2 * chunk)["frames"].([]meta)
	if len(frames) != 1 || len(a.view.outbox) != 1 {
		t.Fatal("missing next request")
	}
	next := a.take(frames[0]["ticket"].(uint64))
	pending := a.view.outbox[0]
	credit, window := a.stream.credit, a.stream.window
	if a.receive(3, second.raw)["disposition"] != "DUPLICATE_RECEIPT" {
		t.Fatal("fresh duplicate")
	}
	if a.stream.credit != credit || a.stream.window != window || len(a.stream.completed) != 1 {
		t.Fatal("extra credit")
	}
	rejectLab(t, "SESSION_REPLAY", func() { a.receive(3, second.raw) })
	if a.stream.base != chunk || len(b.stream.data) != chunk || len(a.view.outbox) != 1 || a.view.outbox[0] != pending {
		t.Fatal("late receipt changed delivery")
	}
	// All these variants are freshly encrypted and signed by the real
	// fixture responder and use fresh hop sequences at the relay.
	response := func(msg, hash id, offset uint64) queued {
		ack := add64(append([]byte(nil), b.stream.token[:]...), offset)
		body := addID(addID(addNode(nil, 1), msg), hash)
		body = append(body, 2, 0, 0, 0, 0, 0, 0, 0)
		body = addID(add16(body, len(ack)), sha256.Sum256(ack))
		reply := b.take(b.packet(6, append(body, ack...), msg, hash)["ticket"].(uint64))
		m := r.receive(2, reply.raw)
		return r.take(m["out"].(meta)["ticket"].(uint64))
	}
	part := a.stream.part(0)
	msg, hash := messageID(part), sha256.Sum256(part)
	rejectLab(t, "MESSAGE_CONFLICT", func() { a.receive(3, response(msg, hash, 128).raw) })
	rejectLab(t, invalid, func() { a.receive(3, response(msg, randomID(), 0).raw) })
	rejectLab(t, "UNKNOWN", func() { a.receive(3, response(randomID(), hash, 0).raw) })
	if a.receive(3, response(msg, hash, 0).raw)["disposition"] != "DUPLICATE_RECEIPT" {
		t.Fatal("original completion lost")
	}
	if len(a.stream.completed) != 1 || a.stream.base != chunk {
		t.Fatal("history changed")
	}
	if a.receive(3, deliver(next, "NEW").raw)["disposition"] != "RECEIPT" || a.stream.base != 2*chunk {
		t.Fatal("late receipt disturbed pending request")
	}
	for _, frame := range a.poll()["frames"].([]meta) {
		a.receive(3, deliver(a.take(frame["ticket"].(uint64)), "NEW").raw)
	}
	if !a.poll()["done"].(bool) || len(a.view.outbox) != 0 || len(a.stream.completed) != 4 ||
		sha256.Sum256(b.stream.data) != a.stream.hash {
		t.Fatal("remaining transfer")
	}
	// A fresh duplicate after the last byte must not repeat the live
	// completion signal, move its timestamp or send another probe.
	loop := &liveLoop{actor: a, source: 1, size: 385, counts: map[string]int{},
		events: meta{"complete_us": int64(11)}, elapsed: func() int64 { return 12 },
		send:   func(queued) { t.Fatal("second probe") },
		signal: func(meta) { t.Fatal("duplicate completion") }}
	if loop.traffic(3, response(msg, hash, 0).raw) || loop.counts["DUPLICATE_RECEIPT"] != 1 ||
		loop.counts["RECEIPT"] != 0 || loop.events["complete_us"] != int64(11) {
		t.Fatal("late receipt changed live progress")
	}
	p := a.view.policies[ruleKey(2, 1)]
	p.current.Status = 2
	a.view.policies[ruleKey(2, 1)] = p
	rejectLab(t, denied, func() { a.receive(3, response(msg, hash, 0).raw) })
}
