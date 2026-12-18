//go:build stacklab

package main

import "testing"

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
	rejectLab(t, "UNKNOWN", func() { a.receive(3, second.raw) })
	rejectLab(t, "SESSION_REPLAY", func() { a.receive(3, second.raw) })
	if a.stream.base != chunk || len(b.stream.data) != chunk || len(a.view.outbox) != 0 {
		t.Fatal("late receipt changed delivery")
	}
}
