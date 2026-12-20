//go:build stacklab

package main

import (
	"bytes"
	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
	"testing"
)

func rejectLab(t *testing.T, code string, fn func()) {
	t.Helper()
	defer func() {
		v := recover()
		if v != labFailure(code) {
			t.Fatalf("expected %s, got %v", code, v)
		}
	}()
	fn()
}

// Use a synthetic snapshot for in-memory protocol tests only. The live
// actor can install state only through NextLinkHead on its issuer port.
func ready(t *testing.T) map[int]*actor {
	t.Helper()
	a := map[int]*actor{}
	h := names.LinkHead{Height: 1, Time: epoch, Identity: randomID(), State: randomID()}
	for i := 1; i <= 4; i++ {
		a[i] = newActor(i)
		h.Keys[i-1] = a[i].public
	}
	point := checkpoint{Number: 1, Block: hx(h.Identity[:]), Root: hx(h.State[:]), Timestamp: epoch}
	for _, v := range a {
		v.head = h
		v.view = v.initial(h, point)
	}
	hop := func(x, y int, m meta) meta {
		q := a[x].take(m["ticket"].(uint64))
		if q.peer != y {
			t.Fatal("wrong hop")
		}
		return a[y].receive(x, q.raw)
	}
	for _, pair := range [][2]int{{1, 3}, {3, 2}, {2, 4}, {4, 1}} {
		x, y := pair[0], pair[1]
		answer := hop(x, y, a[x].hello(y))
		confirm := hop(y, x, answer["out"].(meta))
		result := hop(x, y, confirm["out"].(meta))
		if result["action"] != "ADMIT_SESSION" {
			t.Fatal("session")
		}
	}
	for _, x := range []int{1, 2} {
		for _, r := range []int{3, 4} {
			ad := hop(x, r, a[x].announce(r, nil))
			hop(r, 3-x, ad["out"].(meta))
		}
	}
	return a
}

func TestEthernetReplayAndFallback(t *testing.T) {
	a := ready(t)
	a[1].start(8193)
	first := a[1].poll()["frames"].([]meta)[0]
	pkt := a[1].take(first["ticket"].(uint64))
	if pkt.peer != 3 {
		t.Fatal("path")
	}
	bad := bytes.Clone(pkt.raw)
	bad[len(bad)-1] ^= 1
	rejectLab(t, auth, func() { a[3].receive(1, bad) })
	reply := a[3].receive(1, pkt.raw)
	rejectLab(t, "SESSION_REPLAY", func() { a[3].receive(1, pkt.raw) })
	next := a[3].take(reply["out"].(meta)["ticket"].(uint64))
	result := a[2].receive(3, next.raw)
	if result["disposition"] != "NEW" {
		t.Fatal("delivery")
	}
	for _, n := range []int{1, 2} {
		a[n].drop(3)
		a[n].advance(999)
	}
	if len(a[1].poll()["frames"].([]meta)) != 0 {
		t.Fatal("early retry")
	}
	for _, n := range []int{1, 2, 4} {
		a[n].advance(1000)
	}
	retry := a[1].poll()["frames"].([]meta)[0]
	frame := a[1].take(retry["ticket"].(uint64))
	if frame.peer != 4 {
		t.Fatal("backup")
	}
	send := func(sender, receiver int, m meta) meta {
		q := a[sender].take(m["out"].(meta)["ticket"].(uint64))
		if q.peer != receiver {
			t.Fatal("peer")
		}
		return a[receiver].receive(sender, q.raw)
	}
	repeated := send(4, 2, a[4].receive(1, frame.raw))
	if repeated["disposition"] != "DUPLICATE" || repeated["message"] != result["message"] ||
		repeated["packet"] == result["packet"] || len(a[2].stream.data) != 128 {
		t.Fatal("retry binding")
	}
	ack := send(4, 1, send(2, 4, repeated))
	if ack["disposition"] != "RECEIPT" || a[1].stream.base != 128 || len(a[1].view.outbox) != 0 {
		t.Fatal("receipt")
	}
}

func TestEthernetQueuedWithdrawal(t *testing.T) {
	a := ready(t)
	a[2].start(8193)
	m := a[2].poll()["frames"].([]meta)[0]
	q := a[2].take(m["ticket"].(uint64))
	k := ruleKey(2, 1)
	for _, n := range []int{2, 3} {
		policy := a[n].view.policies[k]
		policy.current.Status = 2
		a[n].view.policies[k] = policy
	}
	rejectLab(t, denied, func() { a[3].receive(2, q.raw) })
	rejectLab(t, "NO_AUTHORIZED_ROUTE", func() { a[2].choose(5, 216) })
	if len(a[3].pending) != 0 {
		t.Fatal("withdrawn packet queued")
	}
}

func TestEthernetBadUpdateHaltsOldState(t *testing.T) {
	a := ready(t)[1]
	a.enrolled = true
	rejectLab(t, "STATE_CONFLICT", func() { a.install(make([]byte, 128), nil) })
	rejectLab(t, "TIME_UNTRUSTED", func() { a.advance(0) })
	if !a.stopped {
		t.Fatal("failed update left actor enabled")
	}
}
