//go:build stacklab && replay9

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/relcom-technologies/ipvx-research/experiments/interop-001/goreceiver/routeattempt"
)

// Signed node reports and tap bytes determine the link history. The directory
// label alone does not identify a Go process. The separate receipt review
// binds the claimed placement, executable and generation counters.
type nineRecording struct {
	eightReplay
	kind                         byte
	pending                      bool
	round                        [2][4]fiveHop // attempt, then HELLO/CHALLENGE/CONFIRM
	deferred, resume, decisionAt fiveEvent
}

func (r *nineRecording) connect(h fiveHop) {
	a, b := h.tx.node, h.rx.node
	if h.kind == 2 {
		a, b = b, a
	}
	if h.tx.us < 13_600_000 || (fivePair{a, b}) != r.target {
		r.eightReplay.connect(h)
		return
	}
	link := r.probes[r.target]
	if !r.life[h.rx.node].online(h.rx) || !r.life[a].second.before(h.tx) ||
		h.kind > 1 && (id(h.b) != nft(uint64(a)) || id(h.b[32:]) != nft(uint64(b))) {
		r.t.Fatal("wrong recovery participants or lifetime")
	}
	if h.kind == 1 && link.last.frame != nil {
		if r.retry || r.first.frame == nil || link.last.kind != r.kind || !r.deferred.before(h.tx) {
			r.t.Fatal("unexpected second HELLO")
		}
		*link = fiveLink{start: link.start + 3_200_000}
		r.retry = true
	}
	i := 0
	if r.retry {
		i = 1
	}
	if r.round[i][h.kind].frame != nil || i == 0 && (h.kind > r.kind || h.rx.us > 20_950_000) {
		r.t.Fatal("wrong first attempt or repeated reply")
	}
	r.round[i][h.kind] = h
	if i != 0 || h.kind != r.kind {
		r.eightReplay.connect(h)
		return
	}

	// Verify wire receipt against the first transcript. An observed CONFIRM
	// may install on the sender only. Keep it out of the shared session map.
	observer := r.fiveReplay
	observer.sessions = map[id]session{}
	observer.admit(link, h)
	r.first = h
	n, peer, key := h.rx.node, h.rx.peer, h.rx.hash
	r.deferred = r.take(r.t, n, "defer", peer, key)
	r.resume = r.take(r.t, n, "resume", peer, key)
	r.decisionAt = r.take(r.t, n, "superseded", peer, key)
	if r.deferred.index != h.rx.index+1 || r.deferred.us >= r.resume.us ||
		r.decisionAt.index != r.resume.index+1 || !r.life[n].online(r.decisionAt) {
		r.t.Fatal("delayed reply order", n)
	}
}

func (r *nineRecording) advertise(h fiveHop) {
	p := fivePair{h.rx.node, h.tx.node}
	if h.rx.us < 20_000_000 || p != r.target || r.retry {
		r.eightReplay.advertise(h)
		return
	}
	// The surviving responder may still transmit on the old link. With a
	// delayed CHALLENGE the recovering side has no provisional session.
	if r.first.frame == nil || !r.first.rx.before(h.tx) || r.restarts[h.tx.node] ||
		len(h.path) == 1 || h.session == r.first.session {
		r.t.Fatal("unexpected advertisement before retry")
	}
	r.sixReplay.advertise(h)
	s := r.state
	s.sessions = nil
	if r.kind == 3 {
		// The initiator installed the provisional link on sending CONFIRM.
		s.sessions = map[id]session{r.first.session: {
			ID: hx(r.first.session[:]), Transcript: hx(r.first.b[:248]), Expiry: r.first.expires,
		}}
	}
	if _, _, _, why := s.envelope(h.frame); why != auth {
		r.t.Fatal("old advertisement accepted during recovery", p, why)
	}
	r.decision(h, "reject", auth)
	r.refused = append(r.refused, h)
}

func (r *nineRecording) checkPresentation(proof fiveHop) {
	old, current := r.first, r.round[1][r.kind]
	n := old.rx.node
	trigger := proof.rx
	if r.kind == 3 {
		trigger = proof.tx
	}
	if r.pending {
		trigger = r.round[1][r.kind-1].tx
		if !r.decisionAt.before(current.rx) {
			r.t.Fatal("already received second reply")
		}
	}
	if trigger.node != n || trigger.index+1 != r.resume.index ||
		r.resume.us >= r.round[0][1].tx.us+5_000_000 || old.session == current.session {
		r.t.Fatal("wrong presentation phase, window or session")
	}

	// Recheck the signature, identities and still-live first transcript at
	// presentation time without giving that transcript authority to install.
	s := r.state
	s.local, s.test.Now = nft(uint64(n)), epoch+r.resume.us/1_000_000
	s.hello, s.challenge = r.round[0][1].b, r.round[0][2].b
	if s.handshake(old.frame) != "" || s.valid(old.frame, 0) != "" {
		r.t.Fatal("invalid original reply at presentation")
	}
	if _, code := s.admission(old.frame); code != "" {
		r.t.Fatal("original reply policy", code)
	}
	var slot routeattempt.Slot
	for i := range r.round {
		binding := r.round[i][2].session
		if r.kind == 2 {
			binding = id(r.round[i][1].b[40:])
		}
		if !slot.Start(r.kind, binding) || !slot.Matches(r.kind, nineBinding(r.round[i][r.kind].frame)) {
			r.t.Fatal("attempt binding", i)
		}
	}
	if !r.pending && !slot.Complete(r.kind, nineBinding(current.frame)) {
		r.t.Fatal("missing second installation")
	}
	if slot.Matches(r.kind, nineBinding(old.frame)) || !r.pending && slot != (routeattempt.Slot{}) {
		r.t.Fatal("unsupported superseded decision")
	}
}

func (r *nineRecording) checkRecording() {
	if !r.retry || r.first.frame == nil || r.round[1][3].frame == nil ||
		len(r.returns) != 1+len(r.restarts) || len(r.refused) != 2-len(r.restarts) ||
		r.held != len(r.restarts) || len(r.losses) != 0 {
		r.t.Fatal("incomplete recovery")
	}
	for p := range r.probes {
		at := r.ready[p]
		if at.node != p[0] || at.peer != p[1] || !r.life[at.node].online(at) ||
			at.us > 20_950_000 && p != r.target && p != (fivePair{r.target[1], r.target[0]}) {
			r.t.Fatal("missing confirmation", p)
		}
	}
	sid := r.round[1][3].session
	proof, ok := r.returns[sid]
	if !ok || proof.rx.node != r.target[0] || proof.tx.node != r.target[1] ||
		r.sessions[sid].ID != hx(sid[:]) || r.sessions[r.first.session].ID != "" {
		r.t.Fatal("wrong final link")
	}
	r.checkPresentation(proof)
	hops := map[[2]int]bool{}
	for _, packets := range r.packets {
		for kind, path := range packets {
			for _, h := range path {
				a, b := h.tx.node, h.rx.node
				if h.tx.us < 13_600_000 || !((a == 7 && b == 13) || (a == 13 && b == 7)) {
					continue
				}
				key := [2]int{a, int(kind)}
				if hops[key] || h.session != sid || !proof.rx.before(h.tx) || !r.decisionAt.before(h.tx) {
					r.t.Fatal("unexpected final hop", key)
				}
				hops[key] = true
			}
		}
	}
	if len(hops) != 4 {
		r.t.Fatal("missing final DATA or RECEIPT")
	}
	r.checkWaves(sevenCase{mode: r.mode, base: 3, lane: 1, cost: 8, candidates: 11}, r.restarts)
}

func TestRouteNineEthernetReplay(t *testing.T) {
	root := os.Getenv("IPVX_NINE_RECORDINGS")
	if root == "" {
		t.Fatal("set IPVX_NINE_RECORDINGS to the extracted recording directory")
	}
	keys, seen := map[string]bool{}, map[id]bool{}
	trial := routeTrial{"ROUTE-009", "restart", 27_250_000, 1024, 6}
	for _, goNode := range []int{7, 13} {
		for _, mode := range []string{"single", "passive", "cross"} {
			for _, kind := range []byte{2, 3} {
				for _, phase := range []string{"pending", "installed"} {
					name := mode + "-" + []string{"challenge", "confirm"}[kind-2] + "-" + phase
					label := fmt.Sprintf("go%d/%s", goNode, name)
					t.Run(label, func(t *testing.T) {
						r := nineRecording{kind: kind, pending: phase == "pending"}
						r.t, r.mode, r.seen = t, mode, seen
						r.returns, r.ready = map[id]fiveHop{}, map[fivePair]fiveEvent{}
						r.target = fivePair{7, 13}
						if mode == "passive" {
							r.target = fivePair{13, 7}
						}
						r.restarts = map[int]bool{r.target[0]: true}
						if mode == "cross" {
							r.restarts[13] = true
						}
						data := r.read(trial, filepath.Join(root, label), name, r.restarts, keys)
						r.prepare()
						r.replay(data, r.connect, r.advertise)
						r.checkRecording()
					})
				}
			}
		}
	}
	if len(keys) != 24*84 {
		t.Fatal("recording coverage", len(keys))
	}
}
