//go:build stacklab

// Verify signed STREAM-021 and STREAM-022 control observations independently
// of the Python replay. The lab identities are public fixtures. Child pipe
// delivery, IXO3 plaintext and IXB2 data are outside this check.
package main

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const (
	first21 = 6_400_000
	step21  = 1_500_000
	ttl21   = 4_500_000
)

type slot21 struct{ node, lane, round int }
type grant21 struct {
	at    fiveEvent
	until uint64
}
type stream21 struct {
	fiveReplay
	wholeRouter                 bool // STREAM-022 also stops the local BCP process
	workerPID                   [43]uint64
	unreceived                  []fiveHop // TX and tap only, rx remains an empty value
	src, total, last            int
	done                        uint64
	launch, stop, ready, closed [43]fiveEvent
	contexts                    [2]id
	grants                      map[slot21]grant21
	waves                       map[[4]int]fiveHop // round, lane, origin, distance from origin
}

func (r *stream21) experiment() string {
	if r.wholeRouter {
		return "STREAM-022"
	}
	return "STREAM-021"
}

func start21(k int) uint64 { return first21 + uint64(k)*step21 }

func (r *stream21) init() {
	// Extract the public roster from the fixed mesh, then independently
	// recompute its checkpoint, 104 directed edges and two connection rules.
	m := meshReplay{t: r.t}
	m.setup(checkpoint{})
	var roster [][]string
	for n := 1; n <= 42; n++ {
		pub := m.views[n].nodes[nft(uint64(n))].original
		roster = append(roster, []string{pub.Signing, pub.Encryption})
	}
	r.routes = make([]map[string]fiveHop, 1)
	r.setup(roster, map[string]bool{})
	r.seen = map[id]bool{}
	r.tx = map[string]fiveEvent{}
	r.actions = map[string]fiveEvent{}
	r.grants = map[slot21]grant21{}
	r.waves = map[[4]int]fiveHop{}
}

func number21(t *testing.T, raw json.RawMessage) uint64 {
	var v uint64
	if json.Unmarshal(raw, &v) != nil || !bytes.Equal(raw, fiveJSON(v)) {
		t.Fatal("expected unsigned integer")
	}
	return v
}

func (r *stream21) report(dir string, n int, files map[string]string, failed bool) {
	t := r.t
	var doc struct {
		Signature string
		Events    [][]json.RawMessage
	}
	raw := fiveRead(t, dir, fmt.Sprintf("bcp-%d.json", n), &doc, files)
	name := r.experiment()
	signed := map[string]any{"checkpoint": hx(r.test.C.bytes()), "schema": name + "/node/1", "node": n, "events": doc.Events, "source": r.src, "total": r.total}
	sig, err := hex.DecodeString(doc.Signature)
	key := unhex(r.nodes[nft(uint64(n))].original.Signing)
	if err != nil || hx(sig) != doc.Signature || !ed25519.Verify(key, append([]byte("IPvX/"+name+"/report\x00"), fiveJSON(signed)...), sig) {
		t.Fatal("participant signature", n)
	}
	signed["signature"] = doc.Signature
	if !bytes.Equal(raw, append(fiveJSON(signed), '\n')) || len(doc.Events) == 0 || len(doc.Events) > 4096 {
		t.Fatal("participant encoding", n)
	}
	var last uint64
	var phases []string
	var lanes []int
	for lane, base := range []int{3, 23} {
		if slices.Contains(meshPath(r.src, base, 0), n) {
			lanes = append(lanes, lane)
		}
	}
	var initial []int
	for idx, row := range doc.Events {
		var op string
		if len(row) < 2 || json.Unmarshal(row[1], &op) != nil || !bytes.Equal(row[1], fiveJSON(op)) {
			t.Fatal("event shape", n, idx)
		}
		e := fiveEvent{node: n, index: idx, us: number21(t, row[0])}
		if e.us < last || e.us > r.done || r.stop[n].node != 0 && op != "stopped" {
			t.Fatal("event order", n, idx)
		}
		last = e.us
		switch op {
		case "tx", "rx":
			if len(row) != 4 || json.Unmarshal(row[2], &e.peer) != nil || e.peer < 1 || e.peer > 42 ||
				json.Unmarshal(row[3], &e.hash) != nil || len(e.hash) != 64 || !bytes.Equal(row[3], fiveJSON(e.hash)) {
				t.Fatal("link event", n)
			}
			if op == "tx" {
				if r.tx[e.hash].node != 0 {
					t.Fatal("duplicate transmission")
				}
				r.tx[e.hash] = e
			} else {
				r.rx = append(r.rx, e)
			}
		case "choose":
			if n > 2 || len(row) != 4 || e.us < 5_100_000 || e.us >= first21 {
				t.Fatal("selection", n)
			}
			k := string(fiveJSON([]any{n, op, number21(t, row[2]), number21(t, row[3])}))
			if r.actions[k].node != 0 {
				t.Fatal("repeated selection", n)
			}
			r.actions[k] = e
		case "grant":
			if len(row) != 5 || r.ready[n].node == 0 || r.closed[n].node != 0 {
				t.Fatal("grant lifecycle", n)
			}
			k, i := number21(t, row[2]), number21(t, row[3])
			if k >= 114 || !slices.Contains(lanes, int(i)) {
				t.Fatal("unassigned grant", n, k, i)
			}
			slot := slot21{n, int(i), int(k)}
			if r.grants[slot].at.node != 0 {
				t.Fatal("duplicate grant", slot)
			}
			r.grants[slot] = grant21{e, number21(t, row[4])}
			if k == 0 && n != r.src || k == 3 && n == r.src {
				initial = append(initial, int(i))
			}
		case "launch":
			if len(row) != 3 || e.us < 5_100_000 || e.us >= first21 {
				t.Fatal("launch", n)
			}
			r.launch[n] = e
			r.workerPID[n] = number21(t, row[2])
			if r.workerPID[n] == 0 {
				t.Fatal("missing process ID", n)
			}
			phases = append(phases, op)
		default:
			if len(row) != 2 {
				t.Fatal("lifecycle arguments", n, op)
			}
			phases = append(phases, op)
			switch op {
			case "ready":
				r.ready[n] = e
			case "stop":
				r.stop[n] = e
			case "held":
				if !r.wholeRouter || n != 7 || !failed || idx != len(doc.Events)-1 {
					t.Fatal("unexpected or nonterminal hold", n)
				}
				r.closed[n] = e
			case "sent", "received", "killed", "stopped":
				r.closed[n] = e
			default:
				t.Fatal("unknown action", n, op)
			}
		}
	}
	want := []string{"stop"}
	if len(lanes) > 0 {
		want = []string{"launch", "ready", "stop", "stopped"}
		if n <= 2 || n == 7 && failed {
			terminal := "killed"
			if n == r.src {
				terminal = "sent"
			} else if n == 3-r.src {
				terminal = "received"
			}
			want = []string{"launch", "ready", terminal, "stop"}
			if n == 7 && r.wholeRouter {
				want = []string{"launch", "ready", "held"}
			}
		}
	}
	if !slices.Equal(phases, want) || !slices.Equal(lanes, initial) {
		t.Fatal("worker role or first grants", n, phases, initial)
	}
}

// Join passive observations to signed transmissions before constructing the
// receiver-clock sequence expected by fiveReplay. Tap and RX times may differ.
func (r *stream21) capture(dir, hash string) []observation {
	t := r.t
	d, err := hex.DecodeString(hash)
	missing := len(r.tx) - len(r.rx)
	if err != nil || len(d) != 32 || hx(d) != hash || len(r.rx) < 320 || len(r.tx) > 4096 ||
		missing < 0 || missing > 0 && (!r.wholeRouter || r.stop[7].node != 0) {
		t.Fatal("capture scope")
	}
	tapped := readObservations(t, filepath.Join(dir, "control.pcap"), hash, len(r.tx))
	frames := map[string][]byte{}
	last := map[fivePair]fiveEvent{}
	for _, o := range tapped {
		key := fiveHash(o.raw)
		tx, ok := r.tx[key]
		pair := fivePair{tx.node, tx.peer}
		if !ok || frames[key] != nil || o.us < epoch*1_000_000+tx.us || o.us >= epoch*1_000_000+r.done ||
			last[pair].node != 0 && !last[pair].before(tx) {
			t.Fatal("tap time or order")
		}
		last[pair] = tx
		frames[key] = o.raw
	}
	slices.SortStableFunc(r.rx, func(a, b fiveEvent) int { return cmp.Compare(a.us, b.us) })
	data := make([]observation, len(r.rx))
	for i, rx := range r.rx {
		if frames[rx.hash] == nil {
			t.Fatal("tap join", i)
		}
		data[i] = observation{frames[rx.hash], epoch*1_000_000 + rx.us}
		delete(frames, rx.hash)
	}
	if missing > 0 {
		r.split22(tapped, frames)
	}
	return data
}

func (r *stream21) announcement(h fiveHop) {
	if h.tx.us < first21 {
		if h.tx.us < 4_000_000 || h.rx.us >= 5_100_000 || h.expires != h.issued+30 {
			r.t.Fatal("discovery window")
		}
		r.recordRoute(h, 0, 4_000_000)
		return
	}
	k := int((h.tx.us - first21) / step21)
	origin := int(h.path[len(h.path)-1][31])
	hop := len(h.path) - 1
	if k > r.last || max(h.rx.us, h.tx.us) >= start21(k)+1_000_000 || origin < 1 || origin > 2 || hop >= 7 ||
		h.issued != epoch+start21(k)/1_000_000 || h.expires != h.issued+30 {
		r.t.Fatal("renewal clock or origin")
	}
	for lane, base := range []int{3, 23} {
		p := meshPath(origin, base, 0)
		if h.tx.node != p[hop] || h.tx.peer != p[hop+1] || h.rx.node != 0 && h.rx.node != h.tx.peer {
			continue
		}
		for i, v := range h.path {
			if v != nft(uint64(p[hop-i])) {
				r.t.Fatal("wrong signed suffix")
			}
		}
		key := [4]int{k, lane, origin, hop}
		if r.waves[key].frame != nil {
			r.t.Fatal("repeated refresh", key)
		}
		r.waves[key] = h
		return
	}
	r.t.Fatal("unopened link in renewal")
}

func (r *stream21) openings() {
	t := r.t
	var last fiveEvent
	// Link times can tie across participants. Use authenticated hop numbers
	// for each packet, then enforce the original order at every participant.
	for _, pair := range r.packets {
		for _, hops := range pair {
			slices.SortFunc(hops, func(a, b fiveHop) int { return cmp.Compare(a.hop[40], b.hop[40]) })
		}
	}
	for i, base := range []int{3, 23} {
		var msg id
		for key, pair := range r.packets {
			if len(pair[5]) == 7 && pair[5][0].tx.peer == meshPath(r.src, base, 0)[1] {
				msg = key
			}
		}
		pair := r.packets[msg]
		if len(pair[5]) != 7 || len(pair[6]) != 7 {
			t.Fatal("opening hops", i)
		}
		issued := uint64(0)
		for _, kind := range []byte{5, 6} {
			sender, size := r.src, 144
			if kind == 6 {
				sender, size = 3-r.src, 154+32*i
			}
			path := meshPath(sender, base, 0)
			choice := r.take(t, sender, "choose", i, kind)
			if !last.before(choice) {
				t.Fatal("selection before delivery")
			}
			if kind == 5 {
				issued = epoch + choice.us/1_000_000
			}
			head := pair[kind][0]
			if len(head.ciphertext) != size || head.issued != issued || head.expires != issued+60 ||
				id(head.b[304:]) != id(pair[5][0].b[304:]) {
				t.Fatal("opening envelope")
			}
			r.fresh(id(head.b[272:]))
			r.fresh(id(head.enc))
			last = choice
			for hop, h := range pair[kind] {
				if !last.before(h.tx) || h.rx.us >= first21 || h.tx.node != path[hop] || h.rx.node != path[hop+1] ||
					int(h.hop[40]) != hop || !bytes.Equal(h.immutable, head.immutable) {
					t.Fatal("opening continuity")
				}
				if kind == 6 {
					if (hop != 0 || i == 1) && r.launch[h.tx.node].index != h.tx.index+1 {
						t.Fatal("launch without local receipt transmission", h.tx.node)
					}
					if hop == 6 && i == 1 && r.launch[h.rx.node].index != h.rx.index+1 {
						t.Fatal("sender launch without second receipt")
					}
				}
				last = h.rx
			}
		}
		r.contexts[i] = sha256.Sum256(pair[5][0].immutable)
		delete(r.packets, msg)
	}
	if len(r.packets) != 0 || len(r.actions) != 0 || r.contexts[0] == r.contexts[1] {
		t.Fatal("extra opening or reused context")
	}
}

func token21(context id, k, lane, origin int) id {
	body := append([]byte("IPvX/STREAM-021/refresh\x00"), context[:]...)
	body = binary.BigEndian.AppendUint64(body, uint64(k))
	return sha256.Sum256(append(body, byte(lane), byte(origin)))
}

// Walk each advertised direction independently. A relay needs both
// extensions. An endpoint needs its own origin and the opposite arrival.
func (r *stream21) proofs(k, lane, base int, cutoff fiveEvent) [43][2]fiveEvent {
	var proof [43][2]fiveEvent
	for _, origin := range []int{1, 2} {
		p := meshPath(origin, base, 0)
		nonce := token21(r.contexts[lane], k, lane, origin)
		var prior fiveHop
		live := true
		for i, n := range p[:7] {
			h := r.waves[[4]int{k, lane, origin, i}]
			if n == 7 && cutoff.node != 0 && (prior.rx.node == 0 || !prior.rx.before(cutoff)) {
				live = false
			}
			if (h.frame != nil) != live {
				r.t.Fatal("refresh coverage", k, lane, origin, i)
			}
			if !live {
				continue
			}
			if id(h.b[120:]) != nonce {
				r.t.Fatal("round binding")
			}
			if i > 0 {
				sigs := func(f fiveHop) []byte { return f.b[len(f.b)-64*(len(f.path)+1) : len(f.b)-64] }
				if !prior.rx.before(h.tx) || prior.rx.index+1 != h.tx.index ||
					!bytes.Equal(sigs(h)[64:], sigs(prior)) {
					r.t.Fatal("local extension", k, lane, n)
				}
			}
			proof[n][origin-1] = h.tx
			if i == 6 {
				proof[p[7]][origin-1] = h.rx
			}
			prior = h
		}
	}
	return proof
}

func permit21(slot slot21, grant grant21, proof [2]fiveEvent, previous uint64, ready, closed, cutoff fiveEvent) bool {
	e, start := grant.at, start21(slot.round)
	if slot.lane == 0 && cutoff.node != 0 && start > cutoff.us {
		return false
	}
	for _, p := range proof {
		if p.node != slot.node || !p.before(e) {
			return false
		}
	}
	return e.node == slot.node && ready.node == e.node && ready.before(e) && e.before(closed) &&
		start <= e.us && e.us < start+1_000_000 && grant.until == start+ttl21 &&
		(previous == 0 || e.us < previous && previous < grant.until)
}

func (r *stream21) checkGrants(cutoff fiveEvent) {
	t := r.t
	var deadlines [43][2]uint64
	for k := 0; k <= r.last; k++ {
		wave := [2][43][2]fiveEvent{r.proofs(k, 0, 3, cutoff), r.proofs(k, 1, 23, cutoff)}
		for lane, base := range []int{3, 23} {
			for _, n := range meshPath(r.src, base, 0) {
				slot := slot21{n, lane, k}
				g, ok := r.grants[slot]
				p := wave[lane][n]
				expect := (n != r.src || k >= 3) && p[0].node == n && p[1].node == n &&
					p[0].before(r.closed[n]) && p[1].before(r.closed[n])
				if ok != expect {
					t.Fatal("missing or unearned grant", slot)
				}
				if !ok {
					continue
				}
				if !permit21(slot, g, p, deadlines[n][lane], r.ready[n], r.closed[n], cutoff) {
					t.Fatal("grant scope, evidence or expiry", slot)
				}
				if lane == 0 && n <= 2 && deadlines[n][lane] == 0 {
					// The first two grants are a pair. Both paths must already
					// be live before the endpoint sends the first one.
					other := wave[1][n]
					if !permit21(slot21{n, 1, k}, g, other, 0, r.ready[n], r.closed[n], cutoff) ||
						r.grants[slot21{n, 1, k}].at.index != g.at.index+1 {
						t.Fatal("initial endpoint grants not paired", n)
					}
				}
				deadlines[n][lane] = g.until
				delete(r.grants, slot)
			}
		}
	}
	if len(r.grants) != 0 {
		t.Fatal("extra grants")
	}
}

func (r *stream21) check(dir, mode string) {
	t := r.t
	r.init()
	var supervisor struct {
		Schema string
		Files  map[string]string
	}
	var run struct {
		Schema, Mode, Signal  string
		Source, Total, Killed int
		Complete              bool
		Done                  uint64 `json:"done_us"`
		Death                 uint64 `json:"killed_us"`
	}
	fiveRead(t, dir, "report.json", &supervisor, nil)
	files := supervisor.Files
	fiveRead(t, dir, "run.json", &run, files)
	if len(files) != 59 || supervisor.Schema != r.experiment()+"/supervisor/1" || run.Schema != r.experiment()+"/run/1" ||
		run.Mode != mode || run.Source != r.src || run.Total != r.total || !run.Complete || run.Done >= 178_000_000 {
		t.Fatal("trial scope")
	}
	r.done = run.Done
	for n := 1; n <= 42; n++ {
		r.report(dir, n, files, mode != "control")
	}
	for n := 1; n <= 42; n++ {
		if r.wholeRouter && n == 7 && mode != "control" {
			continue // the last signed event is held, with no later shutdown
		}
		at := r.stop[n].us
		if at < start21(3) || (at-first21)%step21 < 1_000_000 {
			t.Fatal("stop window")
		}
		k := int((at - first21) / step21)
		if n > 1 && k != r.last || k >= 114 {
			t.Fatal("inconsistent stop round")
		}
		r.last = k
	}
	// In STREAM-022 the signed cutoff is the hold. The supervisor's
	// last observed exit is a separate, later boundary in run.Death.
	var cutoff fiveEvent
	if mode != "control" {
		cutoff = r.closed[7]
		if run.Killed != 7 || run.Signal != "SIGKILL" || cutoff.us < start21(3) ||
			(!r.wholeRouter && run.Death != cutoff.us) || run.Death >= start21(r.last) {
			t.Fatal("missing post-stop round")
		}
	} else if run.Killed != 0 || run.Death != 0 || run.Signal != "" {
		t.Fatal("unexpected control stop")
	}
	var late uint64
	if r.wholeRouter {
		late = r.control22(dir, files, run.Death, mode != "control")
	}
	data := r.capture(dir, files["control.pcap"])
	r.replay(data, func(h fiveHop) {
		a, b := h.tx.node, h.rx.node
		if h.kind == 2 {
			a, b = b, a
		}
		link := r.links[fivePair{a, b}]
		if h.rx.us >= 4_000_000 || link == nil {
			t.Fatal("handshake direction or deadline")
		}
		r.admit(link, h)
	}, r.announcement)
	if r.wholeRouter {
		r.verifySuffix22(run.Death)
	}
	r.checkRoutes()
	r.openings()
	count := len(r.grants)
	r.checkGrants(cutoff)
	t.Logf("%d control frames, %d rounds, %d local grants", len(data)+len(r.unreceived), r.last+1, count)
	if r.wholeRouter {
		t.Logf("%d without a logged receive, %d sender bytes after primary expiry", len(r.unreceived), late)
	}
}

func TestStreamTwentyOne(t *testing.T) {
	streamTrials(t, "IPVX_STREAM21", false)
}

func streamTrials(t *testing.T, env string, whole bool) {
	root := os.Getenv(env)
	if root == "" {
		t.Skipf("set %s to the twelve unpacked trial directories", env)
	}
	for _, total := range []int{706561, 1_000_000_000} {
		for _, mode := range []string{"control", "prefix7", "ackgroup"} {
			for _, source := range []int{1, 2} {
				name := fmt.Sprintf("%d-%d-%s", source, total, mode)
				t.Run(name, func(t *testing.T) {
					r := stream21{fiveReplay: fiveReplay{t: t}, src: source, total: total, wholeRouter: whole}
					r.check(filepath.Join(root, name), mode)
				})
			}
		}
	}
}

func TestStreamTwentyOneGrants(t *testing.T) {
	start := start21(4)
	at := func(index int) fiveEvent { return fiveEvent{us: start, node: 1, index: index} }
	proof := [2]fiveEvent{at(2), at(3)}
	g := grant21{at(4), start + ttl21}
	dead := fiveEvent{node: 7, us: start - 1}
	for _, item := range []struct {
		name     string
		lane     int
		grant    grant21
		proofs   [2]fiveEvent
		previous uint64
		want     bool
	}{
		{"alternate", 1, g, proof, start + 1, true},
		{"primary after death", 0, g, proof, start + 1, false},
		{"no reverse", 1, g, [2]fiveEvent{at(2), {}}, start + 1, false},
		{"late reverse", 1, g, [2]fiveEvent{at(2), at(5)}, start + 1, false},
		{"expired", 1, g, proof, start, false},
		{"extended", 1, grant21{at(4), start + ttl21 + 1}, proof, start + 1, false},
		{"closed", 1, grant21{at(6), start + ttl21}, proof, start + 1, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			if permit21(slot21{1, item.lane, 4}, item.grant, item.proofs, item.previous, at(1), at(6), dead) != item.want {
				t.Fatal("grant decision")
			}
		})
	}
}
