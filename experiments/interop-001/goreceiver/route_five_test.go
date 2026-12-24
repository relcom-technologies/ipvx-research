//go:build stacklab

package main

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func fiveJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func fiveHash(b []byte) string { d := sha256.Sum256(b); return hx(d[:]) }

// Rebuild the synthetic registry from public keys only. meshReplay.setup
// would populate the old ROUTE-003 fixture's private keys.
func (r *fiveReplay) setup(roster [][]string, seen map[string]bool) {
	t := r.t
	r.links = map[fivePair]*fiveLink{}
	r.packets = map[id]map[byte][]fiveHop{}
	r.suffixes = map[string]bool{}
	for w := range r.routes {
		r.routes[w] = map[string]fiveHop{}
	}
	var rank [43]uint64
	profile := sha256.Sum256([]byte(meshDomain + "profile"))
	s := state{sessions: map[id]session{}, profile: profile[:], nodes: map[id]pair[node]{}, edges: map[id]pair[edge]{}, policies: map[id]pair[connection]{}}
	var nodes, edges, policies [][]any
	for i, pair := range roster {
		n := i + 1
		if len(pair) != 2 {
			t.Fatal("roster width", n)
		}
		for _, k := range pair {
			b, err := hex.DecodeString(k)
			if err != nil || len(b) != 32 || zero(b) || hx(b) != k || seen[k] {
				t.Fatal("roster key", n)
			}
			seen[k] = true
		}
		owner := sha256.Sum256(fmt.Appendf(nil, "%sowner/%d", meshDomain, n))
		nodes = append(nodes, []any{n, hx(owner[:20]), 1, pair[0], pair[1], 1, role(n)})
		s.nodes[nft(uint64(n))] = stable(node{Owner: hx(owner[:20]), Epoch: 1, Signing: pair[0], Encryption: pair[1], MAC: hx(mac(n)), Roles: role(n), Status: 1})
	}
	var allowed []string
	for _, src := range []int{1, 2} {
		for lane, base := range []int{3, 23} {
			for j := range 6 {
				p := meshPath(src, base, j)
				for i := range 7 {
					a, b := p[i], p[i+1]
					r.suffixes[meshKey(p[i:])] = true
					k := meshID("edge", a, b)
					if _, ok := s.edges[k]; ok {
						continue
					}
					if src == 1 {
						r.links[fivePair{a, b}] = &fiveLink{start: 100_000 + 1_400_000*rank[b]}
						rank[b]++
					}
					cost := 1 + lane
					if i == 3 {
						cost += j
					}
					r := rule{ID: hx(k[:]), Version: 1, Status: 1, Max: 1500, Mask: 7}
					s.edges[k] = stable(edge{rule: r, From: uint64(a), To: uint64(b), Start: 1, End: 1, Cost: uint32(cost)})
					edges = append(edges, []any{r.ID, a, b, 1, 1, 1, cost, 1500, 7, 1})
					allowed = append(allowed, r.ID)
				}
			}
		}
	}
	slices.Sort(allowed)
	for _, a := range []int{1, 2} {
		k := meshID("connection", a, 3-a)
		r := rule{ID: hx(k[:]), Version: 1, Status: 1, Max: 1500, Mask: 7}
		s.policies[k] = stable(connection{rule: r, From: uint64(a), To: uint64(3 - a), Start: 1, End: 1, Limit: 7, Allowed: allowed})
		policies = append(policies, []any{r.ID, a, 3 - a, 1, 1, 1, 7, 7, 1500, 1, allowed})
	}
	byRule := func(a, b []any) int { return cmp.Compare(a[0].(string), b[0].(string)) }
	slices.SortFunc(edges, byRule)
	slices.SortFunc(policies, byRule)
	root := sha256.Sum256(fiveJSON([]any{nodes, edges, policies}))
	cp := checkpoint{Number: 1, Timestamp: epoch, Root: hx(root[:]), Block: fiveHash(append(profile[:], root[:]...))}
	facts := flags{Trusted: true, Authenticated: true, Chain: true, Consensus: true, Execution: true, Match: true, Tag: "finalized"}
	s.test = conditions{flags: facts, C: cp, L: &cp, Available: true}
	r.state = s
}

type fiveEvent struct {
	us                uint64
	node, index, peer int
	hash              string
}

// Address a non-wire action by the complete expected event excluding its
// time. Each claimed choice, delivery and omission must be consumed once.
type fiveLog struct {
	rx      []fiveEvent
	tx      map[string]fiveEvent
	actions map[string]fiveEvent
}

func (e fiveEvent) before(other fiveEvent) bool {
	return e.us < other.us || e.us == other.us && (e.node != other.node || e.index < other.index)
}

func (l *fiveLog) take(t *testing.T, n int, args ...any) fiveEvent {
	t.Helper()
	key := string(fiveJSON(append([]any{n}, args...)))
	e, ok := l.actions[key]
	if !ok {
		t.Fatal("missing report event", key)
	}
	delete(l.actions, key)
	return e
}

func fiveRead(t *testing.T, dir, name string, v any, files map[string]string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if files != nil && fiveHash(b) != files[name] {
		t.Fatal("file hash", name)
	}
	if err = json.Unmarshal(b, v); err != nil {
		t.Fatal(name, err)
	}
	return b
}

// ROUTE-005 through ROUTE-007 share the public registry, signed event format,
// Ethernet validation and application messages. Bind each report to the
// exact exercise and its local fault flag.
type routeTrial struct {
	name, flag       string
	lastUS           uint64
	maxEvents, waves int
}

func (trial routeTrial) reports(t *testing.T, dir string, s state, flags map[int]bool, files map[string]string) fiveLog {
	l := fiveLog{tx: map[string]fiveEvent{}, actions: map[string]fiveEvent{}}
	for n := 1; n <= 42; n++ {
		var report struct {
			Signature string
			Events    [][]json.RawMessage
		}
		raw := fiveRead(t, dir, fmt.Sprintf("node-%d.json", n), &report, files)
		signed := map[string]any{"checkpoint": hx(s.test.C.bytes()), "schema": trial.name + "/node/1", "node": n, "events": report.Events, trial.flag: flags[n]}
		sig, err := hex.DecodeString(report.Signature)
		key := unhex(s.nodes[nft(uint64(n))].original.Signing)
		if err != nil || hx(sig) != report.Signature || !ed25519.Verify(key, append([]byte("IPvX/"+trial.name+"/report\x00"), fiveJSON(signed)...), sig) {
			t.Fatal("report identity or signature", n)
		}
		signed["signature"] = report.Signature
		if !bytes.Equal(raw, append(fiveJSON(signed), '\n')) || len(report.Events) > trial.maxEvents {
			t.Fatal("report encoding", n)
		}
		var last uint64
		for i, row := range report.Events {
			e := fiveEvent{node: n, index: i}
			var op string
			if len(row) < 2 || json.Unmarshal(row[0], &e.us) != nil || json.Unmarshal(row[1], &op) != nil ||
				e.us == 0 || e.us < last || e.us > trial.lastUS {
				t.Fatal("event order", n, i)
			}
			last = e.us
			if op != "tx" && op != "rx" {
				k := string(fiveJSON(append([]json.RawMessage{fiveJSON(n)}, row[1:]...)))
				if _, ok := l.actions[k]; ok {
					t.Fatal("repeated action", k)
				}
				l.actions[k] = e
				continue
			}
			if len(row) != 4 || json.Unmarshal(row[2], &e.peer) != nil || json.Unmarshal(row[3], &e.hash) != nil || e.peer < 1 || e.peer > 42 {
				t.Fatal("link event", n, i)
			}
			if op == "rx" {
				l.rx = append(l.rx, e)
				continue
			}
			if _, ok := l.tx[e.hash]; ok {
				t.Fatal("repeated transmission", n, i)
			}
			l.tx[e.hash] = e
		}
	}
	// Node order then local event order already break ties.
	slices.SortStableFunc(l.rx, func(a, b fiveEvent) int { return cmp.Compare(a.us, b.us) })
	return l
}

type fiveHop struct {
	*frame
	tx, rx fiveEvent
}

type fivePair [2]int

type fiveLink struct {
	hello []byte
	start uint64
	last  fiveHop
}

type fiveReplay struct {
	t *testing.T
	state
	fiveLog
	quiet    map[int]bool
	links    map[fivePair]*fiveLink
	suffixes map[string]bool
	routes   []map[string]fiveHop
	packets  map[id]map[byte][]fiveHop
	seen     map[id]bool
}

var fiveWaves = []uint64{4_000_000, 7_650_000, 11_250_000}

func (r *fiveReplay) fresh(x id) {
	if x == (id{}) || r.seen[x] {
		r.t.Fatal("empty or reused nonce or session")
	}
	r.seen[x] = true
}

func (r *fiveReplay) connect(h fiveHop) {
	t := r.t
	a, b := h.tx.node, h.rx.node
	if h.kind == 2 {
		a, b = b, a
	}
	link := r.links[fivePair{a, b}]
	if link == nil || h.rx.us > 3_900_000 {
		t.Fatal("handshake direction or deadline", a, b)
	}
	r.admit(link, h)
}

func (r *fiveReplay) admit(link *fiveLink, h fiveHop) {
	t := r.t
	a, b := h.tx.node, h.rx.node
	if h.kind == 1 {
		if link.last.frame != nil || h.tx.us < link.start || h.tx.us > link.start+250_000 || id(h.b) != nft(uint64(a)) {
			t.Fatal("HELLO", a, b)
		}
		r.fresh(id(h.b[40:]))
	} else {
		prev := link.last
		if prev.frame == nil || prev.kind+1 != h.kind || !prev.rx.before(h.tx) || h.expires != epoch+200 {
			t.Fatal("handshake order", a, b)
		}
		if h.kind == 2 {
			r.hello = prev.b
			r.fresh(id(h.b[112:]))
		} else {
			r.challenge = prev.b
			r.hello = link.hello
			r.fresh(h.session)
		}
	}
	if r.handshake(h.frame) != "" || r.valid(h.frame, 0) != "" {
		t.Fatal("handshake authentication", a, b)
	}
	if _, why := r.admission(h.frame); why != "" {
		t.Fatal("handshake policy", why)
	}
	if h.kind == 1 {
		link.hello = h.b
	}
	if h.kind == 3 {
		r.sessions[h.session] = session{ID: hx(h.session[:]), Transcript: hx(h.b[:248]), Expiry: h.expires}
	}
	link.last = h
}

func (r *fiveReplay) advertise(h fiveHop) {
	t := r.t
	w := slices.IndexFunc(fiveWaves, func(start uint64) bool { return h.tx.us >= start && h.rx.us <= start+1_000_000 })
	if w < 0 || h.expires != h.issued+30 || w == 1 && r.quiet[h.tx.node] {
		t.Fatal("route export window")
	}
	r.recordRoute(h, w, fiveWaves[w])
}

func (r *fiveReplay) recordRoute(h fiveHop, w int, start uint64) {
	t := r.t
	path := []byte{byte(h.rx.node)}
	for _, n := range h.path {
		path = append(path, n[31])
	}
	routes := r.routes[w]
	if routes[string(path)].frame != nil {
		t.Fatal("repeated path", path)
	}
	if len(path) == 2 {
		if path[1] > 2 || h.tx.us > start+250_000 || h.issued != epoch+h.tx.us/1_000_000 {
			t.Fatal("route origin")
		}
		r.fresh(id(h.b[120:]))
	} else {
		prev := routes[string(path[1:])]
		sigs := func(f *frame) []byte { return f.b[len(f.b)-64*(len(f.path)+1) : len(f.b)-64] }
		if prev.frame == nil || !prev.rx.before(h.tx) || !bytes.Equal(h.b[120:168], prev.b[120:168]) || !bytes.Equal(sigs(h.frame)[64:], sigs(prev.frame)) {
			t.Fatal("route suffix", path)
		}
	}
	routes[string(path)] = h
}

// Enumerate distinct expected suffixes on the mesh, including each omitted
// export keyed by the hash of the accepted input, never a synthetic output.
func (r *fiveReplay) checkRoutes() {
	for w, routes := range r.routes {
		count := 0
		for key := range r.suffixes {
			// A suppressed export cuts off every longer path with that suffix.
			in := routes[key[1:]].rx
			if len(key) > 2 && in.node == 0 {
				continue
			}
			if w == 1 && r.quiet[int(key[1])] {
				omit := r.take(r.t, int(key[1]), "omit", int(key[0]), in.hash)
				if !in.before(omit) || omit.us > fiveWaves[w]+1_000_000 {
					r.t.Fatal("omission order")
				}
				continue
			}
			if routes[key].frame == nil {
				r.t.Fatal("missing route", w, []byte(key))
			}
			count++
		}
		if len(routes) != count {
			r.t.Fatal("extra route", w)
		}
	}
}

func (r *fiveReplay) replay(data []observation, connect, advertise func(fiveHop)) {
	t := r.t
	last := map[fivePair]fiveEvent{}
	// A replacement session starts fresh sequence numbers in both directions.
	type direction struct {
		session id
		sender  int
	}
	seq := map[direction]uint64{}
	for i, o := range data {
		rx := r.rx[i]
		tx, ok := r.tx[rx.hash]
		delete(r.tx, rx.hash)
		k := fivePair{rx.peer, rx.node}
		if !ok || tx.node != rx.peer || tx.peer != rx.node || !tx.before(rx) ||
			o.us != epoch*1_000_000+rx.us || fiveHash(o.raw) != rx.hash ||
			last[k].node != 0 && !last[k].before(tx) {
			t.Fatal("tap or link order", i)
		}
		last[k] = tx
		f, why := decode(o.raw, r.profile)
		if why != "" || f.kind > 6 || !bytes.Equal(f.srcMAC, mac(tx.node)) || f.kind != 1 && !bytes.Equal(f.dstMAC, mac(rx.node)) {
			t.Fatal("wire", i, why)
		}
		h := fiveHop{f, tx, rx}
		r.local = nft(uint64(rx.node))
		r.test.Now = epoch + rx.us/1_000_000
		if f.kind <= 3 {
			connect(h)
			continue
		}
		d := direction{f.session, tx.node}
		seq[d]++
		a, b, expiry, code := r.envelope(f)
		if code != "" || f.seq != seq[d] || r.valid(f, expiry) != "" || r.member(f.sender, a, nil, 0) != "" || r.member(r.local, b, nil, 0) != "" ||
			!r.neighbors(f.sender, r.local) || r.path(f) != "" {
			t.Fatal("signature, sequence or policy", i, code)
		}
		if f.kind == 4 {
			advertise(h)
			continue
		}
		msg := id(f.b[240:])
		if r.packets[msg] == nil {
			r.packets[msg] = map[byte][]fiveHop{}
		}
		r.packets[msg][f.kind] = append(r.packets[msg][f.kind], h)
	}
	if len(r.tx) != 0 || len(r.sessions) != 52 {
		t.Fatal("unpaired transmission or missing session")
	}
}

// A refreshed route can overlap a previous copy. Count each node sequence
// once, using the five-second local lifetime at the worker's actual choice.
func (r *fiveReplay) best(at fiveEvent) (string, int, int) {
	live := map[string]bool{}
	best, cost := "", 0
	for _, routes := range r.routes {
		for p, h := range routes {
			if len(p) != 8 || int(p[0]) != at.node || !h.rx.before(at) || at.us > h.rx.us+5_000_000 {
				continue
			}
			live[p] = true
			sum := 0
			for i := range 7 {
				sum += int(r.edges[meshID("edge", int(p[i]), int(p[i+1]))].original.Cost)
			}
			if best == "" || sum < cost || sum == cost && p < best {
				best, cost = p, sum
			}
		}
	}
	return best, cost, len(live)
}

// Check the public request commitment and both signed delivery claims.
// Opaque ciphertext never establishes the plaintext without endpoint keys.
func (r *fiveReplay) exchange(src, j int, when uint64, base, cost, count int) {
	r.exchangeLane(src, j, when, base, 0, cost, count)
}

func (r *fiveReplay) exchangeLane(src, j int, when uint64, base, lane, cost, count int) {
	t := r.t
	msg := sha256.Sum256(append([]byte("IPvX/ROUTE-005/message\x00"), byte(src), byte(j)))
	body := make([]byte, 208)
	for i := range body {
		body[i] = byte((i + 17*src + 11*j) % 251)
	}
	rh := sha256.Sum256(body)
	var last fiveEvent
	for _, kind := range []byte{5, 6} {
		a, disposition := src, "NEW"
		if kind == 6 {
			a, disposition = 3-src, "RECEIPT"
			// Phase one, zero result length and SHA-256 of the empty result.
			body = make([]byte, 138)
			body[31], body[96] = byte(src), 1
			copy(body[32:], msg[:])
			copy(body[64:], rh[:])
			empty := sha256.Sum256(nil)
			copy(body[106:], empty[:])
		}
		path := []int{}
		if count > 0 {
			path = meshPath(a, base, lane)
		}
		at := r.take(t, a, "choose", j, kind, path, cost, count)
		best, price, n := r.best(at)
		if best != meshKey(path) || price != cost || n != count || at.us < when ||
			kind == 5 && at.us > when+250_000 || kind == 6 && !last.before(at) {
			t.Fatal("route choice", src, j, kind)
		}
		if count == 0 {
			return
		}
		hops := r.packets[msg][kind]
		if len(hops) != 7 {
			t.Fatal("missing or repeated packet", src, j, kind)
		}
		first := hops[0]
		if id(first.b[304:]) != rh || len(first.ciphertext) != len(body)+16 ||
			first.issued != epoch+at.us/1_000_000 || first.expires != first.issued+60 {
			t.Fatal("packet binding", src, j, kind)
		}
		r.fresh(id(first.b[272:]))
		r.fresh(id(first.enc))
		last = at
		for i, h := range hops {
			if !last.before(h.tx) || h.tx.node != path[i] || h.rx.node != path[i+1] ||
				int(h.hop[40]) != i || !bytes.Equal(h.immutable, first.immutable) {
				t.Fatal("packet transit", src, j, kind, i)
			}
			last = h.rx
		}
		got := r.take(t, 3-a, "deliver", j, kind, fiveHash(body), disposition)
		if !last.before(got) || got.us > when+750_000 {
			t.Fatal("delivery order or deadline", src, j, kind)
		}
		last = got
	}
	delete(r.packets, msg)
}

func (r *fiveReplay) read(trial routeTrial, dir, mode string, flags map[int]bool, keys map[string]bool) []observation {
	t := r.t
	var supervisor struct {
		Schema, Mode   string
		Frames, Octets int
		Files          map[string]string
	}
	fiveRead(t, dir, "report.json", &supervisor, nil)
	files := supervisor.Files
	if supervisor.Schema != trial.name+"/supervisor/1" || supervisor.Mode != mode || len(files) != 44 {
		t.Fatal("supervisor report")
	}
	var boot struct {
		Roster [][]string
	}
	raw := fiveRead(t, dir, "bootstrap.json", &boot, files)
	setup := map[string]any{"schema": trial.name + "/setup/1", "mode": mode, "roster": boot.Roster}
	if !bytes.Equal(raw, append(fiveJSON(setup), '\n')) || len(boot.Roster) != 42 {
		t.Fatal("bootstrap")
	}
	r.routes = make([]map[string]fiveHop, trial.waves)
	r.setup(boot.Roster, keys)
	r.fiveLog = trial.reports(t, dir, r.state, flags, files)
	count := len(r.rx)
	digest := files["frames.pcap"]
	if d, err := hex.DecodeString(digest); err != nil || len(d) != 32 || hx(d) != digest || supervisor.Frames != count {
		t.Fatal("capture identity or count")
	}
	data := readObservations(t, filepath.Join(dir, "frames.pcap"), digest, count)
	octets := 0
	for _, o := range data {
		octets += len(o.raw)
	}
	if octets != supervisor.Octets {
		t.Fatal("octets")
	}
	return data
}

func TestEthernetRouteFive(t *testing.T) {
	keys := map[string]bool{}
	seen := map[id]bool{}
	for i, mode := range []string{"full", "primary", "both"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join("..", "..", "route-005", "evidence", mode)
			trial := routeTrial{"ROUTE-005", "quiet", 18_399_999, 512, 3}
			r := fiveReplay{t: t, quiet: map[int]bool{3: i >= 1, 23: i == 2}, seen: seen}
			data := r.read(trial, dir, mode, r.quiet, keys)
			if len(data) != []int{648, 609, 542}[i] {
				t.Fatal("capture count")
			}
			r.replay(data, r.connect, r.advertise)
			r.checkRoutes()
			for j, when := range []uint64{5_450_000, 10_400_000, 12_950_000, 17_750_000} {
				for src := 1; src <= 2; src++ {
					base, cost, count := 3, 7, 12
					if j == 1 && r.quiet[3] {
						base, cost, count = 23, 14, 6
					}
					if j == 3 || j == 1 && r.quiet[23] {
						cost, count = 0, 0
					}
					r.exchange(src, j, when, base, cost, count)
				}
			}
			if len(r.packets) != 0 || len(r.actions) != 0 {
				t.Fatal("unaccounted packet or report action")
			}
		})
	}
}
