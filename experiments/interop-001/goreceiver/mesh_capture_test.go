//go:build stacklab

package main

import (
	"bytes"
	"crypto/ecdh"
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

const meshDomain = "IPvX/ROUTE-003/"

func meshID(label string, a, b int) id {
	return sha256.Sum256(fmt.Appendf(nil, "%s%s/%d/%d", meshDomain, label, a, b))
}

func meshPath(src, base, j int) []int {
	p := []int{1, base, base + 1 + j/2, base + 4 + j, base + 10 + j, base + 16 + j/2, base + 19, 2}
	if src == 2 {
		slices.Reverse(p)
	}
	return p
}

type meshReplay struct {
	t      *testing.T
	data   []observation
	frames [][]int
	us     []uint64
	pos    int
	views  map[int]*state
	links  map[[2]int]bool
	routes map[string]*frame
	seen   map[id]bool
}

// The signed path in a ROUTE omits the receiving node. Include it here to
// distinguish all 136 advertisements, even fan-out of an identical suffix.
func meshKey(path []int) string {
	b := make([]byte, len(path))
	for i, n := range path {
		b[i] = byte(n)
	}
	return string(b)
}

func (m *meshReplay) setup(cp checkpoint) {
	t := m.t
	t.Helper()
	profile := sha256.Sum256([]byte(meshDomain + "profile"))
	nodes := map[id]pair[node]{}
	edges := map[id]pair[edge]{}
	policies := map[id]pair[connection]{}
	for n := 1; n <= 42; n++ {
		seed := func(label string) id {
			return sha256.Sum256(fmt.Appendf(nil, "%s%s/%d", meshDomain, label, n))
		}
		sign, enc, owner := seed("sign"), seed("encrypt"), seed("owner")
		key, err := ecdh.X25519().NewPrivateKey(enc[:])
		if err != nil {
			t.Fatal(err)
		}
		pub := ed25519.NewKeyFromSeed(sign[:]).Public().(ed25519.PublicKey)
		nodes[nft(uint64(n))] = stable(node{Owner: hx(owner[:20]), Epoch: 1, Signing: hx(pub),
			Secret: hx(enc[:]), Encryption: hx(key.PublicKey().Bytes()), MAC: hx(mac(n)), Roles: role(n), Status: 1})
	}
	m.links = map[[2]int]bool{}
	m.routes = map[string]*frame{}
	var allowed []string
	for _, src := range []int{1, 2} {
		for _, base := range []int{3, 23} {
			for j := range 6 {
				p := meshPath(src, base, j)
				for k := range 7 {
					a, b := p[k], p[k+1]
					m.routes[meshKey(p[k:])] = nil
					if src == 1 {
						m.links[[2]int{a, b}] = false
					}
					key := meshID("edge", a, b)
					if _, ok := edges[key]; ok {
						continue
					}
					cost := uint32(1 + (base-3)/20)
					if k == 3 {
						cost += uint32(j)
					}
					r := rule{ID: hx(key[:]), Version: 1, Status: 1, Max: 1500, Mask: 7}
					edges[key] = stable(edge{rule: r, From: uint64(a), To: uint64(b), Start: 1, End: 1, Cost: cost})
					allowed = append(allowed, r.ID)
				}
			}
		}
	}
	if len(m.routes) != 136 || len(m.links) != 52 || len(edges) != 104 {
		t.Fatal("mesh topology")
	}
	for _, a := range []int{1, 2} {
		key := meshID("connection", a, 3-a)
		r := rule{ID: hx(key[:]), Version: 1, Status: 1, Max: 1500, Mask: 7}
		policies[key] = stable(connection{rule: r, From: uint64(a), To: uint64(3 - a), Start: 1, End: 1, Limit: 7, Allowed: allowed})
	}
	// The capture checks use a synthetic trusted view at C. The time and
	// policy schedule for later withdrawals are checked by the Python replay.
	facts := flags{Trusted: true, Authenticated: true, Chain: true, Consensus: true, Execution: true, Match: true, Tag: "finalized"}
	m.views = map[int]*state{}
	for n := 1; n <= 42; n++ {
		m.views[n] = &state{local: nft(uint64(n)), profile: profile[:], nodes: nodes, edges: edges, policies: policies,
			sessions: map[id]session{}, floors: map[id]uint64{}, test: conditions{flags: facts, C: cp, L: &cp, Available: true}}
	}
}

func (m *meshReplay) fresh(x id) {
	m.t.Helper()
	if x == (id{}) || m.seen[x] {
		m.t.Fatal("zero or repeated nonce, session or packet", m.pos)
	}
	m.seen[x] = true
}

func (m *meshReplay) next(kind byte) *frame {
	t := m.t
	t.Helper()
	i := m.pos
	m.pos++
	raw, row := m.data[i].raw, m.frames[i]
	a, b := row[0], row[1]
	s := m.views[b]
	if s == nil || m.views[a] == nil || len(raw) != row[2] ||
		i > 0 && (m.data[i].us <= m.data[i-1].us || m.us[i] < m.us[i-1]) {
		t.Fatal("frame ledger or clock", m.pos)
	}
	f, why := decode(raw, s.profile)
	if why != "" || f.kind != kind || !bytes.Equal(f.srcMAC, mac(a)) || kind != 1 && !bytes.Equal(f.dstMAC, mac(b)) {
		t.Fatal("wire format or MAC", m.pos, why)
	}
	s.test.Now = epoch + m.us[i]/1_000_000
	want := [...]string{"", "PENDING_CHALLENGE", "CONFIRM_SESSION", "ADMIT_SESSION", "CACHE_ROUTE", "FORWARD", "FORWARD"}[kind]
	if kind >= 5 && f.hop[40] == 6 {
		want = "DELIVER"
	}
	// receive checks both handshake signatures and all route suffixes.
	// Each receiver has its own sequence floor per session.
	if action, code := s.receive(raw); code != "" || action != want {
		t.Fatal("admission", m.pos, action, code)
	}
	if kind >= 4 {
		if _, code := s.receive(raw); code != "SESSION_REPLAY" {
			t.Fatal("sequence replay", m.pos, code)
		}
	}
	return f
}

func (m *meshReplay) connect() {
	t := m.t
	t.Helper()
	for range 52 {
		row := m.frames[m.pos]
		a, b := row[0], row[1]
		link := [2]int{a, b}
		if used, ok := m.links[link]; !ok || used {
			t.Fatal("unexpected session link", link)
		}
		m.links[link] = true
		h := m.next(1)
		if id(h.b) != nft(uint64(a)) {
			t.Fatal("HELLO identity", link)
		}
		m.fresh(id(h.b[40:]))
		m.views[a].hello, m.views[b].hello = h.b, h.b
		ch := m.next(2)
		if id(ch.b) != nft(uint64(a)) || id(ch.b[32:]) != nft(uint64(b)) {
			t.Fatal("challenge pair", link)
		}
		m.fresh(id(ch.b[112:]))
		m.views[b].challenge = ch.b
		c := m.next(3)
		if !bytes.Equal(ch.b[:280], c.b[:280]) {
			t.Fatal("confirmation transcript", link)
		}
		m.fresh(c.session)
		for _, n := range link {
			m.views[n].sessions[c.session] = session{ID: hx(c.session[:]), Transcript: hx(c.b[:248]), Expiry: c.expires}
		}
	}
}

func (m *meshReplay) advertise() {
	t := m.t
	t.Helper()
	sigs := func(f *frame) []byte { return f.b[len(f.b)-64*(len(f.path)+1) : len(f.b)-64] }
	for i := range 136 {
		to := m.frames[m.pos][1]
		f := m.next(4)
		origin := nft(uint64(2 - i/68))
		key := []byte{byte(to)}
		for _, n := range f.path {
			key = append(key, n[31])
		}
		if old, ok := m.routes[string(key)]; !ok || old != nil || f.path[len(f.path)-1] != origin {
			t.Fatal("unexpected or repeated route", m.pos, key)
		}
		if len(f.path) > 1 {
			prev := m.routes[string(key[1:])]
			if prev == nil || !bytes.Equal(prev.b[120:168], f.b[120:168]) || !bytes.Equal(sigs(prev), sigs(f)[64:]) {
				t.Fatal("route did not extend received suffix", m.pos, key)
			}
		}
		m.routes[string(key)] = f
	}
}

func (m *meshReplay) packet(kind byte, path []int, msg id) []byte {
	t := m.t
	t.Helper()
	if m.routes[meshKey(path)] == nil {
		t.Fatal("unadvertised path", path)
	}
	var first *frame
	for i := range 7 {
		f := m.next(kind)
		if len(f.path) != 8 || int(f.hop[40]) != i || f.sender != nft(uint64(path[i])) ||
			id(f.hop[112:]) != nft(uint64(path[i+1])) {
			t.Fatal("unexpected transit", m.pos, path)
		}
		if i == 0 {
			first = f
			m.fresh(id(f.b[272:]))
			m.fresh(id(f.enc))
		} else if !bytes.Equal(first.immutable, f.immutable) {
			t.Fatal("changed immutable bytes", m.pos)
		}
	}
	plain, code := m.views[path[7]].open(first)
	if code != "" || id(first.b[240:]) != msg {
		t.Fatal("packet payload or message", m.pos, code)
	}
	return plain
}

func (m *meshReplay) transfer(src int) {
	t := m.t
	t.Helper()
	for j := range 6 {
		msg := meshID("message", src, j)
		body := make([]byte, 208)
		for i := range body {
			body[i] = byte((i + 17*src + 11*j) % 251)
		}
		if j == 0 && !bytes.Equal(m.packet(5, meshPath(src, 3, j), msg), body) {
			t.Fatal("first delivery")
		}
		if !bytes.Equal(m.packet(5, meshPath(src, 23, j), msg), body) {
			t.Fatal("backup DATA", j)
		}
		sum := sha256.Sum256(body)
		s := m.views[src]
		s.outbox = []sent{{Source: uint64(src), Destination: uint64(3 - src), Message: hx(msg[:]), Hash: hx(sum[:])}}
		receipt := m.packet(6, meshPath(3-src, 23, j), msg)
		if len(receipt) != 138 || receipt[96] != 1 {
			t.Fatal("expected phase-one receipt", j)
		}
		s.outbox = nil
	}
}

func TestEthernetMeshCapture(t *testing.T) {
	const count = 52*3 + 136 + 13*7
	cp := checkpoint{Number: 1, Timestamp: epoch,
		Block: "edee57570a2a758dbc3bd55ca6cfee23bcd737093c004cb16d3552bfc1f94d46",
		Root:  "1ab4a1ac79af450368f095077b88ef1eb7166acb8cb7d7f6069d5ff73649f642"}
	seen := map[id]bool{}
	for i, name := range []string{"a", "b"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join("..", "..", "route-003", "evidence", name)
			var report struct {
				Source, Frames, Octets int
				SHA256                 string
				Decisions              string `json:"decisions_sha256"`
			}
			raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
			if err != nil || json.Unmarshal(raw, &report) != nil || report.Source != i+1 || report.Frames != count {
				t.Fatal("mesh report", err)
			}
			if b, err := hex.DecodeString(report.SHA256); err != nil || len(b) != sha256.Size || report.SHA256 != hx(b) {
				t.Fatal("invalid capture digest")
			}
			var ledger struct {
				Checkpoint string
				Frames     [][]int
				Observed   []uint64 `json:"observed_us"`
			}
			raw, err = os.ReadFile(filepath.Join(dir, "decisions.json"))
			sum := sha256.Sum256(raw)
			if err != nil || hx(sum[:]) != report.Decisions || json.Unmarshal(raw, &ledger) != nil || len(ledger.Frames) != count ||
				len(ledger.Observed) != count || ledger.Checkpoint != hx(cp.bytes()) {
				t.Fatal("mesh decisions", err)
			}
			data := readObservations(t, filepath.Join(dir, "transfer.pcap"), report.SHA256, count)
			total := 0
			for i, row := range ledger.Frames {
				if len(row) != 3 {
					t.Fatal("frame ledger", i+1)
				}
				total += len(data[i].raw)
			}
			if total != report.Octets {
				t.Fatal("capture octets")
			}
			m := meshReplay{t: t, data: data, frames: ledger.Frames, us: ledger.Observed, seen: seen}
			m.setup(cp)
			m.connect()
			m.advertise()
			m.transfer(i + 1)
			if m.pos != count {
				t.Fatal("unused capture frames")
			}
		})
	}
}
