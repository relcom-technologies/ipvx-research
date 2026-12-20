//go:build stacklab && links9 && checked9 && updates9

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Each line contains a local history, including both sides of the two
// handshakes. All later Ethernet records are inputs to this router only.
type updateHistory struct {
	Case, Node int
	Update     string
	Events     []struct {
		US       uint64
		From, To int
		Frame    string
	}
}

func updateInput(t *testing.T, path string, limit int64) []byte {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit {
		t.Fatal("expected bounded regular input", filepath.Base(path), err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if closeErr := f.Close(); err != nil || closeErr != nil || int64(len(data)) != info.Size() {
		t.Fatal("reading updates input", err, closeErr)
	}
	return data
}

func updateBytes(t *testing.T, text string, size int) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil || len(b) != size || hx(b) != text {
		t.Fatal("invalid hex field or length")
	}
	return b
}

// Build immutable registry pairs once. Only C supplies packet identities.
// The trusted caller pins both the effective reads and their local schedule.
func updateViews(t *testing.T, data []byte) map[string]state {
	var inputs map[string]fixtureContext
	if err := json.Unmarshal(data, &inputs); err != nil || len(inputs) != 5 {
		t.Fatal("registry views", err)
	}
	views := map[string]state{}
	for _, name := range []string{"base", "enroll", "unused", "forward", "reverse"} {
		c, ok := inputs[name]
		count, height := 42, uint64(2)
		if name == "base" {
			height = 1
		} else if name == "enroll" {
			count++
		}
		if !ok || !c.Fixture || c.Online || c.Profile != inputs["base"].Profile || c.Checkpoint.Number != height ||
			len(c.Nodes) != count || len(c.Edges) != 29 || len(c.Connections) != 2 ||
			len(c.Sessions) != 0 || len(c.Outbox) != 0 {
			t.Fatal("wrong registry context", name)
		}
		updateBytes(t, c.Checkpoint.Block, 32)
		updateBytes(t, c.Checkpoint.Root, 32)
		s := state{
			profile: updateBytes(t, c.Profile, 32),
			nodes:   map[id]pair[node]{}, edges: map[id]pair[edge]{}, policies: map[id]pair[connection]{},
			test: conditions{flags: c.Finality, Available: true, C: inputs["base"].Checkpoint, L: &c.Checkpoint},
		}
		base := views["base"]
		for _, n := range c.Nodes {
			key := id(updateBytes(t, n.NFT, 32))
			number := u64(key[24:])
			if !zero(key[:24]) || number == 0 || number > uint64(count) || n.Secret != "" ||
				n.MAC != hx(mac(int(number))) {
				t.Fatal("public registration", name)
			}
			updateBytes(t, n.Owner, 20)
			updateBytes(t, n.Signing, 32)
			updateBytes(t, n.Encryption, 32)
			original := n
			if name != "base" {
				original = base.nodes[key].original // Absent at C for the additional enrollment.
			}
			s.nodes[key] = pair[node]{original, n}
		}
		for _, e := range c.Edges {
			key := id(updateBytes(t, e.ID, 32))
			original := e
			if name != "base" {
				original = base.edges[key].original
				if original.ID != e.ID {
					t.Fatal("unknown edge", name)
				}
			}
			s.edges[key] = pair[edge]{original, e}
		}
		for _, p := range c.Connections {
			key := id(updateBytes(t, p.ID, 32))
			original := p
			if name != "base" {
				original = base.policies[key].original
				if original.ID != p.ID {
					t.Fatal("unknown connection", name)
				}
			}
			for _, rule := range p.Allowed {
				if _, ok := s.edges[id(updateBytes(t, rule, 32))]; !ok {
					t.Fatal("unknown allowed edge", name)
				}
			}
			s.policies[key] = pair[connection]{original, p}
		}
		if len(s.nodes) != count || len(s.edges) != 29 || len(s.policies) != 2 {
			t.Fatal("duplicate registry entry", name)
		}
		views[name] = s
	}
	return views
}

func (h updateHistory) replay(t *testing.T, views map[string]state, out *bytes.Buffer) {
	next, ok := views[h.Update]
	if !ok || h.Update == "base" || len(h.Events) < 11 || len(h.Events) > 13 {
		t.Fatal("invalid history", h.Case, h.Node)
	}
	s := views["base"]
	s.local = nft(uint64(h.Node))
	s.sessions, s.floors = map[id]session{}, map[id]uint64{}
	peers := [2]int{4, 14}
	if h.Node == 14 {
		peers = [2]int{8, 19}
	}
	var ports [2]nineEvidencePort
	var sequence [2]byte
	var routes [2]int
	for i := range ports {
		ports[i].init()
	}
	var last uint64
	installed := false
	for i, e := range h.Events {
		if e.US < last || (e.Frame == "" && i != 0 && e.US == last) {
			t.Fatal("update must precede simultaneous traffic", h.Case, h.Node, i)
		}
		last = e.US
		s.test.Now = epoch + e.US/1_000_000
		if e.Frame == "" {
			if installed || e.From != 0 || e.To != 0 {
				t.Fatal("unexpected installation", h.Case, h.Node)
			}
			// Publish only L. The packet checkpoint, admitted sessions and
			// committed receive floors survive this local state change.
			s.nodes, s.edges, s.policies = next.nodes, next.edges, next.policies
			s.test.L, s.test.flags = next.test.L, next.test.flags
			installed = true
			continue
		}
		peer := e.From
		if e.From == h.Node {
			peer = e.To
		} else if e.To != h.Node {
			t.Fatal("unrelated frame", h.Case, h.Node)
		}
		port := 0
		if peer == peers[1] {
			port = 1
		} else if peer != peers[0] {
			t.Fatal("unexpected peer", h.Case, h.Node)
		}
		if len(e.Frame) < 116 || len(e.Frame) > 3028 {
			t.Fatal("Ethernet length", h.Case, h.Node)
		}
		raw := updateBytes(t, e.Frame, len(e.Frame)/2)
		f, code := decode(raw, s.profile)
		if code != "" || f.kind > 6 {
			t.Fatal("wire format", h.Case, h.Node, i, code)
		}
		if f.kind <= 3 {
			if f.kind != sequence[port]+1 {
				t.Fatal("handshake order", h.Case, h.Node, i)
			}
			if why := ports[port].authenticate(s, e.US, e.From, e.To, raw); why != "" {
				t.Fatal("handshake", h.Case, h.Node, i, why)
			}
			sequence[port] = f.kind
			if f.kind == 3 {
				s.sessions[f.session] = ports[port].transcripts[f.session]
			}
			continue
		}
		if len(s.sessions) != 2 || e.To != h.Node || f.sender != nft(uint64(peer)) ||
			f.path[len(f.path)-1] == s.local {
			t.Fatal("expected incoming transit traffic", h.Case, h.Node, i)
		}
		action, code := s.receive(raw)
		if code == denied && f.kind >= 5 {
			action = code
		} else if code != "" || (f.kind == 4 && action != "CACHE_ROUTE") ||
			(f.kind >= 5 && action != "FORWARD") {
			t.Fatal("unexpected receive result", h.Case, h.Node, i, action, code)
		}
		if s.floors[f.session] != f.seq {
			t.Fatal("missing receive floor", h.Case, h.Node, i)
		}
		if f.kind == 4 {
			routes[port]++
		}
		fmt.Fprintf(out, "%d %d %d %d %d %s\n", h.Case, h.Node, e.US, f.kind, s.test.L.Number, action)
	}
	if !installed || sequence != [2]byte{3, 3} || routes != [2]int{2, 2} {
		t.Fatal("incomplete local history", h.Case, h.Node)
	}
}

func TestRouteNineUpdates(t *testing.T) {
	dir, pin, dest := os.Getenv("IPVX_UPDATES_DIR"), os.Getenv("IPVX_UPDATES_ID"), os.Getenv("IPVX_UPDATES_ANSWER")
	if dir == "" && pin == "" && dest == "" {
		t.Skip("no public update task")
	}
	if dir == "" || pin == "" || dest == "" {
		t.Fatal("set IPVX_UPDATES_DIR, IPVX_UPDATES_ID and IPVX_UPDATES_ANSWER together")
	}
	registry := updateInput(t, filepath.Join(dir, "views.json"), 512<<10)
	ports := updateInput(t, filepath.Join(dir, "ports.jsonl"), 48<<20)
	hash := sha256.New()
	hash.Write(registry)
	hash.Write(ports)
	if hx(hash.Sum(nil)) != pin || ports[len(ports)-1] != '\n' {
		t.Fatal("wrong updates task or missing final LF")
	}
	views := updateViews(t, registry)
	scan := bufio.NewScanner(bytes.NewReader(ports))
	var out bytes.Buffer
	for number := 1; number <= 512; number++ {
		var updateName string
		for _, node := range []int{8, 14} {
			var h updateHistory
			if !scan.Scan() || json.Unmarshal(scan.Bytes(), &h) != nil || h.Case != number ||
				h.Node != node || (node == 14 && h.Update != updateName) {
				t.Fatal("invalid local history", number, node, scan.Err())
			}
			updateName = h.Update
			h.replay(t, views, &out)
		}
	}
	if scan.Scan() || scan.Err() != nil {
		t.Fatal("unexpected trailing data", scan.Err())
	}
	file, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = out.WriteTo(file)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatal("writing update decisions", err, closeErr)
	}
}
