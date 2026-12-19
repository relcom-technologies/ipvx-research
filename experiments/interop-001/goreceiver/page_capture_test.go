//go:build stacklab

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

const pageDigest = "19fa8e0887596976fd5aa94216171aa2a42754756fe85a5f309352ab1dad3ed8"

type pageTrial struct {
	SHA256    string
	Decisions struct {
		Case, Request, SHA256      string
		Bytes, Delivered, Receipts int
	}
}

// Reuse the verified STACK-013 handshake and B's route. Only this test
// loads the published BOOTSTRAP-004 fixture keys for the two endpoints.
func pageViews(t *testing.T, p names.BootTrust, h names.LinkHead, data []observation, seen map[id]bool) map[int]*state {
	t.Helper()
	replayGate(t, "content", "", p, h, data[:8], seen)
	cp := checkpoint{Number: h.Height, Timestamp: h.Time, Block: hx(h.Identity[:]), Root: hx(h.State[:])}
	views := map[int]*state{4: (&actor{n: 4, ms: 10000, trust: p}).initial(h, cp)}
	for _, n := range []int{1, 2} {
		seed := sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-004/test\x00encryption"), byte(n)))
		key, err := ecdh.X25519().NewPrivateKey(seed[:])
		if err != nil || !bytes.Equal(key.PublicKey().Bytes(), h.Keys[n-1][1][:]) {
			t.Fatal("D2 endpoint key", n, err)
		}
		views[n] = (&actor{n: n, ms: 10000, trust: p, encryption: key}).initial(h, cp)
		confirm, code := decode(data[3*n-1].raw, p.Profile[:])
		if code != "" || confirm.kind != 3 {
			t.Fatal("session confirmation", n, code)
		}
		for _, peer := range []int{4, n} {
			views[peer].sessions[confirm.session] = session{ID: hx(confirm.session[:]), Transcript: hx(confirm.b[:248]), Expiry: confirm.expires}
		}
	}
	// Rebuild the per-direction sequence floors from B's signed route.
	for i, dst := range []int{4, 1} {
		if result, code := views[dst].receive(data[6+i].raw); code != "" || result != "CACHE_ROUTE" {
			t.Fatal("route admission", dst, code)
		}
	}
	return views
}

func replayPage(t *testing.T, views map[int]*state, data []observation, seen map[id]bool, html []byte, name string, report pageTrial) [16]byte {
	t.Helper()
	const now = epoch + 10
	pos := 8
	fresh := func(x id) {
		t.Helper()
		if x == (id{}) || seen[x] {
			t.Fatal("repeated or zero identifier", pos)
		}
		seen[x] = true
	}
	next := func(a, b int, kind byte, seq uint64, action string) *frame {
		t.Helper()
		s := views[b]
		raw := data[pos].raw
		if data[pos].us <= data[pos-1].us {
			t.Fatal("capture clock", pos)
		}
		pos++
		f, code := decode(raw, s.profile)
		if code != "" || f.kind != kind || f.seq != seq || f.issued != now ||
			!bytes.Equal(f.srcMAC, mac(a)) || !bytes.Equal(f.dstMAC, mac(b)) {
			t.Fatal("unexpected hop", pos, code)
		}
		bad := bytes.Clone(raw)
		bad[len(bad)-1] ^= 1
		if _, reason := s.receive(bad); reason != auth {
			t.Fatal("altered link signature", pos, reason)
		}
		if result, reason := s.receive(raw); result != action || reason != "" {
			t.Fatal("admission", pos, result, reason)
		}
		if _, reason := s.receive(raw); reason != "SESSION_REPLAY" {
			t.Fatal("repeated hop", pos, reason)
		}
		s.test.Now = f.expires + 1
		if s.valid(f, s.sessions[f.session].Expiry) != "EXPIRED" {
			t.Fatal("accepted after expiry", pos)
		}
		s.test.Now = now
		return f
	}
	origin := next(1, 4, 4, 1, "CACHE_ROUTE")
	extension := next(4, 2, 4, 1, "CACHE_ROUTE")
	if !slices.Equal(origin.path, []id{nft(1)}) || !slices.Equal(extension.path, []id{nft(4), nft(1)}) ||
		origin.expires != now+30 || !bytes.Equal(origin.b[120:168], extension.b[120:168]) ||
		!bytes.Equal(origin.b[212:276], extension.b[356:420]) {
		t.Fatal("signed reverse route")
	}
	fresh(id(origin.b[120:]))

	seq := map[int]uint64{1: 1, 2: 1}
	packet := func(src, dst int, kind byte, forward bool) (*frame, []byte) {
		t.Helper()
		seq[src]++
		f := next(src, 4, kind, seq[src], "FORWARD")
		if f.expires != now+60 || f.hop[40] != 0 || !slices.Equal(f.path, []id{nft(uint64(src)), nft(4), nft(uint64(dst))}) {
			t.Fatal("path or lifetime", pos)
		}
		fresh(id(f.b[272:]))
		fresh(id(f.enc))
		if forward {
			out := next(4, dst, kind, seq[src], "DELIVER")
			if out.hop[40] != 1 || !bytes.Equal(f.immutable, out.immutable) {
				t.Fatal("changed relay output", pos)
			}
		}
		// In cut, inspect the last ingress with the public test key without
		// manufacturing an egress or applying a delivery at B.
		s := views[dst]
		plain, code := s.open(f)
		if code != "" || s.content(f, plain) != "" {
			t.Fatal("encrypted content", pos, code)
		}
		bad := *f
		bad.ciphertext = bytes.Clone(f.ciphertext)
		bad.ciphertext[0] ^= 1
		if _, reason := s.open(&bad); reason != invalid {
			t.Fatal("altered ciphertext", pos, reason)
		}
		if kind == 5 {
			fresh(id(f.b[240:]))
			if id(f.b[240:]) != messageID(plain) {
				t.Fatal("DATA message", pos)
			}
		} else {
			empty := *s
			empty.outbox = nil
			if empty.content(f, plain) != "UNKNOWN" {
				t.Fatal("receipt without matching request", pos)
			}
		}
		return f, plain
	}

	_, request := packet(2, 1, 5, true)
	if len(request) != 80 || zero(request[8:24]) {
		t.Fatal("request shape")
	}
	token := [16]byte(request[8:])
	body := []byte("one.lab/")
	expected := append(add16([]byte("IXT1\x01\x00"), len(body)), token[:]...)
	expected = addID(add64(add64(expected, 0), uint64(len(body))), sha256.Sum256(body))
	if !bytes.Equal(request, append(expected, body...)) {
		t.Fatal("request datagram")
	}
	s := &stream{sender: true, token: token, total: len(html), hash: sha256.Sum256(html), data: html, window: 1,
		sent: map[int]flight{}, completed: map[id]completedRequest{}, acked: map[int]bool{}}
	server := actor{n: 1, stream: s, view: views[1]}
	var received []byte
	for s.base < len(html) {
		offset := s.base
		blocked := name == "cut" && offset == chunk
		f, part := packet(1, 2, 5, !blocked)
		if !bytes.Equal(part, s.part(offset)) {
			t.Fatal("wrong chunk", offset)
		}
		if blocked {
			break
		}
		received = append(received, part[72:]...)
		s.sent[offset] = flight{attempts: 1}
		server.view.outbox = []sent{{Source: 1, Destination: 2, Message: hx(f.b[240:272]), Hash: hx(f.b[304:336])}}
		receipt, ack := packet(2, 1, 6, true)
		server.acknowledge(id(receipt.b[240:]), ack)
		if s.base != len(received) || len(server.view.outbox) != 0 {
			t.Fatal("receipt progress", offset)
		}
	}
	d := report.Decisions
	if pos != len(data) || (name == "cut" && len(received) != chunk) || (name == "page" && !bytes.Equal(received, html)) ||
		d.Case != name || d.Request != hx(token[:]) || d.Bytes != len(html) || d.SHA256 != pageDigest ||
		d.Delivered != len(s.completed) || d.Receipts != len(s.completed) {
		t.Fatal("page or receipt summary")
	}
	return token
}

func pinnedPage(t *testing.T) []byte {
	t.Helper()
	html, err := os.ReadFile(filepath.Join("..", "..", "content-001", "page.html"))
	sum := sha256.Sum256(html)
	if err != nil || len(html) != 4788 || hx(sum[:]) != pageDigest {
		t.Fatal("pinned document", err)
	}
	return html
}

func checkPageCapture(t *testing.T, p names.BootTrust, h names.LinkHead, seen map[id]bool, html []byte, dir, name string, row pageTrial) [16]byte {
	t.Helper()
	if b, err := hex.DecodeString(row.SHA256); err != nil || len(b) != sha256.Size || hx(b) != row.SHA256 {
		t.Fatal("capture digest")
	}
	count := map[string]int{"cut": 17, "page": 164}[name]
	data := readObservations(t, filepath.Join(dir, name+".pcap"), row.SHA256, count)
	views := pageViews(t, p, h, data, seen)
	return replayPage(t, views, data, seen, html, name, row)
}

func TestEthernetPageReplay(t *testing.T) {
	html := pinnedPage(t)
	p, h := gateCheckpoint(t)
	seen := map[id]bool{}
	for _, worker := range []string{"python", "go"} {
		dir := filepath.Join("..", "..", "content-001", "evidence", worker)
		raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
		var report struct{ Cases map[string]pageTrial }
		if err != nil || json.Unmarshal(raw, &report) != nil || len(report.Cases) != 2 {
			t.Fatal("page report", worker, err)
		}
		for _, name := range []string{"cut", "page"} {
			if !t.Run(worker+"/"+name, func(t *testing.T) {
				checkPageCapture(t, p, h, seen, html, dir, name, report.Cases[name])
			}) {
				return
			}
		}
	}
}

// Each CONTENT-002 action has its own capture and delivery directory.
// Check the request ID decrypted from the wire across all six actions.
func TestEthernetNavigationReplay(t *testing.T) {
	html := pinnedPage(t)
	p, h := gateCheckpoint(t)
	seen := map[id]bool{}
	requests := map[[16]byte]bool{}
	for _, worker := range []string{"python", "go"} {
		for _, step := range []struct{ action, name string }{
			{"first", "page"}, {"interrupted", "cut"}, {"reopened", "page"},
		} {
			if !t.Run(worker+"/"+step.action, func(t *testing.T) {
				dir := filepath.Join("..", "..", "content-002", "evidence", worker, step.action)
				raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
				var report struct {
					Worker string
					Cases  map[string]pageTrial
				}
				if err != nil || json.Unmarshal(raw, &report) != nil || report.Worker != worker || len(report.Cases) != 1 {
					t.Fatal("navigation report", err)
				}
				files, err := filepath.Glob(filepath.Join(dir, "*.pcap"))
				if err != nil || len(files) != 1 || files[0] != filepath.Join(dir, step.name+".pcap") {
					t.Fatal("expected one capture per action", files, err)
				}
				token := checkPageCapture(t, p, h, seen, html, dir, step.name, report.Cases[step.name])
				if requests[token] {
					t.Fatal("reused navigation request")
				}
				requests[token] = true

				path := filepath.Join(dir, "received.html")
				info, err := os.Lstat(path)
				if step.name == "cut" {
					if !os.IsNotExist(err) {
						t.Fatal("unexpected output after interrupted request", err)
					}
					return
				}
				if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(html)) {
					t.Fatal("missing or invalid page output", err)
				}
				if output, err := os.ReadFile(path); err != nil || !bytes.Equal(output, html) {
					t.Fatal("page output mismatch", err)
				}
			}) {
				return
			}
		}
	}
}
