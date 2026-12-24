//go:build stacklab

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

type networkReport struct {
	Source  byte   `json:"source_nft"`
	Size    int    `json:"bytes"`
	Initial string `json:"initial_checkpoint"`
	Final   string `json:"final_checkpoint"`
	Hash    string `json:"pcap_sha256"`
	Boot    struct {
		Hash string `json:"sha256"`
		Pins map[string]string
	} `json:"bootstrap"`
	Trust struct{ Witnesses []string } `json:"test_trust"`
}

func publicViews(t *testing.T, dir string) (networkReport, map[int]*state, names.LinkHead) {
	t.Helper()
	var report networkReport
	get := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if json.Unmarshal(get("report.json"), &report) != nil || len(report.Boot.Pins) != 4 || len(report.Trust.Witnesses) != 4 {
		t.Fatal("report")
	}
	p := newActor(3).trust
	for i, n := range []string{"1", "2", "3", "4"} {
		p.Witnesses[i] = [32]byte(unhex(report.Trust.Witnesses[i]))
		p.Devices[i] = [32]byte(unhex(report.Boot.Pins[n]))
	}
	boot := get("boot.pcap")
	if sha256.Sum256(boot) != id(unhex(report.Boot.Hash)) {
		t.Fatal("issuer hash")
	}
	controls, err := names.BootFrames(boot)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := p.VerifyBoot(controls, report.Source, epoch+4, true)
	if err != nil || hx(expected[0][:]) != report.Initial || hx(expected[1][:]) != report.Final {
		t.Fatal("issuer history", err)
	}
	views := map[int]*state{}
	var last names.LinkHead
	for i := range 4 {
		n := i + 1
		response := controls[2*i+1]
		keys := [2][32]byte{[32]byte(response[83:]), [32]byte(response[115:])}
		head, err := p.NextLinkHead(controls[8+i], byte(n), keys, names.LinkHead{}, epoch)
		if err != nil || head.Identity != expected[0] {
			t.Fatal("initial statement")
		}
		point := checkpoint{Number: 1, Block: report.Initial, Root: hx(head.State[:]), Timestamp: head.Time}
		// Build the public view as a relay. Never give these readers an
		// endpoint decryption key or try to open captured ciphertext.
		view := (&actor{n: 3, trust: p}).initial(head, point)
		view.local = nft(uint64(n))
		views[n] = view
		if n == 4 {
			last, err = p.NextLinkHead(controls[12], 4, keys, head, epoch+4)
			if err != nil || last.Identity != expected[1] {
				t.Fatal("withdrawal")
			}
		}
	}
	return report, views, last
}

func checkDataLinks(t *testing.T, dir string) {
	t.Helper()
	report, views, final := publicViews(t, dir)
	raw, err := os.ReadFile(filepath.Join(dir, "transfer.pcap"))
	if err != nil || len(raw) < 24 || len(raw) > 40000000 || sha256.Sum256(raw) != id(unhex(report.Hash)) {
		t.Fatal("data capture")
	}
	if hx(raw[:24]) != "d4c3b2a1020004000000000000000000ffff000001000000" {
		t.Fatal("capture format")
	}
	raw = raw[24:]
	var seen uint64
	next := func(a, b int, k byte) *frame {
		t.Helper()
		if len(raw) < 16 {
			t.Fatal("missing frame")
		}
		le := binary.LittleEndian.Uint32
		micros, n := le(raw[4:]), int(le(raw[8:]))
		stamp := uint64(le(raw))*1000000 + uint64(micros)
		if stamp < seen || micros >= 1000000 || n < 60 || n > 1514 || n != int(le(raw[12:])) || 16+n > len(raw) {
			t.Fatal("pcap order")
		}
		seen = stamp
		packet := raw[16 : 16+n]
		raw = raw[16+n:]
		s := views[b]
		f, code := decode(packet, s.profile)
		if code != "" || f.kind != k || !bytes.Equal(f.srcMAC, mac(a)) {
			t.Fatal("wrong hop", a, b, k, code)
		}
		if k <= 4 {
			if k == 4 && f.seq != s.floors[f.session]+1 {
				t.Fatal("route sequence")
			}
			if _, why := s.receive(packet); why != "" {
				t.Fatal("admission", why)
			}
		}
		return f
	}
	for _, pair := range [][2]int{{1, 3}, {3, 2}, {2, 4}, {4, 1}} {
		a, b := pair[0], pair[1]
		hello := next(a, b, 1)
		views[a].hello, views[b].hello = hello.b, hello.b
		challenge := next(b, a, 2)
		views[b].challenge = challenge.b
		confirm := next(a, b, 3)
		if challenge.session != confirm.session || !bytes.Equal(challenge.b[:280], confirm.b[:280]) {
			t.Fatal("transcript mismatch")
		}
		for _, n := range pair {
			views[n].sessions[confirm.session] = session{ID: hx(confirm.session[:]), Transcript: hx(confirm.b[:248]), Expiry: confirm.expires}
		}
	}
	for a := 1; a <= 2; a++ {
		for _, r := range []int{3, 4} {
			first := next(a, r, 4)
			second := next(r, 3-a, 4)
			if len(first.path) != 1 || len(second.path) != 2 || !bytes.Equal(first.b[212:276], second.b[356:420]) {
				t.Fatal("suffix")
			}
		}
	}
	packet := func(a, r, b int, k byte, withdrawn bool) *frame {
		t.Helper()
		var original *frame
		for i, link := range [][2]int{{a, r}, {r, b}} {
			s := views[link[1]]
			f := next(link[0], link[1], k)
			if f.seq != s.floors[f.session]+1 || f.hop[40] != byte(i) || len(f.path) != 3 || f.path[0] != nft(uint64(a)) ||
				f.path[1] != nft(uint64(r)) || f.path[2] != nft(uint64(b)) {
				t.Fatal("packet path or sequence")
			}
			start, end, expiry, code := s.envelope(f)
			if code != "" || s.valid(f, expiry) != "" || s.member(f.sender, start, nil, 0) != "" || s.member(s.local, end, nil, 0) != "" ||
				!s.neighbors(f.sender, s.local) {
				t.Fatal("bad link", code)
			}
			if withdrawn {
				if s.path(f) != denied {
					t.Fatal("withdrawn traffic")
				}
				return f
			}
			if s.path(f) != "" {
				t.Fatal("unauthorized transit")
			}
			if i == 0 {
				original = f
			} else if !bytes.Equal(original.immutable, f.immutable) {
				t.Fatal("modified transit")
			}
		}
		return original
	}
	src, dst := int(report.Source), 3-int(report.Source)
	limit := 36
	if report.Size == 1000000 {
		limit = 3908
	}
	via := 3
	for i := 1; i <= (report.Size+127)/128; i++ {
		data := packet(src, via, dst, 5, false)
		if i == limit {
			via = 4
			retry := packet(src, via, dst, 5, false)
			if id(data.b[240:]) != id(retry.b[240:]) || id(data.b[272:]) == id(retry.b[272:]) || id(data.b[304:]) != id(retry.b[304:]) {
				t.Fatal("retry")
			}
		}
		ack := packet(dst, via, src, 6, false)
		if id(data.b[240:]) != id(ack.b[240:]) || id(data.b[304:]) != id(ack.b[304:]) {
			t.Fatal("receipt binding")
		}
	}
	view := views[4]
	view.test.L = &checkpoint{Number: 2, Block: hx(final.Identity[:]), Root: hx(final.State[:]), Timestamp: final.Time}
	view.test.Now = final.Time
	key := ruleKey(int(final.Withdrawn), 3-int(final.Withdrawn))
	policy := view.policies[key]
	policy.current.Status, policy.current.Version = 2, 2
	view.policies[key] = policy
	packet(src, 4, dst, 5, true)
	if len(raw) != 0 {
		t.Fatal("traffic after withdrawal")
	}
}

func TestPublicEthernetTranscript(t *testing.T) {
	base := filepath.Join("..", "..", "stack-005", "evidence")
	for _, name := range []string{"a-r-8193", "a-s-8193", "b-r-8193", "b-s-8193"} {
		t.Run(name, func(t *testing.T) { checkDataLinks(t, filepath.Join(base, name)) })
	}
	for _, name := range []string{"a-s-1000000", "b-r-1000000"} {
		t.Run(name, func(t *testing.T) {
			publicViews(t, filepath.Join(base, name))
			if path := os.Getenv("IPVX_LARGE_CAPTURES"); path != "" {
				checkDataLinks(t, filepath.Join(path, name))
			}
		})
	}
}
