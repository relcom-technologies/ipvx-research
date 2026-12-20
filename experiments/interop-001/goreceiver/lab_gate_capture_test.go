//go:build stacklab

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

// STACK-013 uses the public INTEROP-004 port on slot S. Derive D2 and the
// three link participants from that pinned input, never from a report.
func gateCheckpoint(t *testing.T) (names.BootTrust, names.LinkHead) {
	t.Helper()
	const digest = "2aff4c155703a4716409352bc1abfdb344a4ac4aeaa6ef07fe01c82816cca1df"
	raw, err := os.ReadFile(filepath.Join("..", "..", "interop-004", "cases.json"))
	var request struct {
		Cases []struct {
			ID                 int
			Slot               byte
			Local, Policy, Old string
			Events             []struct{ Proof, Successor string }
		}
	}
	sum := sha256.Sum256(raw)
	if err != nil || hx(sum[:]) != digest || json.Unmarshal(raw, &request) != nil || len(request.Cases) != 40 {
		t.Fatal("pinned port histories", err)
	}
	c := request.Cases[31]
	if c.ID != 32 || c.Slot != 4 || len(c.Events) < 2 {
		t.Fatal("relay case")
	}
	local, old := unhex(c.Local), unhex(c.Old)
	proof, next := unhex(c.Events[1].Proof), unhex(c.Events[0].Successor)
	ids, err := names.RotateWitnesses(local, unhex(c.Policy), old, next, proof, c.Slot, epoch+10, true)
	if err != nil {
		t.Fatal("handover", err)
	}
	p, err := names.LocalBootTrust(local)
	if err != nil {
		t.Fatal(err)
	}
	// RotateWitnesses has checked the roster, IXU2 lengths and both
	// signature groups. Reconstruct the verified view for packet checks.
	keys := old[22+u16(old[20:])+3*64:]
	pair := [2][32]byte{[32]byte(keys), [32]byte(keys[32:])}
	first, err := p.NextLinkHead(old, c.Slot, pair, names.LinkHead{}, epoch)
	if err != nil || first.Identity != ids[0] || first.Time != epoch {
		t.Fatal("initial view", err)
	}
	for i := range p.Witnesses {
		p.Witnesses[i] = [32]byte(proof[148+i*32:])
	}
	h, err := p.RenewLinkHead(next, c.Slot, pair, first, epoch+10)
	if err != nil || h.Height != 2 || h.Time != epoch+9 || h.Identity != ids[1] || h.Withdrawn != 0 {
		t.Fatal("relay view", err)
	}
	return p, h
}

// PCAP timestamps order observations on the host. Signed packet times
// belong to a separate synthetic clock. No endpoint secrets are needed.
func replayGate(t *testing.T, name, pattern string, p names.BootTrust, h names.LinkHead, data []observation, seen map[id]bool) {
	t.Helper()
	const setup = epoch + 10
	cp := checkpoint{Number: h.Height, Timestamp: h.Time, Block: hx(h.Identity[:]), Root: hx(h.State[:])}
	views := map[int]*state{}
	for _, n := range []int{1, 2, 4} {
		s := (&actor{n: 4, trust: p}).initial(h, cp)
		s.local = nft(uint64(n))
		views[n] = s
	}
	fresh := func(key id) {
		t.Helper()
		if key == (id{}) || seen[key] {
			t.Fatal("repeated or empty session, nonce or packet ID")
		}
		seen[key] = true
	}
	pos := 0
	next := func(a, b int, kind byte, now uint64) *frame {
		t.Helper()
		o := data[pos]
		if pos > 0 && o.us <= data[pos-1].us {
			t.Fatal("capture clock", pos)
		}
		pos++
		s := views[b]
		s.test.Now = now
		f, why := decode(o.raw, s.profile)
		if why != "" || f.kind != kind || !bytes.Equal(f.srcMAC, mac(a)) ||
			(kind != 1 && !bytes.Equal(f.dstMAC, mac(b))) || !bytes.Equal(f.checkpoint, cp.bytes()) {
			t.Fatal("wrong hop, type or checkpoint", pos, why)
		}
		// Reject an altered signature before committing a sequence number.
		bad := bytes.Clone(o.raw)
		bad[len(bad)-1] ^= 1
		if _, code := s.receive(bad); code != auth {
			t.Fatal("altered signature", pos, code)
		}
		if kind <= 4 {
			want := [...]string{"", "PENDING_CHALLENGE", "CONFIRM_SESSION", "ADMIT_SESSION", "CACHE_ROUTE"}
			if action, code := s.receive(o.raw); code != "" || action != want[kind] {
				t.Fatal("setup", pos, code)
			}
		} else {
			// Check the public envelope at either end without attempting
			// payload decryption or inferring the local gate's decision.
			start, end, expiry, code := s.envelope(f)
			if code != "" || s.valid(f, expiry) != "" || s.member(f.sender, start, nil, 0) != "" ||
				s.member(s.local, end, nil, 0) != "" || !s.neighbors(f.sender, s.local) || s.path(f) != "" {
				t.Fatal("packet authentication or policy", pos, code)
			}
			s.test.Now = f.expires + 1
			if s.valid(f, expiry) != "EXPIRED" {
				t.Fatal("packet accepted past expiry", pos)
			}
			s.test.Now = now
		}
		if kind >= 4 {
			if _, code := s.receive(o.raw); code != "SESSION_REPLAY" {
				t.Fatal("duplicate sequence", pos, code)
			}
		}
		return f
	}

	for _, n := range []int{1, 2} {
		hello := next(4, n, 1, setup)
		if id(hello.b) != nft(4) {
			t.Fatal("HELLO identity")
		}
		fresh(id(hello.b[40:]))
		views[n].hello, views[4].hello = hello.b, hello.b
		challenge := next(n, 4, 2, setup)
		if id(challenge.b[32:]) != nft(uint64(n)) || challenge.expires != setup+200 {
			t.Fatal("challenge participant or lifetime")
		}
		fresh(id(challenge.b[112:]))
		views[n].challenge = challenge.b
		confirm := next(4, n, 3, setup)
		if !bytes.Equal(challenge.b[:280], confirm.b[:280]) {
			t.Fatal("handshake transcript")
		}
		fresh(confirm.session)
		for _, peer := range []int{4, n} {
			views[peer].sessions[confirm.session] = session{ID: hx(confirm.session[:]), Transcript: hx(confirm.b[:248]), Expiry: confirm.expires}
		}
	}
	origin := next(2, 4, 4, setup)
	extension := next(4, 1, 4, setup)
	if !slices.Equal(origin.path, []id{nft(2)}) || !slices.Equal(extension.path, []id{nft(4), nft(2)}) ||
		origin.seq != 1 || extension.seq != 1 || origin.issued != setup || origin.expires != setup+30 ||
		!bytes.Equal(origin.b[120:168], extension.b[120:168]) || !bytes.Equal(origin.b[212:276], extension.b[356:420]) {
		t.Fatal("signed route extension")
	}
	fresh(id(origin.b[120:]))
	var ingress *frame
	var sequence uint64
	for _, direction := range pattern {
		a, b, hop := 1, 4, byte(0)
		if direction == 'i' {
			sequence++
		} else {
			a, b, hop = 4, 2, 1
		}
		issued := setup
		if (strings.HasPrefix(name, "conflict-") && sequence > 2) || (name == "same-head" && sequence == 2) {
			issued++
		}
		now := issued
		if direction == 'o' && name == "limit" {
			now += 60
		}
		f := next(a, b, 5, now)
		if len(f.b)+58 != 1027 || f.issued != issued || f.expires != issued+60 || f.hop[40] != hop ||
			!slices.Equal(f.path, []id{nft(1), nft(4), nft(2)}) {
			t.Fatal("DATA shape, path or lifetime", pos)
		}
		if direction == 'i' {
			if f.seq != sequence {
				t.Fatal("ingress sequence", pos)
			}
			fresh(id(f.b[240:]))
			fresh(id(f.b[272:]))
			fresh(id(f.enc))
			ingress = f
			continue
		}
		out := uint64(1)
		if name == "same-head" {
			// The discarded output consumed number one.
			out = 2
		}
		if ingress == nil || f.seq != out || !bytes.Equal(ingress.immutable, f.immutable) {
			t.Fatal("unpaired or altered relay output", pos)
		}
		ingress = nil
	}
}

func TestEthernetGateReplay(t *testing.T) {
	p, h := gateCheckpoint(t)
	paths := []struct{ name, pattern string }{
		{"install-before", "iio"}, {"install-after", "iio"},
		{"conflict-before", "ioiiii"}, {"conflict-after", "ioiiii"},
		{"same-head", "iio"}, {"missing", "ii"}, {"expired", "ii"}, {"limit", "io"}, {"late", "i"},
	}
	seen := map[id]bool{}
	for _, worker := range []string{"python", "go"} {
		dir := filepath.Join("..", "..", "stack-013", "evidence", worker)
		body, err := os.ReadFile(filepath.Join(dir, "report.json"))
		var report struct {
			Cases map[string]struct{ SHA256 string }
		}
		if err != nil || json.Unmarshal(body, &report) != nil || len(report.Cases) != len(paths) {
			t.Fatal("gate report", worker, err)
		}
		for _, trial := range paths {
			if !t.Run(worker+"/"+trial.name, func(t *testing.T) {
				digest := report.Cases[trial.name].SHA256
				if b, err := hex.DecodeString(digest); err != nil || len(b) != sha256.Size || hx(b) != digest {
					t.Fatal("missing or malformed capture digest")
				}
				data := readObservations(t, filepath.Join(dir, trial.name+".pcap"), digest, 8+len(trial.pattern))
				replayGate(t, trial.name, trial.pattern, p, h, data, seen)
			}) {
				return
			}
		}
	}
}
