//go:build stacklab && links9 && checked9

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Each observer sees one local port, including both directions. The original
// signed CHALLENGE is public evidence for an old ROUTE even when its CONFIRM
// never arrived. Only the twoPortDevice decides which session is installed.
type checkedMessage struct {
	at   uint64
	body []byte
}

type nineEvidencePort struct {
	hellos, challenges map[id]checkedMessage
	transcripts        map[id]session
}

func (p *nineEvidencePort) init() {
	p.hellos = make(map[id]checkedMessage)
	p.challenges = make(map[id]checkedMessage)
	p.transcripts = make(map[id]session)
}

// The state copy faces the destination of this Ethernet transmission. All
// transcript references are borrowed only from the immutable task bytes.
func (p *nineEvidencePort) authenticate(s state, us uint64, from, to int, raw []byte) string {
	f, code := decode(raw, s.profile)
	if code != "" {
		return code
	}
	src, dst := nft(uint64(from)), nft(uint64(to))
	s.local, s.test.Now = dst, epoch+us/1_000_000
	if f.kind > 6 || !bytes.Equal(f.srcMAC, mac(from)) ||
		f.kind != 1 && !bytes.Equal(f.dstMAC, mac(to)) || !s.neighbors(src, dst) {
		return "wrong physical link or kind"
	}
	if f.kind == 1 {
		if id(f.b) != src {
			return "HELLO identity"
		}
	} else if f.kind <= 3 {
		// Check the signature before diagnosing missing local evidence.
		if code := s.authenticateHandshake(f); code != "" {
			return code
		}
		initiator, responder := src, dst
		if f.kind == 2 {
			initiator, responder = dst, src
		}
		if id(f.b) != initiator || id(f.b[32:]) != responder || f.expires != epoch+200 {
			return "handshake identity or expiry"
		}
		hello, ok := p.hellos[id(f.b[80:])]
		if !ok {
			return "signed reply without a local HELLO"
		}
		if f.kind == 2 && us-hello.at > 5_000_000 {
			return "expired local HELLO"
		}
		s.hello = hello.body
		if f.kind == 3 {
			challenge, ok := p.challenges[f.session]
			if !ok {
				return "signed CONFIRM without a local CHALLENGE"
			}
			if us-challenge.at > 5_000_000 {
				return "expired local CHALLENGE"
			}
			s.challenge = challenge.body
		}
	} else {
		if f.sender != src {
			return "wrong frame sender"
		}
		if _, ok := p.transcripts[f.session]; !ok {
			return "no public session transcript on this port"
		}
		// Sequence tracking belongs to the device. Never commit a floor on
		// the observer, including when a previous session is authentic.
		s.sessions, s.floors = p.transcripts, nil
		lifetime := uint64(60)
		if f.kind == 4 {
			lifetime = 30
			if len(f.path) == 1 {
				lifetime = 2
			}
		}
		if f.expires <= f.issued || f.expires-f.issued != lifetime {
			return "wrong ROUTE or packet lifetime"
		}
	}

	// Verify the ordinary BCP transcript, clock, registry and policy.
	// On routed traffic this also checks the hop, source and payload hash.
	action, code := s.receive(raw)
	if code != "" {
		return code
	}
	switch f.kind {
	case 1:
		nonce := id(f.b[40:])
		if nonce == (id{}) || p.hellos[nonce].body != nil {
			return "empty or reused HELLO nonce"
		}
		p.hellos[nonce] = checkedMessage{us, f.b}
	case 2:
		if f.session == (id{}) || p.transcripts[f.session].ID != "" {
			return "empty or repeated challenged session"
		}
		p.challenges[f.session] = checkedMessage{us, f.b}
		p.transcripts[f.session] = session{ID: hx(f.session[:]), Transcript: hx(f.b[:248]), Expiry: f.expires}
	case 5, 6:
		if action != "FORWARD" {
			return "expected a transit hop"
		}
	}
	return ""
}

// The operator supplies the public ID from a separate reviewed record.
// Recompute the binding over the supplier inputs without reading answers.
func checkedTaskID(folder string, body []byte) ([]byte, error) {
	h := sha256.New()
	add := func(raw []byte) {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(raw))))
		h.Write(raw)
	}
	for _, name := range []string{"START.md", "links.md", "registry.json", "parameters.json",
		"wire-format.json", "registry-rules.md", "policy.md"} {
		info, err := os.Lstat(filepath.Join(folder, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
			return nil, os.ErrInvalid
		}
		raw, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			return nil, err
		}
		add(raw)
	}
	add(body)
	return h.Sum(nil), nil
}

// Test a separate local copy before any state is admitted to the observer.
func checkLocalRefusals(t *testing.T, s state, us uint64, from, other, to int, raw []byte) {
	t.Helper()
	var scratch nineEvidencePort
	scratch.init()
	changed := bytes.Clone(raw)
	changed[len(changed)-1] ^= 1
	if code := scratch.authenticate(s, us, from, to, changed); code != auth {
		t.Fatal("expected signature refusal", code)
	}
	if code := scratch.authenticate(s, us, other, to, raw); code != "wrong physical link or kind" {
		t.Fatal("expected local port refusal", code)
	}
	if len(scratch.hellos) != 0 || len(scratch.transcripts) != 0 ||
		scratch.authenticate(s, us, from, to, raw) != "" {
		t.Fatal("refusal changed local evidence")
	}
}

func TestRouteNineCheckedLinks(t *testing.T) {
	src, dst := os.Getenv("IPVX_CHECKED_TASK"), os.Getenv("IPVX_CHECKED_ANSWER")
	if src == "" || dst == "" {
		t.Fatal("set IPVX_CHECKED_TASK and IPVX_CHECKED_ANSWER")
	}
	const limit = 32 << 20
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(in, limit+1))
	if closeErr := in.Close(); closeErr != nil || err != nil || len(data) > limit {
		t.Fatal("task read or size", err, closeErr)
	}
	take := func(n int) []byte {
		t.Helper()
		if n > len(data) {
			t.Fatal("truncated checked task")
		}
		part := data[:n:n]
		data = data[n:]
		return part
	}
	out := bytes.NewBuffer(nil)
	token := take(32)
	digest, err := checkedTaskID(filepath.Dir(src), data)
	if err != nil {
		t.Fatal("reading checked exercise inputs", err)
	}
	if !bytes.Equal(token, digest) || hx(token) != os.Getenv("IPVX_CHECKED_ID") {
		t.Fatal("checked exercise identifier")
	}
	out.Write(token)
	controls := false
	profile := take(32)
	keys := map[string]bool{}
	for section := range 41 {
		roster := make([][]string, 42)
		for i := range roster {
			roster[i] = []string{hx(take(32)), hx(take(32))}
		}
		r := fiveReplay{t: t}
		r.setup(roster, keys)
		if !bytes.Equal(profile, r.profile) {
			t.Fatal("wrong registry profile")
		}
		for _, node := range []int{7, 13} {
			peers, mask := [2]int{4, 13}, byte(2)
			if node == 13 {
				peers, mask = [2]int{7, 19}, 0
			}
			count := u16(take(2))
			if count < 1 || count > 1024 {
				t.Fatal("invalid local event count")
			}
			var d twoPortDevice
			var ports [2]nineEvidencePort
			var last uint64
			for i := range count {
				header := take(8)
				us := uint64(binary.BigEndian.Uint32(header))
				op, arg, size := header[4], header[5], u16(header[6:])
				if us < last || us > 27_250_000 || op > 3 || (i == 0) != (op == 0) || size > 1514 {
					t.Fatal("bad record header", section, node, i)
				}
				last = us
				raw := take(size)
				if op <= 1 {
					if size != 0 || arg != mask || d.recovery {
						t.Fatal("bad reset", section, node, i)
					}
					if op == 0 {
						for j := range ports {
							ports[j].init()
						}
					}
				} else {
					if arg > 1 {
						t.Fatal("bad port", section, node, i)
					}
					from, to := peers[arg], node
					if op == 3 {
						from, to = to, from
					}
					if !controls && op == 2 && len(raw) > 20 && raw[20] == 1 {
						checkLocalRefusals(t, r.state, us, from, peers[arg^1], to, raw)
						controls = true
					}
					if why := ports[arg].authenticate(r.state, us, from, to, raw); why != "" {
						t.Fatalf("section %d node %d event %d at %d us (%d to %d): %s", section, node, i, us, from, to, why)
					}
				}
				code := d.apply(op, arg, raw, profile)
				answer := d.answer(code)
				out.Write(answer[:])
			}
		}
	}
	if len(data) != 0 || !controls {
		t.Fatal("trailing checked task data or missing controls")
	}
	t.Log("verified local histories and separate signature and port controls")
	file, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = out.WriteTo(file)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatal("writing answer", err, closeErr)
	}
}
