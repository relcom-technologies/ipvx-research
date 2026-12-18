package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Tests may export the request with the standard-library Python kit.
// The receiver binary itself reads only stdin and has no comparator.
func fixture(t *testing.T) (*request, []byte) {
	t.Helper()
	filename := os.Getenv("IPVX_REQUEST")
	if filename == "" {
		filename = filepath.Join(t.TempDir(), "request.json")
		if err := exec.Command("python3", "-I", "-S", "-B", "../kit.py", "export", filename).Run(); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	r, err := readInput(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return r, raw
}

func TestInputBinding(t *testing.T) {
	_, raw := fixture(t)
	for _, bad := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), ' '), make([]byte, 1000001)} {
		var out bytes.Buffer
		if evaluate(bytes.NewReader(bad), &out) == nil || out.Len() != 0 {
			t.Fatal("accepted different fixture")
		}
	}
	var one, two bytes.Buffer
	if evaluate(bytes.NewReader(raw), &one) != nil || evaluate(bytes.NewReader(raw), &two) != nil || !bytes.Equal(one.Bytes(), two.Bytes()) {
		t.Fatal("output instability")
	}
	var r report
	if json.Unmarshal(one.Bytes(), &r) != nil || r.Digest != requestDigest || len(r.Answers) != 91 {
		t.Fatal("report shape")
	}
}

func check(t *testing.T, s *state, raw []byte, action, code string) {
	t.Helper()
	a, c := s.receive(raw)
	if a != action || c != code {
		t.Fatalf("got %q %q, want %q %q", a, c, action, code)
	}
}

func TestFrameBoundaries(t *testing.T) {
	r, _ := fixture(t)
	accepted, changes, cuts := 0, 0, 0
	for _, tc := range r.Cases {
		if tc.Kind != "BCP" {
			continue
		}
		s, err := r.prepare(tc)
		if err != nil {
			t.Fatal(err)
		}
		frame := unhex(tc.Ethernet)
		// A negative input can contain an entire valid frame plus junk.
		// Only proper prefixes of accepted frames must always fail.
		if _, why := s.receive(frame); why != "" {
			continue
		}
		accepted++
		for n := 0; n < len(frame); n++ {
			part := bytes.Clone(frame[:n])
			if n >= 24 {
				binary.BigEndian.PutUint16(part[22:], uint16(n-14))
			}
			if _, why := decode(part, s.profile); why == "" {
				t.Fatalf("accepted shortened case %d at %d", tc.ID, n)
			}
			cuts++
		}
		for j := range frame {
			frame[j] ^= 1
			if _, why := s.receive(frame); why == "" {
				t.Fatalf("accepted changed case %d at %d", tc.ID, j)
			}
			frame[j] ^= 1
			changes++
		}
	}
	if accepted != 14 {
		t.Fatalf("accepted %d", accepted)
	}
	t.Logf("%d truncated frames and %d changes to accepted frames rejected", cuts, changes)
}

func TestTrailingByte(t *testing.T) {
	r, _ := fixture(t)
	tc := r.Cases[4]
	s, err := r.prepare(tc)
	if err != nil {
		t.Fatal(err)
	}
	raw := unhex(tc.Ethernet)
	check(t, s, raw, "", malformed)
	if !bytes.Equal(raw[:len(raw)-1], unhex(r.Cases[42].Ethernet)) {
		t.Fatal("expected the complete valid packet followed by one byte")
	}
	check(t, s, raw[:len(raw)-1], "FORWARD", "")
}

func TestStateAndPolicyIsolation(t *testing.T) {
	r, _ := fixture(t)
	tc := r.Cases[43]
	raw := unhex(tc.Ethernet)
	policyID := hex.EncodeToString(raw[58+184 : 58+216])
	for _, patch := range []string{
		`{"status":2}`,
		`{"max_hops":0}`,
		`{"max_ciphertext":1}`,
		`{"traffic_mask":0}`,
		`{"allowed_edges_hex":["0000000000000000000000000000000000000000000000000000000000000000"]}`,
	} {
		changed := tc
		changed.Assumptions = json.RawMessage(fmt.Sprintf(`{"connection_overrides":{"%s":%s}}`, policyID, patch))
		s, err := r.prepare(changed)
		if err != nil {
			t.Fatal(err)
		}
		check(t, s, raw, "", denied)
		p := s.policies[id(raw[58+184:])]
		if samePolicy(p.original, p.current) {
			t.Fatal("lost override")
		}
		pristine, err := r.prepare(tc)
		if err != nil {
			t.Fatal(err)
		}
		check(t, pristine, raw, "DELIVER", "")
	}
}

func signingKeys(t *testing.T, rawRequest []byte) map[id]ed25519.PrivateKey {
	t.Helper()
	var publicTest struct {
		Context struct {
			Nodes []struct {
				NFT  string `json:"nft_hex"`
				Seed string `json:"public_test_signing_seed_hex"`
			}
		} `json:"bcp_context"`
	}
	if err := json.Unmarshal(rawRequest, &publicTest); err != nil {
		t.Fatal(err)
	}
	keys := map[id]ed25519.PrivateKey{}
	for _, n := range publicTest.Context.Nodes {
		keys[id(unhex(n.NFT))] = ed25519.NewKeyFromSeed(unhex(n.Seed))
	}
	return keys
}

func TestFreshDelivery(t *testing.T) {
	r, rawRequest := fixture(t)
	keys := signingKeys(t, rawRequest)
	tc := r.Cases[43]
	s, err := r.prepare(tc)
	if err != nil {
		t.Fatal(err)
	}
	raw := unhex(tc.Ethernet)
	f, why := decode(raw, s.profile)
	if why != "" || f.kind != 5 {
		t.Fatal("expected data frame")
	}
	pub, err := ecdh.X25519().NewPublicKey(unhex(s.nodes[s.local].original.Encryption))
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte{0x73}, len(f.ciphertext)-16)
	hash := sha256.Sum256(plain)
	f.b[240] ^= 1
	f.b[272] ^= 2
	copy(f.b[304:], hash[:])
	seal := func() {
		t.Helper()
		ciphertext, err := hpke.Seal(recipient, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), input("hpke-info", f.header, f.info), plain)
		if err != nil {
			t.Fatal(err)
		}
		copy(f.enc, ciphertext[:32])
		copy(f.ciphertext, ciphertext[32:])
	}
	sign := func() {
		sum := sha256.Sum256(f.ciphertext)
		copy(f.b[len(f.info)+32:], sum[:])
		pos := len(f.immutable) - 64
		copy(f.immutable[pos:], ed25519.Sign(keys[f.path[0]], input("packet", f.header, f.immutable[:pos])))
		sum = sha256.Sum256(f.immutable)
		copy(f.hop[48:], sum[:])
		copy(f.hop[144:], ed25519.Sign(keys[f.sender], f.linkInput("hop")))
	}
	seal()
	sign()
	check(t, s, raw, "DELIVER", "")
	s.test.Floor = f.seq
	check(t, s, raw, "", "SESSION_REPLAY")
	s.test.Floor = 0
	f.ciphertext[0] ^= 1
	sign()
	check(t, s, raw, "", invalid)
	f.b[304] ^= 1
	seal()
	sign()
	check(t, s, raw, "", invalid)
}

func TestResponseBounds(t *testing.T) {
	r, _ := fixture(t)
	tc := r.Cases[48]
	s, err := r.prepare(tc)
	if err != nil {
		t.Fatal(err)
	}
	raw := unhex(tc.Ethernet)
	check(t, s, raw, "DELIVER", "")
	s.outbox = nil
	check(t, s, raw, "", "UNKNOWN")
	f, why := decode(raw, s.profile)
	if why != "" {
		t.Fatal(why)
	}
	content := make([]byte, 138)
	copy(content, s.local[:])
	copy(content[32:], f.b[240:272])
	copy(content[64:], f.b[304:336])
	content[96] = 1
	h := sha256.Sum256(nil)
	copy(content[106:], h[:])
	s.outbox = r.Context.Outbox
	if s.content(f, content) != "" {
		t.Fatal("received")
	}
	for i := range content {
		content[i] ^= 1
		if s.content(f, content) != invalid {
			t.Fatal("modified receipt accepted", i)
		}
		content[i] ^= 1
	}
}
