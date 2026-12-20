//go:build stacklab

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

// Only the trusted test input in the trial directory supplies the roots.
// The report repeats some values for comparison. An optional capture
// directory can supply the long data trace, never a new local file.
type localReport struct {
	Profile, Fault string
	Languages      map[string]string
	LocalHash      string `json:"local_sha256"`
	SourceHash     string `json:"source_sha256"`
	Statements     map[string]struct {
		NFT               byte
		Stream, Signature string
	} `json:"endpoint_statements"`
	expected *stream
}

var localTrials = []string{
	"a-r-carrier-8193", "b-s-silent-8193", "a-s-silent-8193", "b-r-carrier-8193",
	"a-r-carrier-1000000", "b-s-silent-1000000",
}

func TestEthernetLocalReplay(t *testing.T) {
	reviewMatrix(t, "STACK-010", "IPVX_LOCAL_CAPTURES")
}

func trialPins(t *testing.T, dir string) (names.BootTrust, []byte) {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "local.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 313))
	if err != nil {
		t.Fatal(err)
	}
	p, err := names.LocalBootTrust(raw)
	if err != nil {
		t.Fatal("local pins", err)
	}
	return p, raw
}

func localIssuer(t *testing.T, dir string, r liveReport) names.BootTrust {
	t.Helper()
	p, _ := checkedLocal(t, dir, r)
	return p
}

func checkedLocal(t *testing.T, dir string, r liveReport) (names.BootTrust, []byte) {
	t.Helper()
	p, raw := trialPins(t, dir)
	hash := sha256.Sum256(raw)
	if r.LocalHash != hx(hash[:]) || r.Profile != hx(p.Profile[:]) {
		t.Fatal("local input digest or profile")
	}
	for _, s := range []string{r.Hash, r.Boot.Hash} {
		if b, err := hex.DecodeString(s); err != nil || len(b) != sha256.Size || s != hx(b) {
			t.Fatal("invalid capture digest")
		}
	}
	for i := range 4 {
		if r.Trust.Witnesses[i] != hx(p.Witnesses[i][:]) || r.Boot.Pins[strconv.Itoa(i+1)] != hx(p.Devices[i][:]) {
			t.Fatal("reported pins differ from local input")
		}
	}
	for _, name := range localTrials {
		if filepath.Base(dir) != name {
			continue
		}
		parts := strings.Split(name, "-")
		relay, other := "go", "python"
		if parts[1] == "s" {
			relay, other = other, relay
		}
		if r.Early || r.Source != name[0]-'a'+1 || r.Fault != parts[2] || strconv.Itoa(r.Size) != parts[3] ||
			len(r.Languages) != 4 || r.Languages["1"] != "go" || r.Languages["2"] != "python" ||
			r.Languages["3"] != relay || r.Languages["4"] != other {
			t.Fatal("local trial assignment")
		}
		return p, raw
	}
	t.Fatal("unknown local trial")
	return names.BootTrust{}, nil
}

// Use the original signed records with the other five local inputs.
// This tests actual rejection by the verifier even if a report were
// replaced to agree with a substituted configuration.
func checkForeignRoots(t *testing.T, dir string, p names.BootTrust, wires [][]byte, source byte) {
	t.Helper()
	for _, name := range localTrials {
		if name == filepath.Base(dir) {
			continue
		}
		other, _ := trialPins(t, filepath.Join(filepath.Dir(dir), name))
		if other.Profile == p.Profile {
			t.Fatal("reused profile", name)
		}
		if heads, err := other.VerifyRenewal(wires, source, false, epoch+60, true); err == nil || len(heads) != 0 {
			t.Fatal("issuer history accepted with foreign pins", name)
		}
	}
}

// Bind both endpoint claims and the visible per-request commitments to
// the same public byte pattern, without decrypting any captured packet.
func localStream(t *testing.T, r liveReport, heads []names.LinkHead) *stream {
	t.Helper()
	token, err := hex.DecodeString(r.Statements["start"].Stream)
	if len(r.Statements) != 2 || err != nil || len(token) != 16 || zero(token) {
		t.Fatal("stream identity")
	}
	s := &stream{token: [16]byte(token), data: make([]byte, r.Size), total: r.Size}
	for i := range s.data {
		s.data[i] = byte(i % 251)
	}
	s.hash = sha256.Sum256(s.data)
	if r.SourceHash != hx(s.hash[:]) {
		t.Fatal("source content")
	}
	dst := 3 - r.Source
	result := r.Actors[strconv.Itoa(int(dst))].Result
	if result.Size != r.Size || result.Digest != r.SourceHash || result.Stream != hx(token) ||
		result.Signature != r.Statements["result"].Signature {
		t.Fatal("inconsistent signed receiver result")
	}
	if r.Actors[strconv.Itoa(int(r.Source))].Refusal != "NO_AUTHORIZED_ROUTE" || r.Actors["4"].Refusal != denied {
		t.Fatal("withdrawal refusals")
	}
	for i, n := range []byte{r.Source, dst} {
		label := []string{"start", "result"}[i]
		claim := r.Statements[label]
		signature, err := hex.DecodeString(claim.Signature)
		msg := append([]byte("IPvX STACK-002 endpoint evidence v1\x00"), byte(i+1))
		msg = addNode(addID(msg, heads[i].Identity), int(n))
		msg = addID(add64(append(msg, token...), uint64(s.total)), s.hash)
		if err != nil || claim.NFT != n || claim.Stream != hx(token) ||
			!ed25519.Verify(heads[i].Keys[n-1][0][:], msg, signature) {
			t.Fatal("endpoint evidence", label)
		}
	}
	return s
}

func checkLocalRequest(t *testing.T, f *frame, plain []byte) {
	t.Helper()
	if id(f.b[240:]) != messageID(plain) || id(f.b[304:]) != sha256.Sum256(plain) {
		t.Fatal("request differs from expected stream")
	}
}
