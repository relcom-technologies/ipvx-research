package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

type rotationExample struct {
	ID, Slot                          int
	Label, Local, Policy, Old, Next   string
	Certificate, Code, Initial, Final string
	Trusted                           bool
	Now                               uint64
}

func (c rotationExample) inputs(t *testing.T) [5][]byte {
	t.Helper()
	var in [5][]byte
	for i, s := range []string{c.Local, c.Policy, c.Old, c.Next, c.Certificate} {
		b, err := hex.DecodeString(s)
		if err != nil || hex.EncodeToString(b) != s {
			t.Fatal("example encoding")
		}
		in[i] = b
	}
	return in
}

func rotationExamples(t *testing.T) []rotationExample {
	t.Helper()
	var samples struct {
		Schema string
		Cases  []rotationExample
	}
	raw, err := os.ReadFile("../bootstrap-004/examples.json")
	if err != nil || json.Unmarshal(raw, &samples) != nil || samples.Schema != "BOOTSTRAP-004/1" ||
		fmt.Sprintf("%x", sha256.Sum256(raw)) != "2bf1773713c0a35b6d96f2833994b4de095656370746ac991f36b5b7ffec81eb" || len(samples.Cases) != 50 {
		t.Fatal("unexpected witness examples", err)
	}
	return samples.Cases
}

func TestRotateWitnesses(t *testing.T) {
	accepted := 0
	for i, c := range rotationExamples(t) {
		t.Run(c.Label, func(t *testing.T) {
			if c.ID != i+1 || c.Slot < 0 || c.Slot > 255 {
				t.Fatal("example number or slot")
			}
			b := c.inputs(t)
			got, err := RotateWitnesses(b[0], b[1], b[2], b[3], b[4], byte(c.Slot), c.Now, c.Trusted)
			switch c.Code {
			case "ACCEPT":
				if err != nil || hex.EncodeToString(got[0][:]) != c.Initial || hex.EncodeToString(got[1][:]) != c.Final {
					t.Fatal("wrong rotation result", err, got)
				}
				accepted++
			case "REJECT":
				if err == nil || got != [2][32]byte{} || c.Initial != "" || c.Final != "" {
					t.Fatal("unexpected or partial acceptance")
				}
			default:
				t.Fatal("unknown expected result")
			}
		})
	}
	if accepted != 4 {
		t.Fatalf("unexpected number of valid transitions: %d", accepted)
	}
}

func TestRotateWitnessBoundaries(t *testing.T) {
	for _, c := range rotationExamples(t) {
		if c.Code != "ACCEPT" {
			continue
		}
		in := c.inputs(t)
		slot := byte(c.Slot)
		at := binary.BigEndian.Uint64(in[1][76:])
		reject := func(b [5][]byte, port byte, now uint64, trust bool) {
			t.Helper()
			if got, err := RotateWitnesses(b[0], b[1], b[2], b[3], b[4], port, now, trust); err == nil || got != [2][32]byte{} {
				t.Fatal("invalid transition returned a checkpoint")
			}
		}
		for _, bad := range []uint64{0, at - 1, at + 121, ^uint64(0)} {
			reject(in, slot, bad, true)
		}
		reject(in, slot, at, false)
		for _, port := range []byte{0, 5, 255, slot%4 + 1} {
			reject(in, port, c.Now, true)
		}
		for i, original := range in {
			b := in
			for _, end := range []int{0, 1, len(original) / 2, len(original) - 1} {
				b[i] = original[:end]
				reject(b, slot, c.Now, true)
			}
			b[i] = append(bytes.Clone(original), 0)
			reject(b, slot, c.Now, true)
			for _, offset := range []int{0, len(original) / 2, len(original) - 1} {
				b[i] = bytes.Clone(original)
				b[i][offset] ^= 1
				reject(b, slot, c.Now, true)
			}
		}
	}
}
