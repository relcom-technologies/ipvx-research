package names

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestBootCorpus reads only the frozen test data. No Python or network needed.
func TestBootCorpus(t *testing.T) {
	dir := filepath.Join("..", "interop-002")
	load := func(name string, dest any) [32]byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, dest); err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(data)
	}
	type answer struct {
		ID                   int
		Code, Initial, Final string
	}
	var request struct {
		Schema string
		Cases  []struct {
			ID                 int
			Source             byte
			Trusted            bool
			Now                uint64
			Devices, Witnesses []string
			PCAP               string
		}
	}
	var expected struct {
		Digest  string `json:"request_sha256"`
		Answers []answer
	}
	corpus := load("cases.json", &request)
	load("oracle.json", &expected)
	if request.Schema != "INTEROP-002/1" || len(request.Cases) != 48 || len(expected.Answers) != 48 ||
		hex.EncodeToString(corpus[:]) != expected.Digest {
		t.Fatal("wrong corpus")
	}
	key := func(t *testing.T, s string) [32]byte {
		buf, err := hex.DecodeString(s)
		if err != nil || len(buf) != 32 {
			t.Fatal("wrong pin")
		}
		return [32]byte(buf)
	}
	for i, c := range request.Cases {
		t.Run(fmt.Sprint(c.ID), func(t *testing.T) {
			if c.ID != i+1 || len(c.Devices) != 4 || len(c.Witnesses) != 4 {
				t.Fatal("case")
			}
			reg := sha256.Sum256([]byte("synthetic native namespace"))
			pins := BootTrust{Profile: sha256.Sum256([]byte("synthetic BCP deployment")),
				Start: sha256.Sum256([]byte("STACK-001 synthetic initial anchor")), Registry: [20]byte(reg[:20])}
			for j := range pins.Devices {
				pins.Devices[j] = key(t, c.Devices[j])
				pins.Witnesses[j] = key(t, c.Witnesses[j])
			}
			raw, err := hex.DecodeString(c.PCAP)
			if err != nil {
				t.Fatal(err)
			}
			got := answer{ID: c.ID, Code: "REJECT"}
			if frames, err := BootFrames(raw); err == nil {
				heads, err := pins.VerifyBoot(frames, c.Source, c.Now, c.Trusted)
				if err == nil {
					got = answer{c.ID, "ACCEPT", hex.EncodeToString(heads[0][:]), hex.EncodeToString(heads[1][:])}
				} else if heads != [2][32]byte{} {
					t.Fatal("partial acceptance")
				}
			}
			if got != expected.Answers[i] {
				t.Fatalf("got %+v, want %+v", got, expected.Answers[i])
			}
		})
	}
}
