package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func bootInput(t *testing.T, label string) (BootTrust, [][]byte, [2][32]byte) {
	t.Helper()
	dir := filepath.Join("..", "bootstrap-002", "evidence", label)
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	key := func(value string) [32]byte {
		raw, err := hex.DecodeString(value)
		if err != nil || len(raw) != 32 {
			t.Fatal("wrong key length")
		}
		return [32]byte(raw)
	}
	var report struct {
		Devices struct {
			Pins map[string]string `json:"pins"`
			Hash string            `json:"sha256"`
		} `json:"bootstrap"`
		Trust struct {
			Witnesses []string `json:"witnesses"`
		} `json:"test_trust"`
		Initial string `json:"initial_checkpoint"`
		Final   string `json:"final_checkpoint"`
	}
	if err := json.Unmarshal(read("report.json"), &report); err != nil {
		t.Fatal(err)
	}
	reg := sha256.Sum256([]byte("synthetic native namespace"))
	p := BootTrust{Profile: sha256.Sum256([]byte("synthetic BCP deployment")),
		Start: sha256.Sum256([]byte("STACK-001 synthetic initial anchor")), Registry: [20]byte(reg[:20])}
	if len(report.Trust.Witnesses) != 4 || len(report.Devices.Pins) != 4 {
		t.Fatal("pin count")
	}
	for i, label := range []string{"1", "2", "3", "4"} {
		p.Witnesses[i] = key(report.Trust.Witnesses[i])
		p.Devices[i] = key(report.Devices.Pins[label])
	}
	raw := read("boot.pcap")
	if sha256.Sum256(raw) != key(report.Devices.Hash) || len(raw) < 24 {
		t.Fatal("capture digest")
	}
	frames, err := BootFrames(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p, frames, [2][32]byte{key(report.Initial), key(report.Final)}
}

func TestBootCapture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "bootstrap-002", "evidence", "a", "boot.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	reject := func(data []byte) {
		t.Helper()
		if frames, err := BootFrames(data); err == nil || frames != nil {
			t.Fatal("invalid capture accepted")
		}
	}
	for i := range raw {
		reject(raw[:i])
	}
	reject(append(bytes.Clone(raw), 0))
	reject(make([]byte, 24001))
	for _, field := range []struct{ offset, value int }{
		{0, 0}, {20, 2}, {24, 0}, {28, 1000000}, {32, 1515}, {36, 82}, {24 + 16 + 83, 1},
	} {
		bad := bytes.Clone(raw)
		binary.LittleEndian.PutUint32(bad[field.offset:], uint32(field.value))
		reject(bad)
	}
}

func TestRecordedBoot(t *testing.T) {
	for i, label := range []string{"a", "b"} {
		p, frames, want := bootInput(t, label)
		got, err := p.VerifyBoot(frames, byte(i+1), 2000000004, true)
		if err != nil || got != want {
			t.Fatalf("%s: %v %x", label, err, got)
		}
	}
}

func TestBootInvalid(t *testing.T) {
	p, frames, _ := bootInput(t, "a")
	reject := func(trust BootTrust, input [][]byte, n byte, now uint64, clock bool) {
		t.Helper()
		got, err := trust.VerifyBoot(input, n, now, clock)
		if err == nil || got != [2][32]byte{} {
			t.Fatal("accepted bad boot")
		}
	}
	const now = 2000000004
	reject(p, frames, 1, now, false)
	reject(p, frames, 2, now, true)
	reject(p, frames, 1, 2000001801, true)
	reject(p, frames, 1, 1999999994, true)
	reject(p, frames[:14], 1, now, true)
	changed := p
	changed.Witnesses[1] = changed.Witnesses[0]
	reject(changed, frames, 1, now, true)
	changed = p
	changed.Devices[0] = p.Devices[1]
	reject(changed, frames, 1, now, true)
	for i, frame := range frames {
		for _, j := range []int{0, 14, 18, 42, len(frame) - 1} {
			damaged := append([][]byte(nil), frames...)
			damaged[i] = bytes.Clone(frame)
			damaged[i][j] ^= 1
			reject(p, damaged, 1, now, true)
		}
	}
	pairs, err := p.enroll(frames)
	if err != nil {
		t.Fatal(err)
	}
	for i := range frames[8] {
		if _, _, err := p.update(frames[8][:i], 1, 0, p.Start, 0, now, pairs); err == nil {
			t.Fatal("accepted truncated checkpoint")
		}
	}
	for _, offset := range []int{14 + 8 + 168, 14 + 8 + 169, 14 + 8 + 361, 14 + 8 + 361 + 256} {
		damaged := append([][]byte(nil), frames...)
		damaged[8] = bytes.Clone(damaged[8])
		damaged[8][offset] ^= 1
		reject(p, damaged, 1, now, true)
	}
}
