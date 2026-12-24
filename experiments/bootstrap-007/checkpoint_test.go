package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func cpUnhex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Extract the eight enrollment frames and seven complete updates from the
// existing public captures. Only the former go into the builder.
func cpFrames(t *testing.T, raw []byte) (enroll []byte, updates [][]byte) {
	t.Helper()
	if len(raw) < 24 || binary.LittleEndian.Uint32(raw[:4]) != 0xa1b2c3d4 {
		t.Fatal("invalid capture")
	}
	raw = raw[24:]
	for n := 0; n < 15; n++ {
		if len(raw) < 16 {
			t.Fatalf("missing record %d", n)
		}
		size := int(binary.LittleEndian.Uint32(raw[8:12]))
		if size < 22 || size > len(raw)-16 || !bytes.Equal(raw[8:12], raw[12:16]) {
			t.Fatalf("invalid record length at %d", n)
		}
		frame := raw[16 : 16+size]
		raw = raw[16+size:]
		if n < 8 {
			if size != [2]int{83, 211}[n%2] || string(frame[14:18]) != [2]string{"IXQ2", "IXE2"}[n%2] {
				t.Fatalf("invalid enrollment frame %d", n)
			}
			enroll = append(enroll, frame...)
		} else {
			if string(frame[14:18]) != "IXU2" || size != 22+361+256+300 || binary.BigEndian.Uint16(frame[20:22]) != 361 {
				t.Fatalf("invalid update %d", n)
			}
			updates = append(updates, frame)
		}
	}
	if len(raw) != 0 {
		t.Fatal("trailing capture bytes")
	}
	return enroll, updates
}

func TestCheckpointPublicExamples(t *testing.T) {
	var examples []struct {
		Local, Profile, Start string
		Histories             []struct {
			Source               byte
			Pcap, Initial, Final string
		}
	}
	raw, err := os.ReadFile("../bootstrap-003/examples.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &examples); err != nil || len(examples) != 3 {
		t.Fatalf("public examples: count %d, error %v", len(examples), err)
	}
	for i, example := range examples {
		local := cpUnhex(t, example.Local)
		if len(example.Histories) != 2 {
			t.Fatalf("missing histories in example %d", i)
		}
		var first, second, proofs []byte
		for j, h := range example.Histories {
			if h.Source != byte(j+1) {
				t.Fatalf("unexpected source in example %d", i)
			}
			enroll, updates := cpFrames(t, cpUnhex(t, h.Pcap))
			pinsCopy, enrollCopy := bytes.Clone(local), bytes.Clone(enroll)
			got, support, err := statements(local, enroll, h.Source)
			if err != nil || len(got[0]) != 168 || len(got[1]) != 168 || len(support) != 300 {
				t.Fatalf("example %d source %d: invalid output: %v", i, h.Source, err)
			}
			if !bytes.Equal(local, pinsCopy) || !bytes.Equal(enroll, enrollCopy) {
				t.Fatal("input modified")
			}
			if hex.EncodeToString(got[0][4:36]) != example.Profile || hex.EncodeToString(got[0][52:84]) != example.Start {
				t.Fatal("incorrect local trust binding")
			}
			for k, frame := range updates {
				height := 0
				if k >= 4 {
					height = 1
				}
				if !bytes.Equal(got[height], frame[22:190]) || !bytes.Equal(support, frame[len(frame)-300:]) {
					t.Fatalf("example %d source %d update %d: body or proof mismatch", i, h.Source, k)
				}
			}
			for k, want := range []string{h.Initial, h.Final} {
				d := sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-001\x00"), got[k]...))
				if hex.EncodeToString(d[:]) != want {
					t.Fatalf("example %d source %d: wrong identity for height %d", i, h.Source, k+1)
				}
			}
			if j == 0 {
				first, second, proofs = got[0], got[1], support
			} else if !bytes.Equal(first, got[0]) || bytes.Equal(second, got[1]) || !bytes.Equal(proofs, support) {
				t.Fatal("withdrawal must change the second body only")
			}
		}
	}
}

func TestCheckpointInputBounds(t *testing.T) {
	for _, test := range []struct {
		local, enroll int
		source        byte
	}{
		{0, 0, 1}, {311, 1176, 1}, {313, 1176, 1}, {312, 1175, 2}, {312, 1177, 2},
		{312, 1176, 0}, {312, 1176, 3}, {312, 1176, 255},
	} {
		got, p, err := statements(make([]byte, test.local), make([]byte, test.enroll), test.source)
		if err == nil || p != nil || got[0] != nil || got[1] != nil {
			t.Fatalf("invalid input produced output: %+v", test)
		}
	}
}
