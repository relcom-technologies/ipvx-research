package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestPriorCaptures(t *testing.T) {
	var cases []struct {
		Local, Profile string
		Histories      []struct {
			Pcap, Initial, Final string
			Source               byte
		}
	}
	raw, err := os.ReadFile("../bootstrap-003/examples.json")
	if err != nil || json.Unmarshal(raw, &cases) != nil || len(cases) != 3 {
		t.Fatal("inputs")
	}
	for _, c := range cases {
		local := cpUnhex(t, c.Local)
		pin := fmt.Sprintf("%x", sha256.Sum256(local))
		if len(c.Histories) != 2 {
			t.Fatal("histories")
		}
		for _, h := range c.Histories {
			pcap := cpUnhex(t, h.Pcap)
			want := map[string]string{"profile": c.Profile, "initial": h.Initial, "final": h.Final}
			test := func(pin string, source byte, data []byte, accept bool) {
				t.Helper()
				var out bytes.Buffer
				err := execute([]string{"check", fmt.Sprint(source), pin}, bytes.NewReader(append(bytes.Clone(local), data...)), &out)
				if !accept {
					if err == nil || out.Len() != 0 {
						t.Fatal("unexpected output")
					}
					return
				}
				encoded, _ := json.Marshal(want)
				if err != nil || out.String() != string(encoded)+"\n" {
					t.Fatalf("inspection %v %q", err, out.String())
				}
			}
			test(pin, h.Source, pcap, true)
			test(pin, 3-h.Source, pcap, false)
			test(pin[:62], h.Source, pcap, false)
			test(pin, h.Source, pcap[:len(pcap)-1], false)
			test(pin, h.Source, append(bytes.Clone(pcap), 0), false)
			test(pin, h.Source, make([]byte, 22975), false)
			for _, offset := range []int{0, 26, 38, 59, 124, 187, 209, 249, 331, 798, 1281, 1331, 1517, 1518, 1877, 2459, 5320, 5771, 7124, len(pcap) - 1} {
				altered := bytes.Clone(pcap)
				altered[offset] ^= 1
				test(pin, h.Source, altered, false)
			}
			enrollment, updates := cpFrames(t, pcap)
			roster := append(bytes.Clone(local[56:184]), publicPairs(enrollment)...)
			args := []string{"roster", hex.EncodeToString(local[4:36]), hex.EncodeToString(local[36:56])}
			got, err := command(args, roster)
			if err != nil || !bytes.Equal(got, local) {
				t.Fatal("roster")
			}
			for _, pair := range [][2]int{{0, 1}, {5, 1}, {4, 11}} {
				bad := bytes.Clone(roster)
				copy(bad[pair[0]*32:], roster[pair[1]*32:pair[1]*32+32])
				if _, err := command(args, bad); err == nil {
					t.Fatal("duplicate key")
				}
			}
			var votes []byte
			for slot := 3; slot > 0; slot-- {
				pos := 22 + 169 + 64*(slot-1)
				votes = append(votes, byte(slot))
				for _, index := range []int{0, 4} {
					votes = append(votes, updates[index][pos:pos+64]...)
				}
			}
			input := bytes.Join([][]byte{local, enrollment, votes}, nil)
			got, err = command([]string{"assemble", fmt.Sprint(h.Source)}, input)
			if err != nil || !bytes.Equal(got, pcap) {
				t.Fatal("assembly")
			}
			for _, i := range []int{0, 4, 36, 55, 184, 319, 351, 489, 760, 1488, 1489, 1553, 1617, 1820} {
				altered := bytes.Clone(input)
				altered[i] ^= 1
				if _, err := command([]string{"assemble", fmt.Sprint(h.Source)}, altered); err == nil {
					t.Fatal("mutation", i)
				}
			}
		}
	}
}

func TestNoImplicitInputs(t *testing.T) {
	for _, args := range [][]string{nil, {"init"}, {"check"}, {"bind"}, {"assemble", "01"}, {"questions"}, {"attest"}, {"roster", "a", "b"}, {"enroll"}, {"invalid"}} {
		for _, n := range []int{0, 1, 82, 83, 211, 312, 1176, 1488, 1875, 2004, 23287} {
			var out bytes.Buffer
			if execute(args, bytes.NewReader(make([]byte, n)), &out) == nil || out.Len() != 0 {
				t.Fatal("accepted", args, n)
			}
		}
	}
}
