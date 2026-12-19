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

// Obtain disposable paired votes through the old private command. Splice
// complete PCAP records from the paired outputs as an independent layout
// check for every ordered combination of two signer sets.
func splitFixture(t *testing.T, source string) ([]byte, [4][]byte) {
	t.Helper()
	root := t.TempDir()
	path := func(role string, i int) string {
		return fmt.Sprintf("%s/%s%d", root, role, i+1)
	}
	var roster, enroll []byte
	var votes [4][]byte
	for _, role := range []string{"witness", "device"} {
		for i := range votes {
			pub := privOK(t, nil, "init", role, fmt.Sprint(i+1), source, path(role, i))
			roster = append(roster, pub...)
		}
	}
	local, err := pinnedRoster(privHex([]byte("test")), privHex([]byte("ns"))[:40], roster)
	privMust(t, err)
	for i := range votes {
		for _, role := range []string{"witness", "device"} {
			privOK(t, local, "bind", path(role, i), privHex(local))
		}
		q := privQuestion(local, byte(i+1))
		enroll = append(enroll, q...)
		enroll = append(enroll, privOK(t, q, "enroll", path("device", i))...)
	}
	for i := range votes {
		votes[i] = privOK(t, enroll, "attest", path("witness", i))
	}
	return append(local, enroll...), votes
}

func splitGroup(votes [4][]byte, height int, mask byte, reverse bool) []byte {
	group := []byte{0}
	for i := range votes {
		slot := i
		if reverse {
			slot = 3 - i
		}
		if mask&(1<<slot) != 0 {
			group[0]++
			group = append(group, byte(slot+1))
			group = append(group, votes[slot][1+64*height:65+64*height]...)
		}
	}
	return group
}

func splitOK(t *testing.T, input []byte, args ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := execute(args, bytes.NewReader(input), &out); err != nil || out.Len() == 0 {
		t.Fatalf("%s failed: %v", args[0], err)
	}
	return out.Bytes()
}

func splitRefuse(t *testing.T, input []byte, args ...string) {
	t.Helper()
	var out bytes.Buffer
	if err := execute(args, bytes.NewReader(input), &out); err == nil || out.Len() != 0 {
		t.Fatalf("%s accepted %d bytes or returned partial output", args[0], len(input))
	}
}

func TestSplitMasks(t *testing.T) {
	masks := []byte{7, 11, 13, 14, 15}
	for _, source := range []string{"1", "2"} {
		base, votes := splitFixture(t, source)
		local := base[:312]
		pin := privHex(local)
		before, after := map[byte][]byte{}, map[byte][]byte{}
		var summary []byte
		for _, mask := range masks {
			paired := bytes.Clone(base)
			for i, v := range votes {
				if mask&(1<<i) != 0 {
					paired = append(paired, v...)
				}
			}
			pcap := splitOK(t, paired, "assemble", source)
			splitRefuse(t, paired, "assemble-split", source)
			size := 16 + 939
			if mask == 15 {
				size += 64
			}
			at := 24 + 4*326 + 4*size
			if len(pcap) != at+3*size || pcap[24+4*326+206] != mask || pcap[at+206] != mask {
				t.Fatal("paired framing")
			}
			before[mask], after[mask] = pcap[:at], pcap[at:]
			summary = splitOK(t, append(bytes.Clone(local), pcap...), "check", source, pin)
		}
		for _, first := range masks {
			for _, second := range masks {
				want := append(bytes.Clone(before[first]), after[second]...)
				for _, reverse := range []bool{false, true} {
					input := bytes.Join([][]byte{base, splitGroup(votes, 0, first, reverse),
						splitGroup(votes, 1, second, !reverse)}, nil)
					got := splitOK(t, input, "assemble-split", source)
					if !bytes.Equal(got, want) {
						t.Fatalf("capture mismatch for masks %d and %d", first, second)
					}
					splitRefuse(t, input, "assemble", source)
				}
				capture := append(bytes.Clone(local), want...)
				if !bytes.Equal(summary, splitOK(t, capture, "check-split", source, pin)) {
					t.Fatal("summary depends on signer set")
				}
				if first != second {
					splitRefuse(t, capture, "check", source, pin)
				}
			}
		}
	}
}

func TestSplitMalformed(t *testing.T) {
	base, votes := splitFixture(t, "1")
	pin := privHex(base[:312])
	first, second := splitGroup(votes, 0, 15, false), splitGroup(votes, 1, 7, false)
	input := bytes.Join([][]byte{base, first, second}, nil)
	pcap := splitOK(t, input, "assemble-split", "1")
	capture := append(bytes.Clone(base[:312]), pcap...)
	assembleArgs := []string{"assemble-split", "1"}
	checkArgs := []string{"check-split", "1", pin}
	for _, args := range [][]string{{"assemble-split"}, {"assemble-split", "2"}, {"assemble-split", "1", pin}, {"assemble-split", "01"}} {
		splitRefuse(t, input, args...)
	}
	for _, args := range [][]string{{"check-split", "1"}, {"check-split", "2", pin}, {"check-split", "1", "0" + pin}, {"check-split", "1", privHex(base)}, {"check-split", "1", pin, "extra"}} {
		splitRefuse(t, capture, args...)
	}
	for _, data := range [][]byte{base, append(bytes.Clone(input), 0), input[:len(input)-1],
		bytes.Join([][]byte{base, second, first}, nil), bytes.Join([][]byte{base, first, first}, nil)} {
		splitRefuse(t, data, assembleArgs...)
	}
	for _, pos := range []int{len(base), len(base) + len(first)} {
		for _, count := range []byte{0, 1, 2, 5, 255, 7 - input[pos]} {
			bad := bytes.Clone(input)
			bad[pos] = count
			splitRefuse(t, bad, assembleArgs...)
		}
		for _, slot := range []byte{0, 5, 255, 2} {
			bad := bytes.Clone(input)
			bad[pos+1] = slot
			splitRefuse(t, bad, assembleArgs...)
		}
		bad := bytes.Clone(input)
		bad[pos+1], bad[pos+66] = bad[pos+66], bad[pos+1]
		splitRefuse(t, bad, assembleArgs...)
		splitRefuse(t, input[:pos+1], assembleArgs...)
	}
	for _, pos := range []int{0, 312, len(base) + 2, len(base) + len(first) - 1, len(input) - 1} {
		bad := bytes.Clone(input)
		bad[pos] ^= 1
		splitRefuse(t, bad, assembleArgs...)
	}
	const h1 = 312 + 24 + 4*326 + 16 + 22 + 168
	const h2 = h1 + 4*(16+1003)
	for _, pos := range []int{h1, h2} {
		for _, mask := range []byte{0, 3, 6, 0x17, 255, 14} {
			bad := bytes.Clone(capture)
			bad[pos] = mask
			splitRefuse(t, bad, checkArgs...)
		}
		bad := bytes.Clone(capture)
		copy(bad[pos+1:pos+65], capture[pos+65:pos+129])
		copy(bad[pos+65:pos+129], capture[pos+1:pos+65])
		splitRefuse(t, bad, checkArgs...)
		for _, cut := range []int{pos, pos + 1, pos + 192} {
			splitRefuse(t, capture[:cut], checkArgs...)
		}
	}
	for _, pos := range []int{312, h1 - 2, h1 + 16 + 1003, h2 + 16 + 939, h2 + 192, len(capture) - 1} {
		bad := bytes.Clone(capture)
		bad[pos] ^= 1
		splitRefuse(t, bad, checkArgs...)
	}
	splitRefuse(t, capture[:len(capture)-1], checkArgs...)
	splitRefuse(t, append(bytes.Clone(capture), 0), checkArgs...)
}
