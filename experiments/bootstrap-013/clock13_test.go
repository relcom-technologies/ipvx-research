package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

// Count coverage at every millisecond, independently of the omission algorithm.
func TestEstimate(t *testing.T) {
	var choices []interval
	for low := 0; low <= 3; low++ {
		for high := low; high <= 3; high++ {
			choices = append(choices, interval{low, high})
		}
	}
	var check func([]interval)
	check = func(samples []interval) {
		if len(samples) >= 3 {
			first, last := -1, -1
			for tick := 0; tick <= 3; tick++ {
				covered := 0
				for _, v := range samples {
					if v.low <= tick && tick <= v.high {
						covered++
					}
				}
				if covered >= len(samples)-1 {
					if first < 0 {
						first = tick
					}
					last = tick
				}
			}
			got, ok := estimate(samples)
			if ok != (first >= 0) || ok && got != (interval{first, last}) {
				t.Fatalf("%v: got %v, %v; want [%d,%d]", samples, got, ok, first, last)
			}
		}
		if len(samples) < 4 {
			for _, next := range choices {
				check(append(samples, next))
			}
		}
	}
	check(nil)
}

func TestSignedRound(t *testing.T) {
	var keys [4]ed25519.PrivateKey
	pins := []byte("IXT3")
	for i := range keys {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, pub...)
		keys[i] = priv
	}
	head := append([]byte{8}, bytes.Repeat([]byte{0x71}, 32)...)
	makeRound := func(relay byte, rtt, age, floor uint16, samples ...interval) []byte {
		raw := append(bytes.Clone(pins), "IQT3"...)
		raw = append(raw, bytes.Repeat([]byte{0x11}, 32)...)
		raw = append(raw, relay)
		raw = append(raw, bytes.Repeat([]byte{0x22}, 32)...)
		for _, ms := range []uint16{rtt, age, floor} {
			raw = binary.BigEndian.AppendUint16(raw, ms)
		}
		raw = append(raw, byte(len(samples)))
		prefix := append([]byte("IPvX/BOOTSTRAP-013/time\x00"), raw[132:201]...)
		for i, v := range samples {
			slot := []byte{4, 2, 1, 3}[i]
			record := append([]byte{slot}, head...)
			record = binary.BigEndian.AppendUint16(record, uint16(v.low))
			record = binary.BigEndian.AppendUint16(record, uint16(v.high))
			raw = append(raw, record...)
			raw = append(raw, ed25519.Sign(keys[slot-1], append(prefix, record...))...)
		}
		return raw
	}
	check := func(raw []byte, low, high uint16) {
		t.Helper()
		want := binary.BigEndian.AppendUint16(bytes.Clone(head), low)
		want = binary.BigEndian.AppendUint16(want, high)
		if got := evaluate(raw); !bytes.Equal(got, want) {
			t.Fatalf("got %x, want %x", got, want)
		}
	}
	a, b, c := interval{0, 0}, interval{200, 300}, interval{500, 500}
	// Two disjoint pairs intersect after transport uncertainty is included.
	three := makeRound(3, 250, 5000, 5200, a, b, c)
	check(three, 5200, 5550)
	top := interval{29900, 30000}
	four := makeRound(4, 0, 0, 30000, top, interval{30000, 30000}, top, a)
	check(four, 30000, 30000)

	reject := func(name string, raw []byte) {
		t.Helper()
		if got := evaluate(raw); got != nil {
			t.Errorf("%s: unexpected %x", name, got)
		}
	}
	reject("no overlap", makeRound(3, 0, 0, 0, a, b, c))
	reject("too few", makeRound(3, 0, 0, 0, b, b))
	reject("relay", makeRound(5, 0, 0, 0, b, b, b))
	reject("rollback", makeRound(3, 250, 5000, 5201, a, b, c))
	reject("rtt", makeRound(3, 251, 0, 0, b, b, b))
	reject("age", makeRound(3, 0, 5001, 0, b, b, b))
	reject("past horizon", makeRound(3, 0, 1, 0, top, top, top))
	reject("reversed", makeRound(3, 0, 0, 0, b, b, interval{4, 3}))
	reject("too wide", makeRound(3, 0, 0, 0, b, b, interval{0, 101}))
	reject("too late", makeRound(3, 0, 0, 0, b, b, interval{30001, 30001}))
	reject("short", three[:len(three)-1])
	reject("trailing", append(bytes.Clone(four), 0))
	reject("empty", nil)
	// Slot 3 is unused in the three-reply round. Its pin is still required.
	mutated := bytes.Clone(three)
	clear(mutated[68:100])
	reject("zero pin", mutated)
	copy(mutated[68:100], mutated[4:36])
	reject("duplicate pin", mutated)
	copy(mutated, three)
	copy(mutated[208:310], mutated[310:412])
	reject("duplicate reply", mutated)
	for _, offset := range []int{136, 169, len(four) - 1} {
		mutated = bytes.Clone(four)
		mutated[offset] ^= 1
		reject("signature binding", mutated)
	}
	for _, offset := range []int{1, 2} {
		mutated = bytes.Clone(four)
		last := mutated[len(four)-102:]
		last[offset]--
		msg := append([]byte("IPvX/BOOTSTRAP-013/time\x00"), mutated[132:201]...)
		copy(last[38:], ed25519.Sign(keys[2], append(msg, last[:38]...)))
		reject("signed disagreement", mutated)
	}
}
