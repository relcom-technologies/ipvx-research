package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func number(r request, at int, value uint64) request {
	binary.BigEndian.PutUint64(r[at:at+8], value)
	return r
}

func octet(r request, at int, value byte) request {
	r[at] = value
	return r
}

// This opening leaves exactly 11 seconds from the first monotonic sample.
func command(op byte, elapsedNS, proposalUS uint64) request {
	r := request{'I', 'X', 'G', '1', op}
	r[79] = 9
	if op == 3 || op == 4 {
		r[80], r[111] = 0x80, 0x01
	}
	r = number(r, 8, 1_000_000_000_000+elapsedNS)
	r = number(r, 16, 2_790_000_000_000+elapsedNS)
	r = number(r, 24, 1000)
	r = number(r, 32, 1001)
	return number(r, 40, proposalUS)
}

func corrected(r request, shift int64) request {
	return number(r, 16, uint64(int64(binary.BigEndian.Uint64(r[16:24]))+shift))
}

func expected(r request, code byte, h, e uint64) reply {
	ans := reply{'I', 'X', 'A', '1', r[4], code}
	binary.BigEndian.PutUint64(ans[8:16], h)
	binary.BigEndian.PutUint64(ans[16:24], e)
	if code == 0 && r[4] == 4 {
		copy(ans[24:], r[80:])
	}
	return ans
}

func check(t *testing.T, g *gate, r request, code byte, h, e uint64) {
	t.Helper()
	var got reply
	for i := range got {
		got[i] = 0xff
	}
	g.respond(&r, &got)
	if want := expected(r, code, h, e); got != want {
		t.Fatalf("op %d: got %x, want %x", r[4], got, want)
	}
	if code != 0 {
		if *g != (gate{stopped: true}) {
			t.Fatal("refusal retained opening or queue state")
		}
		bad := request{4: 255}
		g.respond(&bad, &got)
		if got != expected(bad, 8, 0, 0) {
			t.Fatalf("CLOSED must precede FORMAT: %x", got)
		}
	}
}

func TestRecordShapeAndBinding(t *testing.T) {
	start := command(1, 0, 1)
	const largest = ^uint64(0)
	for name, r := range map[string]request{
		"magic":                 octet(start, 3, '2'),
		"op zero":               octet(start, 4, 0),
		"op six":                octet(start, 4, 6),
		"read status":           octet(start, 5, 4),
		"reserved high":         octet(start, 6, 1),
		"reserved low":          octet(start, 7, 1),
		"M":                     number(start, 8, 4_000_000_000_000_000_001),
		"W":                     number(start, 16, 4_000_000_000_000_000_001),
		"unsigned M":            number(start, 8, largest),
		"unsigned W":            number(start, 16, largest),
		"C":                     number(start, 24, largest),
		"L":                     number(start, 32, 4_000_000_001),
		"C above L":             number(start, 24, 1002),
		"zero scope":            octet(start, 79, 0),
		"unexpected token":      octet(start, 111, 1),
		"extend token":          octet(command(2, 0, 2), 80, 1),
		"observe token":         octet(command(5, 0, 0), 111, 1),
		"hold without token":    octet(octet(command(3, 0, 0), 80, 0), 111, 0),
		"release without token": octet(octet(command(4, 0, 0), 80, 0), 111, 0),
		"hold U":                command(3, 0, largest),
		"release U":             command(4, 0, 1),
		"observe U":             command(5, 0, 1),
	} {
		t.Run(name, func(t *testing.T) { check(t, new(gate), r, 1, 0, 0) })
	}
	for op := byte(2); op <= 5; op++ {
		check(t, new(gate), octet(command(op, 0, 0), 5, 3), 2, 0, 0)
	}
	for _, r := range []request{
		start,
		octet(command(5, 0, 0), 48, 1),
		number(command(5, 0, 0), 24, 999),
		number(command(5, 0, 0), 32, 1002),
	} {
		g := new(gate)
		check(t, g, start, 0, 11_000_000, 1)
		check(t, g, octet(r, 5, 3), 2, 0, 0)
	}
}

func TestSampleLimitsAndPrecedence(t *testing.T) {
	const high = 4_000_000_000_000_000_000
	// Both extremes are legal, including a large negative W-M.
	for _, m := range []uint64{0, high} {
		for _, w := range []uint64{0, high} {
			r := number(number(command(1, 0, 4_500_000), 8, m), 16, w)
			r = number(number(r, 24, w/1_000_000_000), 32, w/1_000_000_000)
			check(t, new(gate), r, 0, 190_000_000, 4_500_000)
		}
	}
	start := command(1, 0, 1)
	check(t, new(gate), number(start, 32, 2795), 0, 11_000_000, 1)
	check(t, new(gate), octet(number(corrected(start, 999_999_999), 32, 2796), 5, 1), 3, 0, 0)
	check(t, new(gate), octet(start, 5, 3), 3, 0, 0)
	for _, status := range []byte{1, 2} {
		g := new(gate)
		check(t, g, start, 0, 11_000_000, 1)
		// A failed local read takes precedence over expiry and empty queue.
		check(t, g, octet(command(4, 1000, 0), 5, status), status+3, 0, 0)
	}
	g := new(gate)
	check(t, g, start, 0, 11_000_000, 1)
	check(t, g, command(5, 500, 0), 0, 11_000_000, 1)
	check(t, g, octet(command(5, 499, 0), 5, 2), 3, 0, 0)
}

func TestOffsetFromBothSamples(t *testing.T) {
	for _, sign := range []int64{-1, 1} {
		for _, secondShift := range []int64{5_000_000_001, -2_500_000_001} {
			g := new(gate)
			check(t, g, command(1, 0, 1), 0, 11_000_000, 1)
			h := uint64(11_000_000)
			if sign > 0 {
				h = 8_500_000
			}
			check(t, g, corrected(command(5, 0, 0), sign*2_500_000_000), 0, h, 1)
			// Violate only the opening limit or only the previous-sample limit.
			check(t, g, corrected(command(5, 0, 0), sign*secondShift), 3, 0, 0)
		}
	}
	g := new(gate)
	check(t, g, command(1, 0, 1), 0, 11_000_000, 1)
	check(t, g, corrected(command(5, 0, 0), -5_000_000_000), 0, 11_000_000, 1)
	check(t, g, command(5, 0, 0), 0, 11_000_000, 1)
	check(t, g, corrected(command(5, 0, 0), 5_000_000_000), 0, 6_000_000, 1)
	check(t, g, command(5, 0, 0), 0, 6_000_000, 1)
}

func TestAgeFloorAndGrant(t *testing.T) {
	for _, left := range []int64{-1, 0, 1, 999} {
		check(t, new(gate), corrected(command(1, 0, 0), 11_000_000_000-left), 6, 0, 0)
	}
	for _, left := range []int64{1000, 1999} {
		g := new(gate)
		shift := 11_000_000_000 - left
		check(t, g, corrected(command(1, 0, 1), shift), 0, 1, 1)
		check(t, g, corrected(command(3, 999, 0), shift), 0, 1, 1)
		check(t, g, corrected(command(4, 1000, 0), shift), 6, 0, 0)
	}
	for _, u := range []uint64{0, 4_500_001, 1 << 63, ^uint64(0)} {
		check(t, new(gate), command(1, 0, u), 7, 0, 0)
	}
	check(t, new(gate), corrected(command(1, 0, 2), 10_999_999_000), 7, 0, 0)
	for _, u := range []uint64{0, 1, 4_500_000, 4_500_001, ^uint64(0)} {
		g := new(gate)
		check(t, g, command(1, 0, 4_500_000), 0, 11_000_000, 4_500_000)
		check(t, g, command(2, 999, u), 7, 0, 0)
	}
	g := new(gate)
	check(t, g, command(1, 0, 4_500_000), 0, 11_000_000, 4_500_000)
	check(t, g, command(2, 1000, 4_500_001), 0, 11_000_000, 4_500_001)
	// A new grant cannot revive a previous one at its exclusive boundary.
	check(t, g, command(2, 4_500_001_000, 5_000_000), 6, 0, 0)
}

func TestQueueAcrossExtensionsAndEarlierCeiling(t *testing.T) {
	g := new(gate)
	check(t, g, command(1, 0, 4_500_000), 0, 11_000_000, 4_500_000)
	check(t, g, command(3, 0, 0), 0, 11_000_000, 4_500_000)
	check(t, g, command(2, 4_000_000_000, 8_500_000), 0, 11_000_000, 8_500_000)
	check(t, g, corrected(command(5, 4_000_000_000, 0), 5_000_000_000), 0, 6_000_000, 6_000_000)
	check(t, g, command(4, 5_999_999_999, 0), 0, 6_000_000, 6_000_000)
	check(t, g, command(4, 5_999_999_999, 0), 9, 0, 0)
	for _, op := range []byte{2, 3, 4, 5} {
		g := new(gate)
		check(t, g, command(1, 0, 1), 0, 11_000_000, 1)
		check(t, g, command(3, 0, 0), 0, 11_000_000, 1)
		check(t, g, command(op, 1000, 0), 6, 0, 0)
	}
	for _, next := range []request{command(3, 0, 0), octet(command(4, 0, 0), 111, 2), octet(command(4, 0, 0), 80, 0)} {
		g := new(gate)
		check(t, g, command(1, 0, 1), 0, 11_000_000, 1)
		check(t, g, command(3, 0, 0), 0, 11_000_000, 1)
		check(t, g, next, 9, 0, 0)
	}
}

// A caller may wait for each whole reply before sending another request.
type oneByteReader struct {
	t      *testing.T
	data   []byte
	output *bytes.Buffer
	n      int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.output.Len() != r.n/112*56 {
		r.t.Fatalf("after %d input bytes, wrote %d bytes", r.n, r.output.Len())
	}
	if r.n == len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.n]
	r.n++
	return 1, nil
}

type shortOutput struct{}

func (shortOutput) Write(p []byte) (int, error) {
	return len(p) - 1, io.ErrShortWrite
}

func TestStreamFraming(t *testing.T) {
	var input, output, want bytes.Buffer
	if serve(&input, &output) != 0 || output.Len() != 0 {
		t.Fatal("empty stream")
	}
	for _, step := range []struct {
		op, code byte
		h, e     uint64
	}{
		{1, 0, 11_000_000, 1},
		{3, 0, 11_000_000, 1},
		{5, 0, 11_000_000, 1},
		{4, 0, 11_000_000, 1},
		{4, 9, 0, 0},
		{255, 8, 0, 0},
	} {
		r := command(step.op, 0, 0)
		if step.op == 1 {
			r = number(r, 40, 1)
		}
		input.Write(r[:])
		ans := expected(r, step.code, step.h, step.e)
		want.Write(ans[:])
	}
	in := &oneByteReader{t: t, data: input.Bytes(), output: &output}
	if serve(in, &output) != 0 || !bytes.Equal(output.Bytes(), want.Bytes()) {
		t.Fatal("multiple records, RELEASE token or CLOSED reply")
	}
	if serve(bytes.NewReader(input.Bytes()), shortOutput{}) != 1 {
		t.Fatal("short output")
	}
	for _, n := range []int{1, 111} {
		output.Reset()
		partial := io.MultiReader(bytes.NewReader(input.Bytes()), bytes.NewReader(make([]byte, n)))
		if serve(partial, &output) != 1 || !bytes.Equal(output.Bytes(), want.Bytes()) {
			t.Fatal("partial record received a reply or clean exit")
		}
	}
}
