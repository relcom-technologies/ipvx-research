package main

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
	"testing/iotest"
)

// Low-byte node IDs with initially zero opaque fields.
func record(mask byte, cost uint64, ids ...byte) []byte {
	hops := len(ids) - 1
	r := make([]byte, 10+32*len(ids)+40*hops+32)
	r[0], r[9] = mask, byte(hops)
	binary.BigEndian.PutUint64(r[1:9], cost)
	for i, id := range ids {
		r[10+i*32+31] = id
	}
	return r
}

func document(records ...[]byte) []byte {
	data := []byte{byte(len(records) >> 8), byte(len(records))}
	for _, record := range records {
		data = append(data, record...)
	}
	return data
}

func check(t *testing.T, data []byte, code int, want ...byte) {
	t.Helper()
	var output bytes.Buffer
	got := run(iotest.OneByteReader(bytes.NewReader(data)), &output)
	if got != code || !bytes.Equal(output.Bytes(), want) {
		t.Fatalf("%d input bytes: got status %d output %x, want %d %x", len(data), got, output.Bytes(), code, want)
	}
}

func TestPairs(t *testing.T) {
	a := record(3, 10, 1, 3, 2)
	b := record(3, 10, 1, 4, 2)
	c := record(1, 11, 1, 5, 2)
	direct := record(3, 10, 1, 2)
	otherDirect := record(3, 9, 1, 2)
	otherDirect[10+64] = 1
	bridge := record(3, 1, 1, 4, 3, 2)
	wide := record(3, 10, 1, 3, 2)
	wide[10+32] = 0xff
	for _, tc := range []struct {
		name  string
		input []byte
		want  []byte
	}{
		{"zero", document(), []byte{0}},
		{"one", document(a), []byte{0}},
		{"two primary only", document(c, record(1, 0, 1, 3, 2)), []byte{0}},
		{"two direct", document(direct, otherDirect), []byte{0}},
		{"overlap", document(a, bridge), []byte{0}},
		{"hop count tie breaker", document(b, direct), []byte{1, 0, 1, 0, 0}},
		{"node tie breaker", document(b, a), []byte{1, 0, 1, 0, 0}},
		{"reordered", document(a, b), []byte{1, 0, 0, 0, 1}},
		{"full node width", document(wide, a), []byte{1, 0, 1, 0, 0}},
		{"skip intersecting primary", document(bridge, b, a), []byte{1, 0, 2, 0, 1}},
		{"cost before hops", document(b, record(1, 9, 1, 8, 7, 2), a), []byte{1, 0, 1, 0, 2}},
		{"earlier backup", document(a, c), []byte{1, 0, 1, 0, 0}},
		{"direct backup", document(record(1, 0, 1, 3, 2), direct), []byte{1, 0, 0, 0, 1}},
		{"skip primary only backup", document(a, record(1, 1, 1, 5, 2), record(1, 2, 1, 6, 2)), []byte{1, 0, 1, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) { check(t, tc.input, 0, tc.want...) })
	}
}

func TestIdentityOrder(t *testing.T) {
	// All indirect paths share their node sequence. An earlier rule or
	// version must beat a smaller later field, including the session.
	direct := record(3, 5, 1, 2)
	const edge = 10 + 3*32
	for _, position := range []int{edge, edge + 31, edge + 32, edge + 39, edge + 40, edge + 79, edge + 80, edge + 111} {
		later := record(3, 1, 1, 3, 2)
		earlier := record(3, 1, 1, 3, 2)
		later[position] = 0x80
		earlier[position] = 0x7f
		for i := position + 1; i < len(earlier); i++ {
			earlier[i] = 0xff
		}
		check(t, document(later, earlier, direct), 0, 1, 0, 1, 0, 2)
		check(t, document(earlier, direct, later), 0, 1, 0, 0, 0, 1)
	}
}

func TestBounds(t *testing.T) {
	records := make([][]byte, 257)
	for i := range records {
		r := record(3, 7*math.MaxUint32, 1, 3, 4, 5, 6, 7, 8, 2)
		binary.BigEndian.PutUint16(r[len(r)-2:], uint16(i))
		records[i] = r
	}
	check(t, document(records[:256]...), 0, 0)
	check(t, document(records...), 1)
	records[255] = record(3, math.MaxUint32, 1, 2)
	check(t, document(records[:256]...), 0, 1, 0, 255, 0, 0)
}

func TestMalformed(t *testing.T) {
	a := record(3, 0, 1, 3, 2)
	b := record(3, 0, 1, 4, 2)
	valid := document(a, b)
	for n := 0; n < len(valid); n++ {
		check(t, valid[:n], 1)
	}
	check(t, append(valid, 0), 1)
	check(t, []byte{0, 0, 0}, 1)
	for name, bad := range map[string][]byte{
		"mask zero":             record(0, 0, 1, 2),
		"mask backup only":      record(2, 0, 1, 2),
		"mask extra bits":       record(7, 0, 1, 2),
		"over cost":             record(3, 7*math.MaxUint32+1, 1, 3, 4, 5, 6, 7, 8, 2),
		"uint64 cost":           record(3, math.MaxUint64, 1, 2),
		"no edge":               record(3, 0, 1),
		"eight edges":           record(3, 0, 1, 3, 4, 5, 6, 7, 8, 9, 2),
		"zero node":             record(3, 0, 1, 0, 2),
		"repeated interior":     record(3, 0, 1, 7, 6, 7, 2),
		"loop":                  record(3, 0, 1, 1),
		"different source":      record(3, 0, 9, 2),
		"different destination": record(3, 0, 1, 9),
		"exact duplicate":       a,
		"changed mask":          record(1, 0, 1, 3, 2),
		"changed cost":          record(3, 1, 1, 3, 2),
	} {
		t.Run(name, func(t *testing.T) {
			// A valid pair earlier in the document cannot hide a bad record.
			check(t, document(a, b, bad), 1)
		})
	}
}
