package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestProfile20(t *testing.T) {
	for _, test := range []struct {
		node, source int
		fields       map[string]any
		ok           bool
	}{
		{1, 1, map[string]any{"Seed": "000102030405060708090a0b0c0d0e0f",
			"Hash": "92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a"}, true},
		{1, 2, map[string]any{"Hash": "92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a"}, true},
		{7, 1, map[string]any{"Fault": "control"}, true},
		{7, 2, map[string]any{"Fault": "prefix7"}, true},
		{7, 2, map[string]any{"Fault": "ackgroup"}, true},
		{7, 1, map[string]any{"Fault": "final"}, false},
		{7, 1, map[string]any{}, false},
		{4, 2, map[string]any{"Fault": nil}, false},
		{4, 2, map[string]any{"Fault": "control"}, false},
		{4, 2, map[string]any{"Hash": nil}, false},
		{4, 2, map[string]any{"Seed": nil}, false},
		{4, 1, map[string]any{}, true},
	} {
		input := test.fields
		input["Node"], input["Source"], input["Total"], input["Profile"] = test.node, test.source, 706561, "STREAM-020"
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		var a actor
		if err := json.Unmarshal(raw, &a.config); err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if e := recover(); (e == nil) != test.ok {
					t.Fatalf("configuration %s: %v", raw, e)
				}
			}()
			a.setupObject()
			if a.Node == a.Source {
				a.verifySource()
			}
		}()
	}
}

func TestTiming20(t *testing.T) {
	for sent, want := range map[uint64]uint64{
		0: 0, 15 * Chunk: 0, 16 * Chunk: 600, 32 * Chunk: 1100, 240 * Chunk: 7600, 256 * Chunk: 0,
	} {
		if pace20(100, sent, group20) != want {
			t.Fatal("burst schedule", sent)
		}
	}
	if pace20(100, 16*Chunk, 16*Chunk) != 0 {
		t.Fatal("paced after the final transmission")
	}
	due, recovery := ackDeadlines(100, false)
	for _, tc := range []struct {
		lane                    int
		cursor, end, now, until uint64
		ok                      bool
	}{
		{0, 0, group20, due, recovery, true},
		{0, 0, group20, recovery - 1, recovery, true},
		{0, 0, group20, due - 1, recovery, false},
		{0, 0, group20, recovery, recovery + 1, false},
		{0, 0, group20, due, due, false},
		{0, batch, group20, due, recovery, false},
		{0, 0, 706561, due, recovery, false},
		{1, 0, group20, due, recovery, false},
	} {
		if retry20(tc.lane, 0, tc.cursor, tc.end, 706561, tc.now, due, recovery, tc.until) != tc.ok {
			t.Fatal(tc)
		}
	}
}

func TestRetryPrefix20(t *testing.T) {
	const total = 706561
	for _, retained := range []uint64{7 * Chunk, group20} {
		sink, err := NewSink(filepath.Join(t.TempDir(), "received"), total, ObjectDigest(total))
		if err != nil {
			t.Fatal(err)
		}
		var s receiver20
		var repeats, acks uint64
		var payload [Chunk]byte
		for lane, end := range []uint64{group20 + retained, total} {
			start := uint64(lane * group20)
			for pos := start; pos < end; pos += Chunk {
				plain := payload[:min(Chunk, total-pos)]
				Fill(plain, pos)
				first := pos / batch * batch
				rec := Record{Kind: 1, Count: count20(first, total), First: first,
					Offset: pos, Seq: 1 + (pos-start)/Chunk, Context: [32]byte{1}}
				ready, duplicate := s.accept(sink, lane, rec, plain)
				if duplicate != (lane == 1 && pos < group20+retained) {
					t.Fatal("duplicate decision", lane, pos)
				}
				if duplicate {
					repeats++
				}
				if ready != (pos+Chunk >= min(first+batch, total)) {
					t.Fatal("ACK at wrong position", pos)
				}
				if ready {
					acks++
					if s.cursor != min(first+batch, total) {
						t.Fatal("ACK followed file frontier instead of wire cursor")
					}
					if retained == group20 && lane == 1 && first == group20 && s.cursor >= sink.Next() {
						t.Fatal("first repeated batch acknowledged later bytes")
					}
				}
			}
		}
		if repeats != retained/Chunk || acks != 70+retained/batch || s.cursor != total {
			t.Fatal(repeats, acks, s.cursor)
		}
		if _, err := sink.Finish(); err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSwitchBounds20(t *testing.T) {
	for _, tc := range []struct {
		first, frontier uint64
		ok              bool
	}{
		{0, 0, true}, {0, 7 * Chunk, true}, {0, group20, true},
		{group20, group20, true}, {group20, 2 * group20, true},
		{group20, group20 - Chunk, false}, {0, group20 + Chunk, false},
		{batch, group20, false}, {2 * group20, 2 * group20, false},
	} {
		if switch20(tc.first, tc.frontier, 706561) != tc.ok {
			t.Fatal(tc)
		}
	}
}

func TestInterleavedHold20(t *testing.T) {
	for _, mode := range []string{"control", "prefix7", "ackgroup"} {
		var d discard20
		const cut = group20
		for i := uint64(0); i < 256; i++ {
			first := cut + i/8*batch
			drop, done := d.take(mode, cut, Record{Kind: 1, Count: 8, First: first, Offset: cut + i*Chunk})
			if drop != (mode == "prefix7" && i >= 7) || done != (mode == "prefix7" && i == 255) {
				t.Fatal(mode, "DATA", i)
			}
			if i%8 == 7 && mode != "prefix7" {
				drop, done = d.take(mode, cut, Record{Kind: 2, Count: 8, First: first, Offset: first + batch})
				if drop != (mode == "ackgroup") || done != (mode == "ackgroup" && i == 255) {
					t.Fatal(mode, "ACK", i)
				}
			}
		}
		if d.count != map[string]uint64{"control": 0, "prefix7": 249, "ackgroup": 32}[mode] {
			t.Fatal(mode, d.count)
		}
	}
}

func TestSamples20(t *testing.T) {
	a := actor{config: config{Profile: "STREAM-020", Total: wireLimit}}
	if a.cut() != 499712000 {
		t.Fatal(a.cut())
	}
	var selected []uint64
	for first := uint64(0); first < a.Total; first += batch {
		if a.capture20(first) {
			selected = append(selected, first)
		}
	}
	want := []uint64{0, 499701760, 499712000, 500029440, 500039680, 999997440}
	if len(selected) != len(want) {
		t.Fatal(selected)
	}
	for i := range want {
		if selected[i] != want[i] {
			t.Fatal(selected)
		}
	}
	a.Total = 706561
	if a.cut() != 327680 || !a.capture20(batch) {
		t.Fatal("short samples")
	}
	a.Profile = "STREAM-007"
	if a.cut() != 348160 {
		t.Fatal("changed legacy cut")
	}
	raw, err := json.Marshal(a.log)
	if err != nil || bytes.Contains(raw, []byte(`"groups"`)) {
		t.Fatal("unexpected groups on legacy record")
	}
}
