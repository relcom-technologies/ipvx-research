package main

import (
	"bytes"
	"testing"
)

func testRoute19(t *testing.T, source, relay byte, total, base uint64) *route19 {
	t.Helper()
	r, err := makeRoute19(source, relay, total, base)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func exchange19(t *testing.T, r *route19, first []byte, from, relay, to byte, want Record, payload []byte) {
	t.Helper()
	if len(first) != wireMin+len(payload) || [etherLen]byte(first) != wireEthernet(from, relay) ||
		string(first[14:18]) != "IXB2" {
		t.Fatal("first Ethernet frame")
	}
	if got, ok := wireRead(first, r.total); !ok || got != want {
		t.Fatal("first header", got, want)
	}
	second, err := r.forwardFrame(first, want.Kind)
	if err != nil || [etherLen]byte(second) != wireEthernet(relay, to) {
		t.Fatal("second Ethernet frame", err)
	}
	want.Hop = 1
	got, body, err := r.receiveFrame(second, want.Kind)
	if err != nil || got != want || !bytes.Equal(body, payload) {
		t.Fatal("delivery", err, got, want)
	}
}

func TestTransfers19(t *testing.T) {
	for _, source := range []byte{1, 2} {
		for _, relay := range []byte{3, 4} {
			for _, size := range [][2]uint64{{1, 0}, {10240, 0}, {11537, 0}, {11537, 10240},
				{wireLimit, wireLimit - wireLimit%10240}} {
				total, base := size[0], size[1]
				r := testRoute19(t, source, relay, total, base)
				var seq, ack uint64
				for first := base; first < total; first += 10240 {
					end := min(first+10240, total)
					count := uint16((end - first + 1279) / 1280)
					for pos := first; pos < end; pos += 1280 {
						seq++
						data := bytes.Repeat([]byte{byte(seq)}, int(min(end-pos, 1280)))
						raw, err := r.sealData(first, pos, data)
						if err != nil {
							t.Fatal(err)
						}
						want := Record{Kind: 1, Count: count, First: first, Offset: pos, Seq: seq, Context: r.scope}
						exchange19(t, r, raw, source, relay, 3-source, want, data)
					}
					ack++
					var digest []byte
					if end == total {
						digest = bytes.Repeat([]byte{0xab}, 32)
					}
					raw, err := r.sealAck(first, digest)
					if err != nil {
						t.Fatal(err)
					}
					want := Record{Kind: 2, Count: count, First: first, Offset: end, Seq: ack, Context: r.scope}
					exchange19(t, r, raw, 3-source, relay, source, want, digest)
				}
				if _, err := r.sealData(base, base, []byte{1}); err == nil {
					t.Fatal("DATA after end")
				}
				if _, err := r.sealAck(base, make([]byte, 32)); err == nil {
					t.Fatal("ACK after end")
				}
			}
		}
	}
}

func TestBindings19(t *testing.T) {
	for _, arg := range [][4]uint64{{0, 3, 1, 0}, {3, 4, 1, 0}, {1, 2, 1, 0}, {2, 5, 1, 0},
		{1, 3, 0, 0}, {1, 3, wireLimit + 1, 0}, {1, 3, 10240, 10240}, {1, 3, 10240, Chunk}} {
		if _, err := makeRoute19(byte(arg[0]), byte(arg[1]), arg[2], arg[3]); err == nil {
			t.Fatal("invalid route", arg)
		}
	}
	r := testRoute19(t, 1, 3, 10241, 0)
	other := testRoute19(t, 1, 3, 10241, 0)
	if r.scope == other.scope || r.scope == [32]byte{} {
		t.Fatal("path context")
	}
	for _, args := range [][3]uint64{{0, Chunk, Chunk}, {Chunk, 0, Chunk}, {0, 0, 1}} {
		if _, err := r.sealData(args[0], args[1], make([]byte, args[2])); err == nil {
			t.Fatal("unexpected sender DATA")
		}
	}
	if _, err := r.sealAck(0, make([]byte, 32)); err == nil {
		t.Fatal("early digest")
	}
	if _, err := r.sealAck(10240, make([]byte, 32)); err == nil {
		t.Fatal("skipped ACK")
	}
	raw, err := r.sealData(0, 0, make([]byte, Chunk))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.forwardFrame(raw, 1); err == nil {
		t.Fatal("other context")
	}
	for _, kind := range []byte{0, 2, 3} {
		if _, err := r.forwardFrame(raw, kind); err == nil {
			t.Fatal("wrong kind")
		}
	}
	if _, _, err := r.receiveFrame(raw, 1); err == nil {
		t.Fatal("missing relay")
	}
}

func TestIndependentOrder19(t *testing.T) {
	r := testRoute19(t, 2, 4, 10241, 0)
	for _, kind := range []byte{1, 2} {
		seal := func(i uint64) ([]byte, error) {
			if kind == 1 {
				return r.sealData(0, i*Chunk, make([]byte, Chunk))
			}
			return r.sealAck(i*10240, make([]byte, i*32))
		}
		a, err := seal(0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seal(0); err == nil {
			t.Fatal("duplicate send")
		}
		b, err := seal(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.forwardFrame(b, kind); err == nil {
			t.Fatal("skipped first relay frame")
		}
		duplicate := bytes.Clone(a)
		first, err := r.forwardFrame(a, kind)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.forwardFrame(duplicate, kind); err == nil {
			t.Fatal("duplicate at relay")
		}
		second, err := r.forwardFrame(b, kind)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.receiveFrame(second, kind); err == nil {
			t.Fatal("skipped first delivery")
		}
		if _, _, err := r.receiveFrame(first, kind); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.receiveFrame(first, kind); err == nil {
			t.Fatal("duplicate delivery")
		}
		if _, _, err := r.receiveFrame(second, kind); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBatchFields19(t *testing.T) {
	r := testRoute19(t, 1, 3, 20480, 0)
	// All examples fit the generic wire format but disagree with this
	// path's locally expected first batch. Check both receiving stages.
	for _, rec := range []Record{
		{Kind: 1, Count: 1}, {Kind: 1, Count: 8, Offset: Chunk},
		{Kind: 1, Count: 8, First: Chunk, Offset: Chunk},
		{Kind: 2, Count: 1, Offset: Chunk},
		{Kind: 2, Count: 8, First: Chunk, Offset: 9 * Chunk},
	} {
		rec.Context, rec.Seq = r.scope, 1
		d, _ := r.direction(rec.Kind)
		var payload []byte
		if rec.Kind == 1 {
			payload = make([]byte, Chunk)
		}
		for hop, link := range []Link{d.in, d.out} {
			rec.Hop = byte(hop)
			raw, err := Seal(d.endpoints, link, rec, payload, r.total)
			if err != nil {
				t.Fatal(err)
			}
			if hop == 0 {
				_, err = r.forwardFrame(raw, rec.Kind)
			} else {
				_, _, err = r.receiveFrame(raw, rec.Kind)
			}
			if err == nil {
				t.Fatal("accepted wrong batch", rec)
			}
		}
	}
}
