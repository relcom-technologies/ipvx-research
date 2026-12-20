package main

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

func receiveChunk(total, pos uint64) (Record, []byte) {
	first := pos / receiveBatch * receiveBatch
	count := min(uint64(8), 1+(total-first-1)/Chunk)
	rec := Record{Kind: 1, Hop: 6, Count: uint16(count), First: first, Offset: pos,
		Context: [32]byte{1}, Seq: pos/Chunk + 1}
	body := make([]byte, min(Chunk, total-pos))
	Fill(body, pos)
	return rec, body
}

func acceptChunk(t *testing.T, r *Receiver, lane int, pos uint64, wantDup bool) {
	t.Helper()
	s := r.sink
	before := s.Next()
	rec, data := receiveChunk(s.total, pos)
	ready, dup, err := r.Accept(lane, rec, data)
	end := pos + uint64(len(data))
	wantReady := end%receiveBatch == 0 || end == s.total
	if err != nil || dup != wantDup || ready != wantReady || s.Next() != max(before, end) {
		t.Fatalf("lane %d position %d ready=%v duplicate=%v next=%d error=%v",
			lane, pos, ready, dup, s.Next(), err)
	}
	if ready && end == s.total {
		sum, err := s.Finish()
		if err != nil || sum != ObjectDigest(s.total) {
			t.Fatalf("final digest %x error=%v", sum, err)
		}
	}
}

// Try every possible switch point, including before any DATA, immediately
// after a full batch, and after the final file was reopened and verified.
func TestReceiverSwitch(t *testing.T) {
	for _, total := range []uint64{1, Chunk, receiveBatch, receiveBatch + 1, 2*receiveBatch + 2*Chunk, 3*receiveBatch - 1} {
		for base := uint64(0); base < total; base += receiveBatch {
			count := min(uint64(8), 1+(total-base-1)/Chunk)
			for prefix := uint64(0); prefix <= count; prefix++ {
				t.Run(fmt.Sprintf("%d-%d-%d", total, base, prefix), func(t *testing.T) {
					s, path := testObjectSink(t, total)
					r := NewReceiver(s)
					stop := min(base+prefix*Chunk, total)
					for pos := uint64(0); pos < stop; pos += Chunk {
						acceptChunk(t, r, 0, pos, false)
					}
					for pos := base; pos < total; pos += Chunk {
						acceptChunk(t, r, 1, pos, pos < stop)
					}
					out, err := os.ReadFile(path)
					want := make([]byte, total)
					Fill(want, 0)
					if err != nil || !bytes.Equal(out, want) {
						t.Fatalf("wrong stored object, error=%v", err)
					}
				})
			}
		}
	}
}

func rejectChunk(t *testing.T, r *Receiver, lane int, rec Record, body []byte) {
	t.Helper()
	next := r.sink.Next()
	if ready, dup, err := r.Accept(lane, rec, body); ready || dup || err == nil || r.sink.Next() != next {
		t.Fatalf("bad record ready=%v duplicate=%v next=%d error=%v", ready, dup, r.sink.Next(), err)
	}
	// A later valid frame cannot rescue a rejected transfer.
	good, data := receiveChunk(r.sink.total, 0)
	if ready, dup, err := r.Accept(1, good, data); ready || dup || err == nil || r.sink.Next() != next {
		t.Fatal("receiver continued after rejection")
	}
	expectFailedSink(t, r.sink)
}

func TestReceiverRejectsBadOrder(t *testing.T) {
	const total = 3*receiveBatch + 1
	for _, c := range []struct {
		name      string
		primary   int
		alternate int
		lane      int
		offset    uint64
	}{
		{"negative-lane", 0, 0, -1, 0},
		{"second-backup", 0, 0, 2, 0},
		{"initial-gap", 0, 0, 1, receiveBatch},
		{"initial-partial", 0, 0, 1, Chunk},
		{"same-lane-replay", 1, 0, 0, 0},
		{"same-lane-batch-replay", 8, 0, 0, 0},
		{"same-lane-gap", 1, 0, 0, 2 * Chunk},
		{"older-completed-batch", 16, 0, 1, 0},
		{"older-after-partial", 9, 0, 1, 0},
		{"partial-resume-skips-duplicates", 1, 0, 1, Chunk},
		{"partial-skips-batch", 7, 0, 1, receiveBatch},
		{"rollback", 4, 1, 0, Chunk},
		{"second-replay", 4, 1, 1, 0},
		{"skipped-last-duplicate", 2, 1, 1, 2 * Chunk},
		{"replay-gap", 8, 1, 1, receiveBatch},
		{"post-retry-primary", 8, 8, 0, receiveBatch},
		{"post-retry-replay", 8, 8, 1, 0},
		{"post-final-replay", 25, 0, 0, 3 * receiveBatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := testObjectSink(t, total)
			r := NewReceiver(s)
			for i := range c.primary {
				acceptChunk(t, r, 0, uint64(i*Chunk), false)
			}
			for i := range c.alternate {
				acceptChunk(t, r, 1, uint64(i*Chunk), true)
			}
			rec, data := receiveChunk(total, c.offset)
			rejectChunk(t, r, c.lane, rec, data)
		})
	}
}

func TestReceiverRejectsMalformedBatch(t *testing.T) {
	for _, name := range []string{"count", "zero", "ack", "offset", "overflow", "short", "unaligned-batch"} {
		t.Run(name, func(t *testing.T) {
			s, _ := testObjectSink(t, 2*receiveBatch)
			r := NewReceiver(s)
			acceptChunk(t, r, 0, 0, false)
			rec, data := receiveChunk(s.total, Chunk)
			switch name {
			case "count":
				rec.Count--
			case "zero":
				rec.Count = 0
			case "ack":
				rec.Kind = 2
			case "offset":
				rec.Offset++
			case "overflow":
				rec.First, rec.Offset = ^uint64(0), ^uint64(0)
			case "short":
				data = data[:Chunk-1]
			case "unaligned-batch":
				rec.First = Chunk
			}
			rejectChunk(t, r, 0, rec, data)
		})
	}
}

func TestReceiverRetryConflict(t *testing.T) {
	for _, trial := range []struct{ total, end uint64 }{
		{receiveBatch, 3 * Chunk},        // Partial delivery.
		{2 * receiveBatch, receiveBatch}, // Lost intermediate ACK.
		{receiveBatch, receiveBatch},     // Lost final ACK.
		{2*Chunk + 1, 2*Chunk + 1},       // Lost ACK for a short tail.
	} {
		s, _ := testObjectSink(t, trial.total)
		r := NewReceiver(s)
		for pos := uint64(0); pos < trial.end; pos += Chunk {
			acceptChunk(t, r, 0, pos, false)
		}
		last := (trial.end - 1) / Chunk * Chunk
		for pos := uint64(0); pos < last; pos += Chunk {
			acceptChunk(t, r, 1, pos, true)
		}
		rec, data := receiveChunk(s.total, last)
		data[len(data)-1] ^= 1
		rejectChunk(t, r, 1, rec, data)
	}
}

func TestReceiverRequiresFreshSink(t *testing.T) {
	s, _ := testObjectSink(t, receiveBatch)
	rec, data := receiveChunk(s.total, 0)
	expectChunk(t, s, 0, data, false)
	for _, r := range []*Receiver{NewReceiver(nil), {}, NewReceiver(s)} {
		if ready, dup, err := r.Accept(0, rec, data); ready || dup || err == nil {
			t.Fatal("resumed without a fresh sink")
		}
	}
}

func TestReceiverClosedSink(t *testing.T) {
	s, _ := testObjectSink(t, receiveBatch)
	r := NewReceiver(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	rec, data := receiveChunk(s.total, 0)
	rejectChunk(t, r, 0, rec, data)
}
