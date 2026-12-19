package main

import "errors"

const receiveBatch = 8 * Chunk

var errOrder = errors.New("invalid STREAM-003 batch transition")

// Receiver owns one fresh Sink. The wire cursor may trail the stored prefix
// during a retry. Only the cursor can indicate when the retry is complete.
type Receiver struct {
	sink   *Sink
	lane   int
	cursor uint64
	failed error
}

func NewReceiver(sink *Sink) *Receiver {
	r := &Receiver{sink: sink}
	if sink == nil || sink.Next() != 0 {
		r.failed = errOrder
	}
	return r
}

// Accept takes one authenticated DATA chunk after link, sequence, grant and
// AEAD checks by the caller. A ready batch can be acknowledged once the
// caller has also verified Finish for a batch ending at the object length.
// Any failure terminates this transfer.
func (r *Receiver) Accept(lane int, rec Record, plain []byte) (ready bool, duplicate bool, err error) {
	if r.failed != nil {
		return false, false, r.failed
	}
	s := r.sink
	if s == nil || rec.Kind != 1 || !rec.fits(len(plain), s.total) ||
		rec.First%receiveBatch != 0 || uint64(rec.Count) != min(8, (s.total-rec.First+Chunk-1)/Chunk) {
		return r.fail(errOrder)
	}

	if lane != r.lane {
		// Primary to alternate is the only switch. The sender can still be
		// waiting for the batch containing the last byte received, even if
		// that batch was fully written and its ACK was sent. At a boundary
		// the next untouched batch is also possible.
		next := s.Next()
		if r.lane != 0 || lane != 1 || rec.Offset != rec.First ||
			(rec.First != next && (next == 0 || rec.First != (next-1)/receiveBatch*receiveBatch)) {
			return r.fail(errOrder)
		}
		r.lane = lane
		r.cursor = rec.First
	}
	if rec.Offset != r.cursor {
		return r.fail(errOrder)
	}
	duplicate, err = s.Write(rec.Offset, plain)
	if err != nil {
		return r.fail(err)
	}
	r.cursor += uint64(len(plain))
	return r.cursor == min(rec.First+receiveBatch, s.total), duplicate, nil
}

func (r *Receiver) fail(err error) (bool, bool, error) {
	r.failed = err
	if r.sink != nil && r.sink.failed == nil {
		r.sink.failed = err
	}
	return false, false, err
}
