// One local STREAM-019 path. The caller serializes access, owns the grant
// and queues, and matches each authenticated ACK to the stored object.
package main

import (
	"crypto/cipher"
	"crypto/rand"
)

const batch19 = 8 * Chunk

type direction19 struct {
	endpoints cipher.AEAD
	in, out   Link
	// Committed record counts at the sender, relay and receiver.
	sent, forwarded, received uint64
}

type route19 struct {
	scope       [32]byte
	total, base uint64
	data, ack   direction19
}

func makeRoute19(source, relay byte, total, base uint64) (*route19, error) {
	if (source != 1 && source != 2) || (relay != 3 && relay != 4) ||
		total > wireLimit || base >= total || base%batch19 != 0 {
		return nil, errWire
	}
	r := &route19{total: total, base: base}
	if _, err := rand.Read(r.scope[:]); err != nil {
		return nil, err
	}
	if r.scope == [32]byte{} {
		return nil, errWire
	}
	dest := 3 - source
	for _, d := range []*direction19{&r.data, &r.ack} {
		d.in = Link{From: source, To: relay}
		d.out = Link{From: relay, To: dest}
		var key [32]byte
		for _, k := range []*[32]byte{&key, &d.in.Key, &d.out.Key} {
			if _, err := rand.Read(k[:]); err != nil {
				return nil, err
			}
		}
		if !d.in.valid() || !d.out.valid() {
			return nil, errWire
		}
		a, err := AEAD(key)
		if err != nil {
			return nil, err
		}
		d.endpoints = a
		source, dest = dest, source
	}
	return r, nil
}

// Each stage derives its own next record from its local count. Sequence
// numbers restart at one on a new path. Object offsets stay absolute.
func (r *route19) expected(kind, hop byte, done uint64) (Record, error) {
	offset := r.base + done*Chunk
	first := offset - offset%batch19
	if kind == 2 {
		first = r.base + done*batch19
		offset = min(first+batch19, r.total)
	}
	if first >= r.total || (kind == 1 && offset >= r.total) {
		return Record{}, errWire
	}
	count := min(8, (r.total-first+Chunk-1)/Chunk)
	return Record{Kind: kind, Hop: hop, Count: uint16(count), First: first,
		Offset: offset, Seq: done + 1, Context: r.scope}, nil
}

func (r *route19) sealData(first, offset uint64, payload []byte) ([]byte, error) {
	d := &r.data
	want, err := r.expected(1, 0, d.sent)
	if err != nil || want.First != first || want.Offset != offset {
		return nil, errWire
	}
	raw, err := Seal(d.endpoints, d.in, want, payload, r.total)
	if err == nil {
		d.sent++
	}
	return raw, err
}

func (r *route19) sealAck(first uint64, digest []byte) ([]byte, error) {
	d := &r.ack
	want, err := r.expected(2, 0, d.sent)
	if err != nil || want.First != first {
		return nil, errWire
	}
	raw, err := Seal(d.endpoints, d.in, want, digest, r.total)
	if err == nil {
		d.sent++
	}
	return raw, err
}

func (r *route19) direction(kind byte) (*direction19, error) {
	switch kind {
	case 1:
		return &r.data, nil
	case 2:
		return &r.ack, nil
	default:
		return nil, errWire
	}
}

// forwardFrame consumes the first frame in place. The relay verifies
// the incoming link and batch position without opening the payload.
func (r *route19) forwardFrame(raw []byte, kind byte) ([]byte, error) {
	d, err := r.direction(kind)
	if err != nil {
		return nil, err
	}
	want, err := r.expected(kind, 0, d.forwarded)
	if err != nil {
		return nil, err
	}
	got, err := Check(raw, d.in, r.scope, kind, 0, want.Seq, r.total)
	if err != nil || got != want {
		return nil, errWire
	}
	if err := Forward(raw, d.out, d.forwarded+1); err != nil {
		return nil, err
	}
	d.forwarded++
	return raw, nil
}

func (r *route19) receiveFrame(raw []byte, kind byte) (Record, []byte, error) {
	d, err := r.direction(kind)
	if err != nil {
		return Record{}, nil, err
	}
	want, err := r.expected(kind, 1, d.received)
	if err != nil {
		return Record{}, nil, err
	}
	got, err := Check(raw, d.out, r.scope, kind, 1, want.Seq, r.total)
	if err != nil || got != want {
		return Record{}, nil, errWire
	}
	plain, err := Open(d.endpoints, raw)
	if err != nil {
		return Record{}, nil, err
	}
	d.received++
	return got, plain, nil
}
