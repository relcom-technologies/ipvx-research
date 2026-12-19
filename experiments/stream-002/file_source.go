package main

import (
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
)

// STREAM-007 uses the public INTEROP-008 generator at the sender only.
type fileSeed [16]byte

func (seed fileSeed) fill(dst []byte, first uint64) {
	var input [20]byte
	copy(input[:], seed[:])
	binary.BigEndian.PutUint32(input[16:], uint32(first))
	xof := sha3.NewSHAKE256()
	xof.Write(input[:])
	xof.Read(dst)
}

func (seed fileSeed) digest(total uint64) (sum [32]byte) {
	var page [receiveBatch]byte
	h := sha256.New()
	for first := uint64(0); first < total; first += receiveBatch {
		data := page[:min(receiveBatch, total-first)]
		seed.fill(data, first)
		h.Write(data)
	}
	h.Sum(sum[:0])
	return sum
}
