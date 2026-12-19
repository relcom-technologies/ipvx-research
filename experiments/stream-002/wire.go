package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	Chunk     = 1280
	wireLimit = 1_000_000_000
	etherLen  = 14
	sealedAt  = etherLen + 64
	gcmBytes  = 12 + 16
	wireMin   = sealedAt + gcmBytes + sha256.Size
)

var errWire = errors.New("invalid STREAM-002 record")

type Record struct {
	Kind, Hop          byte
	Count              uint16
	First, Offset, Seq uint64
	Context            [32]byte
}

type Link struct {
	From, To byte
	Key      [32]byte
}

func (l Link) valid() bool {
	return l.From != 0 && l.To != 0 && l.From != l.To && l.Key != [32]byte{}
}

func wireEthernet(from, to byte) [etherLen]byte {
	return [etherLen]byte{0: 2, 5: to, 6: 2, 11: from, 12: 0x88, 13: 0xb6}
}

// AEAD uses separate provisioned DATA and ACK keys for each path context.
func AEAD(key [32]byte) (cipher.AEAD, error) {
	if key == [32]byte{} {
		return nil, errWire
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func wireCipher(a cipher.AEAD) bool {
	return a != nil && a.NonceSize() == 0 && a.Overhead() == gcmBytes
}

func (r Record) fits(n int, total uint64) bool {
	if total == 0 || total > wireLimit || r.Context == [32]byte{} || r.Hop > 6 || r.Seq == 0 ||
		r.Count < 1 || r.Count > 8 || r.First >= total || r.First%Chunk != 0 {
		return false
	}
	// Bound First and Count before addition. Every batch member must exist.
	last := r.First + uint64(r.Count-1)*Chunk
	if last >= total {
		return false
	}
	switch r.Kind {
	case 1:
		return r.Offset >= r.First && r.Offset <= last && r.Offset%Chunk == 0 &&
			uint64(n) == min(Chunk, total-r.Offset)
	case 2:
		return r.Offset == min(last+Chunk, total) &&
			(r.Offset == total && n == sha256.Size || r.Offset < total && n == 0)
	}
	return false
}

func wireAAD(h []byte) (aad [55]byte) {
	copy(aad[:5], h[:5])
	copy(aad[5:], h[6:56])
	return
}

func wireMAC(link Link, body, dst []byte) []byte {
	mac := hmac.New(sha256.New, link.Key[:])
	mac.Write(body)
	return mac.Sum(dst)
}

func Seal(a cipher.AEAD, link Link, r Record, plain []byte, total uint64) ([]byte, error) {
	if !wireCipher(a) || !link.valid() || !r.fits(len(plain), total) {
		return nil, errWire
	}
	raw := make([]byte, sealedAt, wireMin+len(plain))
	eth := wireEthernet(link.From, link.To)
	copy(raw, eth[:])
	h := raw[etherLen:]
	copy(h, "IXB2")
	h[4], h[5] = r.Kind, r.Hop
	binary.BigEndian.PutUint16(h[6:], r.Count)
	copy(h[8:40], r.Context[:])
	binary.BigEndian.PutUint64(h[40:], r.First)
	binary.BigEndian.PutUint64(h[48:], r.Offset)
	binary.BigEndian.PutUint64(h[56:], r.Seq)
	aad := wireAAD(h)
	raw = a.Seal(raw, nil, plain, aad[:])
	return wireMAC(link, raw, raw), nil
}

func wireRead(raw []byte, total uint64) (Record, bool) {
	if len(raw) < wireMin || len(raw) > wireMin+Chunk || raw[5] == 0 || raw[11] == 0 || raw[5] == raw[11] ||
		[etherLen]byte(raw) != wireEthernet(raw[11], raw[5]) {
		return Record{}, false
	}
	h := raw[etherLen:sealedAt]
	if string(h[:4]) != "IXB2" {
		return Record{}, false
	}
	r := Record{Kind: h[4], Hop: h[5], Count: binary.BigEndian.Uint16(h[6:]), Context: [32]byte(h[8:]),
		First: binary.BigEndian.Uint64(h[40:]), Offset: binary.BigEndian.Uint64(h[48:]), Seq: binary.BigEndian.Uint64(h[56:])}
	n := len(raw) - wireMin
	if total == 0 {
		// After Check, only structural checks can be repeated without the
		// transfer size. A short chunk or digest fixes the end exactly.
		total = wireLimit
		if r.Kind == 1 && n < Chunk {
			total = r.Offset + uint64(n)
		}
		if r.Kind == 2 && n == sha256.Size {
			total = r.Offset
		}
	}
	return r, r.fits(n, total)
}

// Check consumes no state. The caller supplies the authorized directed edge
// and its next sequence number, and retains exclusive ownership of raw.
func Check(raw []byte, link Link, context [32]byte, kind, hop byte, expectedSeq, total uint64) (Record, error) {
	r, ok := wireRead(raw, total)
	if !ok || total == 0 || !link.valid() || raw[11] != link.From || raw[5] != link.To ||
		r.Context != context || r.Kind != kind || r.Hop != hop || r.Seq != expectedSeq {
		return Record{}, errWire
	}
	end := len(raw) - sha256.Size
	if !hmac.Equal(wireMAC(link, raw[:end], nil), raw[end:]) {
		return Record{}, errWire
	}
	return r, nil
}

// Forward rewrites an exclusively held frame in place after Check. The
// configured path supplies out and its own sequence, independent of ingress.
func Forward(raw []byte, out Link, seq uint64) error {
	r, ok := wireRead(raw, 0)
	if !ok || r.Hop == 6 || seq == 0 || !out.valid() || out.From != raw[5] || out.To == raw[11] {
		return errWire
	}
	eth := wireEthernet(out.From, out.To)
	copy(raw, eth[:])
	raw[etherLen+5]++
	binary.BigEndian.PutUint64(raw[sealedAt-8:], seq)
	end := len(raw) - sha256.Size
	copy(raw[end:], wireMAC(out, raw[:end], raw[end:end]))
	return nil
}

// Open checks end-to-end authentication on the exact bytes accepted by Check.
func Open(a cipher.AEAD, raw []byte) ([]byte, error) {
	if _, ok := wireRead(raw, 0); !ok || !wireCipher(a) {
		return nil, errWire
	}
	aad := wireAAD(raw[etherLen:sealedAt])
	plain, err := a.Open(nil, nil, raw[sealedAt:len(raw)-sha256.Size], aad[:])
	if err != nil {
		return nil, errWire
	}
	return plain, nil
}
