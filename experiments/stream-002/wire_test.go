package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func wireTestKey(n byte) [32]byte { return sha256.Sum256([]byte{n}) }

func wireTestCipher(t *testing.T, kind byte) cipher.AEAD {
	t.Helper()
	a, err := AEAD(wireTestKey(kind))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func wireTestLink(i byte) Link {
	return Link{From: i + 1, To: i + 2, Key: wireTestKey(10 + i)}
}

func TestWireBatches(t *testing.T) {
	for _, test := range []struct {
		total, first uint64
		count        uint16
	}{
		{1, 0, 1}, {Chunk, 0, 1}, {8*Chunk + 1, 0, 8}, {9*Chunk + 17, 8 * Chunk, 2},
		{8 * Chunk, 0, 8}, {1_000_000_000, 1_000_000_000 - 8*Chunk, 8},
	} {
		total, first, count := test.total, test.first, test.count
		end := min(total, first+uint64(count)*Chunk)
		for index := uint16(0); index <= count; index++ {
			r := Record{Kind: 1, First: first, Count: count, Offset: first + uint64(index)*Chunk, Seq: 1, Context: wireTestKey(3)}
			var plain []byte
			if index < count {
				plain = bytes.Repeat([]byte{byte(index + 1)}, int(min(Chunk, total-r.Offset)))
			} else {
				r.Kind, r.Offset = 2, end
				if end == total {
					plain = bytes.Repeat([]byte{0xab}, 32)
				}
			}
			a := wireTestCipher(t, r.Kind)
			raw, err := Seal(a, wireTestLink(0), r, plain, total)
			if err != nil || len(raw) != 138+len(plain) {
				t.Fatal("seal", r, err)
			}
			original := bytes.Clone(raw)
			for i := byte(0); i <= 6; i++ {
				r.Hop, r.Seq = i, uint64(i)+1
				link := wireTestLink(i)
				if i > 0 {
					if err := Forward(raw, link, r.Seq); err != nil {
						t.Fatal(err)
					}
				}
				got, err := Check(raw, link, r.Context, r.Kind, i, r.Seq, total)
				if err != nil || got != r || !bytes.Equal(raw[14:19], original[14:19]) ||
					!bytes.Equal(raw[20:70], original[20:70]) || !bytes.Equal(raw[78:len(raw)-32], original[78:len(raw)-32]) {
					t.Fatal("wire transit", i, got, r, err)
				}
			}
			opened, err := Open(a, raw)
			if err != nil || !bytes.Equal(opened, plain) {
				t.Fatal("open", r, err)
			}
			before := bytes.Clone(raw)
			if Forward(raw, wireTestLink(7), 8) == nil || !bytes.Equal(before, raw) {
				t.Fatal("past last hop")
			}
		}
	}
}

func TestWireLayout(t *testing.T) {
	a := wireTestCipher(t, 1)
	body := bytes.Repeat([]byte{0x42}, Chunk)
	r := Record{Kind: 1, Count: 2, First: Chunk, Offset: 2 * Chunk, Seq: 0x0123456789abcdef, Context: wireTestKey(3)}
	link := wireTestLink(0)
	raw, err := Seal(a, link, r, body, 3*Chunk)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x88, 0xb6, 'I', 'X', 'B', '2', 1, 0, 0, 2}
	header = append(header, r.Context[:]...)
	for _, v := range []uint64{r.First, r.Offset, r.Seq} {
		header = binary.BigEndian.AppendUint64(header, v)
	}
	if !bytes.Equal(header, raw[:78]) {
		t.Fatal("wire header")
	}
	mac := hmac.New(sha256.New, link.Key[:])
	mac.Write(raw[:len(raw)-32])
	if !hmac.Equal(mac.Sum(nil), raw[len(raw)-32:]) {
		t.Fatal("link authentication")
	}
	key := wireTestKey(1)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := append(bytes.Clone(header[14:19]), header[20:70]...)
	data, err := gcm.Open(nil, raw[78:90], raw[90:len(raw)-32], aad)
	if err != nil || !bytes.Equal(data, body) {
		t.Fatal("standard GCM", err)
	}
	if _, err := Seal(gcm, link, r, body, 3*Chunk); err == nil {
		t.Fatal("caller-supplied nonce")
	}
	again, err := Seal(a, link, r, body, 3*Chunk)
	if err != nil || bytes.Equal(raw[78:90], again[78:90]) {
		t.Fatal("repeated nonce")
	}
}

func TestWireBinding(t *testing.T) {
	a := wireTestCipher(t, 1)
	link := wireTestLink(0)
	r := Record{Kind: 1, Count: 1, Seq: 1, Context: wireTestKey(3)}
	raw, err := Seal(a, link, r, make([]byte, Chunk), 2*Chunk)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(b []byte, l Link, want Record, total uint64) {
		t.Helper()
		got, err := Check(b, l, want.Context, want.Kind, want.Hop, want.Seq, total)
		if err == nil || got != (Record{}) {
			t.Fatal("accepted invalid frame or returned partial record")
		}
	}
	for i := range raw {
		reject(raw[:i], link, r, 2*Chunk)
		raw[i] ^= 1
		reject(raw, link, r, 2*Chunk)
		raw[i] ^= 1
	}
	reject(append(bytes.Clone(raw), 0), link, r, 2*Chunk)
	for _, total := range []uint64{0, Chunk - 1, 1_000_000_001} {
		reject(raw, link, r, total)
	}
	for _, l := range []Link{{2, 1, link.Key}, {1, 2, wireTestKey(7)}, {1, 2, [32]byte{}}} {
		reject(raw, l, r, 2*Chunk)
	}
	for _, change := range []func(*Record){
		func(r *Record) { r.Seq++ }, func(r *Record) { r.Hop++ }, func(r *Record) { r.Kind++ }, func(r *Record) { r.Context[0]++ },
	} {
		want := r
		change(&want)
		reject(raw, link, want, 2*Chunk)
	}
	if plain, err := Open(wireTestCipher(t, 2), raw); err == nil || plain != nil {
		t.Fatal("wrong endpoint key")
	}
	// A relay can replace the link tag. It cannot change the count, nonce,
	// ciphertext or end tag without detection at the destination.
	for _, pos := range []int{21, 78, 90, len(raw) - 33} {
		b := bytes.Clone(raw)
		b[pos] ^= 1
		if pos == 21 {
			b[pos] = 2
		}
		mac := hmac.New(sha256.New, link.Key[:])
		mac.Write(b[:len(b)-32])
		copy(b[len(b)-32:], mac.Sum(nil))
		if _, err := Check(b, link, r.Context, 1, 0, 1, 2*Chunk); err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(b)
		if plain, err := Open(a, b); err == nil || plain != nil || !bytes.Equal(before, b) {
			t.Fatal("endpoint integrity", pos)
		}
	}
}

func TestWireLimits(t *testing.T) {
	if _, err := AEAD([32]byte{}); err == nil {
		t.Fatal("unset key")
	}
	a := wireTestCipher(t, 1)
	r := Record{Kind: 1, Count: 1, Seq: 1, Context: wireTestKey(3)}
	link := wireTestLink(0)
	plain := make([]byte, Chunk)
	for _, change := range []func(*Record){
		func(r *Record) { r.Count = 0 }, func(r *Record) { r.Count = 9 }, func(r *Record) { r.Count = 2 },
		func(r *Record) { r.First = 1 }, func(r *Record) { r.First = ^uint64(0) }, func(r *Record) { r.Offset = 1 },
		func(r *Record) { r.Offset = Chunk }, func(r *Record) { r.Offset = ^uint64(0) }, func(r *Record) { r.Context = [32]byte{} },
		func(r *Record) { r.Kind = 0 }, func(r *Record) { r.Kind = 3 }, func(r *Record) { r.Seq = 0 }, func(r *Record) { r.Hop = 7 },
	} {
		want := r
		change(&want)
		if raw, err := Seal(a, link, want, plain, Chunk); err == nil || raw != nil {
			t.Fatal("bad header", want)
		}
	}
	ack := r
	ack.Kind, ack.Offset = 2, Chunk
	for _, tc := range []struct {
		r     Record
		n     int
		total uint64
	}{
		{r, 0, 1}, {r, Chunk - 1, Chunk}, {r, Chunk + 1, Chunk + 1}, {r, Chunk, 0}, {r, Chunk, 1_000_000_001},
		{ack, 0, Chunk}, {ack, 31, Chunk}, {ack, 32, 2 * Chunk}, {ack, 32, Chunk - 1}, {ack, 1, 2 * Chunk},
	} {
		if raw, err := Seal(a, link, tc.r, make([]byte, tc.n), tc.total); err == nil || raw != nil {
			t.Fatal("bad length", tc)
		}
	}
	raw, err := Seal(a, link, r, plain, Chunk)
	if err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(raw)
	for _, out := range []Link{{}, {1, 2, link.Key}, {2, 2, link.Key}, {2, 1, link.Key}, {2, 0, link.Key}, {2, 3, [32]byte{}}} {
		if Forward(raw, out, 2) == nil || !bytes.Equal(before, raw) {
			t.Fatal("invalid outgoing edge")
		}
	}
	if Forward(raw, wireTestLink(1), 0) == nil || !bytes.Equal(before, raw) {
		t.Fatal("zero sequence")
	}
	for _, b := range [][]byte{nil, raw[:137], append(bytes.Clone(raw), 1)} {
		if Forward(b, wireTestLink(1), 2) == nil {
			t.Fatal("bad frame")
		}
		if plain, err := Open(a, b); err == nil || plain != nil {
			t.Fatal("bad ciphertext")
		}
	}
}
