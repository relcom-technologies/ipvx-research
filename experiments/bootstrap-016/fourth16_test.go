package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Construct inputs independently of the reader, including the canonical
// registry text. The 300 proof octets stand for locally verified H3 data.
type fixture struct {
	local     [312]byte
	r         byte
	pin       [32]byte
	witness   [4]ed25519.PrivateKey
	old, next [939]byte
}

func (f *fixture) state(frame *[939]byte, rotated bool) {
	pairs := make([]string, 4)
	for i := range pairs {
		start := 383 + i*64
		pairs[i] = fmt.Sprintf("[\"%x\",\"%x\"]", frame[start:start+32], frame[start+32:start+64])
	}
	epochs, schema := "", "STACK-001"
	if rotated {
		schema = "BOOTSTRAP-016"
		if f.r == 3 {
			epochs = "\"epochs\":[1,1,2,1],"
		} else {
			epochs = "\"epochs\":[1,1,1,2],"
		}
	}
	registry := fmt.Sprintf("{\"allowed\":[[1,3,2],[1,4,2],[2,3,1],[2,4,1]],%s"+
		"\"links\":[[1,3,1],[3,2,1],[2,4,2],[4,1,2]],\"registrations\":[%s],"+
		"\"schema\":\"%s\",\"withdrawn\":[%d,%d]}", epochs, strings.Join(pairs, ","), schema, f.r-2, 5-f.r)
	h := sha256.Sum256([]byte(registry))
	copy(frame[106:138], h[:])
}

func (f *fixture) sign(frame *[939]byte) [32]byte {
	msg := append([]byte("IPvX/BOOTSTRAP-001\x00"), frame[22:190]...)
	offset := 191
	for i, private := range f.witness {
		if frame[190]&(1<<i) != 0 {
			copy(frame[offset:], ed25519.Sign(private, msg))
			offset += 64
		}
	}
	return sha256.Sum256(msg)
}

func (f *fixture) bindNext() {
	start := 383 + (int(f.r)-1)*64
	f.pin = sha256.Sum256(f.next[start : start+64])
	f.state(&f.next, true)
	f.sign(&f.next)
}

func newFixture(r byte) fixture {
	f := fixture{r: r}
	copy(f.local[:], "IXP3")
	f.local[4], f.local[36] = 1, 2
	for i := range f.witness {
		f.witness[i] = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, 32))
		copy(f.local[56+i*32:], f.witness[i].Public().(ed25519.PublicKey))
		start := 383 + i*64
		f.old[start], f.old[start+32] = byte(10+2*i), byte(11+2*i)
		pin := sha256.Sum256(f.old[start : start+64])
		copy(f.local[184+i*32:], pin[:])
	}
	copy(f.old[:], []byte{2, 1, 0, 0, 0, r, 2, 1, 0, 0, 0, 5, 0x88, 0xb5})
	copy(f.old[14:], "IXU2")
	f.old[18], f.old[19], f.old[20], f.old[21] = r, r-2, 1, 0x69
	copy(f.old[22:], "IXB1")
	profile := sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-003/profile\x00"), f.local[4:184]...))
	copy(f.old[26:58], profile[:])
	binary.BigEndian.PutUint64(f.old[58:], 3)
	binary.BigEndian.PutUint64(f.old[66:], 2000000004)
	f.old[74], f.old[158], f.old[190] = 77, 88, 0x0d
	copy(f.old[138:158], f.local[36:56])
	for i := 639; i < 939; i++ {
		f.old[i] = byte(i)
	}
	f.state(&f.old, false)
	prior := f.sign(&f.old)
	f.next = f.old
	binary.BigEndian.PutUint64(f.next[58:], 4)
	binary.BigEndian.PutUint64(f.next[66:], 2000000005)
	copy(f.next[74:106], prior[:])
	f.next[190] = 0x0b
	start := 383 + (int(r)-1)*64
	f.next[start], f.next[start+32] = 32, 33
	f.bindNext()
	return f
}

func (f *fixture) input() []byte {
	return bytes.Join([][]byte{f.local[:], {f.r}, f.pin[:], f.old[:], f.next[:]}, nil)
}

func TestBothRelays(t *testing.T) {
	for _, r := range []byte{3, 4} {
		f := newFixture(r)
		raw := f.input()
		h := sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-001\x00"), f.next[22:190]...))
		var out, diag bytes.Buffer
		if run(nil, bytes.NewReader(raw), &out, &diag) != 0 || !bytes.Equal(out.Bytes(), append([]byte{2}, h[:]...)) || diag.Len() != 0 {
			t.Fatalf("relay %d: unexpected answer", r)
		}
		if !bytes.Equal(raw, f.input()) {
			t.Fatal("input modified")
		}
	}
}

func TestSignedDifferences(t *testing.T) {
	for _, r := range []byte{3, 4} {
		base := newFixture(r)
		for _, pos := range []int{22, 26, 58, 65, 66, 73, 74, 105, 106, 137, 138, 157, 158, 189} {
			f := base
			f.next[pos] ^= 1
			f.sign(&f.next)
			if fourth(f.input()) != nil {
				t.Fatalf("accepted modified signed field %d", pos)
			}
		}
		f := base
		f.next[190] = 7
		f.sign(&f.next)
		if fourth(f.input()) != nil {
			t.Fatal("different signing quorum")
		}
		f = base
		f.state(&f.next, false)
		f.sign(&f.next)
		if fourth(f.input()) != nil {
			t.Fatal("old registry schema at H4")
		}
		f = base
		f.old[106] ^= 1
		prior := f.sign(&f.old)
		copy(f.next[74:106], prior[:])
		f.sign(&f.next)
		if fourth(f.input()) != nil {
			t.Fatal("incorrect H3 commitment")
		}
	}
}

func TestAuthorizedPairOnly(t *testing.T) {
	for _, r := range []byte{3, 4} {
		base := newFixture(r)
		start := 383 + (int(r)-1)*64
		for _, dest := range []int{start, start + 32} {
			other := start
			if dest == start {
				other += 32
			}
			// Each alternative has a matching pin, commitment and signatures.
			for _, src := range [][]byte{make([]byte, 32), base.local[56:88], base.old[383:415],
				base.old[start : start+32], base.old[start+32 : start+64], base.old[607:639],
				base.next[other : other+32]} {
				f := base
				copy(f.next[dest:], src)
				f.bindNext()
				if fourth(f.input()) != nil {
					t.Fatalf("accepted reused or zero key for relay %d", r)
				}
			}
		}
		f := base
		f.next[383] ^= 1
		f.bindNext()
		if fourth(f.input()) != nil {
			t.Fatal("other device changed")
		}
	}
}

func TestFramingAndAuthentication(t *testing.T) {
	f := newFixture(4)
	raw := f.input()
	for _, i := range []int{0, 4, 36, 56, 184, 311, 312, 313, 344} {
		raw[i] ^= 1
		if fourth(raw) != nil {
			t.Fatalf("local input %d", i)
		}
		raw[i] ^= 1
	}
	for _, start := range []int{345, 1284} {
		for _, i := range []int{0, 5, 11, 13, 14, 18, 19, 21, 190, 191, 255, 319, 382, 383, 638, 639, 788, 789, 938} {
			raw[start+i] ^= 1
			if fourth(raw) != nil {
				t.Fatalf("frame at %d offset %d", start, i)
			}
			raw[start+i] ^= 1
		}
	}
}

type failedReader struct{}

func (failedReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestCLIReject(t *testing.T) {
	f := newFixture(3)
	raw := f.input()
	long := bytes.NewReader(append(raw, 1, 2))
	for _, tc := range []struct {
		args []string
		in   io.Reader
	}{
		{nil, bytes.NewReader(nil)},
		{nil, bytes.NewReader(raw[:2222])},
		{nil, long},
		{[]string{"extra"}, bytes.NewReader(raw)},
		{nil, failedReader{}},
	} {
		var out, diag bytes.Buffer
		if run(tc.args, tc.in, &out, &diag) != 1 || out.Len() != 0 || diag.String() != "REJECT\n" {
			t.Fatal("expected rejection")
		}
	}
	if long.Len() != 1 {
		t.Fatal("read beyond 2224 octets")
	}
}
