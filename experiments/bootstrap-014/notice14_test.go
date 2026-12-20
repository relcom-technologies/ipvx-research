package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
	"testing/iotest"
)

func TestPublishedCertificates(t *testing.T) {
	// Each H2..H7 identity is committed by the next record. H8 is the
	// installed checkpoint in the final retained event of path 1-3.
	data, err := os.ReadFile("../bootstrap-013/evidence/chain-1.json")
	if err != nil {
		t.Fatal(err)
	}
	var chain struct {
		Local   string
		Updates [][]string
	}
	if err := json.Unmarshal(data, &chain); err != nil || len(chain.Updates) != 8 {
		t.Fatal("invalid fixture", err)
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for i, row := range chain.Updates {
		for j := 0; j < 2; j++ {
			u := decode(row[j])
			raw := append(decode(chain.Local), byte(3+j))
			raw = append(raw, u[:14]...)
			raw = append(raw, "IXN4"...)
			raw = append(raw, u[22:len(u)-556]...)
			got := readNotice(iotest.OneByteReader(bytes.NewReader(raw)))
			if i == 0 {
				if got != nil {
					t.Fatal("initial checkpoint passed as a notice")
				}
				continue
			}
			id := decode("a422c58702d8a58e20ec41768cc1a5cbc32ef7e0b94df9a9f32d797e9381e4f4")
			if i+1 < len(chain.Updates) {
				id = decode(chain.Updates[i+1][j])[74:106]
			}
			if !bytes.Equal(got, append([]byte{byte(i + 1)}, id...)) {
				t.Fatalf("H%d relay %d returned %x", i+1, 3+j, got)
			}
		}
	}
}

// A freshly signed test body isolates field validation from signature errors.
func signed(t *testing.T, height, timestamp uint64, mask byte, change func([]byte)) []byte {
	t.Helper()
	local := bytes.Repeat([]byte{1}, 312)
	copy(local, "IXP3")
	var keys [4]ed25519.PrivateKey
	for i := range keys {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = priv
		copy(local[56+32*i:], pub)
		local[184+32*i] = byte(i + 2)
	}
	profile := sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-003/profile\x00"), local[4:184]...))
	body := bytes.Repeat([]byte{1}, 168)
	copy(body, "IXB1")
	copy(body[4:], profile[:])
	binary.BigEndian.PutUint64(body[36:], height)
	binary.BigEndian.PutUint64(body[44:], timestamp)
	if change != nil {
		change(body)
	}
	input := append(local, 3, 2, 1, 0, 0, 0, 3, 2, 1, 0, 0, 0, 5, 0x88, 0xb5)
	input = append(input, "IXN4"...)
	input = append(input, body...)
	input = append(input, mask)
	msg := append([]byte("IPvX/BOOTSTRAP-001\x00"), body...)
	for i, key := range keys {
		if mask&(1<<i) != 0 {
			input = append(input, ed25519.Sign(key, msg)...)
		}
	}
	return input
}

func TestSignedBounds(t *testing.T) {
	for _, mask := range []byte{7, 11, 13, 14, 15} {
		for _, pair := range [][2]uint64{{2, 2000000001}, {8, 2000000021}} {
			got := notice(signed(t, pair[0], pair[1], mask, nil))
			if len(got) != 33 || got[0] != byte(pair[0]) {
				t.Fatalf("mask %d, pair %v", mask, pair)
			}
		}
	}
	for _, pair := range [][2]uint64{
		{1, 2000000001}, {9, 2000000001}, {258, 2000000001},
		{2, 2000000000}, {2, 2000000022}, {2, 1<<32 + 2000000001},
	} {
		if notice(signed(t, pair[0], pair[1], 15, nil)) != nil {
			t.Fatalf("accepted out-of-range pair %v", pair)
		}
	}
	for _, span := range [][2]int{{0, 4}, {4, 36}, {52, 84}, {84, 116}, {116, 136}, {136, 168}} {
		raw := signed(t, 3, 2000000003, 7, func(body []byte) { clear(body[span[0]:span[1]]) })
		if notice(raw) != nil {
			t.Fatalf("accepted invalid field %v", span)
		}
	}
}

func TestEnvelopeAndPins(t *testing.T) {
	raw := signed(t, 4, 2000000006, 15, nil)
	for _, change := range []func([]byte){
		func(b []byte) { b[0]++ },
		func(b []byte) { clear(b[4:36]) },
		func(b []byte) { clear(b[36:56]) },
		func(b []byte) { clear(b[280:312]) },
		func(b []byte) { copy(b[184:216], b[56:88]) },
		func(b []byte) { copy(b[184:216], b[216:248]) },
		func(b []byte) { b[312], b[318] = 2, 2 },
		func(b []byte) { b[318] = 4 },
		func(b []byte) { b[324]++ },
		func(b []byte) { b[326]++ },
		func(b []byte) { b[330]++ },
		func(b []byte) { b[499] = 7 },
		func(b []byte) { b[499] = 23 },
		func(b []byte) { copy(b[500:564], b[564:628]) },
		func(b []byte) { b[755]++ },
	} {
		b := bytes.Clone(raw)
		change(b)
		if notice(b) != nil {
			t.Fatalf("accepted altered field with first difference at %d", firstDiff(b, raw))
		}
	}
	// The stateless parser does not receive device keys or their proofs.
	raw[311]++
	if notice(raw) == nil {
		t.Fatal("device pins are only checked for shape and uniqueness")
	}
}

func firstDiff(a, b []byte) int {
	for i := range a {
		if a[i] != b[i] {
			return i
		}
	}
	return -1
}

func TestLengthsAndReadError(t *testing.T) {
	raw := signed(t, 8, 2000000021, 15, nil)
	for length := 0; length < len(raw); length++ {
		if notice(raw[:length]) != nil {
			t.Fatalf("accepted truncation to %d octets", length)
		}
	}
	buf := bytes.NewReader(append(raw, make([]byte, 4096)...))
	if readNotice(buf) != nil || buf.Len() != 4095 {
		t.Fatal("overlong input should be rejected at byte 757")
	}
	if readNotice(io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF))) != nil {
		t.Fatal("accepted read error")
	}
}
