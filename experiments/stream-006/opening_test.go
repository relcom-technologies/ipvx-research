package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"testing/iotest"
)

func testPair(total uint64) []byte {
	raw := make([]byte, 352)
	raw[0], raw[31] = 0x80, 1 // A full-width unsigned source.
	for i, open := range [][]byte{raw[32:160], raw[160:288]} {
		copy(open, "IXO3")
		open[19] = 1
		binary.BigEndian.PutUint64(open[20:28], total)
		open[60], open[92], open[124] = byte(2*i+1), byte(2*i+2), byte(i)
	}
	raw[288], raw[351] = 1, 2
	return raw
}

// Construct fresh matching receipts even for malformed OPENs. Rejection
// must then come from the pair checks rather than stale request hashes.
func withReceipts(pair []byte) []byte {
	out := bytes.NewBuffer(bytes.Clone(pair))
	for i, open := range [][]byte{pair[32:160], pair[160:288]} {
		message := sha256.New()
		message.Write([]byte("IPvX/IXO3/open\x00"))
		message.Write(open)
		request := sha256.Sum256(open)
		var result []byte
		if i == 1 {
			ready := sha256.New()
			ready.Write([]byte("IPvX/IXO3/ready\x00"))
			ready.Write(pair[288:352])
			result = ready.Sum(nil)
		}
		hash := sha256.Sum256(result)
		out.Write(pair[:32])
		out.Write(message.Sum(nil))
		out.Write(request[:])
		out.WriteByte(byte(i + 1))
		out.Write(make([]byte, 7))
		out.Write([]byte{0, byte(len(result))})
		out.Write(hash[:])
		out.Write(result)
	}
	return out.Bytes()
}

func reject(t *testing.T, raw []byte) {
	t.Helper()
	var out bytes.Buffer
	if checkOpening(bytes.NewReader(raw), &out) || out.Len() != 0 {
		t.Fatal("invalid input accepted or output released")
	}
}

func TestOpeningManifest(t *testing.T) {
	for _, total := range []uint64{1, 40961, 1_000_000_000} {
		pair := testPair(total)
		// All digest values are valid here, including all zeroes.
		if total > 1 {
			pair[60], pair[188] = 7, 7
		}
		raw := withReceipts(pair)
		var out bytes.Buffer
		if len(raw) != 660 || !checkOpening(iotest.OneByteReader(bytes.NewReader(raw)), &out) ||
			!bytes.Equal(out.Bytes(), pair[36:92]) {
			t.Fatalf("wrong manifest for length %d", total)
		}
	}
}

func TestOpeningPair(t *testing.T) {
	for _, total := range []uint64{0, 1_000_000_001, 1 << 63} {
		reject(t, withReceipts(testPair(total)))
	}
	for name, change := range map[string]func([]byte){
		"zero source":    func(p []byte) { clear(p[:32]) },
		"zero stream":    func(p []byte) { p[51], p[179] = 0, 0 },
		"other stream":   func(p []byte) { p[179]++ },
		"other length":   func(p []byte) { p[187]++ },
		"other digest":   func(p []byte) { p[188]++ },
		"legacy opening": func(p []byte) { p[35], p[163] = '2', '2' },
		"wrong order":    func(p []byte) { p[156], p[284] = 1, 0 },
		"repeated lane":  func(p []byte) { p[284] = 0 },
		"reserved 0":     func(p []byte) { p[157] = 1 },
		"reserved 1":     func(p []byte) { p[287] = 1 },
		"zero context 0": func(p []byte) { p[288] = 0 },
		"zero context 1": func(p []byte) { p[351] = 0 },
		"same contexts":  func(p []byte) { copy(p[320:], p[288:320]) },
	} {
		t.Run(name, func(t *testing.T) {
			pair := testPair(40961)
			change(pair)
			reject(t, withReceipts(pair))
		})
	}
}

func TestOpeningKeySeparation(t *testing.T) {
	keys := []int{92, 124, 220, 252}
	for i, start := range keys {
		pair := testPair(40961)
		clear(pair[start : start+32])
		reject(t, withReceipts(pair))
		for _, other := range keys[:i] {
			copy(pair[start:start+32], pair[other:other+32])
			reject(t, withReceipts(pair))
		}
	}
}

func TestOpeningFramingAndReceipts(t *testing.T) {
	raw := withReceipts(testPair(40961))
	reject(t, nil)
	reject(t, raw[:659])
	reject(t, append(bytes.Clone(raw), '\n'))
	reject(t, append(bytes.Clone(raw), raw...))
	for i := range raw {
		raw[i] ^= 1
		reject(t, raw)
		raw[i] ^= 1
	}
	// A correct result hash cannot substitute for binding the ordered pair.
	raw[628] ^= 1
	hash := sha256.Sum256(raw[628:])
	copy(raw[596:628], hash[:])
	reject(t, raw)
}
