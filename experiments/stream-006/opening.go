// Offline IXO3 pair check. The caller authenticates the BCP packets and
// supplies their immutable hashes and the exact decrypted plaintexts.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
)

const inputSize = 32 + 2*128 + 2*32 + 138 + 170

func receiptMatches(raw, source, opening []byte, phase byte, result []byte) bool {
	message := sha256.Sum256(append([]byte("IPvX/IXO3/open\x00"), opening...))
	request := sha256.Sum256(opening)
	hash := sha256.Sum256(result)
	return bytes.Equal(raw[:32], source) &&
		bytes.Equal(raw[32:64], message[:]) && bytes.Equal(raw[64:96], request[:]) &&
		raw[96] == phase && [7]byte(raw[97:104]) == [7]byte{} &&
		int(binary.BigEndian.Uint16(raw[104:106])) == len(result) &&
		bytes.Equal(raw[106:138], hash[:]) && bytes.Equal(raw[138:], result)
}

func checkOpening(in io.Reader, out io.Writer) bool {
	// One extra byte detects trailing input without buffering an unbounded stream.
	raw, err := io.ReadAll(io.LimitReader(in, inputSize+1))
	if err != nil || len(raw) != inputSize {
		return false
	}
	source, first, second := raw[:32], raw[32:160], raw[160:288]
	contexts := raw[288:352]
	c0, c1 := [32]byte(contexts[:32]), [32]byte(contexts[32:])
	zero := [32]byte{}
	if [32]byte(source) == zero || c0 == zero || c1 == zero || c0 == c1 {
		return false
	}
	total := binary.BigEndian.Uint64(first[20:28])
	if [16]byte(first[4:20]) == [16]byte{} || total == 0 || total > 1_000_000_000 ||
		!bytes.Equal(first[4:60], second[4:60]) {
		return false
	}
	keys := map[[32]byte]bool{zero: true}
	for lane, opening := range [][]byte{first, second} {
		if string(opening[:4]) != "IXO3" || opening[124] != byte(lane) || [3]byte(opening[125:]) != [3]byte{} {
			return false
		}
		for _, key := range [][32]byte{[32]byte(opening[60:92]), [32]byte(opening[92:124])} {
			if keys[key] {
				return false
			}
			keys[key] = true
		}
	}
	ready := sha256.Sum256(append([]byte("IPvX/IXO3/ready\x00"), contexts...))
	if !receiptMatches(raw[352:490], source, first, 1, nil) ||
		!receiptMatches(raw[490:], source, second, 2, ready[:]) {
		return false
	}
	// Release the common manifest only after both receipts have matched.
	manifest := first[4:60:60]
	n, err := out.Write(manifest)
	return err == nil && n == len(manifest)
}

func main() {
	if !checkOpening(os.Stdin, os.Stdout) {
		os.Exit(1)
	}
}
