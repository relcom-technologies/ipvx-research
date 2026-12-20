// BOOTSTRAP-014. Authenticate one notice without installing a registry view.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math/bits"
	"os"
)

const (
	localLen  = 312
	bodyStart = localLen + 1 + 14 + 4
	bodyLen   = 168
	minInput  = bodyStart + bodyLen + 1 + 3*ed25519.SignatureSize
	maxInput  = minInput + ed25519.SignatureSize
)

func provisioned(local []byte) bool {
	if string(local[:4]) != "IXP3" || [32]byte(local[4:36]) == [32]byte{} || [20]byte(local[36:56]) == [20]byte{} {
		return false
	}
	// The witness keys and device pins share a single uniqueness constraint.
	seen := make(map[[32]byte]bool)
	for i := 56; i < localLen; i += 32 {
		pin := [32]byte(local[i : i+32])
		if pin == [32]byte{} || seen[pin] {
			return false
		}
		seen[pin] = true
	}
	return true
}

func notice(raw []byte) []byte {
	if len(raw) != minInput && len(raw) != maxInput {
		return nil
	}
	local, relay := raw[:localLen], raw[localLen]
	if !provisioned(local) || (relay != 3 && relay != 4) {
		return nil
	}
	link := []byte{2, 1, 0, 0, 0, relay, 2, 1, 0, 0, 0, 5, 0x88, 0xb5}
	if !bytes.Equal(raw[localLen+1:bodyStart-4], link) || string(raw[bodyStart-4:bodyStart]) != "IXN4" {
		return nil
	}

	body := raw[bodyStart : bodyStart+bodyLen]
	profile := sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-003/profile\x00"), local[4:184]...))
	height := binary.BigEndian.Uint64(body[36:44])
	issued := binary.BigEndian.Uint64(body[44:52])
	if string(body[:4]) != "IXB1" || !bytes.Equal(body[4:36], profile[:]) ||
		height < 2 || height > 8 || issued < 2000000001 || issued > 2000000021 ||
		!bytes.Equal(body[116:136], local[36:56]) {
		return nil
	}
	for _, start := range []int{52, 84, 136} {
		if [32]byte(body[start:start+32]) == [32]byte{} {
			return nil
		}
	}

	mask := raw[bodyStart+bodyLen]
	signatures := raw[bodyStart+bodyLen+1:]
	if mask > 15 || bits.OnesCount8(mask)*ed25519.SignatureSize != len(signatures) {
		return nil
	}
	message := append([]byte("IPvX/BOOTSTRAP-001\x00"), body...)
	for i := 0; i < 4; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		start := 56 + i*ed25519.PublicKeySize
		if !ed25519.Verify(local[start:start+ed25519.PublicKeySize], message, signatures[:ed25519.SignatureSize]) {
			return nil
		}
		signatures = signatures[ed25519.SignatureSize:]
	}
	id := sha256.Sum256(message)
	return append([]byte{byte(height)}, id[:]...)
}

func readNotice(in io.Reader) []byte {
	raw, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil {
		return nil
	}
	return notice(raw)
}

func main() {
	if len(os.Args) == 1 {
		if result := readNotice(os.Stdin); result != nil {
			if _, err := os.Stdout.Write(result); err == nil {
				return
			}
		}
	}
	os.Stderr.WriteString("REJECT\n")
	os.Exit(1)
}
