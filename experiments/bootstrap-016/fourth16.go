// BOOTSTRAP-016. Check a single provisioned relay transition.
// The caller supplies verified H3 (including its name proofs) and the
// approved pin. This reader does not install state or authorize a packet.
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
)

const (
	localSize  = 312
	prefixSize = localSize + 1 + sha256.Size
	frameSize  = 939
	inputSize  = prefixSize + 2*frameSize
	keyStart   = 383
	proofStart = 639
)

type keySet map[[32]byte]bool

func (set keySet) add(raw []byte) bool {
	k := [32]byte(raw)
	if k == [32]byte{} || set[k] {
		return false
	}
	set[k] = true
	return true
}

func checkKeys(local, pin, old, next []byte, relay byte) bool {
	// Witness and device public keys must be distinct across roles.
	// IXP3 also prohibits duplicate fields among its eight 32-byte values.
	fields, keys := keySet{}, keySet{}
	for i := 56; i < localSize; i += 32 {
		if !fields.add(local[i : i+32]) {
			return false
		}
		if i < 184 {
			keys.add(local[i : i+32])
		}
	}
	for i := 0; i < 4; i++ {
		pair := old[i*64 : (i+1)*64]
		if sha256.Sum256(pair) != [32]byte(local[184+i*32:]) ||
			!keys.add(pair[:32]) || !keys.add(pair[32:]) {
			return false
		}
		if i+1 != int(relay) && !bytes.Equal(pair, next[i*64:(i+1)*64]) {
			return false
		}
	}
	start := (int(relay) - 1) * 64
	pair := next[start : start+64]
	return [32]byte(pin) != [32]byte{} && sha256.Sum256(pair) == [32]byte(pin) &&
		keys.add(pair[:32]) && keys.add(pair[32:])
}

func commitment(pairs []byte, relay byte, rotated bool) ([32]byte, error) {
	var registrations [4][2]string
	for slot := range registrations {
		i := slot * 64
		registrations[slot] = [2]string{
			hex.EncodeToString(pairs[i : i+32]),
			hex.EncodeToString(pairs[i+32 : i+64]),
		}
	}
	// encoding/json sorts string map keys. The profile uses only ASCII,
	// integers and fixed arrays. Byte slices would encode as base64.
	state := map[string]any{
		"allowed":       [4][3]int{{1, 3, 2}, {1, 4, 2}, {2, 3, 1}, {2, 4, 1}},
		"links":         [4][3]int{{1, 3, 1}, {3, 2, 1}, {2, 4, 2}, {4, 1, 2}},
		"registrations": registrations,
		"schema":        "STACK-001",
		"withdrawn":     [2]int{int(relay) - 2, 5 - int(relay)},
	}
	if rotated {
		epochs := [4]int{1, 1, 1, 1}
		epochs[relay-1] = 2
		state["epochs"] = epochs
		state["schema"] = "BOOTSTRAP-016"
	}
	raw, err := json.Marshal(state)
	return sha256.Sum256(raw), err
}

func checkpoint(local, frame []byte, profile [32]byte, relay byte, height uint64, mask byte) ([32]byte, bool) {
	header := []byte{2, 1, 0, 0, 0, relay, 2, 1, 0, 0, 0, 5, 0x88, 0xb5,
		'I', 'X', 'U', '2', relay, relay - 2, 1, 0x69}
	if !bytes.Equal(frame[:22], header) || string(frame[22:26]) != "IXB1" ||
		[32]byte(frame[26:58]) != profile || binary.BigEndian.Uint64(frame[58:66]) != height ||
		binary.BigEndian.Uint64(frame[66:74]) != 2000000001+height ||
		[32]byte(frame[74:106]) == [32]byte{} || [32]byte(frame[106:138]) == [32]byte{} ||
		!bytes.Equal(frame[138:158], local[36:56]) || [32]byte(frame[158:190]) == [32]byte{} ||
		frame[190] != mask {
		return [32]byte{}, false
	}
	state, err := commitment(frame[keyStart:proofStart], relay, height == 4)
	if err != nil || state != [32]byte(frame[106:138]) {
		return [32]byte{}, false
	}
	message := append([]byte("IPvX/BOOTSTRAP-001\x00"), frame[22:190]...)
	offset := 191
	for i := 0; i < 4; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		key := local[56+i*32 : 56+(i+1)*32]
		if !ed25519.Verify(key, message, frame[offset:offset+ed25519.SignatureSize]) {
			return [32]byte{}, false
		}
		offset += ed25519.SignatureSize
	}
	return sha256.Sum256(message), offset == keyStart
}

func fourth(raw []byte) []byte {
	if len(raw) != inputSize {
		return nil
	}
	local, relay, pin := raw[:localSize], raw[localSize], raw[localSize+1:prefixSize]
	if (relay != 3 && relay != 4) || string(local[:4]) != "IXP3" ||
		[32]byte(local[4:36]) == [32]byte{} || [20]byte(local[36:56]) == [20]byte{} {
		return nil
	}
	old, next := raw[prefixSize:prefixSize+frameSize], raw[prefixSize+frameSize:]
	if !checkKeys(local, pin, old[keyStart:proofStart], next[keyStart:proofStart], relay) ||
		!bytes.Equal(old[proofStart:], next[proofStart:]) || !bytes.Equal(old[158:190], next[158:190]) {
		return nil
	}
	profile := sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-003/profile\x00"), local[4:184]...))
	prior, ok := checkpoint(local, old, profile, relay, 3, 0x0d)
	if !ok || [32]byte(next[74:106]) != prior {
		return nil
	}
	head, ok := checkpoint(local, next, profile, relay, 4, 0x0b)
	if !ok {
		return nil
	}
	return append([]byte{2}, head[:]...)
}

func run(args []string, in io.Reader, out, diagnostic io.Writer) int {
	if len(args) == 0 {
		raw, err := io.ReadAll(io.LimitReader(in, inputSize+1))
		if err == nil {
			if result := fourth(raw); result != nil {
				if n, err := out.Write(result); err == nil && n == len(result) {
					return 0
				}
			}
		}
	}
	io.WriteString(diagnostic, "REJECT\n")
	return 1
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
