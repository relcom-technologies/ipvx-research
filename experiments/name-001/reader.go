// Package names verifies NAME-001 responses against local, prevalidated state.
package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
)

type Node struct {
	Owner  [20]byte
	Epoch  uint64
	Active bool
}

type Anchor struct {
	Profile    [32]byte
	Registry   [20]byte
	Root       [32]byte
	HeaderTime uint64
	Nodes      map[[32]byte]Node
}

func validName(s []byte) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	length := 0
	for i, c := range s {
		switch {
		case c == '.':
			if length == 0 || s[i-1] == '-' {
				return false
			}
			length = 0
			continue
		case c == '-':
			if length == 0 {
				return false
			}
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		default:
			return false
		}
		length++
		if length > 63 {
			return false
		}
	}
	return length > 0 && s[len(s)-1] != '-'
}

func branch(a, b [32]byte) [32]byte {
	var msg [65]byte
	msg[0] = 1
	copy(msg[1:33], a[:])
	copy(msg[33:], b[:])
	return sha256.Sum256(msg[:])
}

// Resolve returns a private copy of the complete record on success.
// Parsing has fixed bounds. No producer-chosen root or lookup fallback.
func (a Anchor) Resolve(name, proof []byte, now uint64, trusted bool) (string, []byte) {
	if !trusted || (a.HeaderTime > now && a.HeaderTime-now > 5) {
		return "TIME_UNTRUSTED", nil
	}
	if now > a.HeaderTime && now-a.HeaderTime > 1800 {
		return "STATE_STALE", nil
	}
	if !validName(name) {
		return "BAD_NAME", nil
	}
	if len(proof) < 34 || len(proof) > 8310 || proof[0] != 1 || proof[1] > 1 {
		return "BAD_PROOF", nil
	}
	mask := proof[2:34]
	offset := 34 + 84*int(proof[1])
	size := offset
	for _, b := range mask {
		size += 32 * bits.OnesCount8(b)
	}
	if len(proof) != size {
		return "BAD_PROOF", nil
	}
	k := sha256.New()
	k.Write([]byte("IPvX/NAME-001/key\x00"))
	k.Write(a.Profile[:])
	k.Write(a.Registry[:])
	k.Write(name)
	path := k.Sum(nil)
	empty := sha256.Sum256([]byte{2})
	result := empty
	rec := proof[34:offset]
	if len(rec) != 0 {
		var leaf [117]byte
		copy(leaf[1:33], path)
		copy(leaf[33:], rec)
		result = sha256.Sum256(leaf[:])
	}
	for j := 31; j >= 0; j-- {
		for bit := byte(1); bit != 0; bit <<= 1 {
			other := empty
			if mask[j]&bit != 0 {
				copy(other[:], proof[offset:offset+32])
				if other == empty {
					return "BAD_PROOF", nil
				}
				offset += 32
			}
			if path[j]&bit == 0 {
				result = branch(result, other)
			} else {
				result = branch(other, result)
			}
			empty = branch(empty, empty)
		}
	}
	if result != a.Root {
		return "ROOT_MISMATCH", nil
	}
	if len(rec) == 0 {
		return "ABSENT", nil
	}
	u := binary.BigEndian.Uint64
	first, last, epoch := u(rec[8:]), u(rec[16:]), u(rec[76:])
	var token [32]byte
	var owner [20]byte
	copy(token[:], rec[24:56])
	copy(owner[:], rec[56:76])
	if u(rec) == 0 || first == 0 || first >= last || epoch == 0 || token == [32]byte{} || owner == [20]byte{} {
		return "BAD_RECORD", nil
	}
	if now < first || now >= last {
		return "EXPIRED", nil
	}
	node, ok := a.Nodes[token]
	if !ok {
		return "UNAVAILABLE", nil
	}
	if !node.Active || node.Epoch != epoch || node.Owner != owner {
		return "NODE_CHANGED", nil
	}
	return "FOUND", bytes.Clone(rec)
}
