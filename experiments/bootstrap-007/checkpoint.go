package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const cpEpoch = 2_000_000_000

func cpHash(parts ...[]byte) (sum [32]byte) {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	h.Sum(sum[:0])
	return sum
}

// STACK-001 hashes compact JSON with lexicographically sorted keys. All
// strings here are fixed ASCII or lower-case hex. Use integers for the
// withdrawal pair so that the JSON encoder never treats it as binary.
func cpCommitment(rows [4][2]string, withdrawal []int) ([32]byte, error) {
	raw, err := json.Marshal(map[string]any{
		"allowed":       [4][3]int{{1, 3, 2}, {1, 4, 2}, {2, 3, 1}, {2, 4, 1}},
		"links":         [4][3]int{{1, 3, 1}, {3, 2, 1}, {2, 4, 2}, {4, 1, 2}},
		"registrations": rows,
		"schema":        "STACK-001",
		"withdrawn":     withdrawal,
	})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

// NAME-001 counts tree levels from the low bit of the last key octet.
func cpRight(key [32]byte, level int) bool {
	return key[31-level/8]&(1<<uint(level%8)) != 0
}

func cpParent(left, right [32]byte) [32]byte {
	return cpHash([]byte{1}, left[:], right[:])
}

func cpNames(profile [32]byte, registry []byte) ([32]byte, []byte, error) {
	var keys, nodes [2][32]byte
	var proofs [2][150]byte
	for j, name := range []string{"one.lab", "two.lab"} {
		keys[j] = cpHash([]byte("IPvX/NAME-001/key\x00"), profile[:], registry, []byte(name))
		p := proofs[j][:]
		p[0], p[1] = 1, 1
		record := p[34:118]
		binary.BigEndian.PutUint64(record[0:8], 1)
		binary.BigEndian.PutUint64(record[8:16], cpEpoch)
		binary.BigEndian.PutUint64(record[16:24], cpEpoch+300)
		nft := record[24:56]
		nft[31] = byte(j + 1)
		owner := cpHash([]byte("STACK-001/test owner"), nft)
		copy(record[56:76], owner[:20])
		binary.BigEndian.PutUint64(record[76:84], 1)
		nodes[j] = cpHash([]byte{0}, keys[j][:], record)
	}

	// The two occupied branches meet at their most significant differing
	// bit. Only that level contributes a nonempty sibling to each proof.
	fork := 255
	for fork >= 0 && cpRight(keys[0], fork) == cpRight(keys[1], fork) {
		fork--
	}
	if fork < 0 {
		return [32]byte{}, nil, errors.New("duplicate NAME-001 key")
	}
	empty := sha256.Sum256([]byte{2})
	for level := 0; level < 256; level++ {
		prev := nodes
		for j, value := range prev {
			sibling := empty
			if level == fork {
				sibling = prev[1-j]
				proofs[j][2+31-level/8] = 1 << uint(level%8)
				copy(proofs[j][118:], sibling[:])
			}
			if cpRight(keys[j], level) {
				value, sibling = sibling, value
			}
			nodes[j] = cpParent(value, sibling)
		}
		empty = cpParent(empty, empty)
	}
	return nodes[0], append(proofs[0][:], proofs[1][:]...), nil
}

// statements expects an authenticated IXP3 and four verified IXQ2/IXE2
// Ethernet pairs in slot order. No witness signature or mask is included.
// The withdrawal changes connection policy and leaves both names intact.
func statements(local, enroll []byte, source byte) (bodies [2][]byte, proofs []byte, err error) {
	const question, answer = 83, 211
	if len(local) != 312 || len(enroll) != 4*(question+answer) || (source != 1 && source != 2) {
		return bodies, nil, errors.New("checkpoint input size or source")
	}
	profile := cpHash([]byte("IPvX/BOOTSTRAP-003/profile\x00"), local[4:184])
	predecessor := cpHash([]byte("IPvX/BOOTSTRAP-003/start\x00"), profile[:], local[184:])
	registry := local[36:56]
	root, proofs, err := cpNames(profile, registry)
	if err != nil {
		return bodies, nil, err
	}

	var rows [4][2]string
	for j := range rows {
		// Skip IXQ2 and the Ethernet, magic, slot, profile and nonce of IXE2.
		at := j*(question+answer) + question + 14 + 4 + 1 + 32 + 32
		rows[j] = [2]string{hex.EncodeToString(enroll[at : at+32]), hex.EncodeToString(enroll[at+32 : at+64])}
	}
	for i := range bodies {
		var withdrawal []int
		if i == 1 {
			withdrawal = []int{int(source), 3 - int(source)}
		}
		state, err := cpCommitment(rows, withdrawal)
		if err != nil {
			return [2][]byte{}, nil, err
		}
		body := make([]byte, 168)
		copy(body[:4], "IXB1")
		copy(body[4:36], profile[:])
		binary.BigEndian.PutUint64(body[36:44], uint64(i+1))
		binary.BigEndian.PutUint64(body[44:52], cpEpoch+4*uint64(i))
		copy(body[52:84], predecessor[:])
		copy(body[84:116], state[:])
		copy(body[116:136], registry)
		copy(body[136:], root[:])
		bodies[i] = body
		if i == 0 {
			predecessor = cpHash([]byte("IPvX/BOOTSTRAP-001\x00"), body)
		}
	}
	return bodies, proofs, nil
}
