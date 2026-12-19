// BOOTSTRAP-010 offline relay verdict reader.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/bits"
	"os"
)

const (
	maxInput     = 16384
	epoch        = 2000000000
	headerLen    = 319
	eventLen     = 7
	updatePrefix = 22 // Ethernet plus IXU2 header
	bodyLen      = 168
	h1CertLen    = bodyLen + 1 + 4*ed25519.SignatureSize
	h2CertLen    = bodyLen + 1 + 3*ed25519.SignatureSize
	supportLen   = 256 + 2*150
)

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func hash(parts ...[]byte) []byte {
	sum := sha256.Sum256(concat(parts...))
	return sum[:]
}

func number(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func zero(b []byte) bool { return bytes.Count(b, []byte{0}) == len(b) }

// The pin table and the roster of public keys each have their own uniqueness rule.
func uniqueKeys(b []byte) bool {
	seen := make(map[[32]byte]bool)
	for len(b) > 0 {
		key := [32]byte(b[:32])
		if key == [32]byte{} || seen[key] {
			return false
		}
		seen[key] = true
		b = b[32:]
	}
	return true
}

func bit(k []byte, i int) byte { return (k[31-i/8] >> (i % 8)) & 1 }

func parent(left, right []byte) []byte { return hash([]byte{1}, left, right) }

// Ascend both branches separately up to the split, then follow their common path.
func names(profile, registry []byte) (root, proofs []byte) {
	var key, record, branch [2][]byte
	for j, name := range []string{"one.lab", "two.lab"} {
		node := make([]byte, 32)
		node[31] = byte(j + 1)
		owner := hash([]byte("STACK-001/test owner"), node)[:20]
		record[j] = concat(number(1), number(epoch), number(epoch+300), node, owner, number(1))
		key[j] = hash([]byte("IPvX/NAME-001/key\x00"), profile, registry, []byte(name))
		branch[j] = hash([]byte{0}, key[j], record[j])
	}
	d := 255
	for d >= 0 && bit(key[0], d) == bit(key[1], d) {
		d--
	}
	if d < 0 {
		return nil, nil
	}
	empty := hash([]byte{2})
	for i := 0; i < 256; i++ {
		if i == d {
			bitmap := make([]byte, 32)
			bitmap[31-d/8] = 1 << (d % 8)
			for j := range branch {
				proofs = append(proofs, concat([]byte{1, 1}, bitmap, record[j], branch[1-j])...)
			}
			left := bit(key[0], i)
			branch[0] = parent(branch[left], branch[1-left])
		} else {
			for j := range branch {
				if i > d && j == 1 {
					break
				}
				if bit(key[j], i) == 0 {
					branch[j] = parent(branch[j], empty)
				} else {
					branch[j] = parent(empty, branch[j])
				}
			}
		}
		empty = parent(empty, empty)
	}
	return branch[0], proofs
}

func stateHash(pairs []byte, selector byte) []byte {
	rows := make([][]byte, 4)
	for i := range rows {
		pair := pairs[i*64:][:64]
		rows[i] = []byte(`["` + hex.EncodeToString(pair[:32]) + `","` + hex.EncodeToString(pair[32:]) + `"]`)
	}
	withdrawn := [...]string{"null", "[1,2]", "[2,1]"}
	return hash([]byte(`{"allowed":[[1,3,2],[1,4,2],[2,3,1],[2,4,1]],"links":[[1,3,1],[3,2,1],[2,4,2],[4,1,2]],"registrations":[`),
		bytes.Join(rows, []byte(",")), []byte(`],"schema":"STACK-001","withdrawn":`+withdrawn[selector]+`}`))
}

type statement struct{ body, message, identity []byte }
type deployment struct {
	prefix, witnesses, support []byte
	statements                 [3]statement // indexed by withdrawal selector
}

// Derive every allowable statement from the local pins and the first frame's
// pinned device pairs. The two H2 alternatives have the same H1 predecessor.
func commission(local, pairs []byte, relay byte) *deployment {
	if string(local[:4]) != "IXP3" || zero(local[4:36]) || zero(local[36:56]) || !uniqueKeys(local[56:]) ||
		!uniqueKeys(concat(local[56:184], pairs)) {
		return nil
	}
	for i := 0; i < 4; i++ {
		if !bytes.Equal(hash(pairs[i*64:][:64]), local[184+i*32:][:32]) {
			return nil
		}
	}
	profile := hash([]byte("IPvX/BOOTSTRAP-003/profile\x00"), local[4:184])
	predecessor := hash([]byte("IPvX/BOOTSTRAP-003/start\x00"), profile, local[184:])
	registry := local[36:56]
	root, proofs := names(profile, registry)
	if root == nil {
		return nil
	}
	dep := &deployment{
		prefix:    concat([]byte{2, 1, 0, 0, 0, relay, 2, 1, 0, 0, 0, 5, 0x88, 0xb5}, []byte("IXU2"), []byte{relay}),
		witnesses: local[56:184], support: concat(pairs, proofs),
	}
	for i := range dep.statements {
		height, timestamp := uint64(1), uint64(epoch)
		if i != 0 {
			height, timestamp, predecessor = 2, epoch+4, dep.statements[0].identity
		}
		body := concat([]byte("IXB1"), profile, number(height), number(timestamp), predecessor, stateHash(pairs, byte(i)), registry, root)
		message := concat([]byte("IPvX/BOOTSTRAP-001\x00"), body)
		dep.statements[i] = statement{body, message, hash(message)}
	}
	return dep
}

func (dep *deployment) valid(frame []byte, selector byte, certLen int) bool {
	if !bytes.HasPrefix(frame, dep.prefix) || int(binary.BigEndian.Uint16(frame[20:])) != certLen {
		return false
	}
	cert := frame[updatePrefix:][:certLen]
	stmt := dep.statements[selector]
	if !bytes.Equal(cert[:bodyLen], stmt.body) {
		return false
	}
	mask := cert[bodyLen]
	signatures := cert[bodyLen+1:]
	if mask > 15 || bits.OnesCount8(mask)*ed25519.SignatureSize != len(signatures) {
		return false
	}
	for i := 0; i < 4; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		if !ed25519.Verify(dep.witnesses[32*i:][:32], stmt.message, signatures[:ed25519.SignatureSize]) {
			return false
		}
		signatures = signatures[ed25519.SignatureSize:]
	}
	// Length has already been checked. Only H2 may omit the last proof byte.
	return bytes.HasPrefix(dep.support, frame[updatePrefix+certLen:])
}

func verdict(input []byte) []byte {
	if len(input) < headerLen || len(input) > maxInput || string(input[:4]) != "IXR1" {
		return nil
	}
	local := input[4:316]
	relay, source, count := input[316], input[317], int(input[318])
	if relay < 3 || relay > 4 || source < 1 || source > 2 || count < 2 || count > 12 {
		return nil
	}
	input = input[headerLen:]
	var dep *deployment
	var lower, upper uint16
	var current, refused byte
	complete := true
	for i := 0; i < count; i++ {
		if len(input) < eventLen {
			return nil
		}
		op := input[0]
		lo, hi := binary.BigEndian.Uint16(input[1:]), binary.BigEndian.Uint16(input[3:])
		n := int(binary.BigEndian.Uint16(input[5:]))
		input = input[eventLen:]
		if lo > hi || hi > 12000 || lo < lower || hi < upper || n > len(input) {
			return nil
		}
		lower, upper = lo, hi
		frame := input[:n]
		input = input[n:]
		if i == count-1 {
			if op != 3 || n != 0 || len(input) != 0 {
				return nil
			}
			break
		}
		if len(frame) < updatePrefix {
			return nil
		}
		selector := frame[19]
		certLen := h1CertLen
		if selector != 0 {
			if selector > 2 || upper < 4000 {
				return nil
			}
			certLen = h2CertLen
		}
		full := n == updatePrefix+certLen+supportLen
		if !full && (selector == 0 || n != updatePrefix+certLen+supportLen-1) {
			return nil
		}
		if i == 0 {
			if op != 1 || hi != 0 || selector != 0 {
				return nil
			}
			dep = commission(local, frame[updatePrefix+certLen:][:256], relay)
			if dep == nil {
				return nil
			}
		} else if op != 2 {
			return nil
		}
		if !dep.valid(frame, selector, certLen) {
			return nil
		}
		if selector == 0 {
			if current != 0 {
				refused++
			}
		} else if current == 0 {
			current, complete = selector, full
		} else if !bytes.Equal(dep.statements[current].identity, dep.statements[selector].identity) {
			return nil
		} else {
			complete = complete || full
		}
	}

	height, mask, timestamp := byte(1), byte(3), uint16(0)
	if current != 0 {
		height, timestamp = 2, 4000
		mask &^= 1 << (current - 1)
	}
	var decision byte
	switch {
	case !complete || lower < timestamp:
		decision, mask = 3, 0
	case upper >= timestamp+4500:
		decision, mask = 2, 0
	case height != 1:
		decision = 1
	}
	return []byte{height, refused, decision, mask}
}

func main() {
	if len(os.Args) == 1 {
		input, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
		if err == nil {
			if result := verdict(input); result != nil {
				os.Stdout.Write(result)
				return
			}
		}
	}
	os.Stderr.WriteString("REJECT\n")
	os.Exit(1)
}
