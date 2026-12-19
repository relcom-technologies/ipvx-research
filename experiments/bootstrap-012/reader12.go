// BOOTSTRAP-012 portable IXR2 reader. The commissioning and name proof
// calculations follow BOOTSTRAP-010. No event schedule is embedded.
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
	epoch        = 2000000000
	headerLen    = 318
	eventLen     = 4
	maxEvents    = 96
	maxHeight    = 8
	updatePrefix = 22 // Ethernet plus IXU2 header
	bodyLen      = 168
	h1CertLen    = bodyLen + 1 + 4*ed25519.SignatureSize
	nextCertLen  = bodyLen + 1 + 3*ed25519.SignatureSize
	supportLen   = 256 + 2*150
	maxInput     = headerLen + maxEvents*(eventLen+updatePrefix+h1CertLen+supportLen)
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

type deployment struct {
	prefix, profile, start, witnesses, registry, root, support []byte
	states                                                     [3][]byte
}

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
	registry := local[36:56]
	root, proofs := names(profile, registry)
	if root == nil {
		return nil
	}
	dep := &deployment{
		prefix:    concat([]byte{2, 1, 0, 0, 0, relay, 2, 1, 0, 0, 0, 5, 0x88, 0xb5}, []byte("IXU2"), []byte{relay}),
		profile:   profile,
		start:     hash([]byte("IPvX/BOOTSTRAP-003/start\x00"), profile, local[184:]),
		witnesses: local[56:184],
		registry:  registry,
		root:      root,
		support:   concat(pairs, proofs),
	}
	for i := range dep.states {
		dep.states[i] = stateHash(pairs, byte(i))
	}
	return dep
}

type statement struct {
	identity, previous []byte
	issuedMS           uint16
	selector           byte
}

// Authenticate a full frame before using any claimed height or time.
func (dep *deployment) decode(frame []byte, ms uint16) (int, *statement) {
	if len(frame) < updatePrefix+bodyLen || !bytes.HasPrefix(frame, dep.prefix) {
		return 0, nil
	}
	selector := frame[19]
	body := frame[updatePrefix:][:bodyLen]
	height := binary.BigEndian.Uint64(body[36:44])
	timestamp := binary.BigEndian.Uint64(body[44:52])
	previous := body[52:84]
	if height < 1 || height > maxHeight || selector > 2 || timestamp < epoch || timestamp > epoch+21 {
		return 0, nil
	}
	issued := uint16((timestamp - epoch) * 1000)
	certLen := nextCertLen
	if height == 1 {
		if selector != 0 || issued != 0 || !bytes.Equal(previous, dep.start) {
			return 0, nil
		}
		certLen = h1CertLen
	} else if issued == 0 || issued > ms {
		return 0, nil
	}
	if len(frame) != updatePrefix+certLen+supportLen || int(binary.BigEndian.Uint16(frame[20:])) != certLen ||
		!bytes.Equal(frame[updatePrefix+certLen:], dep.support) {
		return 0, nil
	}
	expected := concat([]byte("IXB1"), dep.profile, number(height), number(timestamp), previous,
		dep.states[selector], dep.registry, dep.root)
	if !bytes.Equal(body, expected) {
		return 0, nil
	}
	message := concat([]byte("IPvX/BOOTSTRAP-001\x00"), body)
	mask := frame[updatePrefix+bodyLen]
	signatures := frame[updatePrefix+bodyLen+1 : updatePrefix+certLen]
	if mask > 15 || bits.OnesCount8(mask)*ed25519.SignatureSize != len(signatures) {
		return 0, nil
	}
	for i := 0; i < 4; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		if !ed25519.Verify(dep.witnesses[32*i:][:32], message, signatures[:ed25519.SignatureSize]) {
			return 0, nil
		}
		signatures = signatures[ed25519.SignatureSize:]
	}
	return int(height), &statement{hash(message), previous, issued, selector}
}

type reader struct {
	seen              [maxHeight + 1]*statement
	target, installed int
}

// Check both neighbours because the successor may have arrived first.
// Retain identity metadata across gaps. Installing a missing predecessor
// does not install its successor until that full frame is presented again.
func (r *reader) accept(h int, s *statement) bool {
	for other, prior := range r.seen {
		if prior == nil {
			continue
		}
		if other == h && !bytes.Equal(s.identity, prior.identity) {
			return false
		}
		if (other < h && prior.issuedMS >= s.issuedMS) || (other > h && prior.issuedMS <= s.issuedMS) {
			return false
		}
		if other == h-1 && !bytes.Equal(prior.identity, s.previous) {
			return false
		}
		if other == h+1 && !bytes.Equal(prior.previous, s.identity) {
			return false
		}
	}
	r.seen[h] = s
	if h > r.target {
		r.target = h
	}
	if h == r.installed+1 {
		r.installed = h
	}
	return true
}

const (
	sent        = 1
	denied      = 2
	expired     = 3
	unavailable = 4
)

func (r *reader) decision(source byte, ms uint16) byte {
	s := r.seen[r.installed]
	switch {
	case r.target != r.installed:
		return unavailable
	case ms >= s.issuedMS+4500:
		return expired
	case s.selector == source:
		return denied
	default:
		return sent
	}
}

func verdict(input []byte) []byte {
	if len(input) < headerLen || len(input) > maxInput || string(input[:4]) != "IXR2" {
		return nil
	}
	local := input[4:316]
	relay, count := input[316], int(input[317])
	if relay < 3 || relay > 4 || count < 1 || count > maxEvents {
		return nil
	}
	input = input[headerLen:]
	var dep *deployment
	var last uint16
	var r reader
	output := make([]byte, 0, 4*count)
	for i := 0; i < count; i++ {
		if len(input) < eventLen {
			return nil
		}
		ms := binary.BigEndian.Uint16(input)
		n := int(binary.BigEndian.Uint16(input[2:]))
		input = input[eventLen:]
		if ms < last || ms > 26000 || n > len(input) {
			return nil
		}
		last = ms
		frame := input[:n]
		input = input[n:]
		if i == 0 {
			if ms != 0 || n != updatePrefix+h1CertLen+supportLen {
				return nil
			}
			dep = commission(local, frame[updatePrefix+h1CertLen:][:256], relay)
			if dep == nil {
				return nil
			}
		} else if n == 0 {
			output = append(output, byte(r.target), byte(r.installed), r.decision(1, ms), r.decision(2, ms))
			continue
		}
		h, s := dep.decode(frame, ms)
		if s == nil || !r.accept(h, s) {
			return nil
		}
	}
	if len(input) != 0 {
		return nil
	}
	return output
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
