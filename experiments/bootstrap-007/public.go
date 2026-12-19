// Public-only provisioning operations for the fixed, two-height exercise.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/bits"
)

const checkpointDomain = "IPvX/BOOTSTRAP-001\x00"
const enrollDomain = "IPvX/BOOTSTRAP-002/enroll\x00"

var rejected = errors.New("invalid exercise input")

func fixedHex(s string, n int) ([]byte, error) {
	if len(s) != 2*n {
		return nil, rejected
	}
	v, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(v) != s {
		return nil, rejected
	}
	return v, nil
}

func distinctKeys(raw []byte) bool {
	if len(raw)%32 != 0 {
		return false
	}
	seen := map[[32]byte]bool{{}: true}
	for len(raw) > 0 {
		k := [32]byte(raw)
		if seen[k] {
			return false
		}
		seen[k] = true
		raw = raw[32:]
	}
	return true
}

func checkLocal(local []byte) error {
	if len(local) != 312 || string(local[:4]) != "IXP3" || [32]byte(local[4:]) == [32]byte{} ||
		[20]byte(local[36:]) == [20]byte{} || !distinctKeys(local[56:]) {
		return rejected
	}
	return nil
}

func pinnedRoster(net, reg string, roster []byte) ([]byte, error) {
	number, err := fixedHex(net, 32)
	if err != nil {
		return nil, err
	}
	registry, err := fixedHex(reg, 20)
	if err != nil || len(roster) != 384 || !distinctKeys(roster) {
		return nil, rejected
	}
	local := append([]byte("IXP3"), number...)
	local = append(local, registry...)
	local = append(local, roster[:128]...)
	for j := 128; j < 384; j += 64 {
		pin := sha256.Sum256(roster[j : j+64])
		local = append(local, pin[:]...)
	}
	if err := checkLocal(local); err != nil {
		return nil, err
	}
	return local, nil
}

func profileOf(local []byte) [32]byte {
	return sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-003/profile\x00"), local[4:184]...))
}

func linkHeader(src, dst byte) []byte {
	return []byte{2, 1, 0, 0, 0, dst, 2, 1, 0, 0, 0, src, 0x88, 0xb5}
}

func questions(local []byte) ([]byte, error) {
	if err := checkLocal(local); err != nil {
		return nil, err
	}
	prof := profileOf(local)
	var out []byte
	seen := map[[32]byte]bool{{}: true}
	for slot := byte(1); slot <= 4; slot++ {
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil || seen[nonce] {
			return nil, rejected
		}
		seen[nonce] = true
		out = append(out, linkHeader(5, slot)...)
		out = append(out, "IXQ2"...)
		out = append(out, slot)
		out = append(out, prof[:]...)
		out = append(out, nonce[:]...)
	}
	return out, nil
}

func checkQuestion(local, question []byte, slot byte) error {
	if checkLocal(local) != nil || slot < 1 || slot > 4 || len(question) != 83 ||
		!bytes.Equal(question[:14], linkHeader(5, slot)) || string(question[14:18]) != "IXQ2" ||
		question[18] != slot || [32]byte(question[19:]) != profileOf(local) ||
		[32]byte(question[51:]) == [32]byte{} {
		return rejected
	}
	return nil
}

func publicPairs(enroll []byte) []byte {
	var pairs []byte
	for j := 0; j < 4; j++ {
		p := 294*j + 83 + 83
		pairs = append(pairs, enroll[p:p+64]...)
	}
	return pairs
}

func checkedStatements(local, enroll []byte, source byte) ([2][]byte, []byte, error) {
	var zero [2][]byte
	if checkLocal(local) != nil || len(enroll) != 1176 || (source != 1 && source != 2) ||
		!distinctKeys(append(bytes.Clone(local[56:184]), publicPairs(enroll)...)) {
		return zero, nil, rejected
	}
	seen := make(map[[32]byte]bool)
	for i := 0; i < 4; i++ {
		slot := byte(i + 1)
		q, r := enroll[294*i:294*i+83], enroll[294*i+83:294*(i+1)]
		nonce := [32]byte(q[51:])
		if checkQuestion(local, q, slot) != nil || seen[nonce] ||
			!bytes.Equal(r[:14], linkHeader(slot, 5)) || string(r[14:18]) != "IXE2" ||
			!bytes.Equal(r[18:83], q[18:]) || sha256.Sum256(r[83:147]) != [32]byte(local[184+i*32:]) ||
			!ed25519.Verify(r[83:115], append([]byte(enrollDomain), r[14:147]...), r[147:]) {
			return zero, nil, rejected
		}
		seen[nonce] = true
	}
	return statements(local, enroll, source)
}

// Both inputs become two groups of slot/signature records. The original
// command pairs votes by slot. Split groups each carry their own count.
func parseVotes(raw []byte, split bool) ([2][]byte, error) {
	var votes [2][]byte
	if split {
		for i := range votes {
			if len(raw) == 0 || (raw[0] != 3 && raw[0] != 4) {
				return [2][]byte{}, rejected
			}
			end := 1 + 65*int(raw[0])
			if len(raw) < end {
				return [2][]byte{}, rejected
			}
			votes[i], raw = raw[1:end], raw[end:]
		}
		if len(raw) != 0 {
			return [2][]byte{}, rejected
		}
		return votes, nil
	}
	if len(raw) != 3*129 && len(raw) != 4*129 {
		return votes, rejected
	}
	for len(raw) > 0 {
		for i := range votes {
			votes[i] = append(votes[i], raw[0])
			votes[i] = append(votes[i], raw[1+i*64:1+(i+1)*64]...)
		}
		raw = raw[129:]
	}
	return votes, nil
}

func certificate(local, votes, body []byte) ([]byte, error) {
	if len(votes) != 3*65 && len(votes) != 4*65 {
		return nil, rejected
	}
	var sorted [4][]byte
	var mask byte
	for len(votes) > 0 {
		slot := int(votes[0]) - 1
		if slot < 0 || slot >= 4 || sorted[slot] != nil {
			return nil, rejected
		}
		mask |= 1 << slot
		sorted[slot] = votes[1:65]
		votes = votes[65:]
	}
	signed := append([]byte(checkpointDomain), body...)
	record := append(bytes.Clone(body), mask)
	for slot, sig := range sorted {
		if sig == nil {
			continue
		}
		key := local[56+32*slot : 88+32*slot]
		if !ed25519.Verify(key, signed, sig) {
			return nil, rejected
		}
		record = append(record, sig...)
	}
	return record, nil
}

func assemble(local, enroll []byte, votes [2][]byte, source byte) ([]byte, error) {
	bodies, proofs, err := checkedStatements(local, enroll, source)
	if err != nil {
		return nil, err
	}
	var cert [2][]byte
	for j, body := range bodies {
		cert[j], err = certificate(local, votes[j], body)
		if err != nil {
			return nil, err
		}
	}
	data := []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0}
	index := uint32(0)
	emit := func(frame []byte) {
		sec := uint32(cpEpoch)
		if index >= 12 {
			sec += 4
		}
		for _, n := range []uint32{sec, index, uint32(len(frame)), uint32(len(frame))} {
			data = binary.LittleEndian.AppendUint32(data, n)
		}
		data = append(data, frame...)
		index++
	}
	for j := 0; j < 1176; j += 294 {
		emit(enroll[j : j+83])
		emit(enroll[j+83 : j+294])
	}
	keys := publicPairs(enroll)
	for i, slot := range []byte{1, 2, 3, 4, 4, 3 - source, source} {
		height, selector := 0, byte(0)
		if i >= 4 {
			height, selector = 1, source
		}
		frame := append(linkHeader(5, slot), "IXU2"...)
		frame = append(frame, slot, selector)
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(cert[height])))
		frame = append(frame, cert[height]...)
		frame = append(frame, keys...)
		emit(append(frame, proofs...))
	}
	return data, nil
}

// Recover only the candidate enrollment and signatures at fixed offsets.
// Reconstruct every byte, including duplicate broadcasts, before returning.
func inspect(local, pcap []byte, source byte, approval string, split bool) ([]byte, error) {
	sum, err := fixedHex(approval, 32)
	if err != nil || len(local) != 312 || sha256.Sum256(local) != [32]byte(sum) || len(pcap) > 22974 || len(pcap) < 1700 {
		return nil, rejected
	}
	at := 24
	var enroll []byte
	for i := 0; i < 4; i++ {
		enroll = append(enroll, pcap[at+16:at+99]...)
		enroll = append(enroll, pcap[at+115:at+326]...)
		at += 326
	}
	const offset = 16 + 14 + 8 + 168
	var votes [2][]byte
	var ends [2]int
	var initialMask byte
	for j, copies := range [2]int{4, 3} {
		end := at + offset
		if end >= len(pcap) {
			return nil, rejected
		}
		mask := pcap[end]
		n := bits.OnesCount8(mask)
		if mask > 15 || n < 3 {
			return nil, rejected
		}
		if j == 0 {
			initialMask = mask
		} else if !split && mask != initialMask {
			return nil, rejected
		}
		length := offset + 1 + 64*n + 256 + 300
		at += copies * length
		if at > len(pcap) {
			return nil, rejected
		}
		ends[j] = end
		p := end + 1
		for i := 0; i < 4; i++ {
			if mask&(1<<i) != 0 {
				votes[j] = append(votes[j], byte(i+1))
				votes[j] = append(votes[j], pcap[p:p+64]...)
				p += 64
			}
		}
	}
	if at != len(pcap) {
		return nil, rejected
	}
	expected, err := assemble(local, enroll, votes, source)
	if err != nil || !bytes.Equal(expected, pcap) {
		return nil, rejected
	}
	result := map[string]string{}
	prof := profileOf(local)
	result["profile"] = hex.EncodeToString(prof[:])
	for j, name := range []string{"initial", "final"} {
		end := ends[j]
		h := sha256.Sum256(append([]byte(checkpointDomain), pcap[end-168:end]...))
		result[name] = hex.EncodeToString(h[:])
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
