package names

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/bits"
)

// BootTrust contains local inputs for the four-slot BOOTSTRAP-002 experiment.
// Capture data cannot add a device, authorize a witness or select the clock.
type BootTrust struct {
	Profile, Start     [32]byte
	Registry           [20]byte
	Witnesses, Devices [4][32]byte
}

type publicPairs [4][2][32]byte

// BootFrames accepts only the 15 complete Ethernet records in the fixture's
// little-endian microsecond PCAP format. Slices borrow the original buffer.
func BootFrames(raw []byte) ([][]byte, error) {
	header := []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0}
	if !bytes.HasPrefix(raw, header) || len(raw) > 24+15*(16+1514) {
		return nil, errors.New("capture header or bound")
	}
	data := raw[len(header):]
	frames := make([][]byte, 0, 15)
	var last uint64
	for len(frames) < 15 {
		if len(data) < 16 {
			return nil, errors.New("capture record")
		}
		read := binary.LittleEndian.Uint32
		s, us, n := read(data), read(data[4:]), read(data[8:])
		t := uint64(s)*1000000 + uint64(us)
		if s == 0 || us >= 1000000 || t < last || n < 60 || n > 1514 ||
			n != read(data[12:]) || int(n) > len(data)-16 {
			return nil, errors.New("capture time or length")
		}
		frames = append(frames, data[16:16+n:16+n])
		data, last = data[16+n:], t
	}
	if len(data) != 0 {
		return nil, errors.New("extra capture data")
	}
	return frames, nil
}

func slotID(slot byte) (n [32]byte) {
	n[31] = slot
	return
}

func linkPayload(frame []byte, from, to byte) ([]byte, error) {
	expected := []byte{2, 1, 0, 0, 0, to, 2, 1, 0, 0, 0, from, 0x88, 0xb5}
	if len(frame) < 60 || len(frame) > 1514 || !bytes.Equal(frame[:14], expected) {
		return nil, errors.New("port or length")
	}
	return frame[14:], nil
}

func (p BootTrust) enroll(frames [][]byte) (publicPairs, error) {
	var pairs publicPairs
	used := map[[32]byte]bool{{}: true}
	nonces := map[[32]byte]bool{{}: true}
	for i := range pairs {
		slot := byte(i + 1)
		q, err := linkPayload(frames[i*2], 5, slot)
		if err != nil || len(q) != 69 || string(q[:4]) != "IXQ2" || q[4] != slot || !bytes.Equal(q[5:37], p.Profile[:]) {
			return pairs, errors.New("challenge")
		}
		nonce := [32]byte(q[37:])
		if nonces[nonce] {
			return pairs, errors.New("nonce reuse")
		}
		nonces[nonce] = true
		r, err := linkPayload(frames[i*2+1], slot, 5)
		if err != nil || len(r) != 197 || string(r[:4]) != "IXE2" || !bytes.Equal(q[4:], r[4:69]) ||
			sha256.Sum256(r[69:133]) != p.Devices[i] ||
			!ed25519.Verify(r[69:101], append([]byte("IPvX/BOOTSTRAP-002/enroll\x00"), r[:133]...), r[133:]) {
			return pairs, errors.New("enrollment")
		}
		for j := range pairs[i] {
			k := [32]byte(r[69+32*j:])
			if used[k] {
				return pairs, errors.New("duplicate or zero device key")
			}
			used[k] = true
			pairs[i][j] = k
		}
	}
	return pairs, nil
}

func (pairs publicPairs) commitment(selector byte) [32]byte {
	// This schema is fixed for the fixture. The arrays follow the slot order.
	var rows [4][2]string
	for i, pair := range pairs {
		for j, k := range pair {
			rows[i][j] = hex.EncodeToString(k[:])
		}
	}
	var withdrawn []int
	if selector == 1 {
		withdrawn = []int{1, 2}
	} else if selector == 2 {
		withdrawn = []int{2, 1}
	}
	registry := map[string]any{
		"schema": "STACK-001", "registrations": rows, "withdrawn": withdrawn,
		"links":   [][3]int{{1, 3, 1}, {3, 2, 1}, {2, 4, 2}, {4, 1, 2}},
		"allowed": [][3]int{{1, 3, 2}, {1, 4, 2}, {2, 3, 1}, {2, 4, 1}},
	}
	raw, err := json.Marshal(registry)
	if err != nil {
		panic("internal constant registry encoding")
	}
	return sha256.Sum256(raw)
}

func (p BootTrust) update(frame []byte, slot, selector byte, previous [32]byte, minTime, now uint64, pairs publicPairs) ([32]byte, uint64, error) {
	height := uint64(1)
	if selector != 0 {
		height = 2
	}
	return p.updateAt(frame, slot, selector, previous, minTime, now, pairs, height)
}

func (p BootTrust) updateAt(frame []byte, slot, selector byte, previous [32]byte, minTime, now uint64, pairs publicPairs, height uint64) ([32]byte, uint64, error) {
	var zero [32]byte
	data, err := linkPayload(frame, 5, slot)
	if err != nil || string(data[:4]) != "IXU2" || data[4] != slot || data[5] != selector {
		return zero, 0, errors.New("update envelope")
	}
	size := int(binary.BigEndian.Uint16(data[6:8]))
	if (size != 361 && size != 425) || len(data) != 8+size+256+300 {
		return zero, 0, errors.New("update length")
	}
	cert := data[8 : 8+size]
	stamp := binary.BigEndian.Uint64(cert[44:52])
	if string(cert[:4]) != "IXB1" || [32]byte(cert[4:]) != p.Profile || binary.BigEndian.Uint64(cert[36:44]) != height ||
		stamp == 0 || stamp < minTime || (stamp > now && stamp-now > 5) || (now > stamp && now-stamp > 1800) ||
		[32]byte(cert[52:]) != previous || [32]byte(cert[84:]) != pairs.commitment(selector) ||
		[20]byte(cert[116:]) != p.Registry || [32]byte(cert[136:]) == zero {
		return zero, 0, errors.New("checkpoint binding")
	}
	mask := cert[168]
	if mask > 15 || size != 169+64*bits.OnesCount8(mask) {
		return zero, 0, errors.New("witness mask")
	}
	signed := append([]byte("IPvX/BOOTSTRAP-001\x00"), cert[:168]...)
	pos := 169
	for i, k := range p.Witnesses {
		if mask&(1<<i) != 0 {
			if !ed25519.Verify(k[:], signed, cert[pos:pos+64]) {
				return zero, 0, errors.New("witness")
			}
			pos += 64
		}
	}
	offset := 8 + size
	for _, pair := range pairs {
		for _, pub := range pair {
			if pub != [32]byte(data[offset:]) {
				return zero, 0, errors.New("changed registration")
			}
			offset += 32
		}
	}
	anchor := Anchor{Profile: p.Profile, Registry: p.Registry, Root: [32]byte(cert[136:]), HeaderTime: stamp, Nodes: map[[32]byte]Node{}}
	for i, name := range []string{"one.lab", "two.lab"} {
		id := slotID(byte(i + 1))
		owner := sha256.Sum256(append([]byte("STACK-001/test owner"), id[:]...))
		anchor.Nodes[id] = Node{Owner: [20]byte(owner[:20]), Epoch: 1, Active: true}
		code, rec := anchor.Resolve([]byte(name), data[offset:offset+150], now, true)
		if code != "FOUND" || [32]byte(rec[24:]) != id {
			return zero, 0, errors.New("name proof")
		}
		offset += 150
	}
	return sha256.Sum256(signed), stamp, nil
}

// VerifyBoot verifies a complete ordered issuer-link transcript, including a
// withdrawal from source. It returns the two public checkpoint identities.
// This is an offline verifier. It confers no live permission or finality.
func (p BootTrust) VerifyBoot(frames [][]byte, source byte, now uint64, trusted bool) ([2][32]byte, error) {
	var zero, heads [2][32]byte
	if !trusted || len(frames) != 15 || (source != 1 && source != 2) ||
		p.Profile == [32]byte{} || p.Start == [32]byte{} || p.Registry == [20]byte{} {
		return zero, errors.New("scope")
	}
	seen := map[[32]byte]bool{{}: true}
	for _, key := range p.Witnesses {
		if seen[key] {
			return zero, errors.New("witness pins")
		}
		seen[key] = true
	}
	pairs, err := p.enroll(frames)
	if err != nil {
		return zero, err
	}
	var stamp uint64
	for i, slot := range []byte{1, 2, 3, 4, 4, 3 - source, source} {
		j, prev, selector := 0, p.Start, byte(0)
		if i >= 4 {
			j, prev, selector = 1, heads[0], source
		}
		identity, t, err := p.update(frames[8+i], slot, selector, prev, stamp, now, pairs)
		if err != nil {
			return zero, err
		}
		if heads[j] != [32]byte{} && heads[j] != identity {
			return zero, errors.New("split view")
		}
		heads[j], stamp = identity, t
	}
	return heads, nil
}
