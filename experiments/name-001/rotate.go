package names

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
)

func witnessHash(keys [4][32]byte) [32]byte {
	b := []byte("IPvX/BOOTSTRAP-004/keys\x00")
	for _, k := range keys {
		b = append(b, k[:]...)
	}
	return sha256.Sum256(b)
}

// The per-port checker normally knows the device's key pair. Here it
// receives fingerprints in IXP3, so authenticate the roster before use.
func localRotationPair(p BootTrust, slot byte, raw []byte) ([2][32]byte, error) {
	var zero [2][32]byte
	b, err := linkPayload(raw, 5, slot)
	if err != nil || slot < 1 || slot > 4 {
		return zero, errors.New("rotation port")
	}
	n := int(binary.BigEndian.Uint16(b[6:]))
	if (n != 361 && n != 425) || len(b) != 8+n+256+300 {
		return zero, errors.New("rotation state length")
	}
	keys := b[8+n : 8+n+256]
	for i, pin := range p.Devices {
		if sha256.Sum256(keys[i*64:(i+1)*64]) != pin {
			return zero, errors.New("rotation roster")
		}
	}
	pair := keys[64*int(slot-1):]
	return [2][32]byte{[32]byte(pair), [32]byte(pair[32:])}, nil
}

// Verify one role's entire signature set and return only the unused suffix.
func verifyWitnessSet(keys [4][32]byte, role string, body, src []byte) ([]byte, error) {
	if len(src) == 0 || src[0] > 15 || bits.OnesCount8(src[0]) < 3 {
		return nil, errors.New("rotation witness mask")
	}
	mask := src[0]
	src = src[1:]
	msg := append([]byte("IPvX/BOOTSTRAP-004/"+role+"\x00"), body...)
	for i, k := range keys {
		if mask&(1<<i) != 0 {
			if len(src) < ed25519.SignatureSize || !ed25519.Verify(k[:], msg, src[:ed25519.SignatureSize]) {
				return nil, errors.New("rotation witness signature")
			}
			src = src[ed25519.SignatureSize:]
		}
	}
	return src, nil
}

// RotateWitnesses verifies one BOOTSTRAP-004 handover for a single slot.
// Only local and policy are operator-provisioned bytes. The two checkpoint
// identities are returned together. This offline reader stores no state.
func RotateWitnesses(local, policy, old, next, certificate []byte, slot byte, now uint64, trusted bool) ([2][32]byte, error) {
	var zero [2][32]byte
	p, err := LocalBootTrust(local)
	if err != nil {
		return zero, err
	}
	u64 := binary.BigEndian.Uint64
	if len(policy) != 116 || string(policy[:4]) != "IXP4" || [32]byte(policy[4:]) != sha256.Sum256(local) || u64(policy[36:]) != 1 {
		return zero, errors.New("rotation policy")
	}
	at := u64(policy[76:])
	if !trusted || at > ^uint64(0)-120 || now < at || now-at > 120 {
		return zero, errors.New("rotation time")
	}
	const bodySize = 316
	if len(certificate) < bodySize+2*(1+3*ed25519.SignatureSize) || len(certificate) > bodySize+2*(1+4*ed25519.SignatureSize) {
		return zero, errors.New("rotation size")
	}
	body := certificate[:bodySize]
	if string(body[:4]) != "IXR4" || [32]byte(body[4:]) != p.Profile || [32]byte(body[36:]) != p.Start ||
		u64(body[68:]) != 1 || [32]byte(body[76:]) != [32]byte(policy[44:]) ||
		binary.BigEndian.Uint32(body[108:]) != 0 || binary.BigEndian.Uint32(body[112:]) != 1 ||
		[32]byte(body[116:]) != witnessHash(p.Witnesses) || u64(body[276:]) != at {
		return zero, errors.New("rotation binding")
	}
	// The profile remains bound to the genesis keys. Only the active
	// witnesses change. The two sets must be disjoint even across slots.
	q := p
	used := map[[32]byte]bool{{}: true}
	for i, k := range p.Witnesses {
		used[k], used[p.Devices[i]] = true, true
	}
	for i := range q.Witnesses {
		k := [32]byte(body[148+32*i:])
		if used[k] {
			return zero, errors.New("rotation key reuse")
		}
		used[k] = true
		q.Witnesses[i] = k
	}
	if witnessHash(q.Witnesses) != [32]byte(policy[84:]) {
		return zero, errors.New("unapproved rotation")
	}
	keys, err := localRotationPair(p, slot, old)
	if err != nil {
		return zero, err
	}
	first, err := p.NextLinkHead(old, slot, keys, LinkHead{}, now)
	if err != nil || first.Identity != [32]byte(policy[44:]) || at <= first.Time || at-first.Time > 120 {
		return zero, errors.New("rotation predecessor")
	}
	// RenewLinkHead verifies unchanged device keys, distinct from all
	// new witnesses, and checks the signed statement and both name proofs.
	last, err := q.RenewLinkHead(next, slot, keys, first, now)
	if err != nil || last.Withdrawn != 0 || last.Time != at || last.Identity != [32]byte(body[284:]) || last.State != first.State {
		return zero, errors.New("rotation successor")
	}
	// The IXB1 name root is at offset 136 in the signed statement after
	// the Ethernet and IXU2 headers. Both frames have passed length checks.
	if !bytes.Equal(old[22+136:22+168], next[22+136:22+168]) {
		return zero, errors.New("rotation name root")
	}
	rest, err := verifyWitnessSet(p.Witnesses, "old", body, certificate[bodySize:])
	if err != nil {
		return zero, err
	}
	rest, err = verifyWitnessSet(q.Witnesses, "new", body, rest)
	if err != nil || len(rest) != 0 {
		return zero, errors.New("rotation confirmation")
	}
	return [2][32]byte{first.Identity, last.Identity}, nil
}
