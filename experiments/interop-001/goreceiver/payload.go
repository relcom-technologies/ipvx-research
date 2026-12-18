package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
)

// The encrypted part is opened only at the destination. Never return the
// fixture plaintext to the CLI, even when a test case is accepted.
func (s *state) payload(f *frame) string {
	plain, code := s.open(f)
	if code != "" {
		return code
	}
	return s.content(f, plain)
}

func (s *state) open(f *frame) ([]byte, string) {
	if f.kind < 5 || f.path[len(f.path)-1] != s.local {
		return nil, denied
	}
	n := s.nodes[s.local].original
	key, err := ecdh.X25519().NewPrivateKey(unhex(n.Secret))
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), unhex(n.Encryption)) {
		return nil, revoked
	}
	recipient, err := hpke.NewDHKEMPrivateKey(key)
	if err != nil {
		return nil, unavailable
	}
	info := input("hpke-info", f.header, f.info)
	sealed := append(bytes.Clone(f.enc), f.ciphertext...)
	plain, err := hpke.Open(recipient, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, sealed)
	if err != nil {
		return nil, invalid
	}
	return plain, ""
}

func (s *state) content(f *frame, plain []byte) string {
	msg, hash := id(f.b[240:]), id(f.b[304:])
	if f.kind == 5 {
		if sha256.Sum256(plain) != hash {
			return invalid
		}
		if s.test.Stored != "" {
			old := s.outbox[0]
			if f.path[0] == nft(old.Source) && msg == id(unhex(old.Message)) && hash != id(unhex(s.test.Stored)) {
				return "MESSAGE_CONFLICT"
			}
		}
		return ""
	}
	if len(plain) < 96 || id(plain) != s.local || id(plain[32:]) != msg || id(plain[64:]) != hash {
		return invalid
	}
	if f.kind == 6 {
		if len(plain) < 138 || (plain[96] != 1 && plain[96] != 2) || !zero(plain[97:104]) ||
			u16(plain[104:]) != len(plain)-138 || (plain[96] == 1 && len(plain) != 138) ||
			id(plain[106:]) != sha256.Sum256(plain[138:]) {
			return invalid
		}
	} else if len(plain) != 100 || u16(plain[96:]) < 1 || u16(plain[96:]) > 20 || !zero(plain[98:]) {
		return invalid
	}
	for _, request := range s.outbox {
		if s.local == nft(request.Source) && msg == id(unhex(request.Message)) {
			if f.path[0] != nft(request.Destination) || hash != id(unhex(request.Hash)) {
				return invalid
			}
			// Only no receipt and prior RECEIVED are defined as initial states.
			// Both permit a valid COMPLETED result. Nothing persists across trials.
			if s.test.Phase > 1 {
				return unavailable
			}
			return ""
		}
	}
	return "UNKNOWN"
}
