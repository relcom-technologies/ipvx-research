package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

type id [32]byte

func u64(b []byte) uint64 { return binary.BigEndian.Uint64(b) }
func u16(b []byte) int    { return int(binary.BigEndian.Uint16(b)) }
func nft(n uint64) (v id) { binary.BigEndian.PutUint64(v[24:], n); return }
func zero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
func input(label string, parts ...[]byte) []byte {
	buf := []byte("IPvX-BCP/0.2/" + label + "\x00")
	for _, p := range parts {
		buf = append(buf, p...)
	}
	return buf
}

const (
	malformed    = "MALFORMED_HEADER"
	noncanonical = "NONCANONICAL"
	routeError   = "ROUTE_INVALID"
	auth         = "AUTH_FAILED"
	invalid      = "INVALID_PAYLOAD"
	unavailable  = "STATE_UNAVAILABLE"
	denied       = "POLICY_DENIED"
	revoked      = "KEY_REVOKED"
)

// Slices borrow the complete frame and are valid only for this decision.
type frame struct {
	kind                                  byte
	header, b, srcMAC, dstMAC, checkpoint []byte
	path                                  []id
	edges                                 []byte
	sender, session                       id
	seq, issued, expires                  uint64
	immutable, hop, info, ciphertext, enc []byte
}

func decode(raw, profile []byte) (*frame, string) {
	if len(raw) < 58 || u16(raw[12:14]) != 0x88b5 || string(raw[14:18]) != "BCP0" {
		return nil, malformed
	}
	h, b := raw[14:58], raw[58:]
	k, size := h[6], u16(h[8:])
	if h[4] != 0 || h[5] != 2 || k < 1 || k > 7 {
		return nil, "UNSUPPORTED_VERSION"
	}
	if size > 1500 || len(raw) > 1514 {
		return nil, "PACKET_TOO_LARGE"
	}
	if size != len(raw)-14 {
		return nil, malformed
	}
	if h[7] != 0 || !zero(h[10:12]) {
		return nil, noncanonical
	}
	if !bytes.Equal(h[12:], profile) {
		return nil, "PROFILE_MISMATCH"
	}
	f := &frame{kind: k, header: h, b: b, srcMAC: raw[6:12], dstMAC: raw[:6]}
	switch k {
	case 1:
		if size != 268 {
			return nil, malformed
		}
		if b[153] != 0 {
			return nil, noncanonical
		}
		f.checkpoint = b[72:152]
	case 2, 3:
		if size != 388 {
			return nil, malformed
		}
		if !zero(b[238:240]) {
			return nil, noncanonical
		}
		f.checkpoint = b[156:236]
		f.expires = u64(b[240:])
		f.session = id(b[248:])
	case 4:
		if len(b) < 172 {
			return nil, malformed
		}
		p := int(b[168])
		if !zero(b[169:172]) {
			return nil, noncanonical
		}
		if p < 1 || p > 8 {
			return nil, routeError
		}
		if size != 240+144*p {
			return nil, malformed
		}
		f.session, f.seq = id(b), u64(b[32:])
		f.checkpoint = b[40:120]
		f.issued, f.expires = u64(b[152:]), u64(b[160:])
		for i := range p {
			f.path = append(f.path, id(b[172+40*i:]))
		}
		f.edges = b[172+40*p : 132+80*p]
		f.sender = f.path[0]
	default:
		if len(b) < 360 {
			return nil, malformed
		}
		p, n := int(b[354]), u16(b[356:])
		if b[355] != 0 || !zero(b[358:360]) {
			return nil, noncanonical
		}
		if p < 2 || p > 8 {
			return nil, routeError
		}
		if n < 16 || size != 700+72*p+n {
			return nil, malformed
		}
		f.checkpoint = b[:80]
		f.issued, f.expires = u64(b[336:]), u64(b[344:])
		for i := range p {
			f.path = append(f.path, id(b[360+32*i:]))
		}
		stop := 320 + 72*p
		f.edges = b[360+32*p : stop]
		f.info, f.enc, f.ciphertext = b[:stop], b[stop:stop+32], b[stop+64:stop+64+n]
		f.immutable, f.hop = b[:len(b)-208], b[len(b)-208:]
		f.seq, f.session = u64(f.hop[32:]), id(f.hop)
		if !zero(f.hop[41:48]) {
			return nil, noncanonical
		}
		index := int(f.hop[40])
		f.sender = id(f.hop[80:])
		if index >= p-1 || f.path[0] != id(b[100:]) || f.path[p-1] != id(b[152:]) ||
			f.path[index] != f.sender || f.path[index+1] != id(f.hop[112:]) || int(b[352]) < p-1 || b[352] > 7 {
			return nil, routeError
		}
		if b[353] != k-5 {
			return nil, noncanonical
		}
	}
	seen := make(map[id]bool)
	for _, node := range f.path {
		if seen[node] {
			return nil, routeError
		}
		seen[node] = true
	}
	return f, ""
}

func (f *frame) linkInput(label string) []byte {
	unsigned := f.b[:len(f.b)-64]
	if f.kind >= 5 {
		unsigned = f.hop[:144]
	}
	return input(label, f.header, unsigned)
}

func (f *frame) suffix(i int) []byte {
	p := len(f.path)
	return input("route-node", f.header[12:], f.b[40:168], []byte{byte(p - i)},
		f.b[172+40*i:172+40*p], f.edges[40*i:])
}

func (f *frame) bound() bool {
	return sha256.Sum256(f.immutable) == id(f.hop[48:])
}
