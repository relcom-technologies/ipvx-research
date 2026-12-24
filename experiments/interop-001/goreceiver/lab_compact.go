//go:build stacklab

// Experimental COMPACT-001 codec. Callers must authenticate the full frame
// before retaining its context. Expansion alone never authorizes traffic.
package main

import (
	"bytes"
	"crypto/sha256"
)

type compactContext struct {
	key, profile, session id
	kind, index           byte
	static                []byte
	path                  []id
}

func contextFor(f *frame) compactContext {
	demand(f.kind >= 5 && f.kind <= 7 && len(f.path) >= 2 && len(f.info) >= 360, malformed)
	c := compactContext{profile: id(f.header[12:]), session: f.session, kind: f.kind, index: f.hop[40],
		path: append([]id(nil), f.path...)}
	c.static = append(bytes.Clone(f.info[:240]), f.info[352:356]...)
	c.static = append(c.static, f.info[360:]...)
	tag := addID([]byte("IPvX/COMPACT-001\x00"), c.profile)
	tag = addID(append(tag, c.kind), c.session)
	c.key = sha256.Sum256(append(append(tag, c.index), c.static...))
	return c
}

func (c compactContext) pack(f *frame) []byte {
	demand(contextFor(f).key == c.key, "PROFILE_MISMATCH")
	b := add64(addID([]byte("IXC1"), c.key), f.seq)
	b = append(b, f.info[240:352]...)
	b = append(b, f.enc...)
	b = append(b, f.ciphertext...)
	b = append(b, f.immutable[len(f.immutable)-64:]...)
	return append(b, f.hop[144:]...)
}

func (c compactContext) expand(b []byte) []byte {
	demand(len(b) >= 332 && len(b) <= 1500 && string(b[:4]) == "IXC1", malformed)
	demand(id(b[4:]) == c.key, "PROFILE_MISMATCH")
	ct := b[188 : len(b)-128]
	n := 700 + 72*len(c.path) + len(ct)
	demand(n <= 1500, "PACKET_TOO_LARGE")
	h := append([]byte("BCP0"), 0, 2, c.kind, 0)
	h = addID(append(add16(h, n), 0, 0), c.profile)
	body := append(bytes.Clone(c.static[:240]), b[44:156]...)
	body = append(body, c.static[240:244]...)
	body = append(add16(body, len(ct)), 0, 0)
	body = append(body, c.static[244:]...)
	body = append(body, b[156:188]...)
	body = addID(body, sha256.Sum256(ct))
	body = append(body, b[188:len(b)-64]...)
	hop := append(add64(addID(nil, c.session), u64(b[36:])), c.index, 0, 0, 0, 0, 0, 0, 0)
	hop = addID(hop, sha256.Sum256(body))
	hop = addID(addID(hop, c.path[c.index]), c.path[c.index+1])
	return append(append(append(h, body...), hop...), b[len(b)-64:]...)
}
