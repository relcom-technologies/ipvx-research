package main

import (
	"bytes"
	"encoding/hex"
	"slices"
)

func (s *state) member(key id, epoch uint64, owner []byte, role byte) string {
	p := s.nodes[key]
	n := p.original
	if n.Status != 1 || n != p.current || n.Epoch != epoch ||
		(owner != nil && !bytes.Equal(owner, unhex(n.Owner))) {
		return revoked
	}
	if role != 0 && n.Roles&role == 0 {
		return denied
	}
	return ""
}

func (s *state) allowed(e pair[edge], a, b id) bool {
	v := e.original
	return v.Status == 1 && v == e.current && nft(v.From) == a && nft(v.To) == b &&
		v.Start == s.nodes[a].original.Epoch && v.End == s.nodes[b].original.Epoch
}

func (s *state) neighbors(a, b id) bool {
	var forward, reverse bool
	for _, e := range s.edges {
		forward = forward || s.allowed(e, a, b)
		reverse = reverse || s.allowed(e, b, a)
	}
	return forward && reverse
}

func (s *state) admission(f *frame) (string, string) {
	b := f.b
	if f.kind == 1 {
		if code := s.member(id(b), u64(b[32:]), nil, 0); code != "" {
			return "", code
		}
		if b[152] != s.nodes[id(b)].original.Roles {
			return "", denied
		}
		return "PENDING_CHALLENGE", ""
	}
	for i := range 2 {
		key := id(b[i*32:])
		if code := s.member(key, u64(b[64+i*8:]), nil, 0); code != "" {
			return "", code
		}
		if b[236+i] != s.nodes[key].original.Roles {
			return "", denied
		}
	}
	if !s.neighbors(id(b), id(b[32:])) {
		return "", denied
	}
	if f.kind == 2 {
		return "CONFIRM_SESSION", ""
	}
	return "ADMIT_SESSION", ""
}

func samePolicy(a, b connection) bool {
	if a.rule != b.rule || a.From != b.From || a.To != b.To || a.Start != b.Start || a.End != b.End || a.Limit != b.Limit {
		return false
	}
	// A connection authorizes a set of edge identifiers.
	return sameEdges(a.Allowed, b.Allowed) && sameEdges(b.Allowed, a.Allowed)
}

func sameEdges(a, b []string) bool {
	for _, key := range a {
		if !slices.Contains(b, key) {
			return false
		}
	}
	return true
}

func (s *state) path(f *frame) string {
	b := f.b
	src, dst := f.path[0], f.path[len(f.path)-1]
	if f.kind != 4 {
		if code := s.member(src, u64(b[224:]), b[80:100], 1); code != "" {
			return code
		}
		if code := s.member(dst, u64(b[232:]), b[132:152], 1); code != "" {
			return code
		}
	}
	for i, key := range f.path {
		epoch := s.nodes[key].original.Epoch
		if f.kind == 4 {
			epoch = u64(b[204+40*i:])
		}
		var role byte
		if i > 0 && i < len(f.path)-1 {
			role = 2
		}
		if code := s.member(key, epoch, nil, role); code != "" {
			return code
		}
	}
	var mask uint64
	var allowed []string
	size := uint64(len(f.ciphertext))
	if f.kind != 4 {
		mask = 1 << b[353]
		p := s.policies[id(b[184:])]
		v := p.original
		if v.Status != 1 || !samePolicy(v, p.current) ||
			v.Version != u64(b[216:]) || nft(v.From) != src || nft(v.To) != dst || v.Start != u64(b[224:]) || v.End != u64(b[232:]) ||
			v.Mask&mask == 0 || size > v.Max || b[352] > v.Limit {
			return denied
		}
		allowed = v.Allowed
	}
	for i := range len(f.path) - 1 {
		edge := f.edges[40*i:]
		e := s.edges[id(edge)]
		v := e.original
		if !s.allowed(e, f.path[i], f.path[i+1]) || v.Version != u64(edge[32:]) || size > v.Max {
			return denied
		}
		if mask != 0 && (v.Mask&mask == 0 || !slices.Contains(allowed, hex.EncodeToString(edge[:32]))) {
			return denied
		}
	}
	if f.kind == 4 && len(f.path) > 1 && s.nodes[src].original.Roles&2 == 0 {
		return denied
	}
	return ""
}

func (s *state) receive(raw []byte) (string, string) {
	f, code := decode(raw, s.profile)
	if code != "" {
		return "", code
	}
	var start, end, expiry uint64
	if f.kind <= 3 {
		code = s.handshake(f)
	} else {
		start, end, expiry, code = s.envelope(f)
	}
	if code != "" {
		return "", code
	}
	if code = s.valid(f, expiry); code != "" {
		return "", code
	}
	if f.kind <= 3 {
		return s.admission(f)
	}
	if code = s.member(f.sender, start, nil, 0); code != "" {
		return "", code
	}
	if code = s.member(s.local, end, nil, 0); code != "" {
		return "", code
	}
	if !s.neighbors(f.sender, s.local) {
		return "", denied
	}
	if code = s.path(f); code != "" {
		return "", code
	}
	if f.kind == 4 {
		return "CACHE_ROUTE", ""
	}
	if f.path[len(f.path)-1] != s.local {
		return "FORWARD", ""
	}
	if code = s.payload(f); code != "" {
		return "", code
	}
	return "DELIVER", ""
}
