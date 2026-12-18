//go:build stacklab

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
)

func (a *actor) wrap(peer int, header, body []byte, index byte) meta {
	h := append(a.sequence(peer), index, 0, 0, 0, 0, 0, 0, 0)
	h = addID(h, sha256.Sum256(body))
	h = addNode(addNode(h, a.n), peer)
	sig := ed25519.Sign(a.key, input("hop", header, h))
	payload := append(bytes.Clone(header), body...)
	payload = append(payload, h...)
	return a.queue(peer, append(payload, sig...))
}

func (a *actor) packet(kind byte, plain []byte, msg, hash id) meta {
	demand(a.n <= 2 && (kind == 5 || kind == 6) && len(plain) <= 568, denied)
	via := a.choose(kind, len(plain)+16)
	target := 3 - a.n
	receiver := a.node(target)
	prefix := a.view.test.C.bytes()
	prefix = addNode(append(prefix, unhex(a.node(a.n).Owner)...), a.n)
	prefix = addNode(append(prefix, unhex(receiver.Owner)...), target)
	prefix = addID(prefix, ruleKey(a.n, target))
	for range 3 {
		prefix = add64(prefix, 1)
	}
	prefix = addID(addID(addID(prefix, msg), randomID()), hash)
	prefix = add64(add64(prefix, a.now()), a.now()+60)
	prefix = add16(append(prefix, 2, kind-5, 3, 0), len(plain)+16)
	prefix = append(prefix, 0, 0)
	prefix = addNode(addNode(addNode(prefix, a.n), via), target)
	prefix = add64(addID(prefix, ruleKey(a.n, via)), 1)
	prefix = add64(addID(prefix, ruleKey(via, target)), 1)
	header := a.header(kind, 932+len(plain))
	pk, err := ecdh.X25519().NewPublicKey(unhex(receiver.Encryption))
	demand(err == nil, revoked)
	key, err := hpke.NewDHKEMPublicKey(pk)
	demand(err == nil, revoked)
	sealed, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), input("hpke-info", header, prefix), plain)
	demand(err == nil, invalid)
	b := addID(append(prefix, sealed[:32]...), sha256.Sum256(sealed[32:]))
	b = append(b, sealed[32:]...)
	sig := ed25519.Sign(a.key, input("packet", header, b))
	return a.wrap(via, header, append(b, sig...), 0)
}

func (a *actor) receive(peer int, raw []byte) meta {
	l := a.links[peer]
	demand(!a.stopped && l != nil && a.view != nil, denied)
	s := a.view
	f, code := decode(raw, s.profile)
	success(code)
	demand(bytes.Equal(f.srcMAC, mac(peer)), auth)
	if f.kind >= 4 {
		demand(f.session == l.id && l.id != (id{}), auth)
	}
	s.hello, s.challenge = l.hello, l.challenge
	var completed completedRequest
	var late bool
	if f.kind == 6 && a.stream != nil && a.stream.sender {
		// The message ID only selects a local candidate. Authenticate and
		// decrypt against that original request with the current view.
		// The replay-floor map stays shared, the live outbox is untouched.
		completed, late = a.stream.completed[id(f.b[240:])]
		if late {
			verification := *s
			verification.outbox = []sent{completed.request}
			s = &verification
		}
	}
	action, code := s.receive(raw)
	success(code)
	info := meta{"action": action, "kind": f.kind, "disposition": nil, "out": nil}
	switch {
	case f.kind <= 3:
		info["out"] = a.hand(peer, f)
	case f.kind == 4:
		info["out"] = a.advertise(peer, f)
	default:
		msg, hash := id(f.b[240:]), id(f.b[304:])
		immutable := sha256.Sum256(f.immutable)
		info["message"], info["packet"], info["immutable"] = hx(msg[:]), hx(f.b[272:304]), hx(immutable[:])
		if action == "FORWARD" {
			demand(a.n >= 3 && len(f.path) == 3 && f.hop[40] == 0 && f.path[2] == nft(uint64(3-peer)), routeError)
			info["out"] = a.wrap(3-peer, f.header, f.immutable, 1)
		} else {
			demand(a.n <= 2 && action == "DELIVER" && f.path[0] == nft(uint64(3-a.n)), auth)
			// The offline state machine returns decisions only. Reopen for the
			// endpoint application after successful authentication and admission.
			plain, code := s.open(f)
			success(code)
			if f.kind == 5 {
				info["disposition"], info["out"] = a.accept(plain, msg, hash, peer)
			} else {
				demand(f.kind == 6, invalid)
				if late {
					demand(len(plain) >= 138 && plain[96] == 2, invalid)
					demand(sha256.Sum256(plain[138:]) == completed.result, "MESSAGE_CONFLICT")
					info["disposition"] = "DUPLICATE_RECEIPT"
					return info
				}
				a.acknowledge(msg, plain)
				info["disposition"] = "RECEIPT"
			}
		}
	}
	return info
}
