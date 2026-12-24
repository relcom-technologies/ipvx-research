//go:build stacklab

// This path is compiled only for the disconnected STACK experiments.
// It never loads fixture keys or prepared sessions from INTEROP-001.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

const epoch uint64 = 2000000000

type labFailure string

// Only explicit local rejections reach the controller. Unexpected failures
// terminate the actor and invalidate the run.
func demand(ok bool, code string) {
	if !ok {
		panic(labFailure(code))
	}
}
func success(code string) { demand(code == "", code) }
func hx(b []byte) string  { return hex.EncodeToString(b) }
func randomID() (x id)    { rand.Read(x[:]); return }
func mac(n int) []byte    { return []byte{2, 0, 0, 0, 0, byte(n)} }
func role(n int) byte {
	if n <= 2 {
		return 1
	}
	return 2
}
func ruleKey(a, b int) id {
	x, y := nft(uint64(a)), nft(uint64(b))
	h := sha256.New()
	h.Write([]byte("STACK-001/rule"))
	h.Write(x[:])
	h.Write(y[:])
	return id(h.Sum(nil))
}
func stable[T any](value T) pair[T] { return pair[T]{value, value} }

type sessionLink struct {
	id               id
	sent             uint64
	hello, challenge []byte
	since            uint64
}
type routeEntry struct {
	raw   *frame
	until uint64
}
type queued struct {
	peer int
	raw  []byte
}
type meta map[string]any

type actor struct {
	n                         int
	ms                        uint64
	key                       ed25519.PrivateKey
	encryption                *ecdh.PrivateKey
	public                    [2][32]byte
	trust                     names.BootTrust
	head                      names.LinkHead
	pinned, enrolled, stopped bool
	provisioned               bool
	localRoot, initialWire    []byte
	view                      *state
	links                     map[int]*sessionLink
	routes                    map[int]routeEntry
	pending                   map[uint64]queued
	serial                    uint64
	stream                    *stream
	live                      *liveLoop
}

func newActor(n int) *actor {
	demand(n >= 1 && n <= 4, "slot")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	demand(err == nil, "signing key")
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	demand(err == nil, "encryption key")
	a := &actor{n: n, key: key, encryption: private, public: [2][32]byte{[32]byte(pub), [32]byte(private.PublicKey().Bytes())},
		links: map[int]*sessionLink{}, pending: map[uint64]queued{}, routes: map[int]routeEntry{}}
	a.trust.Profile = [32]byte(unhex("ca50263d77ecf54c0a1fe4c65434907f7f8d403b32c65745ed0ea066c8acb7fc"))
	a.trust.Registry = [20]byte(unhex("b147502e5451021f28dc3f34bf1b4ce2133a5d06"))
	a.trust.Start = sha256.Sum256([]byte("STACK-001 synthetic initial anchor"))
	for p := 1; p <= 4; p++ {
		if role(p) != role(n) {
			a.links[p] = &sessionLink{}
		}
	}
	return a
}

func (a *actor) keys() []byte { return append(bytes.Clone(a.public[0][:]), a.public[1][:]...) }
func (a *actor) pin() string {
	demand(!a.stopped && !a.pinned && !a.enrolled && a.ms == 0, denied)
	a.pinned = true
	pin := sha256.Sum256(a.keys())
	return hx(pin[:])
}

// STACK-010. Only the local controller may supply the IXP3 file. A bad
// selection must not leave the actor usable with the legacy test profile.
func (a *actor) provision(local string) string {
	demand(!a.stopped && a.pinned && !a.enrolled && !a.provisioned && a.ms == 0, denied)
	a.stopped = true
	demand(len(local) == 624, auth)
	raw, err := hex.DecodeString(local)
	demand(err == nil, auth)
	trust, err := names.LocalBootTrust(raw)
	demand(err == nil && trust.Devices[a.n-1] == sha256.Sum256(a.keys()), auth)
	a.trust = trust
	a.localRoot = raw
	a.provisioned = true
	a.stopped = false
	return hx(a.trust.Profile[:])
}

func (a *actor) respond(raw []byte) []byte {
	demand(!a.stopped && a.pinned && !a.enrolled && a.ms == 0, denied)
	a.stopped = true
	expected := []byte{2, 1, 0, 0, 0, byte(a.n), 2, 1, 0, 0, 0, 5, 0x88, 0xb5}
	demand(len(raw) == 83 && bytes.Equal(raw[:14], expected) && string(raw[14:18]) == "IXQ2" &&
		raw[18] == byte(a.n) && bytes.Equal(raw[19:51], a.trust.Profile[:]) && !zero(raw[51:]), auth)
	payload := append([]byte("IXE2"), raw[18:]...)
	payload = append(payload, a.keys()...)
	sig := ed25519.Sign(a.key, append([]byte("IPvX/BOOTSTRAP-002/enroll\x00"), payload...))
	wire := append(bytes.Clone(raw[6:12]), raw[:6]...)
	wire = append(wire, 0x88, 0xb5)
	wire = append(wire, payload...)
	a.enrolled = true
	a.stopped = false
	return append(wire, sig...)
}

func (a *actor) install(raw []byte, pins []string) meta {
	demand(a.enrolled && !a.stopped, unavailable)
	a.stopped = true
	if a.provisioned {
		demand(pins == nil, auth)
		demand(a.view != nil || a.ms == 0, unavailable)
	} else if a.view == nil {
		demand(len(pins) == 4 && a.ms == 0, unavailable)
		for i, key := range pins {
			b, err := hex.DecodeString(key)
			demand(err == nil && len(b) == 32, auth)
			a.trust.Witnesses[i] = [32]byte(b)
		}
	} else {
		demand(len(pins) == 0, auth)
	}
	validate := a.trust.NextLinkHead
	if a.live != nil {
		validate = a.trust.RenewLinkHead
	}
	h, err := validate(raw, byte(a.n), a.public, a.head, a.now())
	demand(err == nil, "STATE_CONFLICT")
	if a.provisioned {
		// NextLinkHead binds our own key pair and checks continuity.
		// Here even the first signed head must match all four local pins.
		for i, keys := range h.Keys {
			pair := append(bytes.Clone(keys[0][:]), keys[1][:]...)
			demand(sha256.Sum256(pair) == a.trust.Devices[i], "STATE_CONFLICT")
		}
	}
	point := checkpoint{Number: h.Height, Timestamp: h.Time, Block: hx(h.Identity[:]), Root: hx(h.State[:])}
	if a.view == nil {
		if a.provisioned {
			a.initialWire = bytes.Clone(raw)
		}
		a.view = a.initial(h, point)
	} else if h.Withdrawn == 0 {
		demand(a.live != nil && h.Height == 2 && h.State == a.head.State, unavailable)
		a.live.promote()
		a.view = a.initial(h, point)
	} else {
		src := int(h.Withdrawn)
		key := ruleKey(src, 3-src)
		p := a.view.policies[key]
		p.current.Status, p.current.Version = 2, 2
		a.view.policies[key] = p
		a.view.test.L = &point
	}
	a.head = h
	a.stopped = false
	var target any
	// NextLinkHead has verified both NAME-001 records for this signed root.
	if a.n <= 2 {
		target = 3 - a.n
	}
	return meta{"height": h.Height, "digest": point.Block, "resolved": target}
}

func (a *actor) now() uint64 { return epoch + a.ms/1000 }
func (a *actor) advance(ms uint64) {
	demand(!a.stopped && ms >= a.ms && ((a.live == nil && ms <= 4000) || (a.live != nil && ms < 60000)), "TIME_UNTRUSTED")
	a.ms = ms
	if a.view != nil {
		a.view.test.Now = a.now()
	}
}

func (a *actor) initial(h names.LinkHead, c checkpoint) *state {
	// The signed synthetic registry fixes these exact rules, IDs and roles.
	// These flags describe a test input. They are never evidence of finality.
	f := flags{Trusted: true, Authenticated: true, Chain: true, Consensus: true, Execution: true, Match: true, Tag: "finalized"}
	s := &state{local: nft(uint64(a.n)), profile: a.trust.Profile[:],
		nodes: map[id]pair[node]{}, edges: map[id]pair[edge]{}, policies: map[id]pair[connection]{},
		sessions: map[id]session{}, floors: map[id]uint64{}, test: conditions{flags: f, Available: true, Now: a.now(), C: c, L: &c}}
	for i, keys := range h.Keys {
		n := i + 1
		key := nft(uint64(n))
		owner := sha256.Sum256(append([]byte("STACK-001/test owner"), key[:]...))
		value := node{NFT: hx(key[:]), Owner: hx(owner[:20]), MAC: hx(mac(n)), Epoch: 1, Status: 1, Roles: role(n),
			Signing: hx(keys[0][:]), Encryption: hx(keys[1][:])}
		if n == a.n && n <= 2 {
			value.Secret = hx(a.encryption.Bytes())
		}
		s.nodes[key] = stable(value)
	}
	spec := func(key id) rule { return rule{ID: hx(key[:]), Version: 1, Status: 1, Max: 1500, Mask: 7} }
	for src := 1; src <= 2; src++ {
		dst := 3 - src
		p := ruleKey(src, dst)
		v := connection{rule: spec(p), From: uint64(src), To: uint64(dst), Start: 1, End: 1, Limit: 2}
		for _, via := range []int{3, 4} {
			for _, hop := range [][2]int{{src, via}, {via, dst}} {
				key := ruleKey(hop[0], hop[1])
				v.Allowed = append(v.Allowed, hx(key[:]))
				s.edges[key] = stable(edge{rule: spec(key), From: uint64(hop[0]), To: uint64(hop[1]), Start: 1, End: 1, Cost: uint32(via - 2)})
			}
		}
		s.policies[p] = stable(v)
	}
	return s
}

func (a *actor) node(n int) node { return a.view.nodes[nft(uint64(n))].original }
func device(n, p int) string {
	if p == 5 {
		return fmt.Sprintf("ibc%d", n)
	}
	return fmt.Sprintf("ix%d%d", n, p)
}
