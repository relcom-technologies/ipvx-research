//go:build stacklab

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

// Recreate the disposable alpha keys of BOOTSTRAP-003 only in test code.
// The runtime creates its own keys before the operator selects a network.
func alphaSeed(role byte, slot int) []byte {
	seed := sha256.Sum256([]byte("IPvX/BOOTSTRAP-003/public example alpha"))
	b := append([]byte("IPvX/BOOTSTRAP-003/test\x00"), seed[:]...)
	sum := sha256.Sum256(append(b, role, byte(slot)))
	return sum[:]
}

func alphaInput(t *testing.T) ([]byte, [][]byte) {
	t.Helper()
	var samples []struct {
		Local     string
		Histories []struct{ PCAP string }
	}
	raw, err := os.ReadFile("../../bootstrap-003/examples.json")
	if err != nil || json.Unmarshal(raw, &samples) != nil || len(samples) != 3 || len(samples[0].Histories) != 2 {
		t.Fatal("local root examples", err)
	}
	frames, err := names.BootFrames(unhex(samples[0].Histories[0].PCAP))
	if err != nil {
		t.Fatal(err)
	}
	return unhex(samples[0].Local), frames
}

func alphaDevice(t *testing.T, n int) *actor {
	t.Helper()
	a := newActor(n)
	a.key = ed25519.NewKeyFromSeed(alphaSeed('s', n))
	enc, err := ecdh.X25519().NewPrivateKey(alphaSeed('e', n))
	if err != nil {
		t.Fatal(err)
	}
	a.encryption = enc
	a.public = [2][32]byte{[32]byte(a.key.Public().(ed25519.PublicKey)), [32]byte(enc.PublicKey().Bytes())}
	return a
}

func TestEthernetLocalRoots(t *testing.T) {
	local, frames := alphaInput(t)
	a := map[int]*actor{}
	for n := 1; n <= 4; n++ {
		v := alphaDevice(t, n)
		v.pin()
		if v.provision(hx(local)) != hx(frames[0][19:51]) || !bytes.Equal(v.respond(frames[2*n-2]), frames[2*n-1]) {
			t.Fatal("profile or enrollment", n)
		}
		v.install(frames[7+n], nil)
		a[n] = v
	}
	hop := func(x, y int, m meta) meta {
		q := a[x].take(m["ticket"].(uint64))
		if q.peer != y || !bytes.Equal(q.raw[26:58], a[y].trust.Profile[:]) {
			t.Fatal("wrong hop or profile")
		}
		foreign := bytes.Clone(q.raw)
		foreign[26] ^= 1
		rejectLab(t, "PROFILE_MISMATCH", func() { a[y].receive(x, foreign) })
		return a[y].receive(x, q.raw)
	}
	for _, n := range []int{1, 2} {
		m := hop(n, 4, a[n].hello(4))
		m = hop(4, n, m["out"].(meta))
		hop(n, 4, m["out"].(meta))
	}
	for _, n := range []int{1, 2} {
		m := hop(n, 4, a[n].announce(4, nil))
		hop(4, 3-n, m["out"].(meta))
	}
	a[1].start(chunk)
	m := hop(1, 4, a[1].poll()["frames"].([]meta)[0])
	m = hop(4, 2, m["out"].(meta))
	m = hop(2, 4, m["out"].(meta))
	m = hop(4, 1, m["out"].(meta))
	if m["disposition"] != "RECEIPT" || a[1].stream.base != chunk || !bytes.Equal(a[1].stream.data, a[2].stream.data) {
		t.Fatal("delivery")
	}
	for i, n := range []int{4, 2, 1} {
		a[n].advance(4000)
		a[n].install(frames[12+i], nil)
	}
	rejectLab(t, "NO_AUTHORIZED_ROUTE", func() { a[1].choose(5, 216) })
}

func TestEthernetLocalRootRefusals(t *testing.T) {
	local, frames := alphaInput(t)
	a := alphaDevice(t, 1)
	rejectLab(t, denied, func() { a.provision(hx(local)) })
	a.pin()
	a.provision(hx(local))
	other := bytes.Clone(local)
	other[4] ^= 1
	rejectLab(t, denied, func() { a.provision(hx(other)) })
	challenge := bytes.Clone(frames[0])
	challenge[19] ^= 1
	rejectLab(t, auth, func() { a.respond(challenge) })
	rejectLab(t, denied, func() { a.respond(frames[0]) })
	rejectLab(t, unavailable, func() { a.install(frames[8], nil) })

	wrong := bytes.Clone(local)
	wrong[184] ^= 1
	for _, bad := range []string{hx(wrong), hx(local[:311]), "zz" + hx(local[1:])} {
		v := alphaDevice(t, 1)
		v.pin()
		rejectLab(t, auth, func() { v.provision(bad) })
		rejectLab(t, denied, func() { v.provision(hx(local)) })
	}
	v := alphaDevice(t, 1)
	v.pin()
	v.provision(hx(local))
	v.respond(frames[0])
	rejectLab(t, denied, func() { v.provision(hx(other)) })
	rejectLab(t, auth, func() { v.install(frames[8], []string{}) })
	if !v.stopped || v.view != nil {
		t.Fatal("install accepted a second source of trust")
	}
}

func TestEthernetLocalRoster(t *testing.T) {
	// Pin a different device for slot four. Have the test witnesses sign
	// the resulting starting commitment while still endorsing the old
	// roster. This passes ordinary per-port signature and name checks.
	local, frames := alphaInput(t)
	local[280] ^= 1
	a := alphaDevice(t, 1)
	a.pin()
	a.provision(hx(local))
	a.respond(frames[0])
	raw := bytes.Clone(frames[8])
	cert := raw[22:]
	copy(cert[52:84], a.trust.Start[:])
	for i := range 3 {
		key := ed25519.NewKeyFromSeed(alphaSeed('w', i+1))
		sig := ed25519.Sign(key, append([]byte("IPvX/BOOTSTRAP-001\x00"), cert[:168]...))
		copy(cert[169+64*i:], sig)
	}
	if _, err := a.trust.NextLinkHead(raw, 1, a.public, a.head, epoch); err != nil {
		t.Fatal("signed roster control", err)
	}
	rejectLab(t, "STATE_CONFLICT", func() { a.install(raw, nil) })
	if !a.stopped || a.view != nil || a.head.Height != 0 {
		t.Fatal("substituted roster installed")
	}
}
