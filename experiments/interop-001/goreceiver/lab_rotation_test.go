//go:build stacklab

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"testing"
)

type changeFixture struct {
	*liveLoop
	clock, cutoff                         int64
	signals                               []meta
	writes                                []queued
	policy, proof, old2, new2, old3, new3 []byte
}

// Use the existing public alpha enrollment and membership records. Only
// the checkpoint signatures, times and test certificate are made here.
func changeSender(t *testing.T, size int, group byte) *changeFixture {
	t.Helper()
	local, frames := alphaInput(t)
	a := alphaDevice(t, 1)
	a.pin()
	a.provision(hx(local))
	a.respond(frames[0])
	a.install(frames[8], nil)
	// Model an already drained sender with the initial sessions in place.
	a.view.sessions = map[id]session{nft(3): {}, nft(4): {}}
	a.start(size)
	f := &changeFixture{cutoff: 9000000}
	if size == maxObject {
		f.cutoff = 25000000
	}
	f.liveLoop = activate(a, size, func() int64 { return f.clock },
		func(q queued) { f.writes = append(f.writes, q) },
		func(m meta) { f.signals = append(f.signals, m) })
	f.enableWindowLoss()
	f.enableTimed()
	f.paused = true
	f.stream.base = f.recovered()
	f.drop(3)

	at := epoch + uint64(f.cutoff/1000000)
	key := func(group byte, i int) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(alphaSeed(group, i+1))
	}
	sign := func(raw []byte, group byte, height, stamp uint64, prior [32]byte) ([]byte, [32]byte) {
		b := bytes.Clone(raw)
		binary.BigEndian.PutUint64(b[58:], height)
		binary.BigEndian.PutUint64(b[66:], stamp)
		copy(b[74:], prior[:])
		msg := append([]byte("IPvX/BOOTSTRAP-001\x00"), b[22:190]...)
		for i := range 3 {
			copy(b[191+i*64:], ed25519.Sign(key(group, i), msg))
		}
		return b, sha256.Sum256(msg)
	}
	f.old2, _ = sign(frames[8], 'w', 2, at, a.head.Identity)
	var next [32]byte
	f.new2, next = sign(frames[8], group, 2, at, a.head.Identity)
	f.old3, _ = sign(frames[14], 'w', 3, at+1, next)
	f.new3, _ = sign(frames[14], group, 3, at+1, next)
	var incoming []byte
	for i := range 4 {
		incoming = append(incoming, key(group, i).Public().(ed25519.PublicKey)...)
	}
	f.policy = addID(add64(addID(add64(addID([]byte("IXP4"), sha256.Sum256(local)), 1), a.head.Identity), at), groupHash(incoming))
	body := addID(addID([]byte("IXR4"), a.trust.Profile), a.trust.Start)
	body = addID(add64(addID(add64(body, 1), a.head.Identity), 1), groupHash(local[56:184]))
	body = addID(add64(append(body, incoming...), at), next)
	f.proof = signChangeForTest(frames[8][:14], body, group)
	return f
}

func signChangeForTest(header, body []byte, group byte) []byte {
	proof := append(bytes.Clone(header), body...)
	for i, role := range []string{"old", "new"} {
		proof = append(proof, byte(15-i))
		msg := append([]byte("IPvX/BOOTSTRAP-004/"+role+"\x00"), body...)
		for j := i; j < 4; j++ {
			key := ed25519.NewKeyFromSeed(alphaSeed([2]byte{'w', group}[i], j+1))
			proof = append(proof, ed25519.Sign(key, msg)...)
		}
	}
	return proof
}

func (f *changeFixture) at(us int64) {
	f.clock = us
	f.advance(uint64(us / 1000))
}

func TestEthernetRotationPolicy(t *testing.T) {
	f := changeSender(t, 8193, 'r')
	bad := []string{"", "zz" + hx(f.policy[1:]), hx(f.policy[1:]), hx(f.policy) + "00", hx(f.policy[:84]) + hx(make([]byte, 32))}
	for _, off := range []int{0, 4, 43, 44, 83} {
		p := bytes.Clone(f.policy)
		p[off] ^= 1
		bad = append(bad, hx(p))
	}
	for _, p := range bad {
		rejectLab(t, auth, func() { f.enableRotation(p) })
	}
	f.provisioned = false
	rejectLab(t, invalid, func() { f.enableRotation(hx(f.policy)) })
	f.provisioned = true
	f.enableRotation(hx(f.policy))
	rejectLab(t, invalid, func() { f.enableRotation(hx(f.policy)) })
	f.paused = false
	f.at(f.cutoff)
	rejectLab(t, unavailable, f.tick)
	if len(f.signals) != 0 || len(f.writes) != 0 {
		t.Fatal("sender active at cutoff")
	}
}

func TestEthernetRotationKeyReuse(t *testing.T) {
	f := changeSender(t, 8193, 'w')
	f.enableRotation(hx(f.policy))
	f.at(f.cutoff)
	f.update(f.proof)
	if f.rotation.certificate != nil || len(f.signals) != 1 || !f.rotationClosed() {
		t.Fatal("buffered a signed change reusing the retiring set")
	}
}

func TestEthernetRotationCutoff(t *testing.T) {
	for _, trigger := range []string{"idle", "ingress", "egress", "dequeue"} {
		t.Run(trigger, func(t *testing.T) {
			f := changeSender(t, 8193, 'r')
			f.enableRotation(hx(f.policy))
			f.at(f.cutoff - 1)
			f.tick()
			f.update(f.proof)
			f.update(f.old2)
			if f.rotationClosed() || len(f.signals) != 0 || f.rotation.certificate != nil {
				t.Fatal("early cutoff or update")
			}
			queued := f.queue(4, f.header(4, 44))
			// A send or receive can cross T after the last select clock sample.
			f.clock = f.cutoff
			switch trigger {
			case "idle":
				f.tick()
			case "ingress":
				f.traffic(4, nil)
			case "egress":
				f.transmit(queued)
			case "dequeue":
				f.elapsed = func() int64 {
					if len(f.pending) > 0 {
						return f.cutoff - 1
					}
					return f.clock
				}
				f.transmit(queued)
			}
			if !reflect.DeepEqual(f.signals, []meta{{"stage": "closed", "at_us": f.cutoff}}) {
				t.Fatal(f.signals)
			}
			f.at(f.cutoff + 1000000)
			f.tick()
			f.traffic(4, nil)
			f.transmit(queued)
			if len(f.signals) != 1 || len(f.writes) != 0 || len(f.pending) != 0 || len(f.view.sessions) != 0 || f.head.Height != 1 {
				t.Fatal("data path remained open or cutoff signalled twice")
			}
		})
	}
}

// Establish real height-two sessions on both hops. Return the signed
// advertisement before its delivery would let the sender resume.
func (f *changeFixture) nextRoute(t *testing.T) []byte {
	t.Helper()
	peer := func(n int) *actor {
		a := alphaDevice(t, n)
		a.trust, a.head, a.ms = f.trust, f.head, f.ms
		a.view = a.initial(a.head, f.view.test.C)
		return a
	}
	wire := func(a *actor, packet meta) []byte {
		return a.take(packet["ticket"].(uint64)).raw
	}
	relay, destination := peer(4), peer(2)
	for _, a := range []*actor{f.actor, destination} {
		reply := a.receive(4, wire(relay, relay.hello(a.n)))
		ack := relay.receive(a.n, wire(a, reply["out"].(meta)))
		a.receive(4, wire(relay, ack["out"].(meta)))
	}
	ad := relay.receive(2, wire(destination, destination.announce(4, nil)))
	return wire(relay, ad["out"].(meta))
}

func TestEthernetRotationConflict(t *testing.T) {
	for _, phase := range []string{"pending", "rebinding", "before-route", "active", "queued"} {
		for _, trial := range []string{"repeat", "bad-old", "bad-new", "conflict"} {
			t.Run(phase+"/"+trial, func(t *testing.T) {
				f := changeSender(t, 8193, 'r')
				f.enableRotation(hx(f.policy))
				f.at(f.cutoff)
				f.update(f.proof)
				var route []byte
				var queued meta
				if phase != "pending" {
					f.update(f.new2)
					if !f.rebinding || f.head.Height != 2 {
						t.Fatal("expected height two")
					}
					if phase != "rebinding" {
						route = f.nextRoute(t)
					}
					if phase == "active" || phase == "queued" {
						f.traffic(4, route)
						if f.rebinding || f.paused || len(f.routes) != 1 {
							t.Fatal("route did not resume sender")
						}
					}
					if phase == "queued" {
						queued = f.announce(4, nil)
					}
				}
				initial, trust := f.head, f.trust
				body := bytes.Clone(f.proof[14 : 14+316])
				if trial != "repeat" {
					body[284] ^= 1 // same policy, different D2
				}
				second := signChangeForTest(f.proof[:14], body, 'r')
				switch trial {
				case "bad-old":
					second[14+572] ^= 1
				case "bad-new":
					second[len(second)-1] ^= 1
				}
				f.update(second)
				f.update(f.proof)
				if !bytes.Equal(f.rotation.certificate, f.proof[14:]) {
					t.Fatal("first certificate replaced")
				}
				if trial != "conflict" {
					if phase == "pending" {
						f.update(f.new2)
					}
					if f.rotation.conflict != nil || f.head.Height != 2 || f.rotationClosed() {
						t.Fatal("duplicate or invalid proof prevented activation")
					}
					if f.rebinding {
						if route == nil {
							route = f.nextRoute(t)
						}
						f.traffic(4, route)
					}
					if queued != nil {
						f.transmit(queued)
					}
					f.stream.base = f.stream.total
					f.at(f.cutoff + 1000000)
					if f.rebinding || f.paused || !f.update(f.new3) {
						t.Fatal("duplicate or invalid proof blocked route or withdrawal")
					}
					return
				}
				if !bytes.Equal(f.rotation.conflict, second[14:]) || !f.rotationClosed() {
					t.Fatal("two authenticated targets did not stop the port")
				}
				f.at(f.cutoff + 1000000)
				f.traffic(4, route)
				f.transmit(queued)
				f.tick()
				f.stream.base = f.stream.total
				if f.update(f.new2) || f.update(f.new3) || f.head != initial || f.trust != trust ||
					len(f.writes) != 0 || len(f.pending) != 0 || len(f.routes) != 0 || len(f.view.sessions) != 0 {
					t.Fatal("traffic or checkpoint accepted after conflict")
				}
			})
		}
	}
}

func TestEthernetRotation(t *testing.T) {
	for _, size := range []int{8193, maxObject} {
		f := changeSender(t, size, 'r')
		f.enableRotation(hx(f.policy))
		initial, founders := f.head, f.trust
		f.at(f.cutoff)
		f.tick()
		f.at(f.cutoff + 350000)
		f.update(f.new2)
		for _, offset := range []int{5, 14, 18, 14 + 316, 14 + 572, 14 + 573, len(f.proof) - 1} {
			bad := bytes.Clone(f.proof)
			bad[offset] ^= 1
			f.update(bad)
		}
		f.update(f.proof[:len(f.proof)-1])
		f.update(append(bytes.Clone(f.proof), 0))
		if f.rotation.certificate != nil || len(f.signals) != 1 {
			t.Fatal("unapproved certificate or premature update")
		}
		probes := size == 8193
		if probes {
			f.update(f.old2)
		}
		f.at(f.cutoff + 400000)
		f.update(f.proof)
		f.update(f.proof)
		f.at(f.cutoff + 450000)
		if probes {
			f.update(f.old2)
		}
		bad := bytes.Clone(f.new2)
		bad[191] ^= 1
		f.update(bad)
		bad = bytes.Clone(f.new2)
		bad[len(bad)-1] ^= 1
		f.update(bad)
		if f.trust != founders || f.head != initial || !f.rotationClosed() || len(f.writes) != 0 {
			t.Fatal("old or invalid publication changed active state")
		}
		f.at(f.cutoff + 1200000)
		if f.update(f.new2) || f.head.Height != 2 || f.trust.Witnesses == founders.Witnesses || f.trust.Profile != founders.Profile ||
			f.trust.Start != founders.Start || f.head.Keys != initial.Keys || !f.rebinding || f.rotationClosed() {
			t.Fatal("transition did not preserve the network")
		}
		// Isolate final issuer checks from the separately tested new-session handshake.
		f.rebinding = false
		f.stream.base = f.stream.total
		f.at(f.cutoff + 2000000)
		if probes && (f.update(f.old3) || f.head.Height != 2 || f.head.Withdrawn != 0) {
			t.Fatal("retired key revoked traffic")
		}
		if !f.update(f.new3) || f.head.Height != 3 || f.head.Withdrawn != 1 {
			t.Fatal("withdrawal not installed")
		}
		want := []string{"closed", "buffered", "advanced"}
		if probes {
			want = []string{"closed", "unproved", "buffered", "retired", "advanced", "obsolete"}
		}
		if len(f.signals) != len(want) || len(f.rotation.events) != len(want) {
			t.Fatal(f.signals, f.rotation.events)
		}
		var last int64
		for i, stage := range want {
			if f.signals[i]["stage"] != stage {
				t.Fatal(f.signals)
			}
			if stage == "advanced" {
				stage = "activated"
			}
			stamp := f.events["rotation"].(map[string]int64)[stage]
			if stamp <= last || stamp < f.cutoff {
				t.Fatal("incorrect event timestamp", stage, stamp)
			}
			last = stamp
		}
	}
}
