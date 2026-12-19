//go:build stacklab

// STACK-011. One scheduled handover within the timed, disconnected lab.
// The cutoff comes only from the operator, never from a received frame.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

type labRotation struct {
	policy, certificate []byte
	conflict            []byte
	outgoing, incoming  names.BootTrust
	initial             names.LinkHead
	at                  uint64
	events              map[string]int64
}

func (l *liveLoop) enableRotation(policy string) {
	demand(l.rotation == nil && l.timed != nil && l.provisioned && l.ms == 0 &&
		l.head.Height == 1 && l.elapsed != nil && len(l.initialWire) == 939 && l.initialWire[190] == 7, invalid)
	at := epoch + 9
	if l.size == maxObject {
		at = epoch + 25
	}
	demand(len(policy) == 232, auth)
	b, err := hex.DecodeString(policy)
	demand(err == nil && string(b[:4]) == "IXP4" && [32]byte(b[4:]) == sha256.Sum256(l.localRoot) &&
		u64(b[36:]) == 1 && [32]byte(b[44:]) == l.head.Identity && u64(b[76:]) == at &&
		at > l.head.Time && at-l.head.Time <= 120 && !zero(b[84:]), auth)
	l.rotation = &labRotation{policy: b, outgoing: l.trust, initial: l.head, at: at, events: map[string]int64{}}
	if l.n != 3 {
		l.events["rotation"] = l.rotation.events
	}
}

// Check at admission, on idle ticks and again at egress. A frame queued
// before T cannot escape after T. Keep the issuer port open for recovery.
func (l *liveLoop) rotationClosed() bool {
	r := l.rotation
	if r == nil {
		return false
	}
	if r.conflict != nil {
		return true
	}
	if l.head.Height != 1 {
		return false
	}
	if _, closed := r.events["closed"]; closed {
		return true
	}
	us := l.elapsed()
	if us < int64(r.at-epoch)*1000000 {
		return false
	}
	demand(l.n != l.source || l.paused, unavailable)
	r.events["closed"] = us
	l.clearRotationLinks()
	if l.n != 3 {
		l.signal(meta{"stage": "closed", "at_us": us})
	}
	return true
}

func (l *liveLoop) clearRotationLinks() {
	clear(l.pending)
	clear(l.routes)
	clear(l.view.sessions)
	clear(l.view.floors)
	for peer := range l.links {
		l.links[peer] = &sessionLink{}
	}
}

func (l *liveLoop) rotationStage(stage string) {
	if _, exists := l.rotation.events[stage]; !exists {
		l.rotation.events[stage] = l.elapsed()
		l.signal(meta{"stage": stage})
	}
}

func groupHash(public []byte) [32]byte {
	return sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-004/keys\x00"), public...))
}

// Check every certificate against the original plan, even after activation.
// The signed incoming checkpoint is still required by RotateWitnesses.
func (l *liveLoop) bufferRotation(raw []byte) {
	r := l.rotation
	if len(raw) != 14+766 || !bytes.Equal(raw[:14], l.initialWire[:14]) {
		return
	}
	c := raw[14:]
	if string(c[:4]) != "IXR4" || [32]byte(c[4:]) != r.outgoing.Profile || [32]byte(c[36:]) != r.outgoing.Start ||
		u64(c[68:]) != 1 || [32]byte(c[76:]) != r.initial.Identity || u64(c[108:]) != 1 ||
		[32]byte(c[116:]) != groupHash(l.localRoot[56:184]) || groupHash(c[148:276]) != [32]byte(r.policy[84:]) ||
		u64(c[276:]) != r.at || zero(c[284:316]) || [32]byte(c[284:]) == r.initial.Identity ||
		c[316] != 15 || c[573] != 14 {
		return
	}
	incoming := r.outgoing
	used := map[[32]byte]bool{{}: true}
	for i, pair := range r.initial.Keys {
		used[pair[0]], used[pair[1]] = true, true
		used[r.outgoing.Witnesses[i]], used[r.outgoing.Devices[i]] = true, true
	}
	oldMessage := append([]byte("IPvX/BOOTSTRAP-004/old\x00"), c[:316]...)
	newMessage := append([]byte("IPvX/BOOTSTRAP-004/new\x00"), c[:316]...)
	for i, k := range r.outgoing.Witnesses {
		next := [32]byte(c[148+32*i:])
		if used[next] {
			return
		}
		used[next] = true
		incoming.Witnesses[i] = next
		pos := 317 + i*64
		if !ed25519.Verify(k[:], oldMessage, c[pos:pos+64]) {
			return
		}
		if i > 0 {
			pos = 574 + (i-1)*64
			if !ed25519.Verify(next[:], newMessage, c[pos:pos+64]) {
				return
			}
		}
	}
	if r.certificate != nil {
		// Both quorums must authenticate a different target before we
		// stop. Keep both signed records for the rest of this process.
		if !bytes.Equal(r.certificate[:316], c[:316]) {
			r.conflict = bytes.Clone(c)
			l.clearRotationLinks()
			clear(l.origins)
			clear(l.seen)
			l.held, l.previous, l.view.outbox = nil, nil, nil
		}
		return
	}
	r.certificate = bytes.Clone(c)
	r.incoming = incoming
	l.rotationStage("buffered")
}

// A diagnostic refusal requires a valid record under the retired keys.
// The probes are never prerequisites for an authorized transition.
func (l *liveLoop) rotationUpdate(raw []byte) bool {
	r := l.rotation
	closed := l.rotationClosed()
	if r.conflict != nil || l.source == 0 || l.n == 3 || (l.head.Height == 1 && !closed) || l.head.Height > 2 {
		return false
	}
	// Evidence of conflict takes priority over any session or route in progress.
	if len(raw) == 14+766 {
		l.bufferRotation(raw)
		return false
	}
	if l.rebinding || len(l.seen) != 0 || len(l.pending) != 0 || len(raw) != 939 || raw[190] != 7 {
		return false
	}
	slot := byte(l.n)
	old, retiredErr := r.outgoing.RenewLinkHead(raw, slot, l.public, l.head, l.now())
	if l.head.Height == 2 {
		current, err := l.trust.RenewLinkHead(raw, slot, l.public, l.head, l.now())
		if retiredErr == nil && err != nil && int(old.Withdrawn) == l.source {
			l.rotationStage("obsolete")
		}
		return retiredErr != nil && err == nil && int(current.Withdrawn) == l.source
	}
	if retiredErr == nil {
		if old.Withdrawn != 0 || old.Time != r.at || old.State != l.head.State ||
			!bytes.Equal(raw[158:190], l.initialWire[158:190]) {
			return false
		}
		if r.certificate == nil {
			l.rotationStage("unproved")
		} else if old.Identity == [32]byte(r.certificate[284:]) {
			if _, err := r.incoming.RenewLinkHead(raw, slot, l.public, l.head, l.now()); err != nil {
				l.rotationStage("retired")
			}
		}
		return false
	}
	if r.certificate == nil {
		return false
	}
	ids, err := names.RotateWitnesses(l.localRoot, r.policy, l.initialWire, raw, r.certificate, slot, l.now(), true)
	if err != nil || ids[0] != l.head.Identity {
		return false
	}
	l.trust = r.incoming
	r.events["activated"] = l.elapsed()
	return true
}
