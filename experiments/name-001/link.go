// STACK-005 per-port verification shares the transcript verifier's signed
// state and name checks. The local device knows only its own key pair.
package names

import (
	"encoding/binary"
	"errors"
)

// LinkHead is the verified, fixed four-slot laboratory state. It has no
// chain finality or durable trust properties.
type LinkHead struct {
	Height, Time    uint64
	Identity, State [32]byte
	Withdrawn       byte
	Keys            [4][2][32]byte
}

// NextLinkHead verifies a first enrollment or the single test withdrawal
// for this slot. A failure must stop traffic, including on an older view.
func (p BootTrust) NextLinkHead(frame []byte, slot byte, local [2][32]byte, prior LinkHead, now uint64) (LinkHead, error) {
	return p.nextLinkHead(frame, slot, local, prior, now, false)
}

// RenewLinkHead also allows one unchanged height-2 successor and a
// subsequent height-3 withdrawal. The original two-height profile is separate.
func (p BootTrust) RenewLinkHead(frame []byte, slot byte, local [2][32]byte, prior LinkHead, now uint64) (LinkHead, error) {
	return p.nextLinkHead(frame, slot, local, prior, now, true)
}

func (p BootTrust) nextLinkHead(frame []byte, slot byte, local [2][32]byte, prior LinkHead, now uint64, renew bool) (LinkHead, error) {
	var zero LinkHead
	if slot < 1 || slot > 4 || p.Profile == [32]byte{} || p.Registry == [20]byte{} || p.Start == [32]byte{} {
		return zero, errors.New("missing trust")
	}
	seen := map[[32]byte]bool{{}: true}
	for _, k := range p.Witnesses {
		if seen[k] {
			return zero, errors.New("witness pins")
		}
		seen[k] = true
	}
	b, err := linkPayload(frame, 5, slot)
	if err != nil {
		return zero, err
	}
	n := int(binary.BigEndian.Uint16(b[6:8]))
	if (n != 361 && n != 425) || len(b) != 8+n+256+300 {
		return zero, errors.New("update bounds")
	}
	selector, previous := b[5], p.Start
	if prior == zero {
		if selector != 0 {
			return zero, errors.New("initial state required")
		}
	} else {
		if !(prior.Height == 1 || (renew && prior.Height == 2)) || prior.Withdrawn != 0 ||
			prior.Identity == [32]byte{} || prior.State != publicPairs(prior.Keys).commitment(0) ||
			selector > 2 || (selector == 0 && !(renew && prior.Height == 1)) {
			return zero, errors.New("unexpected successor")
		}
		previous = prior.Identity
	}
	var pairs publicPairs
	for i := range pairs {
		for j := range pairs[i] {
			k := [32]byte(b[8+n+64*i+32*j:])
			if seen[k] {
				return zero, errors.New("duplicate or empty key")
			}
			seen[k] = true
			pairs[i][j] = k
		}
	}
	if pairs[slot-1] != local || (prior.Height != 0 && prior.Keys != pairs) {
		return zero, errors.New("device binding")
	}
	digest, stamp, err := p.updateAt(frame, slot, selector, previous, prior.Time, now, pairs, prior.Height+1)
	if err != nil {
		return zero, err
	}
	return LinkHead{Height: prior.Height + 1, Time: stamp, Identity: digest, State: pairs.commitment(selector), Withdrawn: selector, Keys: pairs}, nil
}

// VerifyRenewal checks STACK-006 issuer frames in their required order.
// The caller supplies its own time and pins and chooses the expected branch.
// This four-device test profile never attests to external consensus.
func (p BootTrust) VerifyRenewal(frames [][]byte, source byte, early bool, now uint64, trusted bool) ([]LinkHead, error) {
	if !trusted || source < 1 || source > 2 || (early && len(frames) != 15) || (!early && len(frames) != 18) {
		return nil, errors.New("renewal scope")
	}
	pairs, err := p.enroll(frames)
	if err != nil {
		return nil, err
	}
	steps := [][]byte{{1, 2, 3, 4}}
	if !early {
		steps = append(steps, []byte{3 - source, source, 4})
	}
	steps = append(steps, []byte{4, 3 - source, source})
	pos := 8
	var previous LinkHead
	var result []LinkHead
	for i, members := range steps {
		var selected LinkHead
		expected := byte(0)
		if i == len(steps)-1 {
			expected = source
		}
		for _, slot := range members {
			head, err := p.RenewLinkHead(frames[pos], slot, pairs[slot-1], previous, now)
			if err != nil {
				return nil, err
			}
			if head.Withdrawn != expected || head.Keys != pairs || (selected.Height != 0 && selected != head) {
				return nil, errors.New("inconsistent signed state")
			}
			selected = head
			pos++
		}
		result = append(result, selected)
		previous = selected
	}
	return result, nil
}
