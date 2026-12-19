package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
)

type historyEvent struct {
	Now              uint64
	Trusted, Restart bool
	Proof, Successor string
}

type portHistory struct {
	ID                 int
	Slot               byte
	Local, Policy, Old string
	Commissioned       uint64
	Events             []historyEvent
}

type historyDecision struct {
	Code string `json:"code"`
	Head string `json:"head"`
}

type historyAnswer struct {
	ID    int               `json:"id"`
	Steps []historyDecision `json:"steps"`
}

type historyResults struct {
	Request string          `json:"request_sha256"`
	Answers []historyAnswer `json:"answers"`
}

// Only the provisioned local configuration survives outside the snapshot.
// The policy commits to the local bytes. Bind the snapshot to its slot too.
type historyPort struct {
	pins          BootTrust
	local, policy []byte
	slot          byte
	at            uint64
	binding       [32]byte
}

type historySnapshot struct {
	Binding                            [32]byte
	Floor                              uint64
	Old, Approval, Installed, Conflict []byte
}

func (p historyPort) first(raw []byte, now uint64) (LinkHead, bool) {
	keys, err := localRotationPair(p.pins, p.slot, raw)
	if err != nil {
		return LinkHead{}, false
	}
	h, err := p.pins.NextLinkHead(raw, p.slot, keys, LinkHead{}, min(now, p.at))
	return h, err == nil && h.Identity == [32]byte(p.policy[44:]) && h.Time < p.at && p.at-h.Time <= 120
}

type historyTarget struct {
	pins BootTrust
	id   [32]byte
}

// Authenticate the target independently of IXU2. A second signed target
// is evidence of disagreement even without a usable successor frame.
func (p historyPort) target(h LinkHead, raw []byte) (historyTarget, bool) {
	var zero historyTarget
	if len(raw) != 702 && len(raw) != 766 && len(raw) != 830 {
		return zero, false
	}
	body := raw[:316]
	u64 := binary.BigEndian.Uint64
	dest := [32]byte(body[284:])
	if string(body[:4]) != "IXR4" || [32]byte(body[4:]) != p.pins.Profile || [32]byte(body[36:]) != p.pins.Start ||
		u64(body[68:]) != h.Height || [32]byte(body[76:]) != h.Identity || binary.BigEndian.Uint32(body[108:]) != 0 ||
		binary.BigEndian.Uint32(body[112:]) != 1 || [32]byte(body[116:]) != witnessHash(p.pins.Witnesses) ||
		u64(body[276:]) != p.at || dest == ([32]byte{}) || dest == h.Identity {
		return zero, false
	}
	used := map[[32]byte]bool{{}: true}
	for i, pair := range h.Keys {
		used[pair[0]], used[pair[1]] = true, true
		used[p.pins.Devices[i]], used[p.pins.Witnesses[i]] = true, true
	}
	next := p.pins
	for i := range next.Witnesses {
		k := [32]byte(body[148+32*i:])
		if used[k] {
			return zero, false
		}
		used[k] = true
		next.Witnesses[i] = k
	}
	if witnessHash(next.Witnesses) != [32]byte(p.policy[84:]) {
		return zero, false
	}
	tail, err := verifyWitnessSet(p.pins.Witnesses, "old", body, raw[316:])
	if err != nil {
		return zero, false
	}
	tail, err = verifyWitnessSet(next.Witnesses, "new", body, tail)
	if err != nil || len(tail) != 0 {
		return zero, false
	}
	return historyTarget{next, dest}, true
}

// Malformed observation text must never reach the clock or certificate checks.
func historyHex(text string) bool {
	if len(text)%2 != 0 {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (p historyPort) step(s *historySnapshot, e historyEvent) historyDecision {
	reject := historyDecision{Code: "REJECT"}
	if !e.Trusted || e.Now < s.Floor || s.Binding != p.binding || len(s.Conflict) > 0 {
		return reject
	}
	if !historyHex(e.Proof) || !historyHex(e.Successor) {
		return reject
	}
	s.Floor = e.Now
	first, ok := p.first(s.Old, e.Now)
	if !ok {
		return reject
	}
	if e.Now < p.at {
		if e.Proof != "" || e.Successor != "" || len(s.Approval) != 0 || len(s.Installed) != 0 {
			return reject
		}
		return historyDecision{"INITIAL", hex.EncodeToString(first.Identity[:])}
	}

	var target historyTarget
	if len(s.Approval) > 0 {
		target, ok = p.target(first, s.Approval)
		if !ok {
			return reject
		}
	}
	window := e.Now-p.at <= 120
	if e.Proof != "" {
		raw, err := hex.DecodeString(e.Proof)
		proposal, valid := p.target(first, raw)
		if err != nil || !valid {
			return reject
		}
		switch {
		case len(s.Approval) > 0 && proposal != target:
			s.Conflict = raw
			return historyDecision{Code: "CONFLICT"}
		case len(s.Approval) == 0 && window:
			s.Approval, target = raw, proposal
		}
	}

	wire, decodeErr := hex.DecodeString(e.Successor)
	if len(s.Installed) == 0 {
		switch {
		case !window:
			return historyDecision{Code: "EXPIRED"}
		case len(s.Approval) == 0:
			return historyDecision{Code: "WAIT_CERTIFICATE"}
		}
		ids, err := RotateWitnesses(p.local, p.policy, s.Old, wire, s.Approval, p.slot, e.Now, true)
		if decodeErr != nil || err != nil || ids != [2][32]byte{first.Identity, target.id} {
			return historyDecision{Code: "WAIT_STATE"}
		}
		s.Installed = wire
	} else {
		// The deadline limits installation. A read or a retry checks
		// freshness and name validity at the actual current time.
		valid := func(frame []byte) bool {
			h, err := target.pins.RenewLinkHead(frame, p.slot, first.Keys[p.slot-1], first, e.Now)
			return err == nil && h.Withdrawn == 0 && h.Identity == target.id && h.State == first.State &&
				h.Time == p.at && bytes.Equal(s.Old[158:190], frame[158:190])
		}
		if len(s.Approval) == 0 || !valid(s.Installed) || decodeErr != nil || (e.Successor != "" && !valid(wire)) {
			return reject
		}
	}
	return historyDecision{"ACTIVE", hex.EncodeToString(target.id[:])}
}

func prepareHistory(c portHistory) (historyPort, historySnapshot, bool) {
	if !historyHex(c.Local) || !historyHex(c.Policy) || !historyHex(c.Old) {
		return historyPort{}, historySnapshot{}, false
	}
	local, localErr := hex.DecodeString(c.Local)
	pins, pinsErr := LocalBootTrust(local)
	policy, policyErr := hex.DecodeString(c.Policy)
	if localErr != nil || pinsErr != nil || policyErr != nil || c.Slot < 1 || c.Slot > 4 || len(policy) != 116 ||
		string(policy[:4]) != "IXP4" || [32]byte(policy[4:]) != sha256.Sum256(local) ||
		binary.BigEndian.Uint64(policy[36:]) != 1 || [32]byte(policy[44:]) == ([32]byte{}) || [32]byte(policy[84:]) == ([32]byte{}) {
		return historyPort{}, historySnapshot{}, false
	}
	p := historyPort{pins, local, policy, c.Slot, binary.BigEndian.Uint64(policy[76:]), sha256.Sum256(append(policy, c.Slot))}
	old, err := hex.DecodeString(c.Old)
	first, ok := p.first(old, c.Commissioned)
	if err != nil || !ok || c.Commissioned < first.Time || c.Commissioned >= p.at || p.at > ^uint64(0)-120 {
		return historyPort{}, historySnapshot{}, false
	}
	return p, historySnapshot{Binding: p.binding, Floor: c.Commissioned, Old: old}, true
}

func runPortHistory(t *testing.T, c portHistory) historyAnswer {
	t.Helper()
	p, state, ok := prepareHistory(c)
	if !ok {
		t.Fatal("invalid provisioning or initial checkpoint", c.ID)
	}

	// Atomic replacement of a byte slice models commit. This exercises
	// logical restart only, without an OS journal or a durability claim.
	commit := func() []byte {
		b, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	saved := commit()
	result := historyAnswer{ID: c.ID}
	for _, e := range c.Events {
		if e.Restart {
			state = historySnapshot{}
			if err := json.Unmarshal(saved, &state); err != nil {
				t.Fatal(err)
			}
		}
		step := p.step(&state, e)
		saved = commit()
		result.Steps = append(result.Steps, step)
	}
	return result
}

func TestRotationHistories(t *testing.T) {
	const inputHash = "2aff4c155703a4716409352bc1abfdb344a4ac4aeaa6ef07fe01c82816cca1df"
	body, err := os.ReadFile("../interop-004/cases.json")
	var req struct{ Cases []portHistory }
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(body)) != inputHash || json.Unmarshal(body, &req) != nil || len(req.Cases) != 40 {
		t.Fatal("invalid history matrix", err)
	}
	got := historyResults{Request: inputHash}
	seen := map[int]bool{}
	for _, c := range req.Cases {
		if seen[c.ID] || len(c.Events) == 0 {
			t.Fatal("duplicate or empty history", c.ID)
		}
		seen[c.ID] = true
		got.Answers = append(got.Answers, runPortHistory(t, c))
	}

	// The oracle is opened only after the final decision is committed.
	raw, err := os.ReadFile("../interop-004/oracle.json")
	var want historyResults
	if err != nil || json.Unmarshal(raw, &want) != nil || got.Request != want.Request || len(want.Answers) != len(got.Answers) {
		t.Fatal("invalid oracle or request digest", err)
	}
	for i, a := range got.Answers {
		if !reflect.DeepEqual(a, want.Answers[i]) {
			t.Errorf("history %d: got %+v, want %+v", a.ID, a, want.Answers[i])
		}
	}
}
