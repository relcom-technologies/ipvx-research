// Package routeattempt implements the ROUTE-009 pending reply rule.
// The caller serializes access with session installation and owns one
// slot per configured link. Frames must be authenticated separately.
package routeattempt

const (
	Challenge byte = 2
	Confirm   byte = 3
)

// Slot contains the expected wire kind and its 32-byte binding. Zero is idle.
type Slot [33]byte

// Start records a successful send. Invalid kinds leave the old attempt intact.
func (s *Slot) Start(reply byte, binding [32]byte) bool {
	if reply != Challenge && reply != Confirm {
		return false
	}
	s[0] = reply
	copy(s[1:], binding[:])
	return true
}

// Matches is read-only and never authorizes an unbound reply.
func (s *Slot) Matches(reply byte, binding [32]byte) bool {
	return (reply == Challenge || reply == Confirm) && s[0] == reply && [32]byte(s[1:]) == binding
}

// Complete retires the matching attempt when admission succeeds.
func (s *Slot) Complete(reply byte, binding [32]byte) bool {
	if !s.Matches(reply, binding) {
		return false
	}
	*s = Slot{}
	return true
}
