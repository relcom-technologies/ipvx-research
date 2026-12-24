package names

import (
	"crypto/sha256"
	"errors"
)

// LocalBootTrust reads BOOTSTRAP-003 pins selected by the equipment
// owner. Never feed an Ethernet record or a peer-supplied file to it.
func LocalBootTrust(local []byte) (BootTrust, error) {
	var zero BootTrust
	if len(local) != 312 || string(local[:4]) != "IXP3" ||
		[32]byte(local[4:]) == [32]byte{} || [20]byte(local[36:]) == [20]byte{} {
		return zero, errors.New("invalid local network")
	}
	p := BootTrust{Registry: [20]byte(local[36:])}
	seen := map[[32]byte]bool{{}: true}
	for i := 0; i < 8; i++ {
		v := [32]byte(local[56+32*i:])
		if seen[v] {
			return zero, errors.New("duplicate or empty pin")
		}
		seen[v] = true
		if i < 4 {
			p.Witnesses[i] = v
		} else {
			p.Devices[i-4] = v
		}
	}
	p.Profile = sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-003/profile\x00"), local[4:184]...))
	start := append([]byte("IPvX/BOOTSTRAP-003/start\x00"), p.Profile[:]...)
	p.Start = sha256.Sum256(append(start, local[184:]...))
	return p, nil
}
