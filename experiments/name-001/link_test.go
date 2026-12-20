package names

import (
	"bytes"
	"testing"
)

func TestPerPortInstallAndWithdrawal(t *testing.T) {
	for _, name := range []string{"a", "b"} {
		pin, frames, expected := bootInput(t, name)
		pairs, err := pin.enroll(frames)
		if err != nil {
			t.Fatal(err)
		}
		var old LinkHead
		self := pairs[3]
		initial, err := pin.NextLinkHead(frames[11], 4, self, old, 2000000000)
		if err != nil || initial.Identity != expected[0] || initial.Height != 1 || initial.Keys != pairs {
			t.Fatal("initial", err)
		}
		final, err := pin.NextLinkHead(frames[12], 4, self, initial, 2000000004)
		if err != nil || final.Identity != expected[1] || final.Height != 2 || final.Keys != pairs || final.Withdrawn != name[0]-'a'+1 {
			t.Fatal("withdrawal", err)
		}
		reject := func(b []byte, keys [2][32]byte, prior LinkHead, now uint64) {
			t.Helper()
			h, err := pin.NextLinkHead(b, 4, keys, prior, now)
			if err == nil || h != (LinkHead{}) {
				t.Fatal("invalid update accepted")
			}
		}
		reject(frames[11], pairs[0], old, 2000000000)
		reject(frames[11], self, old, 2000001801)
		reject(frames[11], self, initial, 2000000000)
		reject(frames[12], self, old, 2000000004)
		reject(frames[12], self, final, 2000000004)
		reject(frames[10], self, old, 2000000000)
		changed := initial
		changed.Keys[0][1][0] ^= 1
		reject(frames[12], self, changed, 2000000004)
		for i := range frames[12] {
			reject(frames[12][:i], self, initial, 2000000004)
		}
		for _, pos := range []int{14, 19, 25, 75, 120, 204, 400, 520, len(frames[12]) - 1} {
			bad := bytes.Clone(frames[12])
			bad[pos] ^= 1
			reject(bad, self, initial, 2000000004)
		}
		pin.Witnesses[1] = pin.Witnesses[2]
		reject(frames[12], self, initial, 2000000004)
	}
}
