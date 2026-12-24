package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestLocalBootstrap(t *testing.T) {
	var cases []struct {
		Local, Profile, Start string
		Histories             []struct {
			Source               byte
			Now                  uint64
			PCAP, Initial, Final string
		}
	}
	raw, err := os.ReadFile("../bootstrap-003/examples.json")
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != "4620ff868f7aae62b508bca94cc6505aae81012e554fe7bcd326b7934bac681b" ||
		json.Unmarshal(raw, &cases) != nil || len(cases) != 3 {
		t.Fatal("wrong examples", err)
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal("bad hex")
		}
		return b
	}
	for i, c := range cases {
		local := decode(c.Local)
		p, err := LocalBootTrust(local)
		if err != nil || fmt.Sprintf("%x", p.Profile) != c.Profile || fmt.Sprintf("%x", p.Start) != c.Start || len(c.Histories) != 2 {
			t.Fatal("local pins", i, err)
		}
		duplicate := bytes.Clone(local)
		copy(duplicate[88:120], duplicate[56:88])
		cross := bytes.Clone(local)
		copy(cross[184:216], cross[56:88])
		for _, bad := range [][]byte{nil, local[:311], append(bytes.Clone(local), 1), duplicate, cross} {
			if v, err := LocalBootTrust(bad); err == nil || v != (BootTrust{}) {
				t.Fatal("invalid pin set")
			}
		}
		for index, h := range c.Histories {
			data := decode(h.PCAP)
			frames, err := BootFrames(data)
			if err != nil || h.Source != byte(index+1) {
				t.Fatal("capture", err)
			}
			heads, err := p.VerifyBoot(frames, h.Source, h.Now, true)
			if err != nil || fmt.Sprintf("%x", heads[0]) != h.Initial || fmt.Sprintf("%x", heads[1]) != h.Final {
				t.Fatal("valid history", i, index, err)
			}
			reject := func(pins BootTrust, f [][]byte, source byte, now uint64, trust bool) {
				t.Helper()
				if got, err := pins.VerifyBoot(f, source, now, trust); err == nil || got != [2][32]byte{} {
					t.Fatal("partial acceptance", i, index)
				}
			}
			reject(p, frames, h.Source, h.Now, false)
			reject(p, frames, 3-h.Source, h.Now, true)
			reject(p, frames, h.Source, 2000000300, true)
			for _, pos := range []int{4, 36, 56, 184} {
				changed := bytes.Clone(local)
				changed[pos] ^= 1
				q, err := LocalBootTrust(changed)
				if err != nil {
					t.Fatal("test setup")
				}
				reject(q, frames, h.Source, h.Now, true)
			}
			for j, other := range cases {
				if j == i {
					continue
				}
				q, err := LocalBootTrust(decode(other.Local))
				if err != nil || q.Profile == p.Profile {
					t.Fatal("profiles")
				}
				reject(q, frames, h.Source, h.Now, true)
			}
			foreign, err := BootFrames(decode(cases[(i+1)%3].Histories[index].PCAP))
			if err != nil {
				t.Fatal(err)
			}
			mixed := append([][]byte(nil), frames...)
			copy(mixed[12:], foreign[12:])
			reject(p, mixed, h.Source, h.Now, true)
			copy(mixed, frames)
			last := bytes.Clone(mixed[14])
			copy(last[len(last)-300:], foreign[14][len(foreign[14])-300:])
			mixed[14] = last
			reject(p, mixed, h.Source, h.Now, true)
		}
	}
}
