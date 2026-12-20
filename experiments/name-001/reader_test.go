package names

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vector struct {
	Label, Profile, Registry, Root, Name, Proof, Code, Record string
	Header, Now                                               uint64
	Trusted                                                   bool
	Node                                                      *struct {
		NFT, Owner string
		Epoch      uint64
		Active     bool
	}
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []vector
	if err = json.Unmarshal(raw, &cases); err != nil || len(cases) < 40 {
		t.Fatal("missing or invalid vectors", err)
	}
	for _, v := range cases {
		t.Run(v.Label, func(t *testing.T) {
			decode := func(s string, n int) []byte {
				b, err := hex.DecodeString(s)
				if err != nil || (n > 0 && len(b) != n) {
					t.Fatal("invalid hex or length")
				}
				return b
			}
			a := Anchor{HeaderTime: v.Header, Nodes: make(map[[32]byte]Node)}
			copy(a.Profile[:], decode(v.Profile, 32))
			copy(a.Registry[:], decode(v.Registry, 20))
			copy(a.Root[:], decode(v.Root, 32))
			if v.Node != nil {
				n := Node{Epoch: v.Node.Epoch, Active: v.Node.Active}
				copy(n.Owner[:], decode(v.Node.Owner, 20))
				a.Nodes[[32]byte(decode(v.Node.NFT, 32))] = n
			}
			status, record := a.Resolve(decode(v.Name, 0), decode(v.Proof, 0), v.Now, v.Trusted)
			if status != v.Code || hex.EncodeToString(record) != v.Record {
				t.Fatalf("got %s %x, expected %s %s", status, record, v.Code, v.Record)
			}
		})
	}
}
