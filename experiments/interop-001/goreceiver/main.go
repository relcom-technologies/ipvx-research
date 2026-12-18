// Command goreceiver evaluates one public INTEROP-001 input document offline.
// The document includes synthetic trust assumptions and public fixture keys.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

const requestDigest = "7351416cbe3f51c0f36666bce226d1966cad84b8807c7918658d0c7744d3d997"

type request struct {
	Schema    int
	TestOnly  bool           `json:"public_test_material_only"`
	Context   fixtureContext `json:"bcp_context"`
	Hello     string         `json:"pending_hello"`
	Challenge string         `json:"pending_challenge"`
	Cases     []trial
}

type trial struct {
	ID                                   int
	Kind, Ethernet                       string
	Receiver                             uint64 `json:"receiver_nft"`
	Assumptions                          json.RawMessage
	Profile, Registry, Root, Name, Proof string
	Header, Now                          uint64
	Trusted                              bool
	Node                                 *struct {
		NFT, Owner string
		Epoch      uint64
		Active     bool
	}
}

type answer struct {
	ID     int     `json:"id"`
	Code   string  `json:"code"`
	Action string  `json:"action,omitempty"`
	Record *string `json:"record,omitempty"`
}

type report struct {
	Digest  string   `json:"request_sha256"`
	Answers []answer `json:"answers"`
}

// Only decode fixture fields after checking the exact published input digest.
// The binary parser below receives untrusted, possibly malformed frames.
func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("invalid hex in pinned input")
	}
	return b
}

func (t trial) resolve() answer {
	a := names.Anchor{Profile: [32]byte(unhex(t.Profile)), Registry: [20]byte(unhex(t.Registry)),
		Root: [32]byte(unhex(t.Root)), HeaderTime: t.Header, Nodes: map[[32]byte]names.Node{}}
	if n := t.Node; n != nil {
		a.Nodes[[32]byte(unhex(n.NFT))] = names.Node{Owner: [20]byte(unhex(n.Owner)), Epoch: n.Epoch, Active: n.Active}
	}
	code, raw := a.Resolve(unhex(t.Name), unhex(t.Proof), t.Now, t.Trusted)
	record := hex.EncodeToString(raw)
	return answer{ID: t.ID, Code: code, Record: &record}
}

func readInput(in io.Reader) (*request, error) {
	raw, err := io.ReadAll(io.LimitReader(in, 1_000_001))
	if err != nil || len(raw) > 1_000_000 || fmt.Sprintf("%x", sha256.Sum256(raw)) != requestDigest {
		return nil, errors.New("expected the exact public INTEROP-001 request")
	}
	var r request
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || !r.TestOnly || !r.Context.Fixture || r.Context.Online || len(r.Cases) != 91 {
		return nil, errors.New("invalid public fixture")
	}
	return &r, nil
}

func evaluate(in io.Reader, out io.Writer) error {
	r, err := readInput(in)
	if err != nil {
		return err
	}
	result := report{Digest: requestDigest}
	for i, t := range r.Cases {
		if t.ID != i+1 {
			return errors.New("unexpected case order")
		}
		switch t.Kind {
		case "NAME":
			result.Answers = append(result.Answers, t.resolve())
		case "BCP":
			s, err := r.prepare(t)
			if err != nil {
				return err
			}
			action, code := s.receive(unhex(t.Ethernet))
			if code != "" {
				action = "LOCAL_REJECT_NO_APPLICATION_EXECUTION"
			} else {
				code = "ACCEPT"
			}
			result.Answers = append(result.Answers, answer{ID: t.ID, Code: code, Action: action})
		default:
			return errors.New("unknown case")
		}
	}
	return json.NewEncoder(out).Encode(result)
}

func offlineMain() {
	if err := evaluate(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
