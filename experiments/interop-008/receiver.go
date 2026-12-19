// Replay INTEROP-008 with the STREAM-002 file sink and STREAM-003 receiver.
// Build alongside the original object.go, switch.go and wire.go.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type inputRecord struct {
	Lane          int
	First, Offset uint64
	Chunk         int
}

type trial struct {
	ID      int
	Total   uint64
	SHA256  string
	Records []inputRecord
}

type step struct {
	ACK    *uint64 `json:"ack"`
	Code   string  `json:"code"`
	Digest *string `json:"digest"`
	F      *uint64 `json:"f"`
	P      *uint64 `json:"p"`
}

type answer struct {
	ID    int    `json:"id"`
	Steps []step `json:"steps"`
}

func replay(t trial, chunks [][]byte) (out answer, err error) {
	out = answer{t.ID, make([]step, len(t.Records))}
	hash, err := hex.DecodeString(t.SHA256)
	if err != nil || len(hash) != sha256.Size {
		return out, errors.New("invalid file digest")
	}
	dir, err := os.MkdirTemp("", "ipvx-receiver-")
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	sink, err := NewSink(filepath.Join(dir, "object"), t.Total, [sha256.Size]byte(hash))
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, sink.Close()) }()
	rx := NewReceiver(sink)
	var sequence [2]uint64
	stopped := false
	for i, in := range t.Records {
		out.Steps[i] = step{Code: "STOP"}
		if stopped {
			continue
		}
		if in.Chunk < 0 || in.Chunk >= len(chunks) || in.Lane < 0 || in.Lane >= len(sequence) {
			return out, errors.New("invalid chunk or lane index")
		}
		// The exercise starts after link authentication. Supply synthetic
		// lane metadata and let Accept validate the DATA shape and order.
		sequence[in.Lane]++
		rec := Record{Kind: 1, First: in.First, Offset: in.Offset,
			Seq: sequence[in.Lane], Context: [32]byte{byte(in.Lane + 1)}}
		if in.First < t.Total {
			rec.Count = uint16(min(8, (t.Total-in.First+Chunk-1)/Chunk))
		}
		ready, duplicate, err := rx.Accept(in.Lane, rec, chunks[in.Chunk])
		if err != nil {
			stopped = true
			continue
		}
		p, f := rx.cursor, sink.Next()
		result := step{Code: "STORE", P: &p, F: &f}
		if duplicate {
			result.Code = "MATCH"
		}
		if ready {
			if f == t.Total {
				sum, err := sink.Finish()
				if err != nil {
					stopped = true
					continue
				}
				digest := hex.EncodeToString(sum[:])
				result.Digest = &digest
			}
			result.ACK = &f
		}
		out.Steps[i] = result
	}
	return out, nil
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: receiver CASES.json")
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	var inputs struct {
		Schema int
		Chunks []string
		Cases  []trial
	}
	if err := json.Unmarshal(raw, &inputs); err != nil {
		return err
	}
	if inputs.Schema != 1 || len(inputs.Cases) == 0 || len(inputs.Chunks) == 0 {
		return errors.New("invalid INTEROP-008 fixture")
	}
	chunks := make([][]byte, len(inputs.Chunks))
	for i, s := range inputs.Chunks {
		chunks[i], err = hex.DecodeString(s)
		if err != nil {
			return err
		}
	}
	var report struct {
		Answers []answer `json:"answers"`
		SHA256  string   `json:"cases_sha256"`
	}
	report.SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	for _, t := range inputs.Cases {
		result, err := replay(t, chunks)
		if err != nil {
			return fmt.Errorf("case %d: %w", t.ID, err)
		}
		report.Answers = append(report.Answers, result)
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
