//go:build stacklab

// Read only INTEROP-003 public inputs before comparing the answer table.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type linkCase struct {
	ID         int
	Seed, Wire string
	Hop        string `json:"hop_key"`
	Source     string `json:"source_key"`
	Age        int    `json:"age_ms"`
	Cached     bool
	Floor      uint64
}

type linkAnswer struct {
	ID    int
	Code  string
	Frame string `json:"frame_sha256"`
}

func linkVector(c linkCase, profile []byte) linkAnswer {
	result := linkAnswer{ID: c.ID, Code: "REJECT"}
	verify := func(raw []byte) *frame {
		f, code := decode(raw, profile)
		success(code)
		demand((f.kind == 5 || f.kind == 6) && f.bound(), auth)
		i := len(f.immutable) - 64
		demand(ed25519.Verify(unhex(c.Source), input("packet", f.header, f.immutable[:i]), f.immutable[i:]), auth)
		demand(ed25519.Verify(unhex(c.Hop), f.linkInput("hop"), f.hop[144:]), auth)
		demand(sha256.Sum256(f.ciphertext) == id(f.b[len(f.info)+32:]), auth)
		return f
	}
	code := expectDenied(func() {
		seed, wire := unhex(c.Seed), unhex(c.Wire)
		first := verify(seed)
		demand(c.Cached && c.Age >= 0 && c.Age < 300000, unavailable)
		demand(len(wire) >= 346 && len(wire) <= 1514 && bytes.Equal(wire[:14], seed[:14]), auth)
		full := append(bytes.Clone(wire[:14]), contextFor(first).expand(wire[14:])...)
		current := verify(full)
		demand(current.seq > max(c.Floor, first.seq), "SESSION_REPLAY")
		hash := sha256.Sum256(full)
		result.Code, result.Frame = "VERIFIED", hx(hash[:])
	})
	if code != "" {
		return linkAnswer{ID: c.ID, Code: "REJECT"}
	}
	return result
}

func TestEthernetLinkVectors(t *testing.T) {
	root := filepath.Join("..", "..", "interop-003")
	data, err := os.ReadFile(filepath.Join(root, "cases.json"))
	var request struct {
		Profile string
		Cases   []linkCase
	}
	if err != nil || json.Unmarshal(data, &request) != nil || len(request.Cases) != 96 {
		t.Fatal("input corpus", err)
	}
	output := make([]linkAnswer, len(request.Cases))
	for i, c := range request.Cases {
		output[i] = linkVector(c, unhex(request.Profile))
	}
	var oracle struct {
		Hash    string `json:"request_sha256"`
		Answers []linkAnswer
	}
	buf, err := os.ReadFile(filepath.Join(root, "oracle.json"))
	hash := sha256.Sum256(data)
	if err != nil || json.Unmarshal(buf, &oracle) != nil || len(oracle.Answers) != len(output) || hx(hash[:]) != oracle.Hash {
		t.Fatal("comparator", err)
	}
	for i, v := range output {
		if v.ID != i+1 || v != oracle.Answers[i] {
			t.Fatalf("case %d got %+v expected %+v", i+1, v, oracle.Answers[i])
		}
	}
}
