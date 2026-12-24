// Command rank selects two paths from a local STREAM-013 admission snapshot.
// The input carries no proof of forwarding rights.
package main

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"sort"
)

type node [32]byte

type offer struct {
	index    uint16
	mask     byte
	cost     uint64
	nodes    []node
	identity string // raw ordered nodes, edges and first session
}

var invalid = errors.New("invalid STREAM-013 document")

func readOffers(r io.Reader) ([]offer, error) {
	var count uint16
	if err := binary.Read(r, binary.BigEndian, &count); err != nil || count > 256 {
		return nil, invalid
	}
	offers := make([]offer, count)
	seen := make(map[string]bool, count)
	var source, destination node
	for i := range offers {
		var header [10]byte
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return nil, invalid
		}
		mask, cost, h := header[0], binary.BigEndian.Uint64(header[1:9]), int(header[9])
		if (mask != 1 && mask != 3) || h < 1 || h > 7 || cost > uint64(h)*math.MaxUint32 {
			return nil, invalid
		}
		raw := make([]byte, (h+1)*32+h*40+32)
		if _, err := io.ReadFull(r, raw); err != nil {
			return nil, invalid
		}
		key := string(raw)
		if seen[key] {
			return nil, invalid
		}
		seen[key] = true
		nodes := make([]node, h+1)
		for j := range nodes {
			copy(nodes[j][:], raw[32*j:32*(j+1)])
			if nodes[j] == (node{}) {
				return nil, invalid
			}
			for _, earlier := range nodes[:j] {
				if nodes[j] == earlier {
					return nil, invalid
				}
			}
		}
		if i == 0 {
			source, destination = nodes[0], nodes[h]
		} else if nodes[0] != source || nodes[h] != destination {
			return nil, invalid
		}
		offers[i] = offer{uint16(i), mask, cost, nodes, key}
	}
	var extra [1]byte
	if _, err := io.ReadFull(r, extra[:]); err != io.EOF {
		return nil, invalid
	}
	return offers, nil
}

func compatible(a, b []node) bool {
	// All paths have the same endpoints. Two direct paths therefore
	// have identical node sequences even if their rules differ.
	if len(a) == 2 && len(b) == 2 {
		return false
	}
	for _, x := range a[1 : len(a)-1] {
		for _, y := range b[1 : len(b)-1] {
			if x == y {
				return false
			}
		}
	}
	return true
}

func rank(offers []offer) []byte {
	sort.Slice(offers, func(i, j int) bool {
		a, b := offers[i], offers[j]
		if a.cost != b.cost {
			return a.cost < b.cost
		}
		if len(a.nodes) != len(b.nodes) {
			return len(a.nodes) < len(b.nodes)
		}
		// At equal hop count every field has a fixed width. Lexical byte
		// order compares the big-endian integers and opaque IDs in order.
		return a.identity < b.identity
	})
	for _, a := range offers {
		for _, b := range offers {
			if b.mask == 3 && compatible(a.nodes, b.nodes) {
				out := []byte{1, 0, 0, 0, 0}
				binary.BigEndian.PutUint16(out[1:3], a.index)
				binary.BigEndian.PutUint16(out[3:5], b.index)
				return out
			}
		}
	}
	return []byte{0}
}

func run(r io.Reader, w io.Writer) int {
	offers, err := readOffers(r)
	if err != nil {
		return 1
	}
	result := rank(offers)
	if n, err := w.Write(result); err != nil || n != len(result) {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Stdin, os.Stdout))
}
