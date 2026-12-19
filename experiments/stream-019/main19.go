package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func runCases19(series string) error {
	size := uint64(small19)
	sources := []byte{1, 2}
	modes := []string{"control", "loss", "revoked", "unavailable", "ack"}
	switch series {
	case "short":
	case "large", "large-1", "large-2":
		size = wireLimit
		modes = modes[:2]
		if series == "large-1" {
			sources = sources[:1]
		} else if series == "large-2" {
			sources = sources[1:]
		}
	default:
		return fmt.Errorf("unknown series")
	}
	root, err := os.MkdirTemp("", "ipvx-stream-019-")
	if err != nil {
		return err
	}
	defer os.Remove(root)
	dest, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	writer := json.NewEncoder(os.Stdout)
	for _, src := range sources {
		for _, w := range []uint64{1, 16, 32} {
			for _, d := range []uint64{1000, 25000} {
				for _, m := range modes {
					spec := spec19{src, w, d, size, m}
					rec, err := spec.run(dest)
					if err != nil {
						return fmt.Errorf("%+v: %w", spec, err)
					}
					if err = writer.Encode(rec); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: group19 short|large|large-1|large-2")
		os.Exit(2)
	}
	if err := runCases19(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
