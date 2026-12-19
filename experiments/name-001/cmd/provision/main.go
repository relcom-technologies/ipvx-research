// Command provision checks BOOTSTRAP-003 or BOOTSTRAP-004 test records offline.
package main

import (
	"fmt"
	"io"
	"os"
	"strconv"

	names "github.com/relcom-technologies/ipvx-research/experiments/name-001"
)

func read(path string, limit int64) ([]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	return raw, err == nil && int64(len(raw)) <= limit
}

func check(args []string) bool {
	if len(args) == 9 && args[0] == "rotate" {
		return rotation(args[1:])
	}
	if len(args) != 5 || args[4] != "--trusted-test-clock" {
		return false
	}
	source, e1 := strconv.ParseUint(args[2], 10, 8)
	now, e2 := strconv.ParseUint(args[3], 10, 64)
	if e1 != nil || e2 != nil {
		return false
	}
	local, ok := read(args[0], 312)
	if !ok {
		return false
	}
	p, err := names.LocalBootTrust(local)
	if err != nil {
		return false
	}
	trace, ok := read(args[1], 22974)
	if !ok {
		return false
	}
	frames, err := names.BootFrames(trace)
	if err != nil {
		return false
	}
	h, err := p.VerifyBoot(frames, byte(source), now, true)
	if err != nil {
		return false
	}
	fmt.Printf("{\"final\": \"%x\", \"initial\": \"%x\", \"profile\": \"%x\"}\n", h[1], h[0], p.Profile)
	return true
}

func main() {
	if !check(os.Args[1:]) {
		fmt.Fprintln(os.Stderr, "REJECT")
		os.Exit(1)
	}
}
