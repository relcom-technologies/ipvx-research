package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) < 2 || os.Args[1] != "--pipe" {
		os.Exit(m.Run())
	}
	require(len(os.Args) == 4)
	fifo, marker := pipeFD(os.Args[2]), pipeFD(os.Args[3])
	in := bufio.NewReaderSize(os.Stdin, 4096)
	fields := strings.Split(controlLine(in), " ")
	require(fields[0] == "S" || fields[0] == "T")
	p, err := newPipePort(setup(fields), fifo, marker)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid pipe descriptors", err)
		os.Exit(1)
	}
	fmt.Println("ready")
	for {
		f := strings.Split(controlLine(in), " ")
		require(len(f) == 8 && f[0] == "Q" && (f[7] == "0" || f[7] == "1"))
		q := pipeQuery{
			start: pipeClock{tick: number(f[1]), wall: number(f[2])},
			end:   pipeClock{tick: number(f[3]), wall: number(f[4])},
			point: optional(f[5], 80),
			saved: optional(f[6], 80),
		}
		var barrier func()
		if f[7] == "1" {
			barrier = func() {
				fmt.Println("drained")
				require(controlLine(in) == "resume")
			}
		}
		state, forward, reverse := p.query(q, barrier)
		height := "-"
		if n := len(p.history); n != 0 {
			height = strconv.FormatUint(binary.BigEndian.Uint64(p.history[n-1].Checkpoint[:8]), 10)
		}
		fmt.Println(state, p.sequence, height, forward, reverse)
	}
}

func pipeFD(s string) int {
	fd := number(s)
	require(fd >= 3 && fd <= 1<<31-1)
	return int(fd)
}

func controlLine(in *bufio.Reader) string {
	line, err := in.ReadSlice('\n')
	if err == io.EOF && len(line) == 0 {
		os.Exit(0)
	}
	require(err == nil)
	return string(line[:len(line)-1])
}
