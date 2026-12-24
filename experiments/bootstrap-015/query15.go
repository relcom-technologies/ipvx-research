// BOOTSTRAP-015. Check one IXQ5 request against the source's local view.
package main

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"os"
)

const (
	localSize  = 1 + ed25519.PublicKeySize + 32
	signedSize = 14 + 4 + 1 + 32
	inputSize  = localSize + signedSize + ed25519.SignatureSize
)

// The caller binds the relay key and checkpoint to a verified registry view.
// It also owns deduplication, retry accounting and selection of the full reply.
// Zero is the rejection sentinel and is never written to stdout.
func query(raw []byte) byte {
	if len(raw) != inputSize {
		return 0
	}
	relay, key, identity := raw[0], raw[1:33], raw[33:localSize]
	if (relay != 3 && relay != 4) || [32]byte(key) == [32]byte{} || [32]byte(identity) == [32]byte{} {
		return 0
	}
	frame := raw[localSize:]
	link := []byte{2, 1, 0, 0, 0, 5, 2, 1, 0, 0, 0, relay, 0x88, 0xb5}
	if !bytes.Equal(frame[:14], link) || string(frame[14:18]) != "IXQ5" {
		return 0
	}
	attempt := frame[18]
	if attempt < 1 || attempt > 3 || !bytes.Equal(frame[19:signedSize], identity) {
		return 0
	}
	msg := append([]byte("IPvX/BOOTSTRAP-015/request\x00"), frame[:signedSize]...)
	if !ed25519.Verify(key, msg, frame[signedSize:]) {
		return 0
	}
	return attempt
}

func run(args []string, in io.Reader, out, diagnostics io.Writer) int {
	reject := func() int {
		io.WriteString(diagnostics, "REJECT\n")
		return 1
	}
	if len(args) != 0 {
		return reject()
	}
	raw, err := io.ReadAll(io.LimitReader(in, inputSize+1))
	if err != nil {
		return reject()
	}
	attempt := query(raw)
	if attempt == 0 {
		return reject()
	}
	if n, err := out.Write([]byte{attempt}); n != 1 || err != nil {
		return reject()
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
