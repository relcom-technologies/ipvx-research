package main

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"testing"
	"testing/iotest"
)

// Build a fresh synthetic request using absolute offsets from the profile.
// Apply optional edits before signing to test each field independently.
func fixture(t *testing.T, relay, attempt byte, edit func([]byte)) []byte {
	t.Helper()
	pub, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 180)
	raw[0] = relay
	copy(raw[1:33], pub)
	raw[64] = 9 // Only the last octet of the local identity is nonzero.
	copy(raw[65:79], []byte{2, 1, 0, 0, 0, 5, 2, 1, 0, 0, 0, relay, 0x88, 0xb5})
	copy(raw[79:83], "IXQ5")
	raw[83] = attempt
	copy(raw[84:116], raw[33:65])
	if edit != nil {
		edit(raw)
	}
	message := append([]byte("IPvX/BOOTSTRAP-015/request\x00"), raw[65:116]...)
	copy(raw[116:], ed25519.Sign(secret, message))
	return raw
}

func check(t *testing.T, in io.Reader, want byte, args ...string) {
	t.Helper()
	var out, diag bytes.Buffer
	code := run(args, in, &out, &diag)
	if want == 0 {
		if code != 1 || out.Len() != 0 || diag.String() != "REJECT\n" {
			t.Fatalf("want rejection, got status %d, stdout %x, stderr %q", code, out.Bytes(), diag.String())
		}
	} else if code != 0 || !bytes.Equal(out.Bytes(), []byte{want}) || diag.Len() != 0 {
		t.Fatalf("want attempt %d, got status %d, stdout %x, stderr %q", want, code, out.Bytes(), diag.String())
	}
}

func TestValidRequests(t *testing.T) {
	for _, relay := range []byte{3, 4} {
		for _, attempt := range []byte{1, 2, 3} {
			raw := fixture(t, relay, attempt, nil)
			check(t, iotest.OneByteReader(bytes.NewReader(raw)), attempt)
			check(t, iotest.DataErrReader(bytes.NewReader(raw)), attempt)
		}
	}
}

func TestSignedFieldConstraints(t *testing.T) {
	for _, r := range []byte{0, 1, 2, 5, 255} {
		check(t, bytes.NewReader(fixture(t, r, 1, nil)), 0)
	}
	for _, a := range []byte{0, 4, 255} {
		check(t, bytes.NewReader(fixture(t, 3, a, nil)), 0)
	}
	for _, pos := range []int{65, 70, 71, 76, 77, 78, 79, 82, 84, 115} {
		raw := fixture(t, 4, 2, func(b []byte) { b[pos] ^= 1 })
		check(t, bytes.NewReader(raw), 0)
	}
	for _, edit := range []func([]byte){
		func(b []byte) { clear(b[1:33]) },
		func(b []byte) { clear(b[33:65]); clear(b[84:116]) },
		func(b []byte) { b[0] = 4 },
		func(b []byte) { b[33]++ },
	} {
		check(t, bytes.NewReader(fixture(t, 3, 1, edit)), 0)
	}
}

func TestSignatureAndBinding(t *testing.T) {
	raw := fixture(t, 3, 2, nil)
	for _, change := range []func([]byte){
		func(b []byte) { copy(b[1:33], fixture(t, 3, 2, nil)[1:33]) },
		func(b []byte) { b[0], b[76] = 4, 4 },
		func(b []byte) { b[83] = 1 },
		func(b []byte) { b[64], b[115] = 7, 7 },
		func(b []byte) { b[116]++ },
		func(b []byte) { b[179]++ },
	} {
		b := bytes.Clone(raw)
		change(b)
		check(t, bytes.NewReader(b), 0)
	}
}

func TestInputContract(t *testing.T) {
	raw := fixture(t, 4, 1, nil)
	for n := 0; n < 180; n++ {
		check(t, bytes.NewReader(raw[:n]), 0)
	}
	extra := bytes.NewReader(append(raw, make([]byte, 4096)...))
	check(t, extra, 0)
	if extra.Len() != 4095 {
		t.Fatal("expected rejection at the 181st octet")
	}
	check(t, io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF)), 0)
	in := bytes.NewReader(raw)
	check(t, in, 0, "--extra")
	if in.Len() != len(raw) {
		t.Fatal("unexpected argument must be rejected before reading")
	}
}
