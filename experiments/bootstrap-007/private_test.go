package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func privOK(t *testing.T, input []byte, args ...string) []byte {
	t.Helper()
	out, err := privateCommand(args, input)
	if err != nil {
		t.Fatalf("%s failed: %v", args[0], err)
	}
	return out
}

func privReject(t *testing.T, input []byte, args ...string) {
	t.Helper()
	out, err := privateCommand(args, input)
	if err == nil || len(out) != 0 {
		t.Fatalf("unexpected success or partial output: %v", args)
	}
}

func privMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func privHex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Generate only public placeholders for slots outside the test.
func privLocal(t *testing.T) []byte {
	t.Helper()
	local := append([]byte("IXP3"), bytes.Repeat([]byte{9}, 52)...)
	for i := 0; i < 8; i++ {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		privMust(t, err)
		local = append(local, pub...)
	}
	return local
}

func privQuestion(local []byte, slot byte) []byte {
	profile := sha256.Sum256(append([]byte("IPvX/BOOTSTRAP-003/profile\x00"), local[4:184]...))
	q := []byte{2, 1, 0, 0, 0, slot, 2, 1, 0, 0, 0, 5, 0x88, 0xb5}
	q = append(q, "IXQ2"...)
	q = append(q, slot)
	q = append(q, profile[:]...)
	return append(q, bytes.Repeat([]byte{slot}, 32)...)
}

func TestPrivateInitAndBinding(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "device")
	for _, args := range [][]string{
		nil, {"init"}, {"init", "node", "1", "1", dir},
		{"init", "device", "", "2", dir}, {"init", "witness", "0", "2", dir},
		{"init", "device", "5", "2", dir}, {"init", "device", "01", "2", dir},
		{"init", "device", "1", "02", dir}, {"init", "device", "1", "3", dir},
		{"init", "device", "1", "2", dir, "extra"},
	} {
		privReject(t, nil, args...)
	}
	init := []string{"init", "device", "4", "1", dir}
	privReject(t, []byte{0}, init...)
	pub := privOK(t, nil, init...)
	if len(pub) != 64 || bytes.Equal(pub[:32], pub[32:]) {
		t.Fatal("device public keys")
	}
	privReject(t, nil, init...)
	local := privLocal(t)
	pin := sha256.Sum256(pub)
	copy(local[184:], pin[:])
	privReject(t, local, "bind", dir, privHex(local)) // valid pair, wrong slot
	copy(local[184:], local[280:])
	copy(local[280:], pin[:])
	q := privQuestion(local, 4)
	privReject(t, q, "enroll", dir)
	hash := privHex(local)
	privReject(t, local, "bind", dir, strings.ToUpper(hash))
	privReject(t, local, "bind", dir, strings.Repeat("0", 64))
	privReject(t, local, "bind", dir, hash, "extra")
	privReject(t, append(bytes.Clone(local), 0), "bind", dir, hash)
	bad := bytes.Clone(local)
	bad[0] ^= 1
	privReject(t, bad, "bind", dir, privHex(bad))
	if len(privOK(t, local, "bind", dir, hash)) != 0 {
		t.Fatal("bind returned bytes")
	}
	privReject(t, local, "bind", dir, hash)
	privReject(t, make([]byte, 1176), "attest", dir)
	privReject(t, q, "enroll", dir, "extra")
	privReject(t, q[:82], "enroll", dir)
	privReject(t, append(bytes.Clone(q), 0), "enroll", dir)
	for _, i := range []int{0, 5, 6, 11, 12, 13, 14, 18, 19, 50} {
		bad := bytes.Clone(q)
		bad[i] ^= 1
		privReject(t, bad, "enroll", dir)
	}
	zero := bytes.Clone(q)
	clear(zero[51:])
	privReject(t, zero, "enroll", dir)
	reply := privOK(t, q, "enroll", dir)
	if len(reply) != 211 || !bytes.Equal(reply[:6], q[6:12]) || !bytes.Equal(reply[6:12], q[:6]) ||
		string(reply[12:18]) != "\x88\xb5IXE2" || !bytes.Equal(reply[18:83], q[18:]) ||
		!bytes.Equal(reply[83:147], pub) || !ed25519.Verify(pub[:32],
		append([]byte("IPvX/BOOTSTRAP-002/enroll\x00"), reply[14:147]...), reply[147:]) {
		t.Fatal("invalid IXE2")
	}
}

func TestPrivateFixedWitnessPair(t *testing.T) {
	base := t.TempDir()
	local := privLocal(t)
	dir := filepath.Join(base, "witness")
	public := privOK(t, nil, "init", "witness", "2", "2", dir)
	if len(public) != 32 {
		t.Fatal("witness public key")
	}
	copy(local[88:], public)
	var devices [4]string
	for i := range devices {
		slot := strconv.Itoa(i + 1)
		devices[i] = filepath.Join(base, slot)
		pair := privOK(t, nil, "init", "device", slot, "2", devices[i])
		pin := sha256.Sum256(pair)
		copy(local[184+32*i:], pin[:])
	}
	var enroll []byte
	for i, path := range devices {
		privOK(t, local, "bind", path, privHex(local))
		q := privQuestion(local, byte(i+1))
		enroll = append(enroll, q...)
		enroll = append(enroll, privOK(t, q, "enroll", path)...)
	}
	privReject(t, enroll, "attest", dir)
	wrong := bytes.Clone(local)
	copy(wrong[88:], local[56:88])
	copy(wrong[56:], public)
	privReject(t, wrong, "bind", dir, privHex(wrong))
	privOK(t, local, "bind", dir, privHex(local))
	privReject(t, privQuestion(local, 2), "enroll", dir)
	privReject(t, enroll, "attest", dir, "1")
	privReject(t, enroll[:1175], "attest", dir)
	privReject(t, append(bytes.Clone(enroll), 0), "attest", dir)
	for _, i := range []int{0, 82, 83, 171, 1175} {
		bad := bytes.Clone(enroll)
		bad[i] ^= 1
		privReject(t, bad, "attest", dir)
	}
	vote := privOK(t, enroll, "attest", dir)
	if len(vote) != 129 || vote[0] != 2 || !bytes.Equal(vote, privOK(t, enroll, "attest", dir)) {
		t.Fatal("slot or repeat")
	}
	for _, source := range []byte{1, 2} {
		statements, _, err := checkedStatements(local, enroll, source)
		privMust(t, err)
		for i, body := range statements {
			msg := append([]byte("IPvX/BOOTSTRAP-001\x00"), body...)
			valid := ed25519.Verify(public, msg, vote[1+i*64:1+(i+1)*64])
			if valid != (i == 0 || source == 2) {
				t.Fatal("witness signed the wrong pair")
			}
		}
	}
	path := filepath.Join(dir, privBound)
	state, err := os.ReadFile(path)
	privMust(t, err)
	if len(state) != 383 || state[6] != 2 {
		t.Fatal("bound witness record")
	}
	state[6] = 1
	privMust(t, os.WriteFile(path, state, 0600))
	privReject(t, enroll, "attest", dir)
}

func TestPrivateCompetingBindings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "device")
	pair := privOK(t, nil, "init", "device", "3", "1", dir)
	pin := sha256.Sum256(pair)
	first := privLocal(t)
	copy(first[248:], pin[:])
	second := bytes.Clone(first)
	second[4] ^= 1
	finished := make(chan error, 2)
	for _, local := range [][]byte{first, second} {
		go func(candidate []byte) {
			_, err := privateCommand([]string{"bind", dir, privHex(candidate)}, candidate)
			finished <- err
		}(local)
	}
	a, b := <-finished, <-finished
	if (a == nil) == (b == nil) {
		t.Fatal("expected exactly one committed binding")
	}
	_, a = privateCommand([]string{"enroll", dir}, privQuestion(first, 3))
	_, b = privateCommand([]string{"enroll", dir}, privQuestion(second, 3))
	if (a == nil) == (b == nil) {
		t.Fatal("expected exactly one accepted profile")
	}
}

func TestPrivateStoreFailures(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "device")
	pair := privOK(t, nil, "init", "device", "1", "1", dir)
	local := privLocal(t)
	pin := sha256.Sum256(pair)
	copy(local[184:], pin[:])
	seed, bound := filepath.Join(dir, privNew), filepath.Join(dir, privBound)
	bind := []string{"bind", dir, privHex(local)}
	q := privQuestion(local, 1)
	sign := []string{"enroll", dir}

	// No command may publish a result from a partial transition.
	initial, err := os.ReadFile(seed)
	privMust(t, err)
	privMust(t, os.WriteFile(seed, initial[:len(initial)-1], 0600))
	privReject(t, local, bind...)
	privMust(t, os.WriteFile(seed, initial, 0600))
	privMust(t, os.WriteFile(bound, []byte{0}, 0600))
	privReject(t, local, bind...)
	privReject(t, q, sign...)
	privMust(t, os.Remove(bound))
	privMust(t, os.Chmod(seed, 0644))
	privReject(t, local, bind...)
	privMust(t, os.Chmod(seed, 0600))
	privOK(t, local, bind...)
	privMust(t, os.WriteFile(seed, []byte{0}, 0600))
	privReject(t, q, sign...)
	privMust(t, os.Remove(seed))
	privMust(t, os.Chmod(dir, 0755))
	privReject(t, q, sign...)
	privMust(t, os.Chmod(dir, 0700))
	privMust(t, os.Chmod(bound, 0640))
	privReject(t, q, sign...)
	privMust(t, os.Chmod(bound, 0600))

	alias := filepath.Join(parent, "alias")
	privMust(t, os.Symlink(dir, alias))
	privReject(t, q, "enroll", alias)
	privMust(t, os.Remove(alias))
	privMust(t, os.Link(bound, alias))
	privReject(t, q, sign...)
	privMust(t, os.Remove(alias))
	privMust(t, os.Rename(bound, alias))
	privMust(t, os.Symlink(alias, bound))
	privReject(t, q, sign...)
	privMust(t, os.Remove(bound))
	privMust(t, os.Rename(alias, bound))

	raw, err := os.ReadFile(bound)
	privMust(t, err)
	if len(raw) != 415 {
		t.Fatal("bound device record size")
	}
	for _, size := range []int{0, 38, 71, 103, 383, 414} {
		privMust(t, os.WriteFile(bound, raw[:size], 0600))
		privReject(t, q, sign...)
	}
	privMust(t, os.WriteFile(bound, append(bytes.Clone(raw), 0), 0600))
	privReject(t, q, sign...)
	for _, index := range []int{0, 4, 5, 6, 7, 39, 71, 382, 414} {
		damaged := bytes.Clone(raw)
		damaged[index] ^= 3
		privMust(t, os.WriteFile(bound, damaged, 0600))
		privReject(t, q, sign...)
	}
	privMust(t, os.WriteFile(bound, raw, 0600))
	privOK(t, q, sign...)
	privMust(t, os.Remove(bound))
	privReject(t, local, bind...)
	privReject(t, q, sign...)
}
