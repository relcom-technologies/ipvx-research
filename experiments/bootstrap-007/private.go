package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	privDevice  = 1
	privWitness = 2
	privNew     = "seed.bin"
	privBound   = "bound.bin"
)

var privInvalid = errors.New("invalid private command or state")

// The operator controls the parent directory. Check the private directory
// itself, then keep using its open descriptor for every state operation.
func privOwned(info os.FileInfo, mode os.FileMode) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && info.Mode() == mode &&
		(info.IsDir() || st.Nlink == 1)
}

func privOpen(path string) (*os.Root, error) {
	if path == "" {
		return nil, privInvalid
	}
	path = filepath.Clean(path)
	before, err := os.Lstat(path)
	if err != nil || !privOwned(before, os.ModeDir|0700) {
		return nil, privInvalid
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) || !privOwned(after, os.ModeDir|0700) {
		root.Close()
		return nil, privInvalid
	}
	return root, nil
}

func privSyncDir(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// A transition creates a new file exclusively. During bind, both names
// coexist until the new file and directory entry have been synced. Such
// interrupted stores are unusable. Never recover them by overwriting a file.
func privStore(root *os.Root, name string, body []byte) error {
	sum := sha256.Sum256(body)
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil || !privOwned(info, 0600) {
		f.Close()
		return privInvalid
	}
	if _, err = f.Write(append(body, sum[:]...)); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	return privSyncDir(root)
}

// IXK7 | role | slot | source | Ed25519 seed | optional device X25519
// private key | optional bound IXP3 | SHA-256 of all preceding bytes.
// The checksum detects damaged storage. The owner can replace the store.
func privRead(root *os.Root, name string) ([]byte, error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(2)
	d.Close()
	if err != nil || len(names) != 1 || names[0] != name {
		return nil, privInvalid
	}
	before, err := root.Lstat(name)
	if err != nil || !privOwned(before, 0600) {
		return nil, privInvalid
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !privOwned(after, 0600) {
		return nil, privInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, 416))
	if err != nil || len(raw) < 71 || string(raw[:4]) != "IXK7" ||
		raw[5] < 1 || raw[5] > 4 || raw[6] < 1 || raw[6] > 2 {
		return nil, privInvalid
	}
	size := 7 + ed25519.SeedSize
	if raw[4] == privDevice {
		size += 32
	} else if raw[4] != privWitness {
		return nil, privInvalid
	}
	if name == privBound {
		size += 312
	}
	if len(raw) != size+sha256.Size {
		return nil, privInvalid
	}
	sum := sha256.Sum256(raw[:size])
	if !bytes.Equal(raw[size:], sum[:]) {
		return nil, privInvalid
	}
	return raw[:size], nil
}

func privPublic(body []byte) ([]byte, error) {
	pub := ed25519.NewKeyFromSeed(body[7:39]).Public().(ed25519.PublicKey)
	if body[4] == privDevice {
		x, err := ecdh.X25519().NewPrivateKey(body[39:71])
		if err != nil {
			return nil, err
		}
		pub = append(pub, x.PublicKey().Bytes()...)
	}
	return pub, nil
}

func privInit(args []string) ([]byte, error) {
	if len(args) != 5 || len(args[2]) != 1 || args[2][0] < '1' || args[2][0] > '4' ||
		(args[3] != "1" && args[3] != "2") || args[4] == "" {
		return nil, privInvalid
	}
	role := byte(privDevice)
	if args[1] == "witness" {
		role = privWitness
	} else if args[1] != "device" {
		return nil, privInvalid
	}
	dir := filepath.Clean(args[4])
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	root, err := privOpen(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	body := append([]byte("IXK7"), role, args[2][0]-'0', args[3][0]-'0')
	body = append(body, key.Seed()...)
	if role == privDevice {
		x, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		body = append(body, x.Bytes()...)
	}
	if err := privStore(root, privNew, body); err != nil {
		return nil, err
	}
	return privPublic(body)
}

func privMatch(body, local []byte) ([]byte, error) {
	if len(local) != 312 || checkLocal(local) != nil {
		return nil, privInvalid
	}
	pub, err := privPublic(body)
	if err != nil {
		return nil, err
	}
	offset := 56 + 32*int(body[5]-1)
	entry := pub
	if body[4] == privDevice {
		sum := sha256.Sum256(pub)
		entry = sum[:]
		offset += 128
	}
	if !bytes.Equal(entry, local[offset:offset+32]) {
		return nil, privInvalid
	}
	return pub, nil
}

func privBind(root *os.Root, local []byte, expected string) error {
	sum := sha256.Sum256(local)
	if len(local) != 312 || expected != hex.EncodeToString(sum[:]) {
		return privInvalid
	}
	body, err := privRead(root, privNew)
	if err != nil {
		return err
	}
	if _, err = privMatch(body, local); err != nil {
		return err
	}
	if err = privStore(root, privBound, append(body, local...)); err != nil {
		return err
	}
	if err = root.Remove(privNew); err != nil {
		return err
	}
	return privSyncDir(root)
}

func privateCommand(args []string, input []byte) ([]byte, error) {
	if len(args) < 2 {
		return nil, privInvalid
	}
	if args[0] == "init" && len(input) == 0 {
		return privInit(args)
	}
	bind := args[0] == "bind" && len(args) == 3 && len(input) == 312
	enroll := args[0] == "enroll" && len(args) == 2 && len(input) == 83
	attest := args[0] == "attest" && len(args) == 2 && len(input) == 1176
	if !bind && !enroll && !attest {
		return nil, privInvalid
	}
	root, err := privOpen(args[1])
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if bind {
		return nil, privBind(root, input, args[2])
	}
	body, err := privRead(root, privBound)
	if err != nil {
		return nil, err
	}
	if (body[4] == privDevice) != enroll {
		return nil, privInvalid
	}
	slot, source := body[5], body[6]
	local := body[len(body)-312:]
	pub, err := privMatch(body, local)
	if err != nil {
		return nil, err
	}
	key := ed25519.NewKeyFromSeed(body[7:39])
	if enroll {
		if err := checkQuestion(local, input, slot); err != nil {
			return nil, err
		}
		reply := make([]byte, 147, 211)
		copy(reply[:6], input[6:12])
		copy(reply[6:12], input[:6])
		copy(reply[12:18], "\x88\xb5IXE2")
		copy(reply[18:83], input[18:])
		copy(reply[83:], pub)
		message := append([]byte("IPvX/BOOTSTRAP-002/enroll\x00"), reply[14:]...)
		return append(reply, ed25519.Sign(key, message)...), nil
	}
	statements, _, err := checkedStatements(local, input, source)
	if err != nil {
		return nil, err
	}
	reply := []byte{slot}
	for _, statement := range statements {
		if len(statement) != 168 || string(statement[:4]) != "IXB1" {
			return nil, privInvalid
		}
		message := append([]byte("IPvX/BOOTSTRAP-001\x00"), statement...)
		reply = append(reply, ed25519.Sign(key, message)...)
	}
	return reply, nil
}
