package safefile

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// Publish verifies the complete input in the destination directory. Even if
// another writer wins the name between preview and commit, its bytes survive.
func Publish(root *os.Root, target string, data io.Reader, want string, mode os.FileMode, check func() error) error {
	return Create(root, target, mode, func(file io.Writer) error {
		hash := sha256.New()
		if _, err := io.Copy(io.MultiWriter(file, hash), data); err != nil {
			return err
		}
		if hex.EncodeToString(hash.Sum(nil)) != want {
			return ErrChanged
		}
		return nil
	}, check)
}

// Create stages a complete, synced file beside its destination. The preflight
// check saves work; MoveNoReplace is the authoritative collision check.
func Create(root *os.Root, target string, mode os.FileMode, write func(io.Writer) error, check func() error) error {
	parent, name, err := Parent(root, target)
	if err != nil {
		return err
	}
	defer parent.Close()
	if _, statErr := parent.Lstat(name); statErr == nil {
		return os.ErrExist
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return err
	}
	temp := ".file-" + hex.EncodeToString(id[:]) + ".uploading.tmp"
	file, err := parent.OpenFile(temp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer parent.Remove(temp) //nolint:errcheck
	err = write(file)
	if err == nil {
		err = file.Sync()
	}
	stat, statErr := file.Stat()
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if statErr != nil {
		return statErr
	}
	if err = check(); err != nil {
		return err
	}
	if !SameSnapshot(parent, temp, stat) {
		return ErrChanged
	}
	if err = MoveNoReplace(parent, temp, name); err != nil {
		return err
	}
	if !SameSnapshot(root, target, stat) {
		return ErrUncertain
	}
	return nil
}

// Verify also pins the version used by a subsequent copy or move.
func Verify(root *os.Root, name, expected string) (os.FileInfo, error) {
	value, info, err := Checksum(root, name)
	if err != nil {
		return nil, err
	}
	if value != expected {
		return nil, ErrChanged
	}
	return info, nil
}

func Transfer(root *os.Root, from, to, want string, copyOnly bool, mode os.FileMode, check func() error) error {
	stat, err := Verify(root, from, want)
	if err != nil {
		return err
	}
	validate := func() error {
		if checkErr := check(); checkErr != nil {
			return checkErr
		}
		if !SameSnapshot(root, from, stat) {
			return ErrChanged
		}
		return nil
	}
	if copyOnly {
		file, openErr := root.Open(from)
		if openErr != nil {
			return openErr
		}
		defer file.Close()
		current, statErr := file.Stat()
		if statErr != nil || !os.SameFile(stat, current) {
			return ErrChanged
		}
		return Publish(root, to, file, want, mode, validate)
	}
	if err = validate(); err != nil {
		return err
	}
	if err = MoveNoReplace(root, from, to); err != nil {
		return err
	}
	if !SameSnapshot(root, to, stat) {
		return ErrUncertain
	}
	return nil
}
