// Package safefile shares no-replace and version checks between file operations and recycling.
package safefile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"
)

var (
	ErrInvalid   = errors.New("invalid relative file or non-regular object")
	ErrChanged   = errors.New("file changed during operation")
	ErrUncertain = errors.New("check operation outcome")
)

// Parent pins each directory and rejects symlinks, including symlinks that
// resolve within the Source. os.Root additionally prevents escaping the Source.
func Parent(root *os.Root, filename string) (*os.Root, string, error) {
	if !fs.ValidPath(filename) || strings.ContainsAny(filename, "\\:") {
		return nil, "", ErrInvalid
	}
	current, err := root.OpenRoot(".")
	if err != nil {
		return nil, "", err
	}
	parent := path.Dir(filename)
	if parent != "." {
		for _, component := range strings.Split(parent, "/") {
			info, statErr := current.Lstat(component)
			if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				current.Close()
				if statErr != nil {
					return nil, "", statErr
				}
				return nil, "", ErrInvalid
			}
			next, openErr := current.OpenRoot(component)
			current.Close()
			if openErr != nil {
				return nil, "", openErr
			}
			current = next
		}
	}
	return current, path.Base(filename), nil
}

func Checksum(root *os.Root, filename string) (string, os.FileInfo, error) {
	directory, name, err := Parent(root, filename)
	if err != nil {
		return "", nil, err
	}
	defer directory.Close()
	info, err := directory.Lstat(name)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, ErrInvalid
	}
	f, err := directory.Open(name)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "", nil, ErrChanged
	}
	hash := sha256.New()
	if _, err = io.Copy(hash, f); err != nil {
		return "", nil, err
	}
	if runtime.GOOS != "windows" {
		if err = f.Sync(); err != nil {
			return "", nil, err
		}
	}
	after, err := directory.Lstat(name)
	if err != nil || !os.SameFile(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		return "", nil, ErrChanged
	}
	return hex.EncodeToString(hash.Sum(nil)), info, nil
}

func SameSnapshot(root *os.Root, filename string, before os.FileInfo) bool {
	after, err := root.Lstat(filename)
	return err == nil && before != nil && after.Mode().IsRegular() && os.SameFile(before, after) &&
		before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
