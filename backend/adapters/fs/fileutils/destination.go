package fileutils

import (
	"errors"
	"io"
	"os"

	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
)

// Destination captures what existed when the operation was authorized.
// Its zero value is create-only, including when a concurrent writer wins.
type Destination struct {
	Existing os.FileInfo
	Preserve func() error
}

func (dst Destination) check(target string) error {
	info, err := os.Lstat(target)
	if dst.Existing == nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return os.ErrExist
	}
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(dst.Existing, info) ||
		info.Size() != dst.Existing.Size() || !info.ModTime().Equal(dst.Existing.ModTime()) {
		return safefile.ErrChanged
	}
	return nil
}

// Commit runs only once the entire replacement has been written and synced.
func (dst Destination) Commit(temp, target string) error {
	if dst.Existing == nil {
		return renameNew(temp, target)
	}
	if err := dst.check(target); err != nil {
		return err
	}
	if dst.Preserve != nil {
		if err := dst.Preserve(); err != nil {
			return err
		}
		if err := dst.check(target); err != nil {
			return err
		}
	}
	return os.Rename(temp, target)
}

func (dst Destination) Transfer(source, target string, move bool) error {
	if err := utils.CheckUserStorageTree(source); err != nil {
		return err
	}
	if err := utils.CheckUserStoragePath(target); err != nil {
		return err
	}
	if err := dst.check(target); err != nil {
		return err
	}
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if dst.Existing != nil && (os.SameFile(info, dst.Existing) || !info.Mode().IsRegular()) {
		return os.ErrExist
	}
	if move {
		return moveFileWithOps(source, target, moveFileOps{rename: dst.Commit, copy: io.Copy, removeAll: os.RemoveAll})
	}
	// A directory copy is also staged; never merge into an existing folder.
	temp, err := copyToMoveTemp(source, target, io.Copy)
	if err != nil {
		return err
	}
	if err = dst.Commit(temp, target); err != nil {
		return errors.Join(err, cleanupMoveTemp(temp))
	}
	return nil
}
