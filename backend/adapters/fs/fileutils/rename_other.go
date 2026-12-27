//go:build !linux && !windows

package fileutils

import (
	"errors"
	"os"

	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
)

// Fail closed for filesystems without an exclusive rename or hard links.
func renameNew(old, target string) error {
	if err := os.Link(old, target); err != nil {
		return err
	}
	if err := os.Remove(old); err != nil {
		return errors.Join(safefile.ErrUncertain, err)
	}
	return nil
}
