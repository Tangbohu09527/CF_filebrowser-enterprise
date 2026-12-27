//go:build !linux

package trash

import (
	"os"
	"path/filepath"
	"syscall"
)

// Rmdir accepts empty directories only. Never fall back to RemoveAll.
func removeDirectory(parent *os.Root, name string) error {
	return syscall.Rmdir(filepath.Join(parent.Name(), name))
}
