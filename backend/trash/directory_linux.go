package trash

import (
	"golang.org/x/sys/unix"
	"os"
)

// AT_REMOVEDIR will never unlink a file swapped into an empty directory's name.
func removeDirectory(parent *os.Root, name string) error {
	handle, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer handle.Close()
	return unix.Unlinkat(int(handle.Fd()), name, unix.AT_REMOVEDIR)
}
