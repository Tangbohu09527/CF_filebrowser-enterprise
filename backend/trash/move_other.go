//go:build !linux

package trash

import (
	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"os"
)

func moveNoReplace(root *os.Root, oldPath, newPath string) error {
	return safefile.MoveNoReplace(root, oldPath, newPath)
}
