//go:build !linux

package safefile

import (
	"errors"
	"os"
)

// A no-overwrite hard link followed by unlink is recoverable if interrupted.
// Both names remain recorded as pending until reconciliation; EXDEV fails closed.
func MoveNoReplace(root *os.Root, old, name string) error {
	from, src, err := Parent(root, old)
	if err != nil {
		return err
	}
	defer from.Close()
	to, _, err := Parent(root, name)
	if err != nil {
		return err
	}
	defer to.Close()
	if err := root.Link(old, name); err != nil {
		return err
	}
	if err := from.Remove(src); err != nil {
		return errors.Join(ErrUncertain, err)
	}
	return nil
}
