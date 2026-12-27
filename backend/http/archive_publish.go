package http

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"

	"github.com/gtsteffaniak/filebrowser/backend/adapters/fs/fileutils"
	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
)

// A legacy client may still submit a saved deleteAfter preference. Reject it
// before writing any bytes. Deletion requires a separate, journaled recycle.
func archiveSourcePolicy(d *requestContext, idx *indexing.Index, deleteAfter bool) (int, error) {
	if idx.Config.Disabled || (deleteAfter && (idx.Config.ReadOnly || !d.user.Permissions.Delete)) {
		return http.StatusForbidden, os.ErrPermission
	}
	if deleteAfter {
		return http.StatusBadRequest, fmt.Errorf("automatic removal is disabled; recycle originals separately")
	}
	return 0, nil
}

// Extract into a private directory on the destination filesystem. A corrupt
// member, denied path or existing filename fails the preflight as a whole.
// A concurrent change during publication can leave a subset of NEW entries.
// Report that as uncertain so readers reconcile the directory before retrying.
func extractNew(source, archive, dest string, unpack func(string, string) error, allowed func(string) bool) (result error) {
	if err := utils.CheckUserStoragePath(dest); err != nil {
		return err
	}
	storage, err := os.OpenRoot(source)
	if err != nil {
		return err
	}
	defer storage.Close()
	relStage, err := beginExtraction(storage, dest)
	if err != nil {
		return err
	}
	defer func() {
		if e := clearExtraction(storage, relStage); e != nil {
			result = errors.Join(result, safefile.ErrUncertain, e)
		}
	}()
	stage := filepath.Join(source, filepath.FromSlash(relStage))
	if err = unpack(archive, stage); err != nil {
		return err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()
	var members []string
	err = filepath.WalkDir(stage, func(full string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if full == stage {
			return nil
		}
		rel, e := filepath.Rel(stage, full)
		if e != nil {
			return e
		}
		name := filepath.ToSlash(rel)
		if !allowed(name) || utils.IsReservedStoragePath(name) {
			return os.ErrPermission
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return safefile.ErrInvalid
		}
		existing, e := root.Lstat(name)
		switch {
		case errors.Is(e, os.ErrNotExist):
		case e != nil:
			return e
		case !entry.IsDir() || !existing.IsDir() || existing.Mode()&os.ModeSymlink != 0:
			return os.ErrExist
		}
		members = append(members, name)
		return nil
	})
	if err != nil {
		return err
	}
	published := false
	for _, name := range members {
		var added bool
		if !allowed(name) {
			err = os.ErrPermission
		} else {
			added, err = installArchiveEntry(root, filepath.Base(stage), name)
		}
		if err != nil {
			if published {
				return errors.Join(safefile.ErrUncertain, err)
			}
			return err
		}
		published = published || added
	}
	return nil
}

func installArchiveEntry(root *os.Root, stage, name string) (bool, error) {
	from := stage + "/" + name
	info, err := root.Lstat(from)
	if err != nil {
		return false, err
	}
	if info.Mode().IsRegular() {
		return true, safefile.MoveNoReplace(root, from, name)
	}
	if !info.IsDir() {
		return false, safefile.ErrInvalid
	}
	parent, base, err := safefile.Parent(root, name)
	if err != nil {
		return false, err
	}
	defer parent.Close()
	if err = parent.Mkdir(base, fileutils.EffectiveDirPerm()); err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrExist) {
		if current, e := parent.Lstat(base); e == nil && current.IsDir() && current.Mode()&os.ModeSymlink == 0 {
			return false, nil
		}
	}
	return false, err
}
