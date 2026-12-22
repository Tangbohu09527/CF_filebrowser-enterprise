package http

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/gtsteffaniak/filebrowser/backend/adapters/fs/files"
	"github.com/gtsteffaniak/filebrowser/backend/adapters/fs/fileutils"
	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	auditdb "github.com/gtsteffaniak/filebrowser/backend/database/audit"
	"github.com/gtsteffaniak/filebrowser/backend/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/trash"
)

// fileCapabilities is derived per authenticated request, never saved to the account.
type fileCapabilities struct {
	Version  int    `json:"version"`
	Read     bool   `json:"read"`
	Organize bool   `json:"organize"`
	Share    bool   `json:"share"`
	Allowed  []bool `json:"allowed,omitempty"`
}

func (d *requestContext) fileCapabilities(r *http.Request) fileCapabilities {
	reply := fileCapabilities{Version: 1, Read: d.user.Permissions.Browse && d.user.Permissions.Download, Organize: d.organize, Share: d.directShare}
	// A preview checks only the supplied virtual destinations. It neither lists
	// rules nor creates probe files. Every actual action still goes through its gate.
	q := r.URL.Query()
	if names := q["target"]; len(names) > 0 && len(names) <= 64 {
		reply.Allowed = make([]bool, len(names))
		if d.organize || d.directShare {
			for i, name := range names {
				_, err := actionPath(d, q.Get("source"), name)
				reply.Allowed[i] = err == nil
			}
		}
	}
	return reply
}

func expectedDigest(r *http.Request) string {
	values := r.Header.Values("X-CF-SHA256")
	if len(values) != 1 || len(values[0]) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(values[0]); err != nil {
		return ""
	}
	return strings.ToLower(values[0])
}

func fileActionStatus(err error) (int, error) {
	switch {
	case err == nil:
		return http.StatusOK, nil
	case errors.Is(err, safefile.ErrUncertain), errors.Is(err, trash.ErrUncertain):
		return http.StatusServiceUnavailable, safefile.ErrUncertain
	case errors.Is(err, os.ErrExist), errors.Is(err, safefile.ErrChanged), errors.Is(err, trash.ErrConflict):
		return http.StatusConflict, errors.New("file version changed or target exists")
	case errors.Is(err, os.ErrPermission):
		return http.StatusForbidden, os.ErrPermission
	case errors.Is(err, safefile.ErrInvalid), errors.Is(err, trash.ErrInvalid):
		return http.StatusBadRequest, safefile.ErrInvalid
	case errors.Is(err, os.ErrNotExist):
		return http.StatusNotFound, os.ErrNotExist
	default:
		return http.StatusInternalServerError, errors.New("check file operation result")
	}
}

// Only submission and lookup of an individual recycle operation use this gate.
func recycleScope(d *requestContext, source string, mutate bool) (*indexing.Index, string, error) {
	if d.organize {
		return fileSourceScope(d.user, source, mutate)
	}
	return trashScope(d.user, source, mutate)
}

func fileActionAllowed(d *requestContext, idx *indexing.Index, name string) bool {
	return !idx.Config.Disabled && !idx.Config.ReadOnly && store.Access.PermittedFileAction(idx.Path, name, d.user.Username)
}

type actionTarget struct {
	idx  *indexing.Index
	name string
}

func actionPath(d *requestContext, source, requested string) (actionTarget, error) {
	target, err := readableTarget(d, source, requested)
	if err != nil {
		return actionTarget{}, err
	}
	return target, target.check(d)
}

// A copy only reads the existing file. Validate the same source, scope and
// live read ACL, without requiring permission to change the source directory.
func readableTarget(d *requestContext, source, requested string) (actionTarget, error) {
	idx, scope, err := fileSourceScope(d.user, source, true)
	if err != nil {
		return actionTarget{}, err
	}
	if idx.Config.Disabled {
		return actionTarget{}, os.ErrPermission
	}
	name, err := trashRelativePath(idx, scope, requested, d.user)
	if err != nil {
		return actionTarget{}, err
	}
	return actionTarget{idx, name}, nil
}

func (a actionTarget) physical() string { return filepath.Join(a.idx.Path, filepath.FromSlash(a.name)) }

func (a actionTarget) refresh() {
	// Refresh is advisory. All version checks and receipts use real bytes.
	_ = files.RefreshIndex(a.idx.Name, filepath.Dir(a.physical()), true, false)
}

func (a actionTarget) check(d *requestContext) error {
	if !fileActionAllowed(d, a.idx, a.name) {
		return os.ErrPermission
	}
	return nil
}

func (a actionTarget) verify(d *requestContext, expected string) error {
	root, err := os.OpenRoot(a.idx.Path)
	if err != nil {
		return err
	}
	defer root.Close()
	if _, err = safefile.Verify(root, a.name, expected); err != nil {
		return err
	}
	return a.check(d)
}

func verifiedDirectDownload(owner *users.User, source, filename, expected string) bool {
	idx, scope, err := fileSourceScope(owner, source, false)
	name := strings.Trim(filename, "/")
	if err != nil || !trashWithin(scope, name) {
		return false
	}
	d := &requestContext{user: owner}
	file := actionTarget{idx, name}
	return file.check(d) == nil && file.verify(d, expected) == nil
}

func organizeCreate(_ http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	q := r.URL.Query()
	folder := q.Get("isDir") == "true"
	expected := expectedDigest(r)
	if d.changeID == "" || (!folder && expected == "") || (q.Has("override") && q.Get("override") != "false") ||
		r.Header.Get("X-File-Chunk-Offset") != "" || r.Header.Get("Content-Range") != "" {
		return http.StatusBadRequest, safefile.ErrInvalid
	}
	dst, err := actionPath(d, q.Get("source"), q.Get("path"))
	if err != nil {
		return fileActionStatus(err)
	}
	unlock, ok := tryLockChunkUploadTarget(dst.physical())
	if !ok {
		return http.StatusConflict, os.ErrExist
	}
	defer unlock()
	action := auditdb.ActionFileUpload
	if folder {
		action = auditdb.ActionFileMkdir
	}
	err = auditMutation(d, action, dst.idx.Name, dst.name, "", "", "", func() error {
		root, openErr := os.OpenRoot(dst.idx.Path)
		if openErr != nil {
			return openErr
		}
		defer root.Close()
		if folder {
			parent, name, parentErr := safefile.Parent(root, dst.name)
			if parentErr != nil {
				return parentErr
			}
			defer parent.Close()
			if checkErr := dst.check(d); checkErr != nil {
				return checkErr
			}
			return parent.Mkdir(name, fileutils.EffectiveDirPerm())
		}
		return safefile.Publish(root, dst.name, r.Body, expected, fileutils.EffectiveFilePerm(), func() error { return dst.check(d) })
	})
	if err == nil {
		dst.refresh()
	}
	return fileActionStatus(err)
}

func organizeTransfer(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	var req MoveCopyRequest
	expected := expectedDigest(r)
	if d.changeID == "" || expected == "" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req) != nil ||
		len(req.Items) != 1 || req.Rename || req.Overwrite ||
		(req.Action != "copy" && req.Action != "move" && req.Action != "rename") {
		return http.StatusBadRequest, safefile.ErrInvalid
	}
	item := req.Items[0]
	action := auditdb.Action("file." + req.Action)
	if item.ToSource != item.FromSource {
		return http.StatusForbidden, os.ErrPermission
	}
	sourceTarget := actionPath
	if req.Action == "copy" {
		sourceTarget = readableTarget
	}
	src, err := sourceTarget(d, item.FromSource, item.FromPath)
	if err != nil {
		return fileActionStatus(err)
	}
	dst, err := actionPath(d, item.ToSource, item.ToPath)
	if err != nil {
		return fileActionStatus(err)
	}
	if src.name == dst.name || req.Action == "rename" && path.Dir(src.name) != path.Dir(dst.name) {
		return http.StatusBadRequest, safefile.ErrInvalid
	}
	for _, target := range []actionTarget{src, dst} {
		unlock, ok := tryLockChunkUploadTarget(target.physical())
		if !ok {
			return http.StatusConflict, os.ErrExist
		}
		defer unlock()
	}
	err = auditMutation(d, action, src.idx.Name, src.name, dst.idx.Name, dst.name, "", func() error {
		root, openErr := os.OpenRoot(src.idx.Path)
		if openErr != nil {
			return openErr
		}
		defer root.Close()
		moveErr := safefile.Transfer(root, src.name, dst.name, expected, req.Action == "copy", fileutils.EffectiveFilePerm(), func() error {
			current, checkErr := sourceTarget(d, item.FromSource, item.FromPath)
			if checkErr != nil {
				return checkErr
			}
			if current != src {
				return os.ErrPermission
			}
			return dst.check(d)
		})
		if moveErr != nil {
			return moveErr
		}
		if req.Action != "copy" {
			if updateErr := src.relocate(dst); updateErr != nil {
				return safefile.ErrUncertain
			}
		}
		dst.refresh()
		return nil
	})
	if err != nil {
		return fileActionStatus(err)
	}
	return renderJSON(w, r, MoveCopyResponse{Succeeded: req.Items, Failed: []MoveCopyItem{}})
}

// Keep access and share metadata in step before the caller can start another move.
func (a actionTarget) relocate(dst actionTarget) error {
	old, next := "/"+a.name, "/"+dst.name
	if !a.idx.Config.ResolvedRules.IndexingDisabled {
		a.idx.DeleteMetadata(old, false, false)
		a.refresh()
	}
	_, rulesErr := store.Access.UpdateRules(a.idx.Path, old, next)
	_, linksErr := store.Share.UpdateShares(a.idx.Path, old, a.idx.Path, next)
	return errors.Join(rulesErr, linksErr)
}
