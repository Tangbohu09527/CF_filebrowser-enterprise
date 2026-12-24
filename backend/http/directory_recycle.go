package http

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/trash"
)

type directoryTrashRequest struct {
	Source      string `json:"source"`
	Path        string `json:"path"`
	Snapshot    string `json:"snapshot"`
	OperationID string `json:"operation_id"`
}

func managedArchive(idx *indexing.Index) bool {
	return strings.EqualFold(idx.Name, "wechat-originals") || strings.EqualFold(filepath.Base(idx.Path), "wechat-originals")
}

// managedArchive enforces the WeChat source boundary separately. The name
// "Originals" is valid anywhere in an ordinary product directory.
func protectedTree(name string) bool {
	if utils.IsReservedStoragePath(name) {
		return true
	}
	for _, component := range strings.Split(filepath.ToSlash(name), "/") {
		if component == "机器人工作区" || component == "企业知识" {
			return true
		}
	}
	return false
}

func directoryScope(d *requestContext, source string) (*indexing.Index, string, error) {
	if d.share != nil || d.organize {
		return nil, "", os.ErrPermission
	}
	idx, scope, err := trashAdminScope(d, source)
	if err != nil || managedArchive(idx) {
		return nil, "", os.ErrPermission
	}
	return idx, scope, nil
}

// No inherited admin shortcut: re-evaluate every member and stop at another
// configured Source, even before that Source has created a recycle directory.
func directoryAllowed(d *requestContext, idx *indexing.Index, scope string) func(string) bool {
	return func(name string) bool {
		if !trashWithin(scope, name) || protectedTree(name) || idx.Config.Disabled || idx.Config.ReadOnly {
			return false
		}
		full := filepath.Join(idx.Path, filepath.FromSlash(name))
		for root := range config.Server.SourceMap {
			if filepath.Clean(root) == filepath.Clean(idx.Path) {
				continue
			}
			if rel, e := filepath.Rel(root, full); e == nil && filepath.IsLocal(rel) {
				if parent, e2 := filepath.Rel(idx.Path, root); e2 == nil && filepath.IsLocal(parent) {
					return false
				}
			}
		}
		return store.Access.PermittedFresh(idx.Path, "/"+name, d.user.Username)
	}
}

// @Summary Inspect a directory before recycling its files
// @Tags Trash
// @Param source query string true "Source"
// @Param path query string true "Directory"
// @Success 200 {object} trash.DirectoryPreview
// @Router /api/trash/directories/preview [get]
func directoryTrashPreview(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	idx, scope, err := directoryScope(d, r.URL.Query().Get("source"))
	if err != nil {
		return trashStatus(err)
	}
	name, err := trashRelativePath(idx, scope, r.URL.Query().Get("path"), d.user)
	if err != nil {
		return trashStatus(err)
	}
	s, err := trash.Open(idx.Path)
	if err != nil {
		return trashStatus(err)
	}
	defer s.Close()
	result, err := s.PreviewDirectory(name, directoryAllowed(d, idx, scope))
	if err != nil {
		return trashStatus(err)
	}
	w.Header().Set("Cache-Control", "no-store")
	return renderJSON(w, r, result)
}

func renderDirectoryReceipt(w http.ResponseWriter, r *http.Request, d *requestContext, idx *indexing.Index, scope string, receipt *trash.DirectoryReceipt) (int, error) {
	name := receipt.OriginalPath
	if receipt.ActorID != d.user.ID || receipt.Actor != d.user.Username || receipt.Source != idx.Name || !directoryAllowed(d, idx, scope)(name) {
		return http.StatusForbidden, os.ErrPermission
	}
	reply := *receipt
	reply.OriginalPath = "/" + strings.TrimPrefix(name, scope+"/")
	w.Header().Set("Cache-Control", "no-store")
	return renderJSON(w, r, reply)
}

// @Summary Check the outcome of a directory recycle without retrying it
// @Tags Trash
// @Param source query string true "Source"
// @Param id path string true "Operation ID"
// @Success 200 {object} trash.DirectoryReceipt
// @Router /api/trash/directories/{id} [get]
func directoryTrashGet(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	idx, scope, err := directoryScope(d, r.URL.Query().Get("source"))
	if err != nil {
		return trashStatus(err)
	}
	s, err := trash.Open(idx.Path)
	if err != nil {
		return trashStatus(err)
	}
	defer s.Close()
	receipt, err := s.FolderReceipt(r.PathValue("id"), func(item *trash.DirectoryReceipt) bool {
		return item.Source == idx.Name && item.ActorID == d.user.ID && item.Actor == d.user.Username && directoryAllowed(d, idx, scope)(item.OriginalPath)
	})
	if err != nil {
		return trashStatus(err)
	}
	return renderDirectoryReceipt(w, r, d, idx, scope, receipt)
}

// @Summary Recycle files from the confirmed snapshot and remove only empty directories
// @Tags Trash
// @Param body body directoryTrashRequest true "Confirmed preview"
// @Success 200 {object} trash.DirectoryReceipt
// @Failure 409 {object} HttpResponse
// @Router /api/trash/directories [post]
func directoryTrashPost(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	var req directoryTrashRequest
	if decodeTrashBody(w, r, &req) != nil || !trash.ValidID(req.OperationID) || len(req.Snapshot) != 64 {
		return trashStatus(trash.ErrInvalid)
	}
	idx, scope, err := directoryScope(d, req.Source)
	if err != nil {
		return trashStatus(err)
	}
	name, err := trashRelativePath(idx, scope, req.Path, d.user)
	if err != nil {
		return trashStatus(err)
	}
	s, err := trash.Open(idx.Path)
	if err != nil {
		return trashStatus(err)
	}
	defer s.Close()
	op := trash.DirectoryReceipt{OperationID: req.OperationID, Source: req.Source, OriginalPath: name, ActorID: d.user.ID, Actor: d.user.Username}
	op.Snapshot = req.Snapshot
	allowed := directoryAllowed(d, idx, scope)
	// This callback only runs for a new, fully revalidated preview. Replaying
	// an old receipt must never revoke links for a newly created folder.
	revoke := sync.OnceValue(func() error {
		if store.Share == nil {
			return os.ErrPermission
		}
		return store.Share.RevokeDirectory(idx.Path, name, func(p string, remove func() error) error {
			member := strings.Trim(path.Clean("/"+filepath.ToSlash(p)), "/")
			if !allowed(member) {
				return os.ErrPermission
			}
			return auditMutation(d, "share.delete", idx.Name, member, "", "", "", remove)
		})
	})
	started := false
	receipt, err := s.RecycleDirectory(op, allowed, func(filename, id string, perform func() error) error {
		if e := r.Context().Err(); e != nil {
			return e
		}
		started = true
		if e := revoke(); e != nil {
			return e
		}
		if id == "" {
			return auditMutation(d, "file.delete", idx.Name, filename, "", "", "", perform)
		}
		return auditMutation(d, "file.trash", idx.Name, filename, "", "", id, perform)
	})
	if err != nil {
		return trashStatus(err)
	}
	if !started {
		return renderDirectoryReceipt(w, r, d, idx, scope, receipt)
	}
	if receipt.State == "trashed" {
		idx.DeleteMetadata("/"+name, true, true)
	} else {
		_ = idx.RefreshDirectory("/"+name, true)
	}
	_ = idx.RefreshDirectory(path.Dir("/"+name), false)
	return renderDirectoryReceipt(w, r, d, idx, scope, receipt)
}
