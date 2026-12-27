package http

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
	auditdb "github.com/gtsteffaniak/filebrowser/backend/database/audit"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/trash"
)

func operationHeader(r *http.Request) string {
	values := r.Header.Values("X-CF-Operation")
	if len(values) != 1 || len(values[0]) != 64 {
		return ""
	}
	id := values[0]
	if _, err := hex.DecodeString(id); err != nil || id != strings.ToLower(id) {
		return ""
	}
	return id
}

// Recycle operations keep their original path in the administrative audit.
// On restore/purge the existing overwrite flag identifies a saved pre-replacement
// version. Only the authenticated on-disk record can supply this bit, never an ID.
func auditRecycleChange(d *requestContext, item *trash.Item, destination string, mutate func() error) error {
	action, targetSource := auditdb.ActionFilePurge, ""
	if destination != "" {
		action, targetSource = auditdb.ActionFileRestore, item.Source
	}
	return auditFileChange(d, action, item.Source, item.OriginalPath, targetSource, destination, item.OperationID, item.Replacement, mutate)
}

func auditMutation(d *requestContext, action auditdb.Action, source, filename, targetSource, target, objectID string, mutate func() error) error {
	return auditFileChange(d, action, source, filename, targetSource, target, objectID, false, mutate)
}

// Reserve the audit row before publishing bytes. After a process interruption the
// recovered unknown row tells consumers to rescan the affected directory.
func auditFileChange(d *requestContext, action auditdb.Action, source, filename, targetSource, target, objectID string, replacement bool, mutate func() error) error {
	if store == nil || store.Audit == nil {
		return errAuditQueryUnavailable
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	ev := auditdb.Event{SchemaVersion: auditdb.CurrentSchemaVersion, RequestID: hex.EncodeToString(id[:]), Action: action,
		Source: source, Path: path.Join("/", filepath.ToSlash(filename)), TargetSource: targetSource, OperationID: objectID,
		Origin: auditdb.OriginHTTP, AuthMethod: auditdb.AuthMethodInternal}
	ev.CanonicalPath = ev.Path
	if replacement {
		ev.Metadata = &auditdb.MetadataV1{SchemaVersion: auditdb.CurrentMetadataSchemaVersion, Overwrite: &replacement}
	}
	if target != "" {
		ev.TargetPath = path.Join("/", filepath.ToSlash(target))
		ev.TargetCanonicalPath = ev.TargetPath
	}
	if d != nil && d.user != nil {
		ev.Username = d.user.Username
		if d.user.ID != 0 {
			uid := d.user.ID
			ev.UserID = &uid
		}
		ev.AuthMethod = auditdb.AuthMethodSession
		if d.token != "" {
			ev.AuthMethod = auditdb.AuthMethodToken
		}
	}
	if d != nil && d.share != nil {
		ev.AuthMethod = auditdb.AuthMethodShare
		ev.Username = ""
		ev.UserID = nil
	}
	if action == auditdb.ActionOnlyOfficeSave {
		ev.Origin = auditdb.OriginOnlyOffice
		ev.AuthMethod = auditdb.AuthMethodOnlyOffice
	}
	if d != nil && d.changeOrigin == auditdb.OriginWebDAV {
		ev.Origin = auditdb.OriginWebDAV
		ev.AuthMethod = auditdb.AuthMethodWebDAV
	}
	if d == nil {
		ev.Origin = auditdb.OriginInternal
		ev.Username = "retention"
	}
	if d != nil && objectID == "" && ev.AuthMethod == auditdb.AuthMethodToken && ev.Origin == auditdb.OriginHTTP {
		ev.OperationID = d.changeID
	}
	if err := store.Audit.CreatePending(ev); err != nil {
		return err
	}
	if d != nil {
		d.auditAttempted = true
	}
	err := mutate()
	result := auditdb.ResultSuccess
	status := http.StatusOK
	if err != nil {
		result = auditdb.ResultFailed
		status = errToStatus(err)
		if errors.Is(err, safefile.ErrUncertain) || errors.Is(err, trash.ErrUncertain) {
			result, status = auditdb.ResultUnknown, http.StatusServiceUnavailable
		} else if d != nil && d.organize {
			status, _ = fileActionStatus(err)
		}
		if status == http.StatusForbidden || status == http.StatusUnauthorized {
			result = auditdb.ResultDenied
		}
	}
	_, saveErr := store.Audit.Finalize(ev.RequestID, auditdb.Finalization{Result: result, HTTPStatus: &status})
	if saveErr != nil && err == nil {
		// The mutation ran successfully. Never invite replay when just the
		// receipt failed to settle; recovery will reconcile the pending row.
		return errors.Join(safefile.ErrUncertain, saveErr)
	}
	return errors.Join(err, saveErr)
}

// Purge removes only historical bytes. The original trash or overwrite already
// reported the live change, and another file may now occupy that path.
func fileMutation(action auditdb.Action) bool {
	switch action {
	case auditdb.ActionFileUpload, auditdb.ActionFileModify, auditdb.ActionFileMkdir,
		auditdb.ActionFileMove, auditdb.ActionFileRename, auditdb.ActionFileCopy,
		auditdb.ActionFileDelete, auditdb.ActionFileTrash,
		auditdb.ActionFileRestore, auditdb.ActionArchiveCreate, auditdb.ActionArchiveExtract,
		auditdb.ActionOnlyOfficeSave, auditdb.ActionWebDAVWrite:
		return true
	default:
		return false
	}
}

type visibleChange struct {
	Cursor      uint64         `json:"cursor"`
	Timestamp   time.Time      `json:"timestamp"`
	TrashID     string         `json:"trash_id,omitempty"`
	Action      auditdb.Action `json:"action"`
	Path        string         `json:"path,omitempty"`
	Target      string         `json:"target,omitempty"`
	OperationID string         `json:"operation_id,omitempty"`
	Uncertain   bool           `json:"uncertain,omitempty"`
}

func fileChangesHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	q := r.URL.Query()
	source := q.Get("source")
	idx := indexing.GetIndex(source)
	account := os.Getenv("FILEBROWSER_KNOWLEDGE_READER")
	if d.user == nil || (!d.user.Permissions.Admin && (account == "" || d.user.Username != account)) {
		return http.StatusForbidden, nil
	}
	if idx == nil || idx.Name != source || d.user == nil || !d.user.Permissions.Browse || store.Access == nil {
		return http.StatusForbidden, nil
	}
	scope, err := d.user.GetScopeForSourceName(source)
	if err != nil || scope == "" {
		return http.StatusForbidden, nil
	}
	relative, err := sanitizeAuthenticatedReadPath(q.Get("root"))
	if err != nil || q.Get("root") == "" {
		return http.StatusBadRequest, nil
	}
	scope = filepath.ToSlash(scope)
	root := path.Join("/", scope, filepath.ToSlash(relative))
	allowed := func(p string) bool {
		return !utils.IsReservedStoragePath(p) && store.Access.PermittedFresh(idx.Path, p, d.user.Username)
	}
	if !allowed(root) {
		return http.StatusForbidden, nil
	}
	if store.Audit == nil {
		return http.StatusServiceUnavailable, nil
	}
	epoch, epochErr := store.Audit.ChangeEpoch()
	if epochErr != nil {
		return http.StatusServiceUnavailable, nil
	}
	visibility := store.Access.ReadScopeStamp(idx.Path, root, d.user.Username)
	if prior := q.Get("epoch"); prior != "" && prior != epoch {
		return http.StatusConflict, nil
	}
	if q.Get("head") == "true" {
		head, e := store.Audit.ChangeHead()
		if e != nil {
			return http.StatusServiceUnavailable, nil
		}
		w.Header().Set("Cache-Control", "no-store")
		return renderJSON(w, r, map[string]any{"cursor": head, "epoch": epoch, "visibility": visibility})
	}
	after, err := strconv.ParseUint(q.Get("after"), 10, 64)
	if err != nil {
		return http.StatusBadRequest, nil
	}
	var until []uint64
	if values, ok := q["until"]; ok {
		if len(values) != 1 {
			return http.StatusBadRequest, nil
		}
		cutoff, parseErr := strconv.ParseUint(values[0], 10, 64)
		if parseErr != nil {
			return http.StatusBadRequest, nil
		}
		until = []uint64{cutoff}
	}
	page, err := store.Audit.Changes(r.Context(), after, auditdb.MaxQueryLimit, until...)
	if errors.Is(err, auditdb.ErrInvalidQuery) {
		return http.StatusConflict, nil
	}
	if err != nil {
		return http.StatusServiceUnavailable, nil
	}
	scoped := func(s, p string) string {
		if s != source || p == "" {
			return ""
		}
		if p != root && !strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/") {
			if !strings.HasPrefix(root, strings.TrimSuffix(p, "/")+"/") {
				return ""
			}
			p = root
		}
		if !allowed(p) {
			return ""
		}
		return "/" + strings.TrimLeft(strings.TrimPrefix(p, strings.TrimSuffix(path.Join("/", scope), "/")), "/")
	}
	// Reveal the other end of a move only inside an explicitly requested, readable
	// business directory. Events unrelated to the primary root are still omitted.
	related := []string{}
	for _, value := range q["related_root"] {
		clean, e := sanitizeAuthenticatedReadPath(value)
		if e != nil || clean == "" || clean == "/" {
			return http.StatusBadRequest, nil
		}
		p := path.Join("/", scope, filepath.ToSlash(clean))
		if allowed(p) {
			related = append(related, p)
		}
	}
	counterpart := func(s, p string) string {
		if s != source || p == "" || !allowed(p) {
			return ""
		}
		for _, dir := range related {
			if p == dir || strings.HasPrefix(p, dir+"/") {
				return "/" + strings.TrimLeft(strings.TrimPrefix(p, strings.TrimSuffix(path.Join("/", scope), "/")), "/")
			}
		}
		return ""
	}
	changes := []visibleChange{}
	for _, ev := range page.Events {
		if !fileMutation(ev.Action) || (ev.Result != auditdb.ResultSuccess && ev.Result != auditdb.ResultUnknown) {
			continue
		}
		from, to := scoped(ev.Source, ev.Path), scoped(ev.TargetSource, ev.TargetPath)
		if ev.Action == auditdb.ActionFileRestore {
			backup := ev.Metadata != nil && ev.Metadata.Overwrite != nil && *ev.Metadata.Overwrite
			// Compare the original audit paths even when the destination is outside this root.
			if backup || (ev.TargetPath != "" && ev.TargetPath != ev.Path) {
				from = ""
			}
		}
		if from == "" && to == "" {
			continue
		}
		if ev.Action == "file.move" || ev.Action == "file.rename" {
			if from == "" {
				candidate := ev.Path
				if strings.HasPrefix(root, strings.TrimSuffix(ev.TargetPath, "/")+"/") && ev.TargetPath != "" {
					candidate = path.Join(candidate, strings.TrimPrefix(root, ev.TargetPath))
				}
				from = counterpart(ev.Source, candidate)
			} else if to == "" {
				candidate := ev.TargetPath
				if strings.HasPrefix(root, strings.TrimSuffix(ev.Path, "/")+"/") && ev.Path != "" {
					candidate = path.Join(candidate, strings.TrimPrefix(root, ev.Path))
				}
				to = counterpart(ev.TargetSource, candidate)
			}
		}
		// Dotted components are outside the material tool's path grammar.
		// Keep the visible endpoint of a move, and always advance the cursor.
		if strings.Contains(from, "/.") {
			from = ""
		}
		if strings.Contains(to, "/.") {
			to = ""
		}
		if from == "" && to == "" {
			continue
		}
		change := visibleChange{
			Action: ev.Action, Path: from, Target: to, Cursor: ev.Cursor, Timestamp: ev.TimestampUTC,
			OperationID: ev.OperationID, Uncertain: ev.Result == auditdb.ResultUnknown,
		}
		// Keep the original field for older clients. A trash object ID is never
		// evidence that the consumer itself performed this change.
		switch ev.Action {
		case auditdb.ActionFileTrash, auditdb.ActionFileRestore:
			change.TrashID = ev.OperationID
		}
		changes = append(changes, change)
	}
	w.Header().Set("Cache-Control", "no-store")
	return renderJSON(w, r, map[string]any{
		"epoch": epoch, "items": changes, "cursor": page.Cursor,
		"has_more": page.HasMore, "visibility": visibility,
	})
}

type changeResponse struct {
	http.ResponseWriter
	status int
}

func (w *changeResponse) WriteHeader(s int) { w.status = s; w.ResponseWriter.WriteHeader(s) }
func (w *changeResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Record requests rejected before they reach the filesystem (successful writes already
// have per-item reservations). Only source names and virtual paths enter the audit.
func auditRejected(action auditdb.Action, next handleFunc) handleFunc {
	return func(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
		code, err := next(w, r, d)
		if (err == nil && code < 400) || d.auditAttempted || store == nil || store.Audit == nil {
			return code, err
		}
		var id [16]byte
		if _, e := rand.Read(id[:]); e != nil {
			return http.StatusInternalServerError, e
		}
		result := auditdb.ResultFailed
		if code == http.StatusForbidden || code == http.StatusUnauthorized {
			result = auditdb.ResultDenied
		}
		ev := auditdb.Event{SchemaVersion: auditdb.CurrentSchemaVersion, RequestID: hex.EncodeToString(id[:]),
			Action: action, Origin: auditdb.OriginHTTP, AuthMethod: auditdb.AuthMethodSession, Result: result, HTTPStatus: &code}
		if d.user != nil {
			ev.Username = d.user.Username
			if d.token != "" {
				ev.AuthMethod = auditdb.AuthMethodToken
				ev.OperationID = d.changeID
			}
		}
		source := r.URL.Query().Get("source")
		if idx := indexing.GetIndex(source); source != "" && idx != nil && idx.Name == source && d.user != nil {
			if scope, e := d.user.GetScopeForSourceName(source); e == nil {
				if clean, e := sanitizeAuthenticatedReadPath(r.URL.Query().Get("path")); e == nil {
					ev.Source = source
					ev.Path = utils.JoinPathAsUnix("/", scope, clean)
					ev.CanonicalPath = ev.Path
				}
			}
		}
		if _, e := store.Audit.AppendTerminal(ev); e != nil {
			return http.StatusInternalServerError, e
		}
		return code, err
	}
}
