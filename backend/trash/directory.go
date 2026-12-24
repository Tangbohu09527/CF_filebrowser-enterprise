package trash

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
)

// DirectoryPreview describes a selection, not a second directory recycle store.
// Every regular file gets the same independently restorable record as Trash.
type DirectoryPreview struct {
	Snapshot    string `json:"snapshot"`
	Files       int    `json:"files"`
	Bytes       int64  `json:"bytes"`
	Directories int    `json:"directories"`
	entries     []directoryMember
}

type directoryMember struct {
	name   string
	info   os.FileInfo
	digest string
}

// DirectoryReceipt makes a lost response safe to query without touching a new
// folder at the same path. There is no background worker or automatic replay.
type DirectoryReceipt struct {
	DirectoryPreview
	OperationID  string `json:"operation_id"`
	Source       string `json:"source"`
	OriginalPath string `json:"path"`
	ActorID      uint   `json:"actor_id"`
	Actor        string `json:"actor"`
	State        string `json:"state"`
	Moved        int    `json:"moved"`
	Removed      int    `json:"removed"`
	ErrorCode    string `json:"error_code,omitempty"`
}

func (s *Store) PreviewDirectory(name string, allowed func(string) bool) (*DirectoryPreview, error) {
	if !validFile(name) {
		return nil, ErrInvalid
	}
	parent, base, err := safeParent(s.root, name)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	first, err := parent.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !first.IsDir() || first.Mode()&os.ModeSymlink != 0 {
		return nil, ErrInvalid
	}
	p := &DirectoryPreview{}
	h := sha256.New()
	err = fs.WalkDir(s.root.FS(), name, func(rel string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !validFile(rel) || !allowed(rel) {
			return os.ErrPermission
		}
		// A directory listing can lag the final write to a child on Windows.
		info, e := s.root.Lstat(rel)
		if e != nil {
			return e
		}
		m := directoryMember{name: rel, info: info}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			return ErrInvalid
		case info.IsDir():
			p.Directories++
		case info.Mode().IsRegular():
			m.digest, m.info, e = s.checksum(rel)
			if e != nil {
				return e
			}
			p.Files++
			p.Bytes += m.info.Size()
		default:
			return ErrInvalid
		}
		fmt.Fprintf(h, "%q %d %d %d %s\n", rel, m.info.Mode(), m.info.Size(), m.info.ModTime().UnixNano(), m.digest)
		p.entries = append(p.entries, m)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(p.entries) == 0 || !os.SameFile(first, p.entries[0].info) {
		return nil, ErrConflict
	}
	p.Snapshot = hex.EncodeToString(h.Sum(nil))
	return p, nil
}

func folderRecord(id string) string { return path.Join(utils.TrashDirectory, "folder-"+id+".json") }

func (s *Store) readFolderReceipt(id string) (*DirectoryReceipt, error) {
	if !ValidID(id) {
		return nil, ErrInvalid
	}
	if err := s.initialize(false); err != nil {
		return nil, err
	}
	name := folderRecord(id)
	info, err := s.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 64*1024 {
		return nil, ErrInvalid
	}
	f, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var receipt DirectoryReceipt
	if json.NewDecoder(io.LimitReader(f, 64*1024)).Decode(&receipt) != nil ||
		receipt.OperationID != id || !validFile(receipt.OriginalPath) {
		return nil, ErrInvalid
	}
	return &receipt, nil
}

func directoryChildID(id, name string) string {
	return fmt.Sprintf("child-%x", sha256.Sum256([]byte(id+"\x00"+name)))
}

// FolderReceipt runs under the same source lock as RecycleDirectory. Once the
// lock is acquired, a pending receipt can only belong to an interrupted call.
// Settle its single-file records without replaying any move or removing a path.
func (s *Store) FolderReceipt(id string, allowed func(*DirectoryReceipt) bool) (*DirectoryReceipt, error) {
	r, err := s.readFolderReceipt(id)
	if err != nil {
		return nil, err
	}
	if !allowed(r) {
		return nil, os.ErrPermission
	}
	return s.reconcileFolder(r)
}

func (s *Store) reconcileFolder(r *DirectoryReceipt) (*DirectoryReceipt, error) {
	if r.State != "pending" && r.State != "unknown" {
		return r, nil
	}
	ids, err := s.IDs()
	if err != nil {
		return nil, err
	}
	moved := 0
	for _, id := range ids {
		if !strings.HasPrefix(id, "child-") {
			continue
		}
		child, readErr := s.Peek(id)
		if readErr != nil {
			// A crash before the first record was durable cannot have moved
			// the file. A payload without its record still needs inspection.
			if os.IsNotExist(readErr) {
				if _, statErr := s.root.Lstat(contentPath(id)); os.IsNotExist(statErr) {
					continue
				}
			}
			return nil, ErrUncertain
		}
		if child.Source != r.Source || child.ActorID != r.ActorID || child.Actor != r.Actor ||
			!strings.HasPrefix(child.OriginalPath, r.OriginalPath+"/") || directoryChildID(r.OperationID, child.OriginalPath) != id {
			continue
		}
		if child.State == "pending_trash" {
			child, err = s.Get(id)
			if err != nil {
				return nil, ErrUncertain
			}
		}
		switch child.State {
		case "trashed", "restored", "purged", "pending_restore", "pending_purge":
			moved++
		case "failed":
			// No move occurred. This path still needs a new explicit preview.
		default:
			return nil, ErrUncertain
		}
	}
	if moved > r.Files {
		return nil, ErrInvalid
	}
	_, err = s.root.Lstat(r.OriginalPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, ErrUncertain
	}
	r.Moved = moved
	if os.IsNotExist(err) && moved == r.Files {
		r.State, r.ErrorCode, r.Removed = "trashed", "", r.Directories
	} else {
		r.State, r.ErrorCode = "partial", "interrupted"
	}
	if err = s.saveFolder(r); err != nil {
		return nil, ErrUncertain
	}
	return r, nil
}

func (s *Store) saveFolder(r *DirectoryReceipt) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.writeRecord(folderRecord(r.OperationID), b)
}

type DirectoryAudit func(name, id string, perform func() error) error

// Recheck the entire selection under the Source lock. A failed member leaves
// its siblings' records intact. A new explicit preview selects only remaining
// entries. Do not remove any directory until every file is accounted for.
func (s *Store) RecycleDirectory(r DirectoryReceipt, allowed func(string) bool, audit DirectoryAudit) (*DirectoryReceipt, error) {
	prior, err := s.readFolderReceipt(r.OperationID)
	if err == nil {
		if prior.Source != r.Source || prior.ActorID != r.ActorID || prior.Actor != r.Actor ||
			prior.OriginalPath != r.OriginalPath || prior.Snapshot != r.Snapshot {
			return nil, ErrConflict
		}
		return s.reconcileFolder(prior)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	p, err := s.PreviewDirectory(r.OriginalPath, allowed)
	if err != nil {
		return nil, err
	}
	if p.Snapshot != r.Snapshot {
		return nil, ErrConflict
	}
	if err = s.initialize(true); err != nil {
		return nil, err
	}
	r.DirectoryPreview = *p
	r.Moved, r.Removed, r.State, r.ErrorCode = 0, 0, "pending", ""
	if err = s.saveFolder(&r); err != nil {
		return nil, err
	}
	r.State = "trashed"
	for _, m := range p.entries {
		if m.info.IsDir() {
			continue
		}
		op := directoryChildID(r.OperationID, m.name)
		err = audit(m.name, op, func() error {
			if !allowed(m.name) {
				return os.ErrPermission
			}
			// The confirmation scan just verified the preview digest. Reuse
			// it with the pinned file identity and the usual journal checks.
			item, e := s.record(Item{OperationID: op, Source: r.Source, OriginalPath: m.name, Actor: r.Actor, ActorID: r.ActorID}, m.digest, m.info)
			if e != nil {
				return e
			}
			if item.State != "trashed" {
				return ErrUncertain
			}
			return nil
		})
		if err != nil {
			break
		}
		r.Moved++
	}
	for i := len(p.entries) - 1; err == nil && i >= 0; i-- {
		m := p.entries[i]
		if !m.info.IsDir() {
			continue
		}
		err = audit(m.name, "", func() error {
			if !allowed(m.name) {
				return os.ErrPermission
			}
			return s.removeEmpty(m)
		})
		if err == nil {
			r.Removed++
		}
	}
	if err != nil {
		r.State = "partial"
		switch {
		case errors.Is(err, ErrUncertain), errors.Is(err, safefile.ErrUncertain):
			r.State, r.ErrorCode = "unknown", "check_operation"
		case errors.Is(err, os.ErrPermission):
			r.ErrorCode = "access_denied"
		case errors.Is(err, ErrConflict):
			r.ErrorCode = "selection_changed"
		default:
			r.ErrorCode = "not_completed"
		}
	}
	if err = s.saveFolder(&r); err != nil {
		return nil, ErrUncertain
	}
	return &r, nil
}

func (s *Store) removeEmpty(m directoryMember) error {
	parent, base, err := safeParent(s.root, m.name)
	if err != nil {
		return err
	}
	defer parent.Close()
	current, err := parent.Lstat(base)
	if err != nil || !current.IsDir() || !os.SameFile(current, m.info) {
		return ErrConflict
	}
	if err = removeDirectory(parent, base); err != nil {
		return err
	}
	if err = syncDir(parent, "."); err != nil {
		return ErrUncertain
	}
	return nil
}
