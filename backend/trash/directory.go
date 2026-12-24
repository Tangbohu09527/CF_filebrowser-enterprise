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
	err = fs.WalkDir(s.root.FS(), name, func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !validFile(rel) || !allowed(rel) {
			return os.ErrPermission
		}
		info, e := d.Info()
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

func (s *Store) FolderReceipt(id string) (*DirectoryReceipt, error) {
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
	prior, err := s.FolderReceipt(r.OperationID)
	if err == nil {
		if prior.Source != r.Source || prior.ActorID != r.ActorID || prior.Actor != r.Actor ||
			prior.OriginalPath != r.OriginalPath || prior.Snapshot != r.Snapshot {
			return nil, ErrConflict
		}
		return prior, nil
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
		op := fmt.Sprintf("child-%x", sha256.Sum256([]byte(r.OperationID+"\x00"+m.name)))
		err = audit(m.name, op, func() error {
			if !allowed(m.name) {
				return os.ErrPermission
			}
			if !safefile.SameSnapshot(s.root, m.name, m.info) {
				return ErrConflict
			}
			item, e := s.TrashExpected(Item{OperationID: op, Source: r.Source, OriginalPath: m.name, Actor: r.Actor, ActorID: r.ActorID}, m.digest)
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
