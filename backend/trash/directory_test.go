package trash

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func acceptMember(string) bool                       { return true }
func recordMember(_, _ string, f func() error) error { return f() }

func TestFolderStopsOnFailureAndRechecksOnlyRemaining(t *testing.T) {
	base, s := fixture(t)
	if err := os.WriteFile(filepath.Join(base, "files", "z.txt"), []byte("late"), 0644); err != nil {
		t.Fatal(err)
	}
	initial, err := s.PreviewDirectory("files", acceptMember)
	if err != nil || initial.Files != 2 {
		t.Fatal(initial, err)
	}
	job := DirectoryReceipt{Source: "data", OriginalPath: "files", Actor: "owner", ActorID: 7, OperationID: "directory-action-001", DirectoryPreview: *initial}
	first, err := s.RecycleDirectory(job, acceptMember, func(name, _ string, f func() error) error {
		if name == "files/z.txt" {
			return os.ErrPermission
		}
		return f()
	})
	if err != nil || first.State != "partial" || first.Moved != 1 || first.Removed != 0 || first.ErrorCode != "access_denied" {
		t.Fatal(first, err)
	}
	if _, e := os.Stat(filepath.Join(base, "files", "z.txt")); e != nil {
		t.Fatal("unprocessed file missing", e)
	}
	replay, err := s.RecycleDirectory(job, acceptMember, func(string, string, func() error) error {
		t.Fatal("partial operation replayed")
		return nil
	})
	if err != nil || replay.Moved != 1 {
		t.Fatal(replay, err)
	}
	remaining, err := s.PreviewDirectory("files", acceptMember)
	if err != nil || remaining.Files != 1 {
		t.Fatal(remaining, err)
	}
	job.OperationID = "directory-action-002"
	job.DirectoryPreview = *remaining
	second, err := s.RecycleDirectory(job, acceptMember, recordMember)
	if err != nil || second.Moved != 1 || second.Removed != 1 || second.State != "trashed" {
		t.Fatal(second, err)
	}
	ids, err := s.IDs()
	if err != nil || len(ids) != 2 {
		t.Fatal("expected two independent trash records", ids, err)
	}
}

func TestFolderConcurrentCreationPreventsShellRemoval(t *testing.T) {
	base, s := fixture(t)
	preview, err := s.PreviewDirectory("files", acceptMember)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(base, "files", "new.txt")
	job := DirectoryReceipt{Source: "data", OriginalPath: "files", Actor: "owner", ActorID: 7, OperationID: "folder-concurrent", DirectoryPreview: *preview}
	got, err := s.RecycleDirectory(job, acceptMember, func(_, id string, f func() error) error {
		if id == "" {
			if e := os.WriteFile(name, []byte("new"), 0644); e != nil {
				t.Fatal(e)
			}
		}
		return f()
	})
	if err != nil || got.State != "partial" || got.Moved != 1 || got.Removed != 0 {
		t.Fatal(got, err)
	}
	if b, e := os.ReadFile(name); e != nil || string(b) != "new" {
		t.Fatal("removed new file")
	}
}

func TestFolderPreviewRejectsPrivateEntriesAndRestoreChecksAllParents(t *testing.T) {
	base, s := fixture(t)
	reserved := filepath.Join(base, "files", ".filebrowser-trash")
	if err := os.Mkdir(reserved, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PreviewDirectory("files", acceptMember); !errors.Is(err, os.ErrPermission) {
		t.Fatal("reserved directory admitted", err)
	}
	item := mustTrash(t, s)
	_, err := s.RestoreWithParents(item.OperationID, "parent-acl-rejected", "first/second/third/document.txt", 7, "ordinary-user", func(p string) bool { return p != "first/second" })
	if !errors.Is(err, os.ErrPermission) {
		t.Fatal("missing ancestor check", err)
	}
	if _, e := os.Stat(filepath.Join(base, "first")); !os.IsNotExist(e) {
		t.Fatal("partially created directories on denied request")
	}
	ok, err := s.RestoreWithParents(item.OperationID, "parent-acl-allowed", "first/ok/document.txt", 7, "ordinary-user", acceptMember)
	if err != nil || ok.State != "restored" {
		t.Fatal(ok, err)
	}
	if _, e := s.RestoreWithParents(item.OperationID, "parent-acl-allowed", "second/other/document.txt", 7, "ordinary-user", acceptMember); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(base, "second")); !os.IsNotExist(e) {
		t.Fatal("replay created new parents")
	}
}

func TestListMetadataRefreshesAfterRestoreAndPurge(t *testing.T) {
	_, s := fixture(t)
	entry := mustTrash(t, s)
	list := func(want string) {
		t.Helper()
		got, e := s.ListEntry(entry.OperationID)
		if e != nil || got.State != want || got.OriginalPath != "files/sample.txt" {
			t.Fatal(e, got)
		}
		got.OriginalPath = "edited in caller"
	}
	list("trashed")
	list("trashed")
	if _, err := s.Restore(entry.OperationID, "restore-list-cache", "files/sample.txt", 7, "ordinary-user"); err != nil {
		t.Fatal(err)
	}
	list("restored")
	next := sampleItem()
	next.OperationID = "second-list-entry"
	var err error
	entry, err = s.Trash(next)
	if err != nil {
		t.Fatal(err)
	}
	list("trashed")
	if _, err = s.Purge(entry.OperationID, 7, "ordinary-user", PurgeManual); err != nil {
		t.Fatal(err)
	}
	list("purged")
}

func TestDirectoryReceiptReconcilesChildJournalsAfterRestart(t *testing.T) {
	for _, mode := range []string{"before-first", "midway", "child-pending", "finished"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "catalog")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"a.txt", "b.txt"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := Open(base)
			if err != nil {
				t.Fatal(err)
			}
			initial, err := s.PreviewDirectory("catalog", acceptMember)
			if err != nil {
				t.Fatal(err)
			}
			op := DirectoryReceipt{Source: "docs", OperationID: "dir-aborted-test", OriginalPath: "catalog", Actor: "owner", ActorID: 2, DirectoryPreview: *initial}
			if mode == "child-pending" {
				s.beforeSave = func(i *Item) error {
					if i.State == "trashed" {
						return os.ErrPermission
					}
					return nil
				}
			}
			outcome, err := s.RecycleDirectory(op, acceptMember, func(path, id string, f func() error) error {
				if mode == "before-first" || mode == "midway" && path == "catalog/b.txt" {
					return os.ErrPermission
				}
				return f()
			})
			if err != nil {
				t.Fatal(err)
			}
			if mode == "child-pending" {
				if outcome.State != "unknown" {
					t.Fatal(outcome.State)
				}
			} else {
				// Simulate a crash before saving the final directory receipt.
				op.State = "pending"
				if err = s.saveFolder(&op); err != nil {
					t.Fatal(err)
				}
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
			check, err := Open(base)
			if err != nil {
				t.Fatal(err)
			}
			defer check.Close()
			check.move = func(*os.Root, string, string) error { t.Fatal("reconciliation replayed a move"); return nil }
			got, err := check.FolderReceipt(op.OperationID, func(r *DirectoryReceipt) bool { return r.ActorID == op.ActorID })
			if err != nil {
				t.Fatal(err)
			}
			want := "partial"
			moved := 1
			if mode == "before-first" {
				moved = 0
			}
			if mode == "finished" {
				want = "trashed"
				moved = 2
			}
			if got.State != want || got.Moved != moved {
				t.Fatalf("recovered %s %d, want %s %d", got.State, got.Moved, want, moved)
			}
			if mode != "finished" {
				if b, e := os.ReadFile(filepath.Join(dir, "b.txt")); e != nil || string(b) != "b.txt" {
					t.Fatal("untouched member lost")
				}
			}
			again, err := check.RecycleDirectory(op, acceptMember, func(string, string, func() error) error { t.Fatal("duplicate action"); return nil })
			if err != nil || again.State != want || again.Moved != moved {
				t.Fatal("replay changed outcome", err)
			}
		})
	}
}

func TestDirectoryPreviewAndConfirmHashTwiceAndDetectChangedBytes(t *testing.T) {
	for _, changed := range []bool{true, false} {
		base, s := fixture(t)
		original := s.hashFile
		calls := 0
		s.hashFile = func(root *os.Root, name string) (string, os.FileInfo, error) {
			calls++
			return original(root, name)
		}
		p, err := s.PreviewDirectory("files", acceptMember)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(base, "files", "sample.txt")
		if changed {
			stat, e := os.Stat(file)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(file, make([]byte, stat.Size()), 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.Chtimes(file, stat.ModTime(), stat.ModTime()); e != nil {
				t.Fatal(e)
			}
		}
		r, err := s.RecycleDirectory(DirectoryReceipt{Source: "docs", OperationID: "dir-hash-check", OriginalPath: "files", Actor: "owner", ActorID: 2, DirectoryPreview: *p}, acceptMember, recordMember)
		if changed {
			if !errors.Is(err, ErrConflict) {
				t.Fatal("same-length changed content not rejected", err)
			}
		} else if err != nil || r.State != "trashed" || calls != 2 {
			t.Fatalf("single file used %d full hashes, error %v", calls, err)
		}
	}
}
