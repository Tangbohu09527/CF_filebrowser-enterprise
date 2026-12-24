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
