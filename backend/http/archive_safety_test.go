package http

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
)

func requireBytes(t *testing.T, name, want string) {
	t.Helper()
	got, err := os.ReadFile(name)
	if err != nil || string(got) != want {
		t.Fatalf("unexpected file %s (%v, %d bytes)", filepath.Base(name), err, len(got))
	}
}

func TestArchiveKeepOriginals(t *testing.T) {
	if settings.SetDefaults(false).UserDefaults.Listing.DeleteAfterArchive {
		t.Error("archive must keep the source by default")
	}
	src, user, _ := createTrashFixture(t)
	user.Permissions.Download = true
	root := filepath.Join(src, "public")
	idx := indexing.GetIndex("source1")
	req := archiveCreateRequest{FromSource: "source1", Paths: []string{"/public/sample.txt"}, Destination: "/public/docs.zip", DeleteAfter: true}
	call := func(h handleFunc, body any, want int) {
		t.Helper()
		code, reason := callTrash(t, user, h, http.MethodPost, "/api/resources/archive", "", body)
		if code != want {
			t.Errorf("status %v want %v: %s", code, want, reason)
		}
	}
	// A saved legacy preference must never remove files, even for administrators.
	user.Permissions.Delete = false
	call(archiveCreateHandler, req, 403)
	user.Permissions.Delete = true
	call(archiveCreateHandler, req, 400)
	requireBytes(t, filepath.Join(root, "sample.txt"), "synthetic archive bytes")
	req.DeleteAfter = false
	idx.Config.ReadOnly = true
	call(archiveCreateHandler, req, 403)
	idx.Config.ReadOnly = false
	call(archiveCreateHandler, req, 200)
	call(archiveCreateHandler, req, 409)
	dest := filepath.Join(root, "out")
	if err := os.Mkdir(dest, 0755); err != nil {
		t.Fatal(err)
	}
	extract := unarchiveRequest{FromSource: "source1", Path: req.Destination, Destination: "/public/out", DeleteAfter: true}
	user.Permissions.Delete = false
	call(unarchiveHandler, extract, 403)
	user.Permissions.Delete = true
	idx.Config.ReadOnly = true
	call(unarchiveHandler, extract, 403)
	extract.DeleteAfter = false
	call(unarchiveHandler, extract, 403)
	idx.Config.ReadOnly = false
	extract.DeleteAfter = true
	call(unarchiveHandler, extract, 400)
	extract.DeleteAfter = false
	call(unarchiveHandler, extract, 200)
	requireBytes(t, filepath.Join(dest, "sample.txt"), "synthetic archive bytes")
	if _, err := os.Stat(filepath.Join(root, "docs.zip")); err != nil {
		t.Fatalf("missing archive: %v", err)
	}
}

func writeSyntheticArchive(t *testing.T, filename string, names ...string) {
	t.Helper()
	f, err := os.Create(filename)
	if err != nil {
		t.Fatal(err)
	}
	const text = "new contents"
	if strings.HasSuffix(filename, "zip") {
		w := zip.NewWriter(f)
		for _, n := range names {
			dst, createErr := w.Create(n)
			if createErr != nil {
				t.Fatal(createErr)
			}
			if _, err = io.WriteString(dst, text); err != nil {
				t.Fatal(err)
			}
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		g := gzip.NewWriter(f)
		w := tar.NewWriter(g)
		for _, n := range names {
			if err = w.WriteHeader(&tar.Header{Name: n, Size: int64(len(text)), Mode: 0644, Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err = io.WriteString(w, text); err != nil {
				t.Fatal(err)
			}
		}
		if err = errors.Join(w.Close(), g.Close()); err != nil {
			t.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveConflictKeepsWholeDestination(t *testing.T) {
	src, user, _ := createTrashFixture(t)
	root := filepath.Join(src, "public")
	for _, ext := range []string{".zip", ".tar.gz"} {
		t.Run(ext, func(t *testing.T) {
			archive := "docs" + ext
			writeSyntheticArchive(t, filepath.Join(root, archive), "a.txt", "sample.txt")
			req := unarchiveRequest{FromSource: "source1", Path: "/public/" + archive, Destination: "/public"}
			code, msg := callTrash(t, user, unarchiveHandler, http.MethodPost, "/api/resources/unarchive", "", req)
			if code != 409 {
				t.Errorf("status %d %s", code, msg)
			}
			if _, err := os.Stat(filepath.Join(root, "a.txt")); !os.IsNotExist(err) {
				t.Error("partial extraction after name conflict")
			}
			requireBytes(t, filepath.Join(root, "sample.txt"), "synthetic archive bytes")
		})
	}
}

func TestArchiveInterruptedWriteDoesNotPublish(t *testing.T) {
	root, user, _ := createTrashFixture(t)
	user.Permissions.Download = true
	req := archiveCreateRequest{FromSource: "source1", Paths: []string{"/public/sample.txt", "/public/absent.txt"}, Destination: "/public/incomplete.zip"}
	code, _ := callTrash(t, user, archiveCreateHandler, http.MethodPost, "/api/resources/archive", "", req)
	if code < 400 {
		t.Fatalf("accepted incomplete archive: %v", code)
	}
	if _, err := os.Stat(filepath.Join(root, "public", "incomplete.zip")); !os.IsNotExist(err) {
		t.Error("published invalid archive")
	}
	requireBytes(t, filepath.Join(root, "public", "sample.txt"), "synthetic archive bytes")
}
