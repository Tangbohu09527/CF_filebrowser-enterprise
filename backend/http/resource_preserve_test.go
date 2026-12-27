package http

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/preview"
	"github.com/gtsteffaniak/filebrowser/backend/trash"
)

func TestWebTransfersKeepBothVersions(t *testing.T) {
	for _, action := range []string{"copy", "move", "rename"} {
		t.Run(action, func(t *testing.T) {
			src, user, _ := createTrashFixture(t)
			if preview.GetService() == nil {
				if err := preview.StartPreviewGenerator(1, t.TempDir()); err != nil {
					t.Fatal(err)
				}
			}
			user.Permissions.Modify = true
			dest := filepath.Join(src, "public", "dest.txt")
			if err := os.WriteFile(dest, []byte("employee version"), 0644); err != nil {
				t.Fatal(err)
			}
			req := MoveCopyRequest{Action: action, Items: []MoveCopyItem{{FromSource: "source1", FromPath: "/public/sample.txt", ToSource: "source1", ToPath: "/public/dest.txt"}}}
			call := func(want int) MoveCopyResponse {
				t.Helper()
				code, body := callTrash(t, user, resourcePatchHandler, http.MethodPatch, "/api/resources", "", req)
				var resp MoveCopyResponse
				if err := json.Unmarshal([]byte(body), &resp); err != nil || code != want {
					t.Fatalf("got %d want %d: %v, %s", code, want, err, body)
				}
				return resp
			}
			rejected := call(409)
			if len(rejected.Failed) != 1 || len(rejected.Succeeded) != 0 {
				t.Fatal("unconfirmed replacement succeeded")
			}
			requireBytes(t, dest, "employee version")
			requireBytes(t, filepath.Join(src, "public", "sample.txt"), "synthetic archive bytes")

			req.Rename = true
			renamed := call(200)
			if len(renamed.Succeeded) != 1 || renamed.Succeeded[0].ToPath != "/public/dest(1).txt" {
				t.Fatalf("missing actual name: %+v", renamed)
			}
			requireBytes(t, dest, "employee version")
			requireBytes(t, filepath.Join(src, "public", "dest(1).txt"), "synthetic archive bytes")
			req.Items[0].FromPath = "/public/dest(1).txt"
			req.Rename = false
			req.Overwrite = true
			call(200)
			requireBytes(t, dest, "synthetic archive bytes")
			s, err := trash.Open(src)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ids, err := s.IDs()
			if err != nil || len(ids) != 1 {
				t.Fatal("old version not recoverable", ids, err)
			}
			item, err := s.Restore(ids[0], "restore-previous-version", "public/old.txt", user.ID, user.Username)
			if err != nil || item.State != "restored" {
				t.Fatal(err)
			}
			requireBytes(t, filepath.Join(src, "public", "old.txt"), "employee version")
		})
	}
}

func TestWebDirectoryCopyDoesNotMergeOrOverwrite(t *testing.T) {
	root, user, _ := createTrashFixture(t)
	user.Permissions.Modify = true
	for _, dir := range []string{"existing", "source"} {
		p := filepath.Join(root, "public", dir)
		if e := os.Mkdir(p, 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(p, "a"), []byte(dir), 0644); e != nil {
			t.Fatal(e)
		}
	}
	req := MoveCopyRequest{Action: "copy", Items: []MoveCopyItem{{FromSource: "source1", FromPath: "/public/source", ToSource: "source1", ToPath: "/public/existing"}}}
	for _, overwrite := range []bool{false, true} {
		req.Overwrite = overwrite
		code, body := callTrash(t, user, resourcePatchHandler, "PATCH", "/api/resources", "", req)
		if code != 409 {
			t.Errorf("directory collision: %d %s", code, body)
		}
		requireBytes(t, filepath.Join(root, "public", "existing", "a"), "existing")
	}
	req.Overwrite = false
	req.Items[0].ToPath = "/public/copy"
	code, body := callTrash(t, user, resourcePatchHandler, "PATCH", "/api/resources", "", req)
	if code != 200 {
		t.Fatal(code, body)
	}
	requireBytes(t, filepath.Join(root, "public", "copy", "a"), "source")
	idx := indexing.GetIndex("source1")
	idx.Config.ReadOnly = true
	req.Action = "rename"
	req.Items[0].ToPath = "/public/moved"
	if code, _ = callTrash(t, user, resourcePatchHandler, "PATCH", "/api/resources", "", req); code == 200 {
		t.Fatal("read-only move succeeded")
	}
}

type onRead struct {
	io.Reader
	start func()
}

func (c *onRead) Read(data []byte) (int, error) {
	if c.start != nil {
		c.start()
		c.start = nil
	}
	return c.Reader.Read(data)
}

func TestUploadLosesRaceWithoutOverwriting(t *testing.T) {
	src, user, _ := createTrashFixture(t)
	for _, override := range []string{"false", "true"} {
		name := "late-" + override + ".txt"
		dest := filepath.Join(src, "public", name)
		body := &onRead{strings.NewReader("new document"), func() {
			if e := os.WriteFile(dest, []byte("another employee"), 0644); e != nil {
				t.Fatal(e)
			}
		}}
		req := httptest.NewRequest("POST", "/api/resources?source=source1&path=/public/"+name+"&override="+override, body)
		code, _ := resourcePostHandler(httptest.NewRecorder(), req, &requestContext{user: user})
		if code != 409 {
			t.Errorf("racing POST %s returned %d", override, code)
		}
		requireBytes(t, dest, "another employee")
	}
}

func TestConfirmedUploadSnapshotsPreviousFile(t *testing.T) {
	root, user, _ := createTrashFixture(t)
	user.Permissions.Modify = true
	user.Permissions.Delete = false
	if preview.GetService() == nil {
		if err := preview.StartPreviewGenerator(1, t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/resources?source=source1&path=/public/sample.txt&override=true"
	req := httptest.NewRequest("POST", path+"&isDir=true", nil)
	if code, _ := resourcePostHandler(httptest.NewRecorder(), req, &requestContext{user: user}); code != 409 {
		t.Fatalf("directory replaced file with status %d", code)
	}
	requireBytes(t, filepath.Join(root, "public", "sample.txt"), "synthetic archive bytes")
	req = httptest.NewRequest("POST", path, strings.NewReader("uploaded replacement"))
	if code, err := resourcePostHandler(httptest.NewRecorder(), req, &requestContext{user: user}); code != 200 || err != nil {
		t.Fatal(code, err)
	}
	requireBytes(t, filepath.Join(root, "public", "sample.txt"), "uploaded replacement")
	s, err := trash.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ids, err := s.IDs()
	if err != nil || len(ids) != 1 {
		t.Fatal(err, len(ids))
	}
	saved, err := s.Get(ids[0])
	if err != nil || !saved.Replacement || saved.State != "trashed" || saved.OriginalPath != "public/sample.txt" {
		t.Fatal("missing original", err)
	}
	if user.Permissions.Delete {
		t.Fatal("replacement granted delete access")
	}
}

func TestUncertainFileWriteVisibleToChangeReader(t *testing.T) {
	_, user, _ := createTrashFixture(t)
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", user.Username)
	err := auditMutation(&requestContext{user: user}, "file.upload", "source1", "/public/sample.txt", "", "", "", func() error {
		return safefile.ErrUncertain
	})
	if errToStatus(err) != 503 {
		t.Fatal(err)
	}
	code, body := callTrash(t, user, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&after=0", "", nil)
	if code != 200 || !strings.Contains(body, "sample.txt") || !strings.Contains(body, "\"uncertain\":true") {
		t.Fatal(code, body)
	}
}

func TestPartialTransferReportsEachFailureByRequestIndex(t *testing.T) {
	root, user, _ := createTrashFixture(t)
	user.Permissions.Modify = true
	req := MoveCopyRequest{Action: "copy"}
	for _, dst := range []string{"sample.txt", "a.txt", "a.txt", "b.txt"} {
		req.Items = append(req.Items, MoveCopyItem{FromSource: "source1", ToSource: "source1", FromPath: "/public/sample.txt", ToPath: "/public/" + dst})
	}
	code, body := callTrash(t, user, resourcePatchHandler, "PATCH", "/api/resources", "", req)
	var result struct {
		FailedIndexes []int
		Succeeded     []MoveCopyItem
	}
	if code != 207 || json.Unmarshal([]byte(body), &result) != nil || len(result.Succeeded) != 2 || len(result.FailedIndexes) != 2 || result.FailedIndexes[0] != 0 || result.FailedIndexes[1] != 2 {
		t.Fatal(code, body)
	}
	requireBytes(t, filepath.Join(root, "public", "b.txt"), "synthetic archive bytes")
}

func TestUploadStatusAndCancelRecheckTheSameScopedTargetAsPost(t *testing.T) {
	root, user, _ := createTrashFixture(t)
	previousKey := config.Auth.Key
	t.Cleanup(func() { config.Auth.Key = previousKey })
	config.Auth.Key = rand.Text()
	user.Scopes[0].Scope = "/public"
	const id = "75d61bbf-810e-44a9-bea7-1d02e5ca37ca"
	const target = "?source=source1&path=/pending.txt"
	call := func(action string) (int, string) {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/resources/upload-session"+target+"&action="+action, nil)
		req.Header.Set("X-File-Total-Size", "8")
		req.Header.Set("X-File-Upload-ID", id)
		w := httptest.NewRecorder()
		code, _ := resourceUploadSessionHandler(w, req, &requestContext{user: user})
		if code == 0 {
			code = w.Code
		}
		return code, w.Body.String()
	}
	req := httptest.NewRequest("POST", "/api/resources"+target, strings.NewReader("part"))
	req.Header.Set("X-File-Chunk-Offset", "0")
	req.Header.Set("X-File-Total-Size", "8")
	req.Header.Set("X-File-Upload-ID", id)
	if code, err := resourcePostHandler(httptest.NewRecorder(), req, &requestContext{user: user}); code != 200 || err != nil {
		t.Fatal(code, err)
	}
	if err := store.Access.DenyUser(root, "/public/pending.txt", user.Username); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"status", "cancel"} {
		if code, _ := call(action); code != http.StatusForbidden {
			t.Errorf("revoked scoped target returned %d on %s", code, action)
		}
	}
	if _, err := store.Access.RemoveDenyUser(root, "/public/pending.txt", user.Username); err != nil {
		t.Fatal(err)
	}
	if err := store.Access.DenyUser(root, "/pending.txt", user.Username); err != nil {
		t.Fatal(err)
	}
	if code, raw := call("status"); code != http.StatusOK || !strings.Contains(raw, `"offset":4`) {
		t.Fatalf("unrelated root rule hid or cancelled a scoped upload: %d", code)
	}
	if code, raw := call("cancel"); code != http.StatusOK || !strings.Contains(raw, `"state":"cancelled"`) {
		t.Fatalf("cannot cancel owned upload: %d", code)
	}
}
