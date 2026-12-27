package http

import (
	"encoding/json"
	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	dbshare "github.com/gtsteffaniak/filebrowser/backend/database/share"
	"github.com/gtsteffaniak/filebrowser/backend/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/trash"
)

func previewFolder(t *testing.T, user *users.User, folder string) string {
	t.Helper()
	code, body := callTrash(t, user, directoryTrashPreview, "GET", "/api/trash/directories/preview?source=source1&path="+url.QueryEscape(folder), "", nil)
	var p struct{ Snapshot string }
	if code != 200 || json.Unmarshal([]byte(body), &p) != nil || len(p.Snapshot) != 64 {
		t.Fatalf("preview %d %s", code, body)
	}
	return p.Snapshot
}

func TestDirectoryRecycleUsesSingleFileJournals(t *testing.T) {
	base, user, id := createTrashFixture(t)
	target := filepath.Join(base, "public", "details")
	if err := os.MkdirAll(filepath.Join(target, "child"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "child", "a.txt"), []byte("batch"), 0644); err != nil {
		t.Fatal(err)
	}
	user.Permissions.Admin = true
	preview := previewFolder(t, user, "/public/details")
	request := map[string]string{"source": "source1", "path": "/public/details", "snapshot": preview, "operation_id": id}
	post := func(want int) string {
		t.Helper()
		status, body := callTrash(t, user, directoryTrashPost, "POST", "/api/trash/directories", "", request)
		if status != want {
			t.Fatalf("status=%d want=%d %s", status, want, body)
		}
		return body
	}
	if err := os.WriteFile(filepath.Join(target, "new.txt"), []byte("late"), 0644); err != nil {
		t.Fatal(err)
	}
	post(409)
	requireBytes(t, filepath.Join(target, "child", "a.txt"), "batch")
	request["snapshot"] = previewFolder(t, user, "/public/details")
	user.Permissions.Admin = false
	post(403)
	user.Permissions.Admin = true
	user.Permissions.Delete = false
	post(403)
	user.Permissions.Delete = true
	result := post(200)
	if !strings.Contains(result, `"moved":2`) || !strings.Contains(result, `"state":"trashed"`) {
		t.Fatal(result)
	}
	if _, e := os.Stat(target); !os.IsNotExist(e) {
		t.Fatal("directory shell remained", e)
	}
	if err := os.Mkdir(target, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "new.txt"), []byte("unrelated"), 0644); err != nil {
		t.Fatal(err)
	}
	if post(200) != result {
		t.Fatal("replay lost original receipt")
	}
	requireBytes(t, filepath.Join(target, "new.txt"), "unrelated")
	code, receipt := callTrash(t, user, directoryTrashGet, "GET", "/api/trash/directories/"+id+"?source=source1", id, nil)
	if code != 200 || receipt != result {
		t.Fatalf("readback %d %s", code, receipt)
	}
	s, err := trash.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := s.IDs()
	if err != nil || len(ids) != 2 {
		t.Fatal(ids, err)
	}
	var child string
	for _, op := range ids {
		item, e := s.Get(op)
		if e != nil || item.State != "trashed" {
			t.Fatal("missing file record", e)
		}
		if strings.HasSuffix(item.OriginalPath, "child/a.txt") {
			child = op
		}
	}
	s.Close()
	recovery := map[string]any{"source": "source1", "path": "/public/details/child/a.txt", "restore_operation_id": "restore-with-parents", "create_parents": true}
	code, body := callTrash(t, user, trashRestoreHandler, "POST", "/api/trash/"+child+"/restore", child, recovery)
	if code != 200 {
		t.Fatal(code, body)
	}
	requireBytes(t, filepath.Join(target, "child", "a.txt"), "batch")
	code, body = callTrash(t, user, trashListHandler, "GET", "/api/trash?source=source1&state=trashed", "", nil)
	if code != 200 || !strings.Contains(body, `"total":1`) || strings.Contains(body, child) {
		t.Fatal(code, body)
	}
	code, body = callTrash(t, user, trashListHandler, "GET", "/api/trash?source=source1&state=restored", "", nil)
	if code != 200 || !strings.Contains(body, `"total":1`) || !strings.Contains(body, child) {
		t.Fatal(code, body)
	}
}

func TestDirectoryRecycleGuardsAndEmptyShell(t *testing.T) {
	root, user, id := createTrashFixture(t)
	user.Permissions.Admin = true
	for _, folder := range []string{"/", "/.filebrowser-trash", "/机器人工作区", "/originals", "/public/sample.txt"} {
		status, _ := callTrash(t, user, directoryTrashPreview, "GET", "/api/trash/directories/preview?source=source1&path="+url.QueryEscape(folder), "", nil)
		if status < 400 {
			t.Fatal("unsupported preview", folder)
		}
	}
	dir := filepath.Join(root, "public", "empty")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	snapshot := previewFolder(t, user, "/public/empty")
	req := map[string]string{"source": "source1", "path": "/public/empty", "operation_id": id, "snapshot": snapshot}
	idx := indexing.GetIndex("source1")
	idx.Config.ReadOnly = true
	if code, _ := callTrash(t, user, directoryTrashPost, http.MethodPost, "/api/trash/directories", "", req); code != 403 {
		t.Fatal(code)
	}
	idx.Config.ReadOnly = false
	if code, _ := callTrash(t, user, directoryTrashPost, http.MethodPost, "/api/trash/directories", "", req); code != 200 {
		t.Fatal(code)
	}
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatal("empty directory remained", e)
	}
	if err := store.Access.DenyUser(root, "/public/sample.txt", user.Username); err != nil {
		t.Fatal(err)
	}
	if code, _ := callTrash(t, user, directoryTrashPreview, "GET", "/api/trash/directories/preview?source=source1&path=/public", "", nil); code == 200 {
		t.Fatal("accepted denied descendant")
	}
	requireBytes(t, filepath.Join(root, "public", "sample.txt"), "synthetic archive bytes")
}

func TestArchiveOriginalMustReturnToSameVerifiedPath(t *testing.T) {
	// Use the actual managed source. An enterprise folder of the same name is ordinary data.
	const source = "wechat-originals"
	root := setupNamedResourceTestEnv(t, source)
	user := saveAPITokenTestUser(t, "archive-service", root, users.Permissions{Browse: true, Delete: true, Create: true})
	const id = "archive-original-0001"
	dir := filepath.Join(root, "originals")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file_001"), []byte("immutable"), 0644); err != nil {
		t.Fatal(err)
	}
	code, _ := callTrash(t, user, trashPostHandler, "POST", "/api/trash", "", trashRequest{Source: source, Path: "/originals/file_001", OperationID: id})
	if code != 200 {
		t.Fatal(code)
	}
	restore := trashRequest{Source: source, Path: "/public/other.txt", RestoreOperationID: "restore-locked-original"}
	if code, _ = callTrash(t, user, trashRestoreHandler, "POST", "/api/trash/"+id+"/restore", id, restore); code != 403 {
		t.Fatal(code)
	}
	restore.Path = "/originals/file_001"
	code, body := callTrash(t, user, trashRestoreHandler, "POST", "/api/trash/"+id+"/restore", id, restore)
	if code != 200 {
		t.Fatal(code, body)
	}
	requireBytes(t, filepath.Join(dir, "file_001"), "immutable")
}

func TestFolderPermissionsIntersectAndFollowRevocation(t *testing.T) {
	base, _, _ := createTrashFixture(t)
	previous, previousCfg := settings.Config.Auth, config.Auth
	t.Cleanup(func() { settings.Config.Auth = previous; config.Auth = previousCfg })
	settings.Config.Auth.Key = t.Name()
	config.Auth.Key = settings.Config.Auth.Key
	config.Auth.Methods.NoAuth = false
	user := saveAPITokenTestUser(t, "folder-administrator", base, users.Permissions{Admin: true, Api: true, Delete: true, Browse: true})
	narrow, _ := issuePermissionContractToken(t, user, "recycle-only", "delete,browse")
	granted, _ := issuePermissionContractToken(t, user, "folder-access", "admin,delete,browse,api")
	api := http.NewServeMux()
	registerTrashRoutes(api)
	check := func(token string, expected int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/trash/directories/preview?source=source1&path=/public", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, r)
		if response.Code != expected {
			t.Fatalf("wanted %d got %d", expected, response.Code)
		}
	}
	check(narrow, 403)
	check(granted, 200)
	updateAPITokenTestUserPermissions(t, user, users.Permissions{Api: true, Delete: true, Browse: true})
	check(granted, 403)
}

func TestEnterpriseOriginalsCanBeRecycledAndRestoredElsewhere(t *testing.T) {
	root, user, id := createTrashFixture(t)
	user.Permissions.Admin = true
	target := "/public/商品A/Originals"
	folder := filepath.Join(root, filepath.FromSlash(target))
	if err := os.MkdirAll(folder, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "main.png"), []byte("product"), 0600); err != nil {
		t.Fatal(err)
	}
	req := directoryTrashRequest{Source: "source1", Path: target, OperationID: id, Snapshot: previewFolder(t, user, target)}
	if code, body := callTrash(t, user, directoryTrashPost, "POST", "/api/trash/directories", "", req); code != 200 {
		t.Fatal(code, body)
	}
	code, body := callTrash(t, user, trashListHandler, "GET", "/api/trash?source=source1&state=trashed", "", nil)
	var page trashListResponse
	if code != 200 || json.Unmarshal([]byte(body), &page) != nil || len(page.Items) != 1 || page.Items[0].OriginalOnly {
		t.Fatal(code, body)
	}
	child := page.Items[0].OperationID
	restore := trashRequest{Source: "source1", Path: "/public/重建目录/main-2.png", CreateParents: true, RestoreOperationID: "restore-product-001"}
	if code, body = callTrash(t, user, trashRestoreHandler, "POST", "/api/trash/"+child+"/restore", child, restore); code != 200 {
		t.Fatal(code, body)
	}
	requireBytes(t, filepath.Join(root, "public", "重建目录", "main-2.png"), "product")
}

func TestDirectoryRecycleRevokesOnlyConfirmedSubtreeSharesOnce(t *testing.T) {
	root, user, id := createTrashFixture(t)
	user.Permissions.Admin = true
	add := func(hash, src, name string) {
		t.Helper()
		if err := store.Share.Save(&dbshare.Link{Hash: hash, UserID: user.ID, CommonShare: dbshare.CommonShare{Source: src, Path: name}}); err != nil {
			t.Fatal(err)
		}
	}
	add("folder-link", root, "/public/")
	add("child-link", root, "/public/sample.txt")
	add("old-sub-link", root, "/public/sub/")
	add("sister", root, "/public-2/")
	add("another-source", root+"-other", "/public/")
	add("ancestor", root, "/")
	stale, err := store.Share.GetByHash("child-link")
	if err != nil {
		t.Fatal(err)
	}
	req := directoryTrashRequest{Source: "source1", Path: "/public", OperationID: id, Snapshot: previewFolder(t, user, "/public")}
	post := func(expected int) {
		t.Helper()
		code, body := callTrash(t, user, directoryTrashPost, "POST", "/api/trash/directories", "", req)
		if code != expected {
			t.Fatal(code, body)
		}
	}
	check := func(hash string, found bool) {
		t.Helper()
		_, readErr := store.Share.GetByHash(hash)
		if (readErr == nil) != found {
			t.Errorf("%s presence expected %t, got %v", hash, found, readErr)
		}
	}
	if err = os.WriteFile(filepath.Join(root, "public", "late"), []byte("late"), 0600); err != nil {
		t.Fatal(err)
	}
	post(409)
	check("folder-link", true)
	check("child-link", true)
	req.Snapshot = previewFolder(t, user, "/public")
	post(200)
	store.Share.LoadShareCacheFromDB()
	for _, h := range []string{"folder-link", "child-link", "old-sub-link"} {
		check(h, false)
	}
	for _, h := range []string{"sister", "ancestor", "another-source"} {
		check(h, true)
	}
	if store.Share.SaveDownloads(stale) == nil {
		t.Error("old download reactivated the recycled link")
	}
	if err = os.Mkdir(filepath.Join(root, "public"), 0700); err != nil {
		t.Fatal(err)
	}
	add("fresh", root, "/public/")
	post(200)
	check("fresh", true)
}
