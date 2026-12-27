package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	auditdb "github.com/gtsteffaniak/filebrowser/backend/database/audit"
	dbshare "github.com/gtsteffaniak/filebrowser/backend/database/share"
	"github.com/gtsteffaniak/filebrowser/backend/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/preview"
	"github.com/gtsteffaniak/filebrowser/backend/trash"
)

func TestChangeFeedTracksRecycleRestorePurgeAndRestrictsReaders(t *testing.T) {
	source, user, id := createTrashFixture(t)
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", user.Username)
	admin := saveAPITokenTestUser(t, "audit-test-admin", source, users.Permissions{Admin: true, Api: true, Browse: true, Delete: true, Create: true})
	status, _ := callTrash(t, user, trashPostHandler, http.MethodPost, "/api/trash", "", trashRequest{Source: "source1", Path: "/public/sample.txt", OperationID: id})
	if status != 200 {
		t.Fatal(status)
	}
	other := *user
	other.Username = "unassigned-reader"
	status, _ = callTrash(t, &other, fileChangesHandler, http.MethodGet, "/api/changes?source=source1&root=/public&after=0", "", nil)
	if status != 403 {
		t.Fatalf("unassigned reader: %d", status)
	}
	status, body := callTrash(t, user, fileChangesHandler, http.MethodGet, "/api/changes?source=source1&root=/public&after=0", "", nil)
	if status != 200 || !strings.Contains(body, "file.trash") || !strings.Contains(body, id) {
		t.Fatalf("%d %s", status, body)
	}
	status, body = callTrash(t, user, fileChangesHandler, http.MethodGet, "/api/changes?source=source1&root=/unrelated&after=0", "", nil)
	if strings.Contains(body, "sample.txt") {
		t.Fatalf("outside requested root: %d %s", status, body)
	}
	denied := *user
	denied.Permissions.Browse = false
	status, _ = callTrash(t, &denied, fileChangesHandler, http.MethodGet, "/api/changes?source=source1&root=/public&after=0", "", nil)
	if status != 403 {
		t.Fatal(status)
	}
	status, _ = callTrash(t, admin, trashPurgeHandler, http.MethodPost, "/api/trash/purge", "", trashPurgeRequest{Source: "source1", IDs: []string{id}})
	if status != 200 {
		t.Fatal(status)
	}
	status, body = callTrash(t, admin, fileChangesHandler, http.MethodGet, "/api/changes?source=source1&root=/public&after=0", "", nil)
	if status != 200 || strings.Contains(body, "file.purge") || !strings.Contains(body, "file.trash") {
		t.Fatalf("only the original recycle changed the live path: %d %s", status, body)
	}
	prev, global := config.Auth, settings.Config.Auth
	t.Cleanup(func() { config.Auth = prev; settings.Config.Auth = global })
	settings.Config.Auth.Key = "synthetic-knowledge-audit-query-test-key"
	config.Auth.Key = settings.Config.Auth.Key
	config.Auth.Methods.NoAuth = false
	ordinary := saveAPITokenTestUser(t, "audit-view-user", source, users.Permissions{Api: true, Browse: true})
	for _, tc := range []struct {
		person *users.User
		perms  string
		status int
	}{
		{admin, "admin,browse,api", 200}, {ordinary, "browse", 403}, {admin, "browse", 403},
	} {
		token, _ := issuePermissionContractToken(t, tc.person, "audit-view-"+tc.perms, tc.perms)
		req := httptest.NewRequest(http.MethodGet, "/api/audit?path=/public&action=file.purge", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		withAdmin(auditQueryHandler)(w, req)
		if w.Code != tc.status || (w.Code == 200 && (!strings.Contains(w.Body.String(), "sample.txt") || !strings.Contains(w.Body.String(), "file.purge"))) {
			t.Fatalf("audit permission/filter %d, expected %d", w.Code, tc.status)
		}
	}

}

func TestUploadRenameReplaceDeleteFeed(t *testing.T) {
	if err := preview.StartPreviewGenerator(1, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	source, _, _ := createTrashFixture(t)
	user := saveAPITokenTestUser(t, "journal-writer", source, users.Permissions{Create: true, Modify: true, Delete: true, Browse: true})
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", user.Username)
	old := "/public/自然香9%长粒香米#1.txt"
	dest := "/public/皇宗图.txt"
	q := url.Values{"path": {old}, "source": {"source1"}}
	// Upload raw bytes and replace the same path, as the local web client does.
	for _, body := range []string{"first", "second"} {
		if body == "second" {
			q.Set("override", "true")
		}
		req := httptest.NewRequest("POST", "/api/resources?"+q.Encode(), strings.NewReader(body))
		status, err := resourcePostHandler(httptest.NewRecorder(), req, &requestContext{user: user})
		if err != nil || status != 200 {
			t.Fatalf("upload %d %v", status, err)
		}
	}
	request := MoveCopyRequest{Action: "move", Items: []MoveCopyItem{{FromSource: "source1", FromPath: old, ToSource: "source1", ToPath: dest}}}
	status, body := callTrash(t, user, resourcePatchHandler, "PATCH", "/api/resources", "", request)
	if status != 200 {
		t.Fatalf("move %d %s", status, body)
	}
	q.Set("path", dest)
	status, body = callTrash(t, user, resourceDeleteHandler, "DELETE", "/api/resources?"+q.Encode(), "", nil)
	if status != 200 {
		t.Fatalf("delete %d %s", status, body)
	}
	status, body = callTrash(t, user, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&after=0", "", nil)
	var page struct {
		Items  []visibleChange
		Cursor uint64
		Epoch  string
	}
	if status != 200 || json.Unmarshal([]byte(body), &page) != nil || len(page.Items) != 4 {
		t.Fatalf("changes %d %s", status, body)
	}
	if page.Items[0].Action != "file.upload" || page.Items[0].Path != old || page.Items[1].Action != "file.modify" ||
		page.Items[2].Path != old || page.Items[2].Target != dest || page.Items[3].Action != "file.delete" || page.Epoch == "" {
		t.Fatalf("incomplete file events: %+v", page.Items)
	}
	status, body = callTrash(t, user, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&after=0&epoch=expired", "", nil)
	if status != 409 {
		t.Fatalf("old journal not detected: %d %s", status, body)
	}
}

func TestMoveIncludesOnlyAuthorizedCounterpartOfSelectedDirectory(t *testing.T) {
	if preview.GetService() == nil {
		if err := preview.StartPreviewGenerator(1, t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	source, _, _ := createTrashFixture(t)
	user := saveAPITokenTestUser(t, "knowledge-reader", source, users.Permissions{Browse: true, Modify: true, Create: true, Delete: true})
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", user.Username)
	move := MoveCopyRequest{Action: "move", Items: []MoveCopyItem{{FromSource: "source1", FromPath: "/public/sample.txt", ToSource: "source1", ToPath: "/archive-report.txt"}}}
	status, body := callTrash(t, user, resourcePatchHandler, "PATCH", "/api/resources", "", move)
	if status != 200 || !strings.Contains(body, "succeeded") {
		t.Fatal(status, body)
	}
	query := "/api/changes?source=source1&root=/public&after=0"
	read := func(url string) []visibleChange {
		t.Helper()
		code, result := callTrash(t, user, fileChangesHandler, "GET", url, "", nil)
		var page struct{ Items []visibleChange }
		if code != 200 || json.Unmarshal([]byte(result), &page) != nil {
			t.Fatal(code, result)
		}
		return page.Items
	}
	if items := read(query); len(items) != 1 || items[0].Target != "" {
		t.Fatal(items)
	}
	if items := read(query + "&related_root=/archive-report.txt"); len(items) != 1 || items[0].Target != "/archive-report.txt" {
		t.Fatal(items)
	}
	if items := read("/api/changes?source=source1&root=/unrelated&related_root=/public&after=0"); len(items) != 0 {
		t.Fatal(items)
	}
	if err := store.Access.DenyUser(source, "/archive-report.txt", user.Username); err != nil {
		t.Fatal(err)
	}
	if items := read(query + "&related_root=/archive-report.txt"); len(items) != 1 || items[0].Target != "" {
		t.Fatal(items)
	}
}

func TestChangeFeedFrozenWindowAndFilteredPages(t *testing.T) {
	_, u, _ := createTrashFixture(t)
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", u.Username)
	ctx := &requestContext{user: u}
	appendAction := func(action, p string) {
		t.Helper()
		if err := auditMutation(ctx, auditdb.Action(action), "source1", p, "", "", "", func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	for range 200 {
		appendAction("file.upload", "/elsewhere/image.jpg")
	}
	appendAction("file.mkdir", "/public/photos")
	appendAction("file.download", "/public/private-download")
	appendAction("file.upload", "/public/chosen")
	appendAction("file.modify", "/public/later")

	type entry struct {
		Action    string    `json:"action"`
		Cursor    uint64    `json:"cursor"`
		Timestamp time.Time `json:"timestamp"`
		Path      string    `json:"path"`
	}
	type changes struct {
		Items   []entry `json:"items"`
		Cursor  uint64  `json:"cursor"`
		HasMore bool    `json:"has_more"`
	}
	url := "/api/changes?source=source1&root=/public"
	read := func(suffix string, want int) changes {
		t.Helper()
		status, body := callTrash(t, u, fileChangesHandler, "GET", url+suffix, "", nil)
		var page changes
		if status != want || (want == 200 && json.Unmarshal([]byte(body), &page) != nil) {
			t.Fatalf("read %s got %d, %s", suffix, status, body)
		}
		if strings.Contains(body, "elsewhere") || strings.Contains(body, u.Username) {
			t.Fatal("reader received details outside its scope")
		}
		return page
	}
	first := read("&after=0&until=203", 200)
	if len(first.Items) != 0 || first.Cursor != 200 || !first.HasMore {
		t.Fatal(first)
	}
	last := read("&after=200&until=203", 200)
	if last.Cursor != 203 || last.HasMore || len(last.Items) != 2 || last.Items[0].Cursor != 201 ||
		last.Items[1].Cursor != 203 || last.Items[1].Timestamp.IsZero() || last.Items[1].Path != "/public/chosen" {
		t.Fatalf("unexpected fixed window %+v", last)
	}
	next := read("&after=203", 200)
	if len(next.Items) != 1 || next.Items[0].Path != "/public/later" || next.Cursor != 204 {
		t.Fatal(next)
	}
	read("&after=201&until=205", http.StatusConflict)
	read("&after=201&until=200", http.StatusConflict)
	read("&after=1&until=bad", http.StatusBadRequest)
	read("&after=1&until=2&until=3", http.StatusBadRequest)
	equal := read("&after=200&until=200", 200)
	if len(equal.Items) != 0 || equal.HasMore || equal.Cursor != 200 {
		t.Fatal(equal)
	}
}

func TestOperationCorrelationDoesNotGrantAccessOrChangeResults(t *testing.T) {
	if preview.GetService() == nil {
		if err := preview.StartPreviewGenerator(1, t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	source, _, _ := createTrashFixture(t)
	previous, global := config.Auth, settings.Config.Auth
	t.Cleanup(func() { config.Auth = previous; settings.Config.Auth = global })
	settings.Config.Auth.Key = "synthetic-file-change-operation"
	config.Auth.Key = settings.Config.Auth.Key
	config.Auth.Methods.NoAuth = false
	writer := saveAPITokenTestUser(t, "business-tool", source, users.Permissions{Api: true, Browse: true, Create: true, Modify: true})
	reader := saveAPITokenTestUser(t, "business-reader", source, users.Permissions{Browse: true, Download: true})
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", reader.Username)
	token, _ := issuePermissionContractToken(t, writer, "upload-audit", "browse,create,modify")
	readonly, _ := issuePermissionContractToken(t, writer, "read-audit", "browse")
	post := func(header, auth, filename string, want int) {
		t.Helper()
		request := httptest.NewRequest("POST", "/api/resources?source=source1&path=/public/"+filename, strings.NewReader("upload"))
		request.Header.Set("Authorization", "Bearer "+auth)
		request.Header.Set("X-CF-Operation", header)
		w := httptest.NewRecorder()
		withUser(auditRejected("file.upload", resourcePostHandler))(w, request)
		if w.Code != want {
			t.Fatalf("upload got %d want %d", w.Code, want)
		}
	}
	op := strings.Repeat("c", 64)
	post(op, readonly, "denied", http.StatusForbidden)
	post(op, token, "ok", http.StatusOK)
	post("invalid-value", token, "second", http.StatusOK)
	status, body := callTrash(t, reader, fileChangesHandler, "GET", "/api/changes?root=/public&source=source1&after=0", "", nil)
	if status != 200 || strings.Count(body, op) != 1 || strings.Contains(body, "invalid-value") ||
		strings.Contains(body, "denied") || strings.Contains(body, writer.Username) || !strings.Contains(body, "second") {
		t.Fatal(status, body)
	}
	events, err := store.Audit.ListTerminal(10)
	if err != nil || len(events) != 3 || events[0].Result != auditdb.ResultDenied || events[0].Path != "/public/denied" {
		t.Fatal("admin cannot distinguish denied upload", err, len(events))
	}
}

func TestChangeFeedArchiveWithoutExplicitSourceAndOtherUploadEntrypoints(t *testing.T) {
	source, _, _ := createTrashFixture(t)
	config.Auth.Key = t.Name()
	if preview.GetService() == nil {
		if err := preview.StartPreviewGenerator(1, t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	writer := saveAPITokenTestUser(t, "authorized-employee", source, users.Permissions{Browse: true, Create: true, Modify: true, Download: true})
	user := saveAPITokenTestUser(t, "journal-reader", source, users.Permissions{Browse: true, Download: true})
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", user.Username)
	config.Server.BaseURL = "/"
	shared := &dbshare.Link{
		Hash: "synthetic-upload", UserID: writer.ID,
		CommonShare: dbshare.CommonShare{Source: source, Path: "/public", ShareType: "upload", AllowCreate: true},
	}
	if err := store.Share.Save(shared); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /resources", withHashFile(publicUploadHandler))
	web := httptest.NewRecorder()
	mux.ServeHTTP(web, httptest.NewRequest("POST", "/resources?hash=synthetic-upload&path=/photo.txt", strings.NewReader("photo")))
	if web.Code != 200 {
		t.Fatal("share upload", web.Code)
	}

	// Keep the existing WebDAV write-permission requirement. The uploader
	// has no Delete right and must not gain it through this route.
	ctx := &requestContext{user: writer}
	dav := httptest.NewRequest("PUT", "/dav/source1/public/copy.txt", strings.NewReader("from network share"))
	dav.SetPathValue("source", "source1")
	dav.SetPathValue("path", "/public/copy.txt")
	res := httptest.NewRecorder()
	if code, _ := webDAVHandler(res, dav, ctx); code != http.StatusForbidden {
		t.Fatalf("insufficient WebDAV permissions returned %d", code)
	}
	davWriter := saveAPITokenTestUser(t, "dav-user", source, users.Permissions{Browse: true, Create: true, Modify: true, Delete: true, Download: true})
	ctx = &requestContext{user: davWriter}
	res = httptest.NewRecorder()
	if code, err := webDAVHandler(res, dav, ctx); err != nil || code >= 400 || res.Code >= 400 {
		t.Fatal("WebDAV upload", code, res.Code, err)
	}

	edit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("verified correction")) // loopback OnlyOffice document
	}))
	defer edit.Close()
	config.Integrations.OnlyOffice.Url = edit.URL
	info := &OnlyOfficeCallback{Status: onlyOfficeStatusForceSaveWhileDocumentStillOpen, URL: edit.URL + "/file"}
	req := httptest.NewRequest(http.MethodPost, "/?source=source1&path=/public/sample.txt", nil)
	res = httptest.NewRecorder()
	if _, err := processOnlyOfficeCallback(res, req, &requestContext{user: writer}, info); err != nil || !strings.Contains(res.Body.String(), `"error":0`) {
		t.Fatal("editor callback", res.Body.String(), err)
	}

	archive := archiveCreateRequest{FromSource: "source1", Paths: []string{"/public/sample.txt"}, Destination: "/public/photos.zip"}
	if code, body := callTrash(t, writer, archiveCreateHandler, "POST", "/api/resources/archive", "", archive); code != 200 {
		t.Fatal("create", code, body)
	}
	if code, body := callTrash(t, writer, resourcePostHandler, "POST", "/api/resources?source=source1&path=/public/result&isDir=true", "", nil); code != 200 {
		t.Fatal("mkdir", code, body)
	}
	extract := unarchiveRequest{FromSource: "source1", Path: "/public/photos.zip", Destination: "/public/result"}
	if code, body := callTrash(t, writer, unarchiveHandler, "POST", "/api/resources/unarchive", "", extract); code != 200 {
		t.Fatal("extract", code, body)
	}
	code, body := callTrash(t, user, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&after=0", "", nil)
	for _, want := range []string{"file.upload", "photo.txt", "copy.txt", "onlyoffice.save", "archive.create", "file.mkdir", "archive.extract"} {
		if code != 200 || !strings.Contains(body, want) || strings.Contains(body, shared.Hash) || strings.Contains(body, writer.Username) {
			t.Fatal("unexpected scoped changes", want, code, body)
		}
	}
}

func TestChangeFeedVisibilityTracksScopeAndDoesNotExposeExcludedDirectories(t *testing.T) {
	source, reader, _ := createTrashFixture(t)
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", reader.Username)
	head := func() string {
		code, body := callTrash(t, reader, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&head=true", "", nil)
		var response struct {
			Visibility string `json:"visibility"`
		}
		if code != 200 || json.Unmarshal([]byte(body), &response) != nil || len(response.Visibility) != 64 {
			t.Fatalf("missing directory permission identity: %d %s", code, body)
		}
		return response.Visibility
	}
	before := head()
	if err := store.Access.DenyUser(source, "/public/private", reader.Username); err != nil {
		t.Fatal(err)
	}
	if head() == before {
		t.Fatal("a previous snapshot cannot be reused after child permission changes")
	}
	if err := auditMutation(&requestContext{user: reader}, "file.move", "source1", "/public/sample.txt", "source1", "/public/private/hidden.txt", "", func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	_, body := callTrash(t, reader, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&after=0", "", nil)
	if strings.Contains(body, "hidden") || !strings.Contains(body, "sample.txt") {
		t.Fatal(body)
	}
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", "")
	if code, _ := callTrash(t, reader, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&head=true", "", nil); code != 403 {
		t.Fatal(code)
	}
}

func TestBackupActivityDoesNotReportRemovalOfTheCurrentPath(t *testing.T) {
	for _, scenario := range []string{"manual", "retention", "restore", "recycle-retention", "recycle-restore"} {
		t.Run(scenario, func(t *testing.T) {
			action, recycled := strings.CutPrefix(scenario, "recycle-")
			root, user, id := createTrashFixture(t)
			user.Permissions.Admin = true
			name := "public/sample.txt"
			s, err := trash.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			entry := trash.Item{OperationID: id, Source: "source1", OriginalPath: name, Actor: user.Username, ActorID: user.ID}
			if recycled {
				_, err = s.Trash(entry)
			} else if before, statErr := os.Stat(filepath.Join(root, name)); statErr != nil {
				err = statErr
			} else {
				err = s.PreserveReplacement(entry, before)
			}
			if err == nil {
				_, err = s.SetRetentionPolicy(true, 1, time.Now())
			}
			s.Close()
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(root, name), []byte("current"), 0600); err != nil {
				t.Fatal(err)
			}
			want := auditdb.ActionFilePurge
			switch action {
			case "manual":
				_, err = purgeTrashItem(indexing.GetIndex("source1"), "", &requestContext{user: user}, id)
			case "retention":
				err = cleanTrashSource(context.Background(), root, time.Now().Add(48*time.Hour))
			case "restore":
				want = auditdb.ActionFileRestore
				req := trashRequest{Source: "source1", Path: "/public/old.txt", RestoreOperationID: "restore-prior-copy"}
				if code, msg := callTrash(t, user, trashRestoreHandler, "POST", "/api/trash/"+id+"/restore", id, req); code != 200 {
					t.Fatal(code, msg)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := store.Audit.Changes(context.Background(), 0, 100)
			if err != nil || len(raw.Events) != 1 || raw.Events[0].Action != want || raw.Events[0].Path != "/"+name || raw.Events[0].Result != auditdb.ResultSuccess {
				t.Fatal("backup lifecycle must still be audited", err)
			}
			code, body := callTrash(t, user, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&after=0", "", nil)
			var page struct {
				Items  []visibleChange
				Cursor uint64
			}
			if code != 200 || json.Unmarshal([]byte(body), &page) != nil || page.Cursor != raw.Cursor {
				t.Fatal(code, body)
			}
			if action == "restore" {
				if len(page.Items) != 1 || page.Items[0].Target != "/public/old.txt" || page.Items[0].Path != "" {
					t.Fatal(body)
				}
			} else if len(page.Items) != 0 {
				t.Fatal(body)
			}
			requireBytes(t, filepath.Join(root, name), "current")
		})
	}
}

func TestHiddenDirectoryMembersStayRecoverableOutsideMaterialChanges(t *testing.T) {
	root, user, id := createTrashFixture(t)
	user.Permissions.Admin = true
	dir := filepath.Join(root, "public", "old")
	if e := os.MkdirAll(filepath.Join(dir, ".hidden"), 0700); e != nil {
		t.Fatal(e)
	}
	for _, child := range []string{".DS_Store", ".hidden/notes", "visible.txt"} {
		if e := os.WriteFile(filepath.Join(dir, child), []byte("example"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	// Assign deterministic timestamps to freshly created fixture directories.
	for _, dirName := range []string{filepath.Join(dir, ".hidden"), dir} {
		stamp := time.Unix(1700000000, 0)
		if e := os.Chtimes(dirName, stamp, stamp); e != nil {
			t.Fatal(e)
		}
	}
	request := directoryTrashRequest{Source: "source1", Path: "/public/old", OperationID: id, Snapshot: previewFolder(t, user, "/public/old")}
	if code, body := callTrash(t, user, directoryTrashPost, "POST", "/api/trash/directories", "", request); code != 200 {
		t.Fatal(code, body)
	}
	code, body := callTrash(t, user, fileChangesHandler, "GET", "/api/changes?source=source1&root=/public&after=0", "", nil)
	var page struct {
		Items  []visibleChange
		Cursor uint64
	}
	if code != 200 || json.Unmarshal([]byte(body), &page) != nil || page.Cursor != 5 || len(page.Items) != 2 || strings.Contains(body, ".DS_Store") || strings.Contains(body, ".hidden") || !strings.Contains(body, "visible.txt") {
		t.Fatalf("material changes %d %s", code, body)
	}
	code, body = callTrash(t, user, trashListHandler, "GET", "/api/trash?source=source1", "", nil)
	if code != 200 || !strings.Contains(body, ".DS_Store") || !strings.Contains(body, ".hidden") {
		t.Fatal("hidden files not recoverable")
	}
}
