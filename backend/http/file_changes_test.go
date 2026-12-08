package http

import (
	"encoding/json"
	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/preview"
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
	if status != 200 || !strings.Contains(body, "file.purge") {
		t.Fatalf("%d %s", status, body)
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
		if w.Code != tc.status || (w.Code == 200 && !strings.Contains(w.Body.String(), "sample.txt")) {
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
