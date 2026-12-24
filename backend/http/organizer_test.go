package http

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/auth"
	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	dbshare "github.com/gtsteffaniak/filebrowser/backend/database/share"
	"github.com/gtsteffaniak/filebrowser/backend/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
)

type organizerFixture struct {
	user                                  *users.User
	dir, old, minimal, write, share, both string
	mux                                   *http.ServeMux
}

func newOrganizerFixture(t *testing.T) *organizerFixture {
	t.Helper()
	dir, _, _ := createTrashFixture(t)
	prev, global := config.Auth, settings.Config.Auth
	t.Cleanup(func() { config.Auth = prev; settings.Config.Auth = global })
	settings.Config.Auth.Key = "synthetic-isolated-organizer"
	config.Auth.Key = settings.Config.Auth.Key
	config.Auth.Methods.NoAuth = false
	user := &users.User{
		Username: "test-dedicated", StrictScopes: true,
		Scopes:      []users.SourceScope{{Name: dir, Scope: "/"}},
		Permissions: users.Permissions{Api: true, Browse: true, Download: true},
	}
	if err := store.Users.Save(user, false, false); err != nil {
		t.Fatal(err)
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /users", withUser(userGetHandler))
	m.HandleFunc("POST /resources", withUser(auditRejected("file.upload", resourcePostHandler)))
	m.HandleFunc("PUT /resources", withUser(auditRejected("file.modify", resourcePutHandler)))
	m.HandleFunc("DELETE /resources", withUser(auditRejected("file.delete", resourceDeleteHandler)))
	m.HandleFunc("PATCH /resources", withUser(resourcePatchHandler))
	m.HandleFunc("GET /share/direct", withUser(shareDirectDownloadHandler))
	m.HandleFunc("GET /changes", withUser(fileChangesHandler))
	registerTrashRoutes(m)
	f := &organizerFixture{user: user, dir: dir, mux: m}
	f.old, _ = issuePermissionContractToken(t, user, "before", "browse,download")
	f.minimal, _ = issuePermissionContractTokenWithMode(t, user, "stateful", "", true)
	f.grant(t, true, true)
	if err := store.Access.AllowUser(dir, "/public", user.Username); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FILEBROWSER_KNOWLEDGE_READER", user.Username)
	f.write, _ = issuePermissionContractToken(t, user, "organize", "browse,download,fileOrganize")
	f.share, _ = issuePermissionContractToken(t, user, "direct", "browse,download,shareDirect")
	f.both, _ = issuePermissionContractToken(t, user, "both", "browse,download,fileOrganize,shareDirect")
	return f
}

func (f *organizerFixture) grant(t *testing.T, write, share bool) {
	t.Helper()
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"fileOrganize":%t,"shareDirect":%t}`, write, share)), &f.user.Permissions); err != nil {
		t.Fatal(err)
	}
	if err := store.Users.Update(f.user, true, "Permissions"); err != nil {
		t.Fatal(err)
	}
}

func TestOrganizerDirectoryCheckOnly(t *testing.T) {
	f := newOrganizerFixture(t)
	url := "/users?id=self&capabilities=true&source=source1&target=/public/new/file.pdf&target=/other/a.pdf"
	for _, test := range []struct {
		credential string
		allowed    bool
	}{{f.old, false}, {f.write, true}, {f.minimal, false}, {f.share, true}} {
		raw := f.request(t, test.credential, "GET", url, "", "", 200)
		var reply struct{ FileCapabilities struct{ Allowed []bool } }
		if err := json.Unmarshal([]byte(raw), &reply); err != nil {
			t.Fatal(err)
		}
		grants := reply.FileCapabilities.Allowed
		if len(grants) != 2 || grants[0] != test.allowed || grants[1] {
			t.Fatalf("unexpected directory grants: %v", grants)
		}
	}
	if _, err := os.Stat(filepath.Join(f.dir, "public", "new")); !os.IsNotExist(err) {
		t.Fatal("probe wrote to disk")
	}
	if err := store.Access.DenyUser(f.dir, "/public/new", f.user.Username); err != nil {
		t.Fatal(err)
	}
	if body := f.request(t, f.both, "GET", url, "", "", 200); !strings.Contains(body, `"allowed":[false,false]`) {
		t.Fatal("new ACL not applied")
	}
}

func fileVersion(value string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(value))) }

func (f *organizerFixture) request(t *testing.T, auth, method, target, body, hash string, want int) string {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+auth)
	req.Header.Set("X-CF-Operation", fileVersion(target))
	req.Header.Set("X-CF-SHA256", hash)
	out := httptest.NewRecorder()
	f.mux.ServeHTTP(out, req)
	if out.Code != want {
		t.Fatalf("%s %s: got %d, want %d", method, target, out.Code, want)
	}
	return out.Body.String()
}

const orgFile = "?source=source1&path=/public/sample.txt"
const orgBody = "synthetic archive bytes"

func TestOrganizerTokenIntersection(t *testing.T) {
	f := newOrganizerFixture(t)
	verify := func(credential string, write, share bool) {
		t.Helper()
		body := f.request(t, credential, "GET", "/users?id=self&capabilities=true", "", "", 200)
		var info struct {
			FileCapabilities struct {
				Version               int
				Read, Organize, Share bool
			}
		}
		if err := json.Unmarshal([]byte(body), &info); err != nil {
			t.Fatal(err)
		}
		caps := info.FileCapabilities
		if caps.Version != 1 || !caps.Read || caps.Organize != write || caps.Share != share || strings.Contains(body, credential) {
			t.Fatalf("invalid effective capabilities: %+v", caps)
		}
	}
	verify(f.old, false, false)
	verify(f.minimal, false, false)
	web, _, err := auth.MakeSignedTokenAPI(f.user, "WEB_TOKEN_test", time.Hour, f.user.Permissions, false)
	if err != nil {
		t.Fatal(err)
	}
	verify(web, false, false)
	unregistered, _, err := auth.MakeSignedTokenAPI(f.user, "unregistered", time.Hour, users.Permissions{Browse: true, Download: true, FileOrganize: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	verify(unregistered, false, false)
	verify(f.write, true, false)
	verify(f.share, false, true)
	verify(f.both, true, true)
	if body := f.request(t, f.both, "GET", "/users?id=self", "", "", 200); strings.Contains(body, "fileCapabilities") {
		t.Fatal("unexpected self response")
	}
	for _, token := range []string{f.old, f.minimal, f.share} {
		f.request(t, token, "POST", "/resources?source=source1&path=/public/test.txt", "new", fileVersion("new"), 403)
	}
	for _, token := range []string{f.old, f.minimal, f.write} {
		f.request(t, token, "GET", "/share/direct"+orgFile, "", fileVersion(orgBody), 403)
	}
	for _, verb := range []string{"PUT", "DELETE"} {
		f.request(t, f.both, verb, "/resources"+orgFile, "", fileVersion(orgBody), 403)
	}
	f.grant(t, false, true)
	verify(f.both, false, true)
	f.request(t, f.both, "POST", "/resources?source=source1&path=/public/c.txt", "test", fileVersion("test"), 403)
	f.grant(t, true, false)
	verify(f.both, true, false)
	f.request(t, f.both, "GET", "/share/direct"+orgFile, "", fileVersion(orgBody), 403)
}

func TestOrganizerCopyFromReadOnlyFolder(t *testing.T) {
	f := newOrganizerFixture(t)
	inbox := filepath.Join(f.dir, "inbox")
	if err := os.Mkdir(inbox, 0755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(inbox, "sample.txt")
	if err := os.WriteFile(src, []byte(orgBody), 0644); err != nil {
		t.Fatal(err)
	}
	transfer := func(action, dst string, status int) {
		t.Helper()
		msg := fmt.Sprintf(`{"action":%q,"items":[{"fromSource":"source1","toSource":"source1","fromPath":"/inbox/sample.txt","toPath":%q}]}`, action, dst)
		f.request(t, f.write, "PATCH", "/resources", msg, fileVersion(orgBody), status)
	}
	transfer("move", "/public/moved.txt", 403)
	transfer("copy", "/inbox/not-allowed.txt", 403)
	transfer("copy", "/public/duplicate.txt", 200)
	for _, filename := range []string{src, filepath.Join(f.dir, "public", "duplicate.txt")} {
		if raw, err := os.ReadFile(filename); err != nil || string(raw) != orgBody {
			t.Fatal("copy did not preserve the source and destination")
		}
	}
	if err := store.Access.DenyUser(f.dir, "/inbox", f.user.Username); err != nil {
		t.Fatal(err)
	}
	transfer("copy", "/public/restricted.txt", 403)
}

func TestOrganizerMovePreservesSeparateShareForHistoricalCopy(t *testing.T) {
	f := newOrganizerFixture(t)
	const old = "/public/sample.txt"
	const history = "/history" + old
	for id, filename := range map[string]string{"current": old, "previous": history} {
		link := &dbshare.Link{
			Hash: id, UserID: f.user.ID,
			CommonShare: dbshare.CommonShare{Source: f.dir, Path: filename, QuickDownload: true},
		}
		if err := store.Share.Save(link); err != nil {
			t.Fatal(err)
		}
	}
	const body = `{"action":"rename","items":[{"fromSource":"source1","toSource":"source1","fromPath":"/public/sample.txt","toPath":"/public/document.txt"}]}`
	f.request(t, f.write, "PATCH", "/resources", body, fileVersion(orgBody), 200)
	for id, filename := range map[string]string{"current": "/public/document.txt", "previous": history} {
		link, err := store.Share.GetByHash(id)
		if err != nil || strings.TrimSuffix(link.Path, "/") != filename {
			t.Fatal("wrong target for", id)
		}
	}
}

func TestOrganizerMaterialFiles(t *testing.T) {
	f := newOrganizerFixture(t)
	req := func(method, target, body, content string, status int) string {
		t.Helper()
		return f.request(t, f.write, method, target, body, fileVersion(content), status)
	}
	const create = "/resources?source=source1&path=/public/new"
	req("POST", create+"&isDir=true", "", "", 200)
	req("POST", create+"/a.pdf", "abc", "wrong", 409)
	req("POST", create+"/a.pdf", "abc", "abc", 200)
	req("POST", create+"/a.pdf", "changed", "changed", 409)
	req("POST", "/resources?source=source1&path=/outside", "new", "new", 403)
	move := func(action, from, to, content string, want int) {
		t.Helper()
		msg := fmt.Sprintf(`{"action":%q,"items":[{"fromSource":"source1","toSource":"source1","fromPath":%q,"toPath":%q}]}`, action, from, to)
		req("PATCH", "/resources", msg, content, want)
	}
	const sample = "/public/sample.txt"
	move("copy", sample, "/public/new/copy.txt", "older", 409)
	move("copy", sample, "/public/new/copy.txt", orgBody, 200)
	move("move", sample, "/public/new/a.pdf", orgBody, 409)
	move("move", sample, "/public/new/b.txt", orgBody, 200)
	move("rename", "/public/new/b.txt", "/public/new/c.txt", orgBody, 200)
	for name, expected := range map[string]string{"a.pdf": "abc", "c.txt": orgBody, "copy.txt": orgBody} {
		got, err := os.ReadFile(filepath.Join(f.dir, "public", "new", name))
		if err != nil || string(got) != expected {
			t.Fatal("wrong file", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(f.dir, "public", "sample.txt")); !os.IsNotExist(err) {
		t.Fatal("old location remained")
	}
	changes := req("GET", "/changes?root=/public&source=source1&after=0", "", "", 200)
	for _, name := range []string{"a.pdf", "b.txt", "c.txt", "copy.txt"} {
		if !strings.Contains(changes, name) {
			t.Fatal("missing change", name)
		}
	}
	idx := indexing.GetIndex("source1")
	idx.Config.ReadOnly = true
	req("POST", create+"/d.txt", "a", "a", 403)
}

func TestOrganizerRecycleOwnerOnly(t *testing.T) {
	f := newOrganizerFixture(t)
	const id = "trash-organized-test-0033"
	const payload = `{"source":"source1","path":"/public/sample.txt","operation_id":"` + id + `"}`
	const result = "/trash/" + id + "?source=source1"
	for _, token := range []string{f.old, f.minimal, f.share} {
		f.request(t, token, "POST", "/trash", payload, fileVersion(orgBody), 403)
	}
	f.request(t, f.write, "POST", "/trash", payload, fileVersion("old"), 409)
	f.request(t, f.write, "POST", "/trash", payload, fileVersion(orgBody), 200)
	f.request(t, f.write, "POST", "/trash", payload, fileVersion("old"), 409)
	f.request(t, f.write, "POST", "/trash", payload, fileVersion(orgBody), 200)
	body := f.request(t, f.write, "GET", result, "", "", 200)
	if !strings.Contains(body, fileVersion(orgBody)) || !strings.Contains(body, `"state":"trashed"`) {
		t.Fatal("missing recycle receipt")
	}
	f.request(t, f.write, "GET", "/trash?source=source1", "", "", 403)
	f.request(t, f.write, "GET", result+"&restore_operation_id=restore-organized-test-0999", "", "", 403)
	f.request(t, f.write, "POST", "/trash/"+id+"/restore", `{"source":"source1","path":"/public/sample.txt","restore_operation_id":"restore-organized-test-0999"}`, "", 403)
	f.request(t, f.both, "GET", "/trash/purge/preview?source=source1", "", "", 403)
	if err := store.Access.DenyUser(f.dir, "/public/sample.txt", f.user.Username); err != nil {
		t.Fatal(err)
	}
	f.request(t, f.write, "GET", result, "", "", 403)
}

func TestOrganizerDownloadOnly(t *testing.T) {
	f := newOrganizerFixture(t)
	h := newPermissionShareSecurityHarness(t, f.dir)
	settings.Config.Auth.Key = "synthetic-isolated-organizer"
	config.Auth.Key = settings.Config.Auth.Key
	f.mux.HandleFunc("POST /share", withPermShare(sharePostHandler))
	f.request(t, f.both, "POST", "/share", `{"path":"/public/sample.txt","allowCreate":true}`, "", 403)
	const url = "/share/direct" + orgFile
	f.request(t, f.share, "GET", url+"&duration=240", "", fileVersion(orgBody), 400)
	f.request(t, f.share, "GET", url, "", fileVersion("old"), 409)
	result := f.request(t, f.share, "GET", url, "", fileVersion(orgBody), 200)
	var detail DirectDownloadResponse
	if err := json.Unmarshal([]byte(result), &detail); err != nil || detail.Hash == "" {
		t.Fatal("missing download link")
	}
	if body := h.download(detail.Hash, "/"); body.Code != 200 || body.Body.String() != orgBody {
		t.Fatalf("bad download %d", body.Code)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "public", "sample.txt"), []byte("different file"), 0644); err != nil {
		t.Fatal(err)
	}
	if h.download(detail.Hash, "/").Code == 200 {
		t.Fatal("download link exposed a later replacement")
	}
	if err := os.WriteFile(filepath.Join(f.dir, "public", "sample.txt"), []byte(orgBody), 0644); err != nil {
		t.Fatal(err)
	}
	f.grant(t, true, false)
	if h.download(detail.Hash, "/").Code == 200 {
		t.Fatal("download survived account revocation")
	}
}

func TestOrganizerGuardsAndScopes(t *testing.T) {
	f := newOrganizerFixture(t)
	user := *f.user
	user.StrictScopes = false
	if store.Users.Update(&user, true, "StrictScopes") == nil {
		t.Fatal("restricted scope removed")
	}
	user.StrictScopes = true
	user.Permissions.Modify = true
	if store.Users.Update(&user, true, "Permissions") == nil {
		t.Fatal("unrestricted editing allowed")
	}
	user.Permissions = f.user.Permissions
	user.Scopes = append([]users.SourceScope{}, user.Scopes...)
	user.Scopes = append(user.Scopes, user.Scopes[0])
	if store.Users.Update(&user, true, "Scopes") == nil {
		t.Fatal("extra source")
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/token?days=1&name=unsafe&permissions=browse,download,fileOrganize,api", nil)
	if code, _ := createApiTokenHandler(httptest.NewRecorder(), req, &requestContext{user: f.user}); code != 400 {
		t.Fatal("token can issue more tokens")
	}
	if err := store.Access.DenyUser(f.dir, "/public/denied", f.user.Username); err != nil {
		t.Fatal(err)
	}
	if err := store.Access.AllowUser(f.dir, "/", f.user.Username); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/public/denied", "/manual.txt"} {
		f.request(t, f.write, "POST", "/resources?source=source1&path="+target, "new", fileVersion("new"), 403)
	}
	for _, target := range []string{"/public/denied", "/manual.txt"} {
		raw := fmt.Sprintf(`{"action":"move","items":[{"fromSource":"source1","toSource":"source1","fromPath":"/public/sample.txt","toPath":%q}]}`, target)
		f.request(t, f.both, "PATCH", "/resources", raw, fileVersion(orgBody), 403)
	}
	f.request(t, f.write, "POST", "/resources"+orgFile+"&override=true", "new", fileVersion("new"), 400)
	f.request(t, f.write, "POST", "/resources"+orgFile, "new", "", 400)
	f.request(t, f.write, "PATCH", "/resources", `{"action":"move","items":[{},{}]}`, fileVersion(orgBody), 400)
	f.request(t, f.write, "PATCH", "/resources", `{"action":"copy","overwrite":true,"items":[{}]}`, fileVersion(orgBody), 400)
	if data, err := os.ReadFile(filepath.Join(f.dir, "public", "sample.txt")); err != nil || string(data) != orgBody {
		t.Fatal("protected file lost")
	}
}
