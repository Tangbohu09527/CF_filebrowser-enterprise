package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/database/users"
)

func TestDirectShareUsesCurrentScopedOriginal(t *testing.T) {
	source := setupResourcePutTestEnv(t)
	h := newPermissionShareSecurityHarness(t, source)
	owner := h.newOwner(t, "report-owner", users.Permissions{Api: true, Browse: true, Download: true, Share: true})
	owner.Scopes = []users.SourceScope{{Name: source, Scope: "/public"}}
	if err := store.Users.Update(owner, true, "Scopes"); err != nil {
		t.Fatal(err)
	}
	writer, _ := issuePermissionContractToken(t, owner, "report-share", "browse,download,share")
	reader, _ := issuePermissionContractToken(t, owner, "report-reader", "browse,download")
	direct := func(credential, path string, want int) DirectDownloadResponse {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/share/direct?source=source1&path="+url.QueryEscape(path), nil)
		request.Header.Set("Authorization", "Bearer "+credential)
		out := httptest.NewRecorder()
		withPermShare(shareDirectDownloadHandler)(out, request)
		if out.Code != want {
			t.Fatalf("direct share %q: got %d, want %d", path, out.Code, want)
		}
		var result DirectDownloadResponse
		if want == http.StatusOK {
			if err := json.Unmarshal(out.Body.Bytes(), &result); err != nil || result.Hash == "" {
				t.Fatal("missing share result", err)
			}
		}
		return result
	}

	// The share path, like the ordinary download path, is relative to /public.
	// The file must be usable immediately, before the directory index refresh.
	direct(reader, "/allowed.txt", http.StatusForbidden)
	created := direct(writer, "/allowed.txt", http.StatusOK)
	download := h.download(created.Hash, "/")
	if download.Code != http.StatusOK || download.Body.String() != "permission-share-allowed-child" {
		t.Fatalf("incorrect file for scoped share, status %d", download.Code)
	}
	direct(writer, "/allowed", http.StatusBadRequest)
	if err := store.Access.DenyUser(source, "/public/allowed.txt", owner.Username); err != nil {
		t.Fatal(err)
	}
	direct(writer, "/allowed.txt", http.StatusForbidden)
	if h.download(created.Hash, "/").Code == http.StatusOK {
		t.Fatal("revoked file remained downloadable")
	}
}
