package http

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/indexing/iteminfo"
)

func TestChineseSearchScopedLimitAndIndexFailure(t *testing.T) {
	base, user, _ := createTrashFixture(t)
	prev, old := config.Server.MinSearchLength, indexing.DefaultSearchResults
	t.Cleanup(func() { config.Server.MinSearchLength = prev; indexing.DefaultSearchResults = old })
	config.Server.MinSearchLength = 3
	indexing.DefaultSearchResults = 2
	db := indexing.GetIndexDB()
	// This fixture disables background scans. The test populates the index directly.
	idx := indexing.GetIndex("source1")
	idx.Config.ResolvedRules.IndexingDisabled = false
	for i, dir := range []string{"public", "public", "public", "public", "archive"} {
		name := fmt.Sprintf("皇宗大米主图-%d.png", i)
		full := "/" + dir + "/" + name
		if e := db.InsertItem("source1", full, &iteminfo.FileInfo{Path: full, ItemInfo: iteminfo.ItemInfo{Name: name, Type: "image/png", ModTime: time.Now(), Size: 7}}); e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			if e := store.Access.DenyUser(base, full, user.Username); e != nil {
				t.Fatal(e)
			}
		}
	}
	call := func(params url.Values, status int) (string, []indexing.SearchResult) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/tools/search?"+params.Encode(), nil)
		req.Header.Set("SessionId", t.Name())
		w := httptest.NewRecorder()
		code, err := searchHandler(w, req, &requestContext{user: user})
		if code == 0 {
			code = w.Code
		}
		if code != status {
			t.Fatalf("query %v: %d %v want %d", params, code, err, status)
		}
		var rows []indexing.SearchResult
		if code == 200 {
			if json.Unmarshal(w.Body.Bytes(), &rows) != nil || rows == nil {
				t.Fatalf("incompatible response %s", w.Body.String())
			}
		}
		return w.Header().Get("X-Search-Truncated"), rows
	}
	q := url.Values{"scope": {"source1:/public/"}}
	for _, term := range []string{"米", "皇宗", "主图"} {
		q.Set("query", term)
		more, rows := call(q, 200)
		if more != "true" || len(rows) != 2 {
			t.Errorf("missing cap warning: %v %v", more, rows)
		}
		for _, row := range rows {
			if strings.Contains(row.Path, "-0.") || strings.Contains(row.Path, "-4.") || strings.Contains(row.Path, "public/") {
				t.Fatal("out of scope or hidden result", row)
			}
		}
	}
	q.Del("query")
	q["terms"] = []string{"图", "皇宗"}
	q.Set("termJoin", "and")
	call(q, 200)
	q.Set("terms", "xy")
	call(q, 400)
	q.Set("terms", "不存在")
	if more, rows := call(q, 200); len(rows) != 0 || more != "" {
		t.Fatal("empty match has wrong metadata", rows)
	}
	// Folder names containing glob syntax remain literal in scoped searches.
	filename := "/public/[files]/主图.jpg"
	if err := db.InsertItem("source1", filename, &iteminfo.FileInfo{Path: filename, ItemInfo: iteminfo.ItemInfo{Name: "主图.jpg", Type: "image/jpeg", ModTime: time.Now(), Size: 10}}); err != nil {
		t.Fatal(err)
	}
	q.Set("terms", "主图")
	q.Set("scope", "source1:/public/[files]/")
	if _, rows := call(q, 200); len(rows) != 1 || rows[0].Path != "主图.jpg" {
		t.Fatal(rows)
	}
	idx.Config.ResolvedRules.IndexingDisabled = true
	call(q, 503)
	idx.Config.ResolvedRules.IndexingDisabled = false
	// Simulate an unavailable table in the isolated test database.
	if _, e := db.Exec("ALTER TABLE index_items RENAME TO unavailable_index"); e != nil {
		t.Fatal(e)
	}
	call(q, 503)
}

func TestInlineSearchDatesSurviveEmptyParameters(t *testing.T) {
	_, user, _ := createTrashFixture(t)
	idx := indexing.GetIndex("source1")
	idx.Config.ResolvedRules.IndexingDisabled = false
	for _, year := range []int{2024, 2025, 2026} {
		name := fmt.Sprintf("报告%d.pdf", year)
		filename := "/public/" + name
		meta := iteminfo.ItemInfo{Name: name, Type: "application/pdf", ModTime: time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC), Size: 10}
		if err := indexing.GetIndexDB().InsertItem("source1", filename, &iteminfo.FileInfo{Path: filename, ItemInfo: meta}); err != nil {
			t.Fatal(err)
		}
	}
	inline := "type:newerThan=2025-01-01 type:olderThan=2026-01-01 报告"
	assertRows := func(label string, rows []*indexing.SearchResult, expected int) {
		t.Helper()
		if len(rows) != expected {
			t.Errorf("%s matched %d instead of %d", label, len(rows), expected)
			return
		}
		for _, row := range rows {
			if strings.Contains(row.Path, "2026") || expected == 1 && !strings.Contains(row.Path, "2025") {
				t.Errorf("%s: wrong interval %s", label, row.Path)
			}
		}
	}
	assertRows("legacy", idx.Search(inline, "/public/", "", false, 10, 0, 0, false), 1)
	assertRows("multi", indexing.SearchMultiSources(inline, []string{"source1"}, map[string]string{"source1": "/public/"}, "", false, 10, 0, 0, false), 1)
	q := url.Values{"source": {"source1"}, "scope": {"/public/"}, "query": {inline}}
	for _, c := range []struct {
		label string
		newer string
		count int
	}{{"inline", "", 1}, {"picker overrides lower only", "1704067200", 2}} {
		q.Set("newerThan", c.newer)
		req := httptest.NewRequest("GET", "/api/tools/search?"+q.Encode(), nil)
		w := httptest.NewRecorder()
		if code, err := searchHandler(w, req, &requestContext{user: user}); err != nil || code >= 400 {
			t.Fatal(code, err)
		}
		var rows []*indexing.SearchResult
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		assertRows(c.label, rows, c.count)
	}
}
