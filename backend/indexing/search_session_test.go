package indexing

import (
	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	dbsql "github.com/gtsteffaniak/filebrowser/backend/database/sql"
	"testing"
)

func TestCompletedSearchReleasesSession(t *testing.T) {
	prev := settings.Config.Server.CacheDir
	settings.Config.Server.CacheDir = t.TempDir()
	t.Cleanup(func() { settings.Config.Server.CacheDir = prev })
	db, _, err := dbsql.NewIndexDB("session_cleanup", "OFF", 100, 8, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	idx := &Index{Source: settings.Source{Name: "synthetic"}, db: db}
	const id = "unique-employee-search"
	idx.Search("sample", "/", id, false, 10, 0, 0, false)
	if _, present := sessionInProgress.Load(id); present {
		t.Fatal("completed session retained")
	}
}
