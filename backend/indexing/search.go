package indexing

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
	dbsql "github.com/gtsteffaniak/filebrowser/backend/database/sql"
	"github.com/gtsteffaniak/filebrowser/backend/indexing/iteminfo"
	"github.com/gtsteffaniak/go-cache/cache"
)

var SearchResultsCache = cache.NewCache[[]string](15 * time.Second)

var (
	sessionInProgress    sync.Map
	DefaultSearchResults = 100
)

type SearchResult struct {
	Path       string `json:"path"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Modified   string `json:"modified,omitempty"`
	HasPreview bool   `json:"hasPreview"`
	Source     string `json:"source"`
}

// Search retains the legacy convenience signature. The HTTP boundary uses
// SearchQuery.Run so index failures can never be reported as an empty list.
func (idx *Index) Search(search, scope, sourceSession string, largest bool, limit int, olderThanUnix, newerThanUnix int64, useWildcard bool) []*SearchResult {
	q := SearchQuery{Options: iteminfo.ParseSearch(search), Sources: []string{idx.Name}, Scopes: map[string]string{idx.Name: scope}, Session: sourceSession, Largest: largest, Limit: limit, Wildcard: useWildcard}
	q.SetDateBounds(olderThanUnix, newerThanUnix)
	rows, _ := q.run(idx.db)
	return rows
}

type SearchQuery struct {
	Options  iteminfo.SearchOptions
	Sources  []string
	Scopes   map[string]string
	Session  string
	Largest  bool
	Limit    int
	Wildcard bool
	Visible  func(*SearchResult) bool
}

// Explicit dates from the picker override only the bounds the user supplied.
// Zero is the existing sentinel for an absent query parameter.
func (q *SearchQuery) SetDateBounds(older, newer int64) {
	if older > 0 {
		q.Options.ModifiedOlderThan = older
	}
	if newer > 0 {
		q.Options.ModifiedNewerThan = newer
	}
}

var ErrSearchSuperseded = errors.New("search superseded")

func (q SearchQuery) Run() ([]*SearchResult, error) { return q.run(GetIndexDB()) }

func (q SearchQuery) run(db *dbsql.IndexDB) ([]*SearchResult, error) {
	if db == nil || len(q.Sources) == 0 {
		return nil, errors.New("search index unavailable")
	}
	// A unique pointer prevents an older request from deleting a newer one.
	ticket := new(byte)
	if q.Session != "" {
		sessionInProgress.Store(q.Session, ticket)
		defer sessionInProgress.CompareAndDelete(q.Session, ticket)
	}
	scopes := make(map[string]string, len(q.Sources))
	for _, source := range q.Sources {
		scopes[source] = utils.AddTrailingSlashIfNotExists(q.Scopes[source])
	}
	if q.Largest && len(q.Options.Terms) == 0 {
		q.Options.Terms = []string{""}
	}
	patterns := nameGlobPatternsForSearch(q.Options, q.Wildcard, q.Largest)
	rows, err := db.SearchItemsMultiSource(q.Sources, scopes, q.Largest, patterns, q.Wildcard && q.Options.MatchAllTerms)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]*SearchResult, 0)
	for rows.Next() {
		if q.Session != "" {
			if active, _ := sessionInProgress.Load(q.Session); active != ticket {
				return nil, ErrSearchSuperseded
			}
		}
		var source, filename, name, kind string
		var size, modified int64
		var dir, preview bool
		if err = rows.Scan(&source, &filename, &name, &size, &modified, &kind, &dir, &preview); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(filename, scopes[source]) || utils.IsReservedStoragePath(filename) {
			continue
		}
		item := iteminfo.ItemInfo{Name: name, Size: size, ModTime: time.Unix(modified, 0), Type: kind, HasPreview: preview}
		if !itemMatchesSearchFilters(item, dir, q.Options, q.Largest, q.Wildcard, patterns) {
			continue
		}
		if dir {
			kind = "directory"
		}
		hit := &SearchResult{Path: filename, Type: kind, Size: size, Modified: item.ModTime.Format(time.RFC3339), HasPreview: preview, Source: source}
		if q.Visible != nil && !q.Visible(hit) {
			continue
		}
		results = append(results, hit)
		if q.Limit > 0 && len(results) >= q.Limit {
			break
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	if !q.Largest {
		sort.Slice(results, func(i, j int) bool {
			a, b := results[i], results[j]
			if x, y := strings.Count(a.Path, "/"), strings.Count(b.Path, "/"); x != y {
				return x < y
			}
			if a.Source != b.Source {
				return a.Source < b.Source
			}
			return a.Path < b.Path
		})
	}
	return results, nil
}

func itemMatchesSearchFilters(item iteminfo.ItemInfo, isDir bool, searchOptions iteminfo.SearchOptions, largest, useWildcard bool, nameGlobPatterns []string) bool {
	if largest {
		largerThan := int64(searchOptions.LargerThan) * 1024 * 1024
		sizeMatches := largerThan == 0 || item.Size > largerThan
		dirCondition, hasDirCondition := searchOptions.Conditions["dir"]
		var typeMatches bool
		if isDir {
			typeMatches = hasDirCondition && dirCondition
		} else {
			typeMatches = !hasDirCondition || (hasDirCondition && !dirCondition)
		}
		dateMatches := searchDateMatches(item.ModTime.Unix(), searchOptions)
		return sizeMatches && typeMatches && dateMatches
	}
	if useWildcard && len(nameGlobPatterns) > 0 {
		return item.MatchesSearchAuxiliaryFilters(searchOptions)
	}
	if searchOptions.MatchAllTerms {
		sawNonempty := false
		for _, searchTerm := range searchOptions.Terms {
			if searchTerm == "" {
				continue
			}
			sawNonempty = true
			if !item.ContainsSearchTerm(searchTerm, searchOptions) {
				return false
			}
		}
		return sawNonempty
	}
	for _, searchTerm := range searchOptions.Terms {
		if searchTerm == "" {
			continue
		}
		if item.ContainsSearchTerm(searchTerm, searchOptions) {
			return true
		}
	}
	return false
}

// nameGlobPatternsForSearch builds non-empty parsed terms for SQLite name GLOB OR clauses.
func nameGlobPatternsForSearch(opts iteminfo.SearchOptions, useWildcard, largest bool) []string {
	if largest || !useWildcard || len(opts.Terms) == 0 {
		return nil
	}
	var patterns []string
	for _, t := range opts.Terms {
		if t != "" {
			patterns = append(patterns, t)
		}
	}
	if len(patterns) == 0 {
		return nil
	}
	return patterns
}

func searchDateMatches(modUnix int64, opts iteminfo.SearchOptions) bool {
	if opts.ModifiedNewerThan > 0 && modUnix < opts.ModifiedNewerThan {
		return false
	}
	if opts.ModifiedOlderThan > 0 && modUnix >= opts.ModifiedOlderThan {
		return false
	}
	return true
}

// SearchMultiSources retains the existing non-HTTP helper.
func SearchMultiSources(search string, sources []string, sourceScopes map[string]string, sourceSession string, largest bool, limit int, olderThanUnix, newerThanUnix int64, useWildcard bool) []*SearchResult {
	q := SearchQuery{Options: iteminfo.ParseSearch(search), Sources: sources, Scopes: sourceScopes, Session: sourceSession, Largest: largest, Limit: limit, Wildcard: useWildcard}
	q.SetDateBounds(olderThanUnix, newerThanUnix)
	rows, _ := q.Run()
	return rows
}
