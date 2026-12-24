package http

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/indexing/iteminfo"
)

type searchOptions struct {
	parsed        iteminfo.SearchOptions
	sources       []string
	searchScope   string
	combinedPath  map[string]string // source -> combinedPath
	sessionId     string
	largest       bool
	useWildcard   bool
	olderThanUnix int64 // optional; 0 = unset. Modified time must be strictly before this Unix second.
	newerThanUnix int64 // optional; 0 = unset. Modified time must be >= this Unix second.
}

// scopedSourcePath is one repeated "scope" query value using "sourceName:relativePath"
// (split on the first ':'). Path is relative within the user's scope for that source; an
// empty path after ':' means "/" . Example: scope=mydisk:/photos&scope=backup:/archive
type scopedSourcePath struct {
	source  string
	relPath string
}

// searchHandler handles search requests for files based on the provided query.
//
// This endpoint processes a search query, retrieves relevant file paths, and
// returns a JSON response with the search results. The search is performed
// against the file index, which is built from the root directory specified in
// the server's configuration. The results are filtered based on the user's scope.
//
// Per-source search scope (preferred for multi-source):
//
//	Repeated query parameter "scope" with the value "sourceName:relativePath",
//	split on the first colon. The path is user-relative (same as the legacy single-scope
//	path). Encode the whole value with the normal query string rules (e.g. %3A for ':' if needed).
//	Examples:
//	  ?scope=mydisk:/&scope=backup:/Photos
//	Duplicate source names: the last repeated scope for that source wins.
//
// Legacy (still supported):
//
//   - source / sources: which catalogues to search
//   - scope: a single path (no 'source:' prefix) applied only when exactly one source is specified.
//     When multiple sources are listed and no "source:path" scopes are used, each source is searched
//     from the root of the user's scope (same as before).
//
// The handler expects the following headers in the request:
// - SessionId: A unique identifier for the user's session.
//
// The request URL should include query parameters:
// - query: Structured filter prefix only, or full legacy search string when "terms" parameters are not used
// - terms: Repeated query parameter; each value is one literal search term. OR-combined by default; use termJoin=and for AND.
// - termJoin: Optional; "and" requires every term to match; any other value keeps OR semantics (default).
// - source: Source name (deprecated, use 'sources' instead)
// - sources: Comma-separated list of source names (e.g., "source1,source2") when not using scoped scope=source:path params
// - scope: Either (1) repeated "sourceName:relativePath" as above, or (2) legacy single path within user scope for a single-source search
// - olderThan: Optional Unix time in seconds; only items modified strictly before this instant
// - newerThan: Optional Unix time in seconds; only items modified on or after this instant
// - useWildcard: Optional; when true, file names are matched with SQLite GLOB (wildcards) instead of substring search. Legacy query params glob and useGlob are accepted as aliases.
//
// Example request (single source):
//
//	GET api/tools/search?query=myfile&source=mysource
//
// Example request (multiple sources with per-source folders):
//
//	GET api/tools/search?query=myfile&scope=source1:/&scope=source2:/documents
//
// Example response:
// [
//
//	{
//	    "path": "/path/to/myfile.txt",
//	    "type": "text",
//	    "source": "mysource"
//	},
//	{
//	    "path": "/path/to/mydir/",
//	    "type": "directory",
//	    "source": "mysource"
//	}
//
// ]
//
// @Summary Search Files
// @Description Searches for files matching the provided query. Returns file paths and metadata based on the user's session and scope. Supports searching across multiple sources when using the 'sources' parameter.
// @Tags Tools
// @Accept json
// @Produce json
// @Param query query string false "Filter prefix or full legacy search text (required when no terms are supplied)"
// @Param terms query []string false "Repeated: one literal search term per parameter; combined with OR unless termJoin=and"
// @Param source query string false "Source name for the desired source (deprecated, use 'sources' instead)"
// @Param sources query string false "Comma-separated source names when not using repeated scope=source:path"
// @Param scope query []string false "Repeated: either 'sourceName:relativePath' per source, or legacy single path when one source"
// @Param olderThan query int false "Unix seconds; only results modified strictly before this time"
// @Param newerThan query int false "Unix seconds; only results modified on or after this time"
// @Param useWildcard query bool false "When true, match indexed file names with SQLite GLOB (wildcard patterns)"
// @Param glob query bool false "Deprecated: alias for useWildcard"
// @Param useGlob query bool false "Deprecated: alias for useWildcard"
// @Param termJoin query string false "Optional: 'and' to require all repeated 'terms' match; default is OR"
// @Success 200 {array} indexing.SearchResult "List of search results with source field populated"
// @Failure 400 {object} map[string]string "Bad Request"
// @Header 200 {string} X-Search-Truncated "true when more authorized matches exist"
// @Failure 503 {object} HttpResponse "Index temporarily unavailable"
// @Router /api/tools/search [get]
func searchHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	if !d.user.Permissions.Browse {
		return http.StatusForbidden, fmt.Errorf("user is not allowed to browse resources")
	}

	searchOptions, err := prepSearchOptions(r, d)
	if err != nil {
		return http.StatusBadRequest, err
	}

	searchSize := indexing.DefaultSearchResults
	if searchOptions.largest {
		searchSize = 200
	}

	sources := make(map[string]*indexing.Index, len(searchOptions.sources))
	for _, source := range searchOptions.sources {
		idx := indexing.GetIndex(source)
		if idx == nil || idx.Config.Disabled || idx.Config.ResolvedRules.IndexingDisabled {
			return http.StatusServiceUnavailable, fmt.Errorf("search index unavailable")
		}
		sources[source] = idx
	}
	searchOptions.parsed.ModifiedOlderThan = searchOptions.olderThanUnix
	searchOptions.parsed.ModifiedNewerThan = searchOptions.newerThanUnix
	query := indexing.SearchQuery{
		Options: searchOptions.parsed, Sources: searchOptions.sources, Scopes: searchOptions.combinedPath,
		Session: searchOptions.sessionId, Largest: searchOptions.largest, Wildcard: searchOptions.useWildcard, Limit: searchSize + 1,
		Visible: func(hit *indexing.SearchResult) bool {
			// Index paths already include the scope. Filter before counting
			// so hidden items neither fill the page nor leak into its limit.
			idx := sources[hit.Source]
			if idx == nil || (store.Access != nil && !store.Access.Permitted(idx.Path, hit.Path, d.user.Username)) {
				return false
			}
			return hit.Type == "directory" || d.user.HideFileExt == "" || !utils.HideFileByExt(filepath.Base(hit.Path), d.user.HideFileExt)
		},
	}
	response, searchErr := query.Run()
	if errors.Is(searchErr, indexing.ErrSearchSuperseded) {
		return http.StatusConflict, searchErr
	}
	if searchErr != nil {
		return http.StatusServiceUnavailable, fmt.Errorf("search index unavailable")
	}
	if len(response) > searchSize {
		w.Header().Set("X-Search-Truncated", "true")
		response = response[:searchSize]
	}
	for _, hit := range response {
		hit.Path = strings.TrimPrefix(hit.Path, searchOptions.combinedPath[hit.Source])
		if hit.Path == "" {
			hit.Path = "/"
		}
	}
	return renderJSON(w, r, response)
}

// Keep the configured minimum for other scripts. Han characters are individually
// meaningful, including names that occupy two UTF-16 code units in the browser.
func searchableTerm(value string, minimum int) bool {
	v := strings.TrimSpace(value)
	return v != "" && (utf8.RuneCountInString(v) >= minimum || strings.ContainsFunc(v, func(r rune) bool { return unicode.Is(unicode.Han, r) }))
}

// parseRepeatedScopeParams interprets repeated "scope" query values.
// If a value contains ':', it is "sourceName:relativePath" (first ':' separates source and path).
// Otherwise it is a legacy single path (at most one such value across all scope params).
func parseRepeatedScopeParams(scopeQueryValues []string) ([]scopedSourcePath, string, error) {
	var clauses []scopedSourcePath
	legacyPath := ""
	for _, raw := range scopeQueryValues {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		idx := strings.IndexByte(raw, ':')
		if idx > 0 {
			src := strings.TrimSpace(raw[:idx])
			if src == "" {
				return nil, "", fmt.Errorf("invalid scope parameter %q: empty source name before ':'", raw)
			}
			pathPart := strings.TrimSpace(raw[idx+1:])
			if pathPart == "" {
				pathPart = "/"
			}
			cleanPath, err := sanitizeAuthenticatedReadPath(pathPart)
			if err != nil {
				return nil, "", fmt.Errorf("invalid path in scope parameter %q: %v", raw, err)
			}
			clauses = append(clauses, scopedSourcePath{source: src, relPath: cleanPath})
			continue
		}
		if idx == 0 {
			return nil, "", fmt.Errorf("invalid scope parameter %q: source name must precede ':'", raw)
		}
		if legacyPath != "" {
			return nil, "", fmt.Errorf("multiple legacy scope paths without a source prefix are not allowed; use scope=sourceName:path for each source")
		}
		clean, err := sanitizeAuthenticatedReadPath(raw)
		if err != nil {
			return nil, "", fmt.Errorf("invalid scope: %v", err)
		}
		legacyPath = clean
	}
	return clauses, legacyPath, nil
}

func prepSearchOptions(r *http.Request, d *requestContext) (*searchOptions, error) {
	query := r.URL.Query().Get("query")
	rawTerms := r.URL.Query()["terms"]
	termJoin := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("termJoin")))
	matchAllTerms := termJoin == "and"
	sourcesParam := r.URL.Query().Get("sources")
	sourceParam := r.URL.Query().Get("source") // deprecated, but still supported
	scopeValues := r.URL.Query()["scope"]      // repeated; use slice, not Get (first only)
	largest := r.URL.Query().Get("largest") == "true"
	wildRaw := strings.TrimSpace(r.URL.Query().Get("useWildcard"))
	if wildRaw == "" {
		wildRaw = strings.TrimSpace(r.URL.Query().Get("glob"))
	}
	if wildRaw == "" {
		wildRaw = strings.TrimSpace(r.URL.Query().Get("useGlob"))
	}
	useWildcard := strings.EqualFold(wildRaw, "true") || wildRaw == "1"
	olderThanUnix, err := parseOptionalUnixQueryParam("olderThan", r.URL.Query().Get("olderThan"))
	if err != nil {
		return nil, err
	}
	newerThanUnix, err := parseOptionalUnixQueryParam("newerThan", r.URL.Query().Get("newerThan"))
	if err != nil {
		return nil, err
	}

	scopedClauses, legacyScopeOnly, err := parseRepeatedScopeParams(scopeValues)
	if err != nil {
		return nil, err
	}

	normalizedTerms := make([]string, 0, len(rawTerms))
	for _, t := range rawTerms {
		t = strings.TrimSpace(t)
		if t != "" {
			normalizedTerms = append(normalizedTerms, t)
		}
	}

	parsed := iteminfo.BuildSearchOptionsFromQuery(query, normalizedTerms, matchAllTerms)

	minLen := config.Server.MinSearchLength
	if !largest {
		if len(normalizedTerms) > 0 {
			for _, t := range normalizedTerms {
				if !searchableTerm(t, minLen) {
					return nil, fmt.Errorf("each term is too short, minimum length is %d", minLen)
				}
			}
		} else if !searchableTerm(query, minLen) {
			return nil, fmt.Errorf("query is too short, minimum length is %d", minLen)
		}
	}

	sessionId := r.Header.Get("SessionId")
	if sessionId != "" {
		sessionId = fmt.Sprintf("%d:%s", d.user.ID, sessionId)
	}

	var sources []string
	combinedPathMap := make(map[string]string)
	var searchScopeOut string

	if len(scopedClauses) > 0 {
		if legacyScopeOnly != "" {
			return nil, fmt.Errorf("cannot mix legacy scope path with scope=sourceName:path parameters")
		}
		pathBySource := make(map[string]string)
		for _, c := range scopedClauses {
			if _, ok := pathBySource[c.source]; !ok {
				sources = append(sources, c.source)
			}
			pathBySource[c.source] = c.relPath
		}
		for _, source := range sources {
			index := indexing.GetIndex(source)
			if index == nil {
				return nil, fmt.Errorf("index not found for source %s", source)
			}
			userscope, err := d.user.GetScopeForSourceName(source)
			if err != nil {
				return nil, err
			}
			rel := strings.TrimPrefix(pathBySource[source], ".")
			combinedPathMap[source] = index.MakeIndexPath(filepath.Join(userscope, rel), true)
		}
	} else {
		if sourcesParam != "" {
			sources = strings.Split(sourcesParam, ",")
		} else if sourceParam != "" {
			sources = []string{sourceParam}
		} else {
			return nil, fmt.Errorf("either 'source', 'sources', or repeated scope=sourceName:path query parameters are required")
		}
		for i := range sources {
			sources[i] = strings.TrimSpace(sources[i])
		}

		for _, source := range sources {
			index := indexing.GetIndex(source)
			if index == nil {
				return nil, fmt.Errorf("index not found for source %s", source)
			}
		}

		scope := legacyScopeOnly
		if scope == "" {
			scope = "/"
		}
		cleanScope, err := sanitizeAuthenticatedReadPath(scope)
		if err != nil {
			return nil, fmt.Errorf("invalid scope: %v", err)
		}
		searchScopeOut = strings.TrimPrefix(cleanScope, ".")

		if len(sources) > 1 {
			searchScopeOut = ""
		}

		for _, source := range sources {
			index := indexing.GetIndex(source)
			userscope, err := d.user.GetScopeForSourceName(source)
			if err != nil {
				return nil, err
			}
			combinedPath := index.MakeIndexPath(filepath.Join(userscope, searchScopeOut), true)
			combinedPathMap[source] = combinedPath
		}
	}

	return &searchOptions{
		parsed:        parsed,
		sources:       sources,
		searchScope:   searchScopeOut,
		combinedPath:  combinedPathMap,
		sessionId:     sessionId,
		largest:       largest,
		useWildcard:   useWildcard,
		olderThanUnix: olderThanUnix,
		newerThanUnix: newerThanUnix,
	}, nil
}

func parseOptionalUnixQueryParam(name, raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: must be a non-negative Unix timestamp in seconds", name)
	}
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("invalid %s: value too large", name)
	}
	return int64(v), nil
}
