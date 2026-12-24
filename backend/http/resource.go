package http

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	auditdb "github.com/gtsteffaniak/filebrowser/backend/database/audit"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/adapters/fs/files"
	"github.com/gtsteffaniak/filebrowser/backend/adapters/fs/fileutils"
	"github.com/gtsteffaniak/filebrowser/backend/common/errors"
	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/indexing/iteminfo"
	"github.com/gtsteffaniak/filebrowser/backend/preview"
	"github.com/gtsteffaniak/filebrowser/backend/trash"
	"github.com/gtsteffaniak/go-cache/cache"
	"github.com/gtsteffaniak/go-logger/logger"
)

var pauseCache = cache.NewCache[string](1 * time.Minute)
var publicPauseCache = cache.NewCache[string](1 * time.Minute)

// validateMoveOperation checks if a move/rename operation is valid at the HTTP level
// It prevents moving a directory into itself or its subdirectories
func validateMoveOperation(src, dst string, isSrcDir bool) error {
	// Clean and normalize paths
	src = filepath.Clean(src)
	dst = filepath.Clean(dst)

	// If source is a directory, check if destination is within source
	if isSrcDir {
		// Get the parent directory of the destination
		dstParent := filepath.Dir(dst)

		// Check if destination parent is the source directory or a subdirectory of it
		if strings.HasPrefix(dstParent+string(filepath.Separator), src+string(filepath.Separator)) || dstParent == src {
			return fmt.Errorf("cannot move directory '%s' to a location within itself: '%s'", src, dst)
		}
	}

	// Check if destination parent directory exists
	dstParent := filepath.Dir(dst)
	if dstParent != "." && dstParent != "/" {
		if _, err := os.Stat(dstParent); os.IsNotExist(err) {
			return fmt.Errorf("destination directory does not exist: '%s'", dstParent)
		}
	}

	return nil
}

// resourceGetHandler retrieves information about a resource.
// @Summary Get resource information
// @Description Returns metadata and optionally file contents for a specified resource path.
// @Tags Resources
// @Accept json
// @Produce json
// @Param path query string true "Path to the resource"
// @Param skipExtendedAttrs query string false "When true, omit index-level extended fields (e.g. hasPreview); does not disable ffmpeg/media extraction"
// @Param source query string true "Source name for the desired source, default is used if not provided"
// @Param content query string false "Include file content if true"
// @Param metadata query string false "When true, run audio/video metadata extraction, subtitles, and directory media batch processing"
// @Param checksum query string false "Optional checksum validation"
// @Success 200 {object} iteminfo.FileInfo "Resource metadata"
// @Failure 404 {object} map[string]string "Resource not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /api/resources [get]
func resourceGetHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	if !d.user.Permissions.Browse {
		return http.StatusForbidden, fmt.Errorf("user is not allowed to browse resources")
	}

	path, err := sanitizeAuthenticatedReadPath(r.URL.Query().Get("path"))
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid resource path: %v", err)
	}
	source := r.URL.Query().Get("source")
	getContent := r.URL.Query().Get("content") == "true"
	checksumAlgo := r.URL.Query().Get("checksum")
	getMetadata := r.URL.Query().Get("metadata") == "true"
	if (getContent || checksumAlgo != "") && !d.user.Permissions.Download {
		return http.StatusForbidden, fmt.Errorf("user is not allowed to read resource contents")
	}
	skipExtendedAttrs := r.URL.Query().Get("skipExtendedAttrs") == "true"
	fileOpts := utils.FileOptions{
		FollowSymlinks:           true,
		Path:                     path,
		Source:                   source,
		Expand:                   true,
		Content:                  getContent,
		ExtractEmbeddedSubtitles: config.Integrations.Media.ExtractEmbeddedSubtitles,
		ShowHidden:               d.user.ShowHidden,
		HideFileExt:              d.user.HideFileExt,
		SkipExtendedAttrs:        skipExtendedAttrs,
		ShowSharedAttr:           true,
		ShowPinnedItems:          true,
	}
	fileInfo, err := files.FileInfoFaster(fileOpts, store.Access, d.user, store.Share)
	if err != nil {
		return errToStatus(err), err
	}

	canReadMetadata := getMetadata && d.user.Permissions.Preview
	metadataTarget := fileInfo.Type == "directory" || strings.HasPrefix(fileInfo.Type, "audio") || strings.HasPrefix(fileInfo.Type, "video")
	if canReadMetadata && metadataTarget {
		fileOpts.Metadata = true
		fileInfo, err = files.FileInfoFaster(fileOpts, store.Access, d.user, store.Share)
		if err != nil {
			return errToStatus(err), err
		}
	}
	if !d.user.Permissions.Preview {
		fileInfo.Metadata = nil
		fileInfo.Subtitles = nil
		for i := range fileInfo.Files {
			fileInfo.Files[i].Metadata = nil
		}
	}
	if !getContent {
		fileInfo.Content = ""
	}
	if fileInfo.Type == "directory" {
		return renderJSON(w, r, fileInfo)
	}
	if checksumAlgo != "" {
		checksum, err := utils.GetChecksum(fileInfo.RealPath, checksumAlgo)
		if err == errors.ErrInvalidOption {
			return http.StatusBadRequest, nil
		} else if err != nil {
			return http.StatusInternalServerError, err
		}
		fileInfo.Checksums = make(map[string]string)
		fileInfo.Checksums[checksumAlgo] = checksum
	}
	return renderJSON(w, r, fileInfo)

}

// resourceDeleteHandler deletes a resource at a specified path.
// @Summary Delete a resource
// @Description Deletes a resource located at the specified path.
// @Tags Resources
// @Accept json
// @Produce json
// @Param path query string true "Path to the resource"
// @Param source query string true "Source name for the desired source, default is used if not provided"
// @Success 200 "Resource deleted successfully"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 404 {object} map[string]string "Resource not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /api/resources [delete]
func resourceDeleteHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {

	if !d.user.Permissions.Delete {
		return http.StatusForbidden, fmt.Errorf("user is not allowed to delete")
	}
	path := r.URL.Query().Get("path")
	source := r.URL.Query().Get("source")

	if path == "/" {
		return http.StatusForbidden, fmt.Errorf("cannot delete your user's root directory")
	}

	idx := indexing.GetIndex(source)
	if idx == nil {
		return http.StatusNotFound, fmt.Errorf("source %s not found", source)
	}

	if idx.Config.ReadOnly {
		return http.StatusForbidden, fmt.Errorf("source is read-only")
	}

	fileInfo, err := files.FileInfoFaster(utils.FileOptions{
		Path:        path,
		Source:      source,
		Expand:      false,
		ShowHidden:  d.user.ShowHidden,
		HideFileExt: d.user.HideFileExt,
	}, store.Access, d.user, store.Share)
	if err != nil {
		return errToStatus(err), err
	}

	// delete thumbnails
	preview.DelThumbs(r.Context(), *fileInfo)

	scope, scopeErr := d.user.GetScopeForSourceName(source)
	if scopeErr != nil {
		return http.StatusForbidden, scopeErr
	}
	err = auditMutation(d, "file.delete", source, utils.JoinPathAsUnix(scope, path), "", "", "", func() error { return files.DeleteFiles(source, fileInfo.RealPath, fileInfo.Type == "directory") })
	if err != nil {
		return errToStatus(err), err
	}
	return http.StatusOK, nil

}

// BulkDeleteItem represents a single item in a bulk delete request
type BulkDeleteItem struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Message string `json:"message,omitempty"`
}

// BulkDeleteResponse represents the response from a bulk delete operation
type BulkDeleteResponse struct {
	Succeeded []BulkDeleteItem `json:"succeeded"`
	Failed    []BulkDeleteItem `json:"failed"`
}

// MoveCopyItem represents a single item in a move/copy request
type MoveCopyItem struct {
	FromSource string `json:"fromSource,omitempty"`
	FromPath   string `json:"fromPath,omitempty"`
	ToSource   string `json:"toSource,omitempty"`
	ToPath     string `json:"toPath,omitempty"`
	Message    string `json:"message,omitempty"`
}

// MoveCopyRequest represents a move/copy operation request
type MoveCopyRequest struct {
	Items     []MoveCopyItem `json:"items"`
	Action    string         `json:"action"`    // "copy", "move", or "rename"
	Overwrite bool           `json:"overwrite"` // Overwrite if destination exists
	Rename    bool           `json:"rename"`    // Auto-rename if destination exists
}

// MoveCopyResponse represents the response from a move/copy operation
type MoveCopyResponse struct {
	Succeeded []MoveCopyItem `json:"succeeded"`
	Failed    []MoveCopyItem `json:"failed"`
}

// resourceBulkDeleteHandler deletes multiple resources in a single request.
// @Summary Bulk delete resources
// @Description Deletes multiple resources specified in the request body. Returns a list of succeeded and failed deletions.
// @Tags Resources
// @Accept json
// @Produce json
// @Param items body []BulkDeleteItem true "Array of items to delete, each with source and path"
// @Success 200 {object} BulkDeleteResponse "All resources deleted successfully"
// @Success 207 {object} BulkDeleteResponse "Partial success - some resources deleted, some failed"
// @Failure 400 {object} map[string]string "Bad request - invalid JSON or empty items array"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 500 {object} map[string]string "Internal server error - all deletions failed"
// @Router /api/resources/bulk [delete]
func resourceBulkDeleteHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	filePermUser := d.user
	if d.share != nil {
		filePermUser = d.shareUser
	}
	// Check permissions - either user delete permission or share delete permission
	if d.share == nil {
		if !d.user.Permissions.Delete {
			return http.StatusForbidden, fmt.Errorf("user is not allowed to delete")
		}
	}

	// Parse request body
	var items []BulkDeleteItem
	if err := json.NewDecoder(r.Body).Decode(&items); err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid JSON body: %v", err)
	}

	if len(items) == 0 {
		return http.StatusBadRequest, fmt.Errorf("items array cannot be empty")
	}

	response := BulkDeleteResponse{
		Succeeded: make([]BulkDeleteItem, 0),
		Failed:    make([]BulkDeleteItem, 0),
	}

	// Process each item one at a time
	for _, item := range items {
		rawPath := item.Path
		// Validate item
		if rawPath == "" {
			response.Failed = append(response.Failed, BulkDeleteItem{
				Source:  item.Source,
				Path:    rawPath,
				Message: "path was empty",
			})
			continue
		}

		// Prevent deletion of root
		if rawPath == "/" {
			response.Failed = append(response.Failed, BulkDeleteItem{
				Source:  item.Source,
				Path:    rawPath,
				Message: "cannot delete root directory",
			})
			continue
		}
		sanitizedPath, err := utils.SanitizeUserPath(rawPath)
		if err != nil {
			response.Failed = append(response.Failed, BulkDeleteItem{
				Source:  item.Source,
				Path:    sanitizedPath,
				Message: err.Error(),
			})
			continue
		}

		if d.share != nil {
			sourceName := d.share.GetSourceName()
			if sourceName == "" {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: "source name is empty",
				})
				continue
			}

			idx := indexing.GetIndex(sourceName)
			if idx == nil {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: "source not found",
				})
				continue
			}

			if idx.Config.ReadOnly {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: "source is read-only",
				})
				continue
			}

			// get user scope path from share
			userScope, err := d.shareUser.GetScopeForSourceName(sourceName)
			if err != nil {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: "user does not have access",
				})
				continue
			}
			withoutUserScope := strings.TrimPrefix(d.share.Path, userScope)
			indexPath := utils.JoinPathAsUnix(withoutUserScope, sanitizedPath)

			fileInfo, err := files.FileInfoFaster(utils.FileOptions{
				FollowSymlinks: true,
				Path:           indexPath,
				Source:         sourceName,
				ShowHidden:     true,
			}, store.Access, filePermUser, store.Share)
			if err != nil {
				return http.StatusNotFound, fmt.Errorf("resource not available")
			}

			// Delete the file/directory
			err = auditMutation(d, "file.delete", sourceName, utils.JoinPathAsUnix(d.share.Path, sanitizedPath), "", "", "", func() error { return files.DeleteFiles(sourceName, fileInfo.RealPath, fileInfo.Type == "directory") })
			if err != nil {
				logger.Errorf("resource bulk delete handler: error deleting file/directory: %v", err)
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: "error deleting file/directory, admin must check the logs",
				})
				continue
			}
			// Delete thumbnails
			preview.DelThumbs(r.Context(), *fileInfo)
		} else {
			// Regular user context - validate source and check user scope
			if item.Source == "" {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: "source was empty, source is required",
				})
				continue
			}

			// Check user scope for this source
			_, err := filePermUser.GetScopeForSourceName(item.Source)
			if err != nil {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: fmt.Sprintf("user does not have access: %v", err),
				})
				continue
			}

			idx := indexing.GetIndex(item.Source)
			if idx == nil {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: "source not found",
				})
				continue
			}

			if idx.Config.ReadOnly {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: "source is read-only",
				})
				continue
			}

			// Get file info
			fileInfo, err := files.FileInfoFaster(utils.FileOptions{
				FollowSymlinks: true,
				Path:           sanitizedPath,
				Source:         item.Source,
				ShowHidden:     true,
			}, store.Access, filePermUser, store.Share)
			if err != nil {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: err.Error(),
				})
				continue
			}
			scope, _ := filePermUser.GetScopeForSourceName(item.Source)
			err = auditMutation(d, "file.delete", item.Source, utils.JoinPathAsUnix(scope, sanitizedPath), "", "", "", func() error { return files.DeleteFiles(item.Source, fileInfo.RealPath, fileInfo.Type == "directory") })
			if err != nil {
				response.Failed = append(response.Failed, BulkDeleteItem{
					Source:  item.Source,
					Path:    sanitizedPath,
					Message: err.Error(),
				})
				continue
			}
			preview.DelThumbs(r.Context(), *fileInfo)
		}
		// Success
		response.Succeeded = append(response.Succeeded, item)
	}

	// Determine status code based on results
	statusCode := http.StatusOK
	if len(response.Failed) > 0 {
		statusCode = http.StatusMultiStatus
	}

	return renderJSON(w, r, response, statusCode)
}

// resourcePauseHandler registers a graceful pause for an in-flight chunked upload.
// Call immediately before aborting the chunk POST so the server keeps partial data.
// @Summary Register graceful chunked upload pause
// @Description Sets a short-lived server flag for the given source and path. When the active chunk POST then fails (e.g. client abort), the server trims the incomplete chunk but keeps the temp partial file for resume.
// @Tags Resources
// @Accept json
// @Produce json
// @Param path query string true "Destination path (same as upload)"
// @Param source query string true "Source name (same as upload)"
// @Success 200 "Pause registered"
// @Failure 400 {object} map[string]string "Bad request"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 404 {object} map[string]string "Source not found"
// @Router /api/resources/pause [post]
func resourcePauseHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	if d.share != nil {
		return http.StatusBadRequest, fmt.Errorf("use public pause endpoint for share uploads")
	}
	if !d.user.Permissions.Create {
		return http.StatusForbidden, fmt.Errorf("user is not allowed to pause uploads")
	}
	path := r.URL.Query().Get("path")
	source := r.URL.Query().Get("source")
	cleanPath, err := utils.SanitizeUserPath(path)
	if err != nil {
		return http.StatusBadRequest, err
	}
	path = cleanPath
	idx := indexing.GetIndex(source)
	if idx == nil {
		logger.Debugf("source %s not found", source)
		return http.StatusNotFound, fmt.Errorf("source %s not found", source)
	}
	if _, err := d.user.GetScopeForSourceName(source); err != nil {
		return http.StatusForbidden, err
	}
	if !store.Access.Permitted(idx.Path, path, d.user.Username) {
		return http.StatusForbidden, fmt.Errorf("access denied to path %s", path)
	}
	pauseCache.Set(chunkUploadPauseKey(d, source, path), "1")
	return http.StatusOK, nil
}

// publicPauseHandler registers a graceful pause for a public share chunked upload.
// @Summary Register graceful chunked upload pause (public share)
// @Description Same as authenticated pause, for upload shares. Uses hash and path query parameters like other public resource APIs.
// @Tags Shares
// @Accept json
// @Produce json
// @Param hash query string true "Share hash"
// @Param path query string true "Path within the share (same as upload)"
// @Success 200 "Pause registered"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 404 {object} map[string]string "Source not found"
// @Router /public/api/resources/pause [post]
func publicPauseHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	if d.share.ShareType != "upload" && !d.share.AllowCreate {
		return http.StatusForbidden, fmt.Errorf("pausing uploads is not allowed for this share")
	}
	src, ok := config.Server.SourceMap[d.share.Source]
	if !ok {
		return http.StatusNotFound, fmt.Errorf("source not found")
	}
	sourceName := src.Name
	publicPauseCache.Set(chunkUploadPauseKey(d, sourceName, d.IndexPath), "1")
	return http.StatusOK, nil
}

// resourcePostHandler creates or uploads a new resource.
// @Summary Create or upload a resource
// @Description Creates a new resource or uploads a file at the specified path. Supports file uploads and directory creation.
// @Tags Resources
// @Accept json
// @Produce json
// @Param path query string true "url encoded destination path where to place the files inside the destination source"
// @Param source query string true "Name for the desired filebrowser destination source name, default is used if not provided"
// @Param override query bool false "Override existing file if true"
// @Param isDir query bool false "Explicitly specify if the resource is a directory"
// @Success 200 "Resource created successfully"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 404 {object} map[string]string "Resource not found"
// @Failure 409 {object} map[string]string "Conflict - Resource already exists"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /api/resources [post]
func resourcePostHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	if d.organize && d.share == nil {
		return organizeCreate(w, r, d)
	}
	path := r.URL.Query().Get("path")
	source := r.URL.Query().Get("source")

	// Rule 1: Validate user-provided path to prevent path traversal
	cleanPath, err := utils.SanitizeUserPath(path)
	if err != nil {
		return http.StatusBadRequest, err
	}
	path = cleanPath

	idx := indexing.GetIndex(source)
	if idx == nil {
		logger.Debugf("source %s not found", source)
		return http.StatusNotFound, fmt.Errorf("source %s not found", source)
	}

	if idx.Config.ReadOnly {
		return http.StatusForbidden, fmt.Errorf("source is read-only")
	}

	filePermUser := d.user
	if d.share != nil {
		filePermUser = d.shareUser
	}
	isDir := r.URL.Query().Get("isDir") == "true"
	fileOpts := utils.FileOptions{
		Path:           path,
		Source:         source,
		Expand:         false,
		FollowSymlinks: true,
	}

	userscope, err := filePermUser.GetScopeForSourceName(source)
	if err != nil {
		logger.Debugf("error getting scope from source name: %v", err)
		return http.StatusForbidden, err
	}
	userscope = strings.TrimRight(userscope, "/")

	fullIndexPath := utils.JoinPathAsUnix(userscope, path)

	// get scoped path
	realPath, _, resolveErr := idx.GetRealPath(fullIndexPath)
	if resolveErr == errors.ErrAccessDenied {
		return http.StatusForbidden, resolveErr
	}
	if realPath == "" {
		return http.StatusBadRequest, fmt.Errorf("could not resolve upload target")
	}

	// Check access control for the target path
	if !store.Access.Permitted(idx.Path, fullIndexPath, filePermUser.Username) {
		return http.StatusForbidden, fmt.Errorf("access denied to path %s", path)
	}

	chunkOffsetStr := r.Header.Get("X-File-Chunk-Offset")
	unlockTarget, locked := tryLockChunkUploadTarget(realPath)
	if !locked {
		return http.StatusConflict, fmt.Errorf("another upload request is active for this target")
	}
	defer unlockTarget()

	// Check permissions and file/folder conflicts before any write.
	uploadAction := auditdb.ActionFileUpload
	var destination fileutils.Destination
	if stat, statErr := os.Lstat(realPath); statErr == nil {
		uploadAction = auditdb.ActionFileModify
		if d.share == nil && !d.user.Permissions.Modify {
			return http.StatusForbidden, fmt.Errorf("user is not allowed to modify")
		}

		if stat.IsDir() && !isDir && chunkOffsetStr != "" && r.URL.Query().Get("override") == "true" {
			// Existing chunk clients distinguish an invalid publish target
			// from a 409, for which they offer to replace the file again.
			return http.StatusInternalServerError, fmt.Errorf("upload target is a directory")
		}
		if r.URL.Query().Get("override") != "true" || stat.IsDir() != isDir || stat.Mode()&os.ModeSymlink != 0 {
			return http.StatusConflict, nil
		}
		if !isDir {
			destination = replaceDestination(d, idx, fullIndexPath, stat)
		}
	} else if os.IsNotExist(statErr) {
		if d.share == nil && !d.user.Permissions.Create {
			return http.StatusForbidden, fmt.Errorf("user is not allowed to create")
		}
	} else {
		return errToStatus(statErr), statErr
	}
	if chunkOffsetStr != "" {
		cleanupStaleChunkUploadTemps(filepath.Dir(realPath), realPath)
	}

	// Directories creation on POST.
	if isDir {
		// Create a new FileOptions with the full index path
		dirOpts := fileOpts
		dirOpts.Path = fullIndexPath

		err = auditMutation(d, "file.mkdir", source, fullIndexPath, "", "", "", func() error { return files.WriteDirectory(dirOpts) })
		if err != nil {
			logger.Debugf("error writing directory: %v", err)
			return errToStatus(err), err
		}

		return http.StatusOK, nil
	}

	// Handle Chunked Uploads
	if chunkOffsetStr != "" {
		offset, parseErr := strconv.ParseInt(chunkOffsetStr, 10, 64)
		if parseErr != nil {
			logger.Debugf("invalid chunk offset: %v", parseErr)
			return http.StatusBadRequest, fmt.Errorf("invalid chunk offset: %v", parseErr)
		}
		if offset < 0 {
			return http.StatusBadRequest, fmt.Errorf("invalid chunk offset: must not be negative")
		}

		totalSizeStr := r.Header.Get("X-File-Total-Size")
		totalSize, parseErr := strconv.ParseInt(totalSizeStr, 10, 64)
		if parseErr != nil {
			logger.Debugf("invalid total size: %v", parseErr)
			return http.StatusBadRequest, fmt.Errorf("invalid total size: %v", parseErr)
		}
		if totalSize < 0 {
			return http.StatusBadRequest, fmt.Errorf("invalid total size: must not be negative")
		}
		if offset > totalSize {
			return http.StatusBadRequest, fmt.Errorf("chunk offset exceeds total size")
		}

		remaining := totalSize - offset
		if r.ContentLength >= 0 && r.ContentLength > remaining {
			return http.StatusBadRequest, fmt.Errorf("chunk exceeds declared total size")
		}

		// On the first chunk, check for conflicts or handle override.
		if offset == 0 {
			var fileInfo *iteminfo.ExtendedFileInfo
			fileInfo, err = files.FileInfoFaster(fileOpts, store.Access, filePermUser, store.Share)
			if err == nil { // File exists
				if r.URL.Query().Get("override") != "true" {
					logger.Debugf("resource already exists: %v", fileInfo.RealPath)
					return http.StatusConflict, nil
				}
				// If overriding, delete existing thumbnails
				preview.DelThumbs(r.Context(), *fileInfo)
			}
		}

		sessionKey, tracked, sessionErr := requestChunkUploadKey(r, d, realPath, totalSize)
		if sessionErr != nil {
			return http.StatusBadRequest, sessionErr
		}
		if tracked {
			state, stateErr := store.ChunkUploads.State(sessionKey)
			if stateErr != nil {
				return http.StatusInternalServerError, stateErr
			}
			if state != "" {
				return http.StatusConflict, fmt.Errorf("upload is %s", state)
			}
		}
		outFile, tempFilePath, created, status, openErr := openChunkUploadFile(realPath, sessionKey, offset)
		if openErr != nil {
			return status, openErr
		}
		fileClosed := false
		closeOutFile := func() error {
			if fileClosed {
				return nil
			}
			fileClosed = true
			return outFile.Close()
		}
		defer func() {
			_ = closeOutFile()
		}()

		chunkSize, tooLarge, copyErr := copyChunkUploadBody(outFile, r.Body, remaining)
		if copyErr != nil {
			logger.Debugf("could not write chunk to temp file: %v", copyErr)
			resetErr := resetChunkUploadFile(outFile, offset)
			closeErr := closeOutFile()
			if resetErr != nil || closeErr != nil {
				removeChunkUploadTemp(tempFilePath)
				return http.StatusInternalServerError, fmt.Errorf("could not restore chunk upload after a failed write")
			}

			gracefulPause := false
			if d.share != nil {
				k := chunkUploadPauseKey(d, source, path)
				if _, ok := publicPauseCache.Get(k); ok {
					gracefulPause = true
					publicPauseCache.Delete(k)
				}
			} else {
				k := chunkUploadPauseKey(d, source, path)
				if _, ok := pauseCache.Get(k); ok {
					gracefulPause = true
					pauseCache.Delete(k)
				}
			}

			if gracefulPause {
				if offset == 0 {
					removeChunkUploadTemp(tempFilePath)
					logger.Debugf("chunk upload ended after graceful pause; removed empty session (source=%s path=%s)", source, path)
				} else {
					scheduleChunkUploadTempCleanup(realPath, tempFilePath)
					logger.Debugf("chunk upload ended after graceful pause; keeping partial file (source=%s path=%s)", source, path)
				}
				return 499, nil
			}
			if offset > 0 {
				scheduleChunkUploadTempCleanup(realPath, tempFilePath)
			} else {
				removeChunkUploadTemp(tempFilePath)
			}
			return http.StatusInternalServerError, fmt.Errorf("could not write chunk to temp file: %v", copyErr)
		}

		if tooLarge {
			resetErr := resetChunkUploadFile(outFile, offset)
			closeErr := closeOutFile()
			if created || resetErr != nil || closeErr != nil {
				removeChunkUploadTemp(tempFilePath)
			} else {
				scheduleChunkUploadTempCleanup(realPath, tempFilePath)
			}
			if resetErr != nil || closeErr != nil {
				return http.StatusInternalServerError, fmt.Errorf("could not restore chunk upload after an oversized chunk")
			}
			return http.StatusBadRequest, fmt.Errorf("chunk exceeds declared total size")
		}

		expectedSize := offset + chunkSize
		fileInfo, statErr := outFile.Stat()
		if statErr != nil || !fileInfo.Mode().IsRegular() || fileInfo.Size() != expectedSize {
			_ = closeOutFile()
			removeChunkUploadTemp(tempFilePath)
			return http.StatusConflict, fmt.Errorf("chunk upload length changed unexpectedly")
		}

		if chunkSize == 0 && expectedSize < totalSize {
			closeErr := closeOutFile()
			if created || closeErr != nil {
				removeChunkUploadTemp(tempFilePath)
			} else {
				scheduleChunkUploadTempCleanup(realPath, tempFilePath)
			}
			if closeErr != nil {
				return http.StatusInternalServerError, fmt.Errorf("could not close empty chunk upload: %v", closeErr)
			}
			return http.StatusBadRequest, fmt.Errorf("chunk must advance the upload offset")
		}

		if expectedSize < totalSize {
			if closeErr := closeOutFile(); closeErr != nil {
				removeChunkUploadTemp(tempFilePath)
				return http.StatusInternalServerError, fmt.Errorf("could not close chunk upload file: %v", closeErr)
			}
			scheduleChunkUploadTempCleanup(realPath, tempFilePath)
			return http.StatusOK, nil
		}

		if syncErr := outFile.Sync(); syncErr != nil {
			_ = closeOutFile()
			removeChunkUploadTemp(tempFilePath)
			return http.StatusInternalServerError, fmt.Errorf("could not sync completed chunk upload: %v", syncErr)
		}
		fileInfo, statErr = outFile.Stat()
		if statErr != nil || !fileInfo.Mode().IsRegular() || fileInfo.Size() != totalSize {
			_ = closeOutFile()
			removeChunkUploadTemp(tempFilePath)
			return http.StatusConflict, fmt.Errorf("completed chunk upload size does not match declared total size")
		}
		if closeErr := closeOutFile(); closeErr != nil {
			removeChunkUploadTemp(tempFilePath)
			return http.StatusInternalServerError, fmt.Errorf("could not close completed chunk upload: %v", closeErr)
		}

		// The target can change while the final request body is being read.
		if _, statErr := os.Stat(realPath); statErr == nil {
			if d.share == nil && !d.user.Permissions.Modify {
				removeChunkUploadTemp(tempFilePath)
				return http.StatusForbidden, fmt.Errorf("user is not allowed to modify")
			}
			if r.URL.Query().Get("override") != "true" {
				removeChunkUploadTemp(tempFilePath)
				return http.StatusConflict, fmt.Errorf("resource appeared before chunk upload commit")
			}
		} else if os.IsNotExist(statErr) {
			if d.share == nil && !d.user.Permissions.Create {
				removeChunkUploadTemp(tempFilePath)
				return http.StatusForbidden, fmt.Errorf("user is not allowed to create")
			}
		} else {
			removeChunkUploadTemp(tempFilePath)
			return errToStatus(statErr), statErr
		}

		if tracked {
			if stateErr := store.ChunkUploads.SetState(sessionKey, uploadCommitting, chunkUploadTempTTL); stateErr != nil {
				return http.StatusInternalServerError, stateErr
			}
		}
		err = auditMutation(d, uploadAction, source, fullIndexPath, "", "", "", func() error {
			return files.MoveResource(false, source, source, tempFilePath, realPath, destination, store.Share, store.Access)
		})
		if err != nil {
			if stderrors.Is(err, safefile.ErrUncertain) || stderrors.Is(err, trash.ErrUncertain) {
				return http.StatusServiceUnavailable, safefile.ErrUncertain
			}
			if tracked {
				if resultErr := store.ChunkUploads.SetState(sessionKey, uploadFailed, chunkUploadTempTTL); resultErr != nil {
					logger.Errorf("could not record failed upload: %v", resultErr)
				}
			}
			logger.Debugf("could not move file from %v to %v: %v", tempFilePath, realPath, err)
			removeChunkUploadTemp(tempFilePath)
			return fileActionStatus(err)
		}
		stopChunkUploadTempCleanup(tempFilePath)
		if tracked {
			if stateErr := store.ChunkUploads.SetState(sessionKey, uploadCompleted, chunkUploadTempTTL); stateErr != nil {
				return http.StatusInternalServerError, stateErr
			}
		}
		return http.StatusOK, nil
	}

	fileInfo, err := files.FileInfoFaster(fileOpts, store.Access, filePermUser, store.Share)
	if err == nil { // File exists
		if r.URL.Query().Get("override") != "true" {
			logger.Debugf("resource already exists: %v", fileInfo.RealPath)
			return http.StatusConflict, nil
		}
		// If overriding, delete existing thumbnails
		preview.DelThumbs(r.Context(), *fileInfo)
	}

	err = auditMutation(d, uploadAction, fileOpts.Source, fullIndexPath, "", "", "", func() error { return files.WriteFileTo(fileOpts.Source, fullIndexPath, r.Body, &destination) })
	if err != nil {
		logger.Debugf("error writing file: %v", err)
		return errToStatus(err), err
	}
	return http.StatusOK, nil
}

// resourcePutHandler updates an existing file resource.
// @Summary Update a file resource
// @Description Updates an existing file at the specified path.
// @Tags Resources
// @Accept json
// @Produce json
// @Param path query string true "Destination path where to place the files inside the destination source"
// @Param source query string true "Source name for the desired source, default is used if not provided"
// @Success 200 "Resource updated successfully"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 404 {object} map[string]string "Resource not found"
// @Failure 405 {object} map[string]string "Method not allowed"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /api/resources [put]
func resourcePutHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	source := r.URL.Query().Get("source")
	path := r.URL.Query().Get("path")

	// Rule 1: Validate user-provided path to prevent path traversal
	cleanPath, err := utils.SanitizeUserPath(path)
	if err != nil {
		return http.StatusBadRequest, err
	}
	path = cleanPath
	// Get user scope to resolve full index path for write operation
	userScope, err := d.user.GetScopeForSourceName(source)
	if err != nil {
		return http.StatusForbidden, err
	}
	fullIndexPath := utils.JoinPathAsUnix(userScope, path)
	// Check access control for the target path
	idx := indexing.GetIndex(source)
	if idx == nil {
		return http.StatusNotFound, fmt.Errorf("source %s not found", source)
	}
	if idx.Config.ReadOnly {
		return http.StatusForbidden, fmt.Errorf("source is read-only")
	}
	if store.Access != nil && !store.Access.Permitted(idx.Path, fullIndexPath, d.user.Username) {
		logger.Debugf("user %s denied access to path %s", d.user.Username, fullIndexPath)
		return http.StatusForbidden, fmt.Errorf("access denied to path %s", path)
	}

	// Check target permissions before WriteFile can create or truncate it.
	target := filepath.Join(idx.Path, filepath.FromSlash(fullIndexPath))
	unlock, ok := tryLockChunkUploadTarget(target)
	if !ok {
		return http.StatusConflict, os.ErrExist
	}
	defer unlock()
	stat, statErr := os.Lstat(target)
	if statErr == nil {
		if !d.user.Permissions.Modify {
			return http.StatusForbidden, fmt.Errorf("user is not allowed to modify")
		}
		if stat.IsDir() {
			return http.StatusMethodNotAllowed, fmt.Errorf("path is a directory")
		}
	} else if os.IsNotExist(statErr) {
		if !d.user.Permissions.Create {
			return http.StatusForbidden, fmt.Errorf("user is not allowed to create")
		}
	} else {
		return errToStatus(statErr), statErr
	}

	mutation := auditdb.ActionFileModify
	if os.IsNotExist(statErr) {
		mutation = auditdb.ActionFileUpload
	}
	err = auditMutation(d, mutation, source, fullIndexPath, "", "", "", func() error {
		return files.WriteFileTo(source, fullIndexPath, r.Body, &fileutils.Destination{Existing: stat})
	})
	return errToStatus(err), err
}

// resourcePatchHandler performs a patch operation (e.g., move, copy, rename) on resources.
// @Summary Move, copy, or rename resources
// @Description Performs move, copy, or rename operations on multiple resources. Every item is reported independently. Conflicting directories are never merged.
// @Tags Resources
// @Accept json
// @Produce json
// @Param request body MoveCopyRequest true "Move/copy request with items and action"
// @Success 200 {object} MoveCopyResponse "All operations completed successfully"
// @Success 207 {object} MoveCopyResponse "Partial success - some operations succeeded, some failed"
// @Failure 400 {object} map[string]string "Bad request - invalid JSON or parameters"
// @Failure 403 {object} map[string]string "Forbidden"
// @Failure 404 {object} map[string]string "Resource not found"
// @Failure 409 {object} MoveCopyResponse "Name conflict"
// @Failure 503 {object} MoveCopyResponse "Check the result before retrying"
// @Failure 500 {object} MoveCopyResponse "All operations failed"
// @Router /api/resources [patch]
func resourcePatchHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	if d.organize && d.share == nil {
		return organizeTransfer(w, r, d)
	}
	if !d.user.Permissions.Modify && d.share == nil {
		return http.StatusForbidden, fmt.Errorf("user is not allowed to create or modify")
	}

	req, ok := d.Data.(MoveCopyRequest)
	if req.Action == "" || !ok {
		// Parse request body
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return http.StatusBadRequest, fmt.Errorf("invalid JSON body: %v", err)
		}
	}

	if len(req.Items) == 0 {
		return http.StatusBadRequest, fmt.Errorf("items array cannot be empty")
	}

	if (req.Action != "copy" && req.Action != "move" && req.Action != "rename") || (req.Overwrite && req.Rename) {
		return http.StatusBadRequest, fmt.Errorf("specify a valid action and only one conflict option")
	}

	response := MoveCopyResponse{
		Succeeded: make([]MoveCopyItem, 0),
		Failed:    make([]MoveCopyItem, 0),
	}

	conflicts := 0
	uncertain := false
	// An explicit replace decision applies to pre-existing targets only, never
	// to a second item of the same batch mapped onto an earlier destination.
	written := make(map[string]bool)
	// Process each item
	for _, item := range req.Items {

		// Validate all fields are provided
		if item.FromSource == "" || item.FromPath == "" || item.ToSource == "" || item.ToPath == "" {
			item.Message = "fromSource, fromPath, toSource, and toPath are required"
			if d.share != nil {
				response.Failed = append(response.Failed, MoveCopyItem{
					Message: item.Message,
				})
				continue
			}
			response.Failed = append(response.Failed, item)
			continue
		}
		cleanFromPath, err := utils.SanitizeUserPath(item.FromPath)
		if err != nil {
			item.Message = fmt.Sprintf("invalid fromPath: %v", err)
			response.Failed = append(response.Failed, item)
			continue
		}
		cleanToPath, err := utils.SanitizeUserPath(item.ToPath)
		if err != nil {
			item.Message = fmt.Sprintf("invalid toPath: %v", err)
			response.Failed = append(response.Failed, item)
			continue
		}
		item.FromPath = filepath.ToSlash(cleanFromPath)
		item.ToPath = filepath.ToSlash(cleanToPath)

		// Get user scopes for both sources
		// For shares, paths are already absolute, so use empty scope
		userscopeSrc := ""
		userscopeDst := ""
		if d.share == nil {
			userscopeSrc, err = d.user.GetScopeForSourceName(item.FromSource)
			if err != nil {
				item.Message = "source not available"
				response.Failed = append(response.Failed, item)
				continue
			}
			userscopeDst, err = d.user.GetScopeForSourceName(item.ToSource)
			if err != nil {
				item.Message = "destination source not available"
				response.Failed = append(response.Failed, item)
				continue
			}
		}

		// Get source index
		srcIdx := indexing.GetIndex(item.FromSource)
		if srcIdx == nil {
			item.Message = "source not found"
			if d.share != nil {
				response.Failed = append(response.Failed, MoveCopyItem{
					Message: item.Message,
				})
				continue
			}
			response.Failed = append(response.Failed, item)
			continue
		}

		// Get destination index
		dstIdx := indexing.GetIndex(item.ToSource)
		if dstIdx == nil {
			item.Message = "destination source not found"
			if d.share != nil {
				response.Failed = append(response.Failed, MoveCopyItem{
					Message: item.Message,
				})
				continue
			}
			response.Failed = append(response.Failed, item)
			continue
		}

		if srcIdx.Config.Disabled || dstIdx.Config.Disabled || dstIdx.Config.ReadOnly || (srcIdx.Config.ReadOnly && req.Action != "copy") {
			item.Message = "source is read-only or unavailable"
			response.Failed = append(response.Failed, item)
			continue
		}

		// Build full index paths for access control
		fullSrcIndexPath := utils.JoinPathAsUnix(userscopeSrc, item.FromPath)
		fullDstIndexPath := utils.JoinPathAsUnix(userscopeDst, item.ToPath)
		if fullDstIndexPath == "/" || fullSrcIndexPath == "/" {
			item.Message = "source or destination is the root or unautharized directory"
			response.Failed = append(response.Failed, item)
			continue
		}

		// Check access control for both source and destination paths
		if !store.Access.Permitted(srcIdx.Path, fullSrcIndexPath, d.user.Username) {
			item.Message = "access denied to source path"
			if d.share != nil {
				response.Failed = append(response.Failed, MoveCopyItem{
					Message: item.Message,
				})
				continue
			}
			response.Failed = append(response.Failed, item)
			continue
		}
		if !store.Access.Permitted(dstIdx.Path, fullDstIndexPath, d.user.Username) {
			item.Message = "access denied to destination path"
			if d.share != nil {
				response.Failed = append(response.Failed, MoveCopyItem{
					Message: item.Message,
				})
				continue
			}
			response.Failed = append(response.Failed, item)
			continue
		}

		// Get real paths
		// Combine user scope with item paths BEFORE calling GetRealPath to avoid double scope application
		fullSrcPath := utils.JoinPathAsUnix(userscopeSrc, item.FromPath)
		realSrc, isSrcDir, err := srcIdx.GetRealPath(fullSrcPath)
		if err != nil {
			logger.Errorf("could not resolve source path: %v, item.FromPath: %v", err, item.FromPath)
			item.Message = "could not resolve source path"
			if d.share != nil {
				response.Failed = append(response.Failed, MoveCopyItem{
					Message: item.Message,
				})
				continue
			}
			response.Failed = append(response.Failed, item)
			continue
		}

		// Check destination parent directory exists
		dstParentPath := filepath.Dir(item.ToPath)
		fullDstParentPath := utils.JoinPathAsUnix(userscopeDst, dstParentPath)
		parentDir, _, err := dstIdx.GetRealPath(fullDstParentPath)
		if err != nil {
			item.Message = "destination directory does not exist"
			if d.share != nil {
				response.Failed = append(response.Failed, MoveCopyItem{
					Message: item.Message,
				})
				continue
			}
			response.Failed = append(response.Failed, item)
			continue
		}
		realDest := filepath.Join(parentDir, filepath.Base(item.ToPath))

		// Auto-rename if requested
		if req.Rename {
			realDest = addVersionSuffix(realDest)
			item.ToPath = path.Join(path.Dir(filepath.ToSlash(item.ToPath)), filepath.Base(realDest))
		}

		// Validate move/rename operation to prevent circular references
		if req.Action == "rename" || req.Action == "move" {
			if err = validateMoveOperation(realSrc, realDest, isSrcDir); err != nil {
				item.Message = "invalid move operation, circular reference"
				if d.share != nil {
					response.Failed = append(response.Failed, MoveCopyItem{
						Message: item.Message,
					})
					continue
				}
				response.Failed = append(response.Failed, item)
				continue
			}
		}

		// Perform the action
		logicalSrc, relErr := filepath.Rel(srcIdx.Path, realSrc)
		if relErr != nil {
			return http.StatusInternalServerError, relErr
		}
		logicalDest, relErr := filepath.Rel(dstIdx.Path, realDest)
		if relErr != nil {
			return http.StatusInternalServerError, relErr
		}
		err = auditMutation(d, auditdb.Action("file."+req.Action), item.FromSource, filepath.ToSlash(logicalSrc), item.ToSource, filepath.ToSlash(logicalDest), "", func() error {
			if written[realDest] {
				return os.ErrExist
			}
			if !store.Access.PermittedFresh(srcIdx.Path, "/"+filepath.ToSlash(logicalSrc), d.user.Username) ||
				!store.Access.PermittedFresh(dstIdx.Path, "/"+filepath.ToSlash(logicalDest), d.user.Username) {
				return os.ErrPermission
			}
			unlock, locked := tryLockChunkUploadTarget(realDest)
			if !locked {
				return os.ErrExist
			}
			defer unlock()
			var dest fileutils.Destination
			if previous, statErr := os.Lstat(realDest); statErr == nil {
				if !req.Overwrite || isSrcDir || !previous.Mode().IsRegular() {
					return os.ErrExist
				}
				if d.share != nil && !d.share.AllowReplacements {
					return os.ErrPermission
				}
				dest = replaceDestination(d, dstIdx, logicalDest, previous)
			} else if !os.IsNotExist(statErr) {
				return statErr
			}
			return patchAction(r.Context(), patchActionParams{
				destination: dest,
				action:      req.Action,
				srcIndex:    item.FromSource,
				dstIndex:    item.ToSource,
				src:         realSrc,
				dst:         realDest,
				d:           d,
				isSrcDir:    isSrcDir,
			})
		})
		if err != nil {
			code, reason := fileActionStatus(err)
			if code == http.StatusConflict {
				conflicts++
			}
			if code == http.StatusServiceUnavailable {
				uncertain = true
			}
			item.Message = reason.Error()
			response.Failed = append(response.Failed, item)
			continue
		}
		written[realDest] = true

		// Success
		response.Succeeded = append(response.Succeeded, item)
	}

	if len(response.Failed) == 0 && len(response.Succeeded) == 0 {
		response.Failed = append(response.Failed, MoveCopyItem{
			Message: "no operations performed",
		})
	}

	// For shares, sanitize the response to only include messages (hide paths)
	if d.share != nil {
		sanitizedFailed := make([]MoveCopyItem, len(response.Failed))
		for i, item := range response.Failed {
			sanitizedFailed[i] = MoveCopyItem{
				Message: item.Message,
			}
		}
		response.Failed = sanitizedFailed

		// Clear succeeded items details for shares (only keep count implicitly via array length)
		sanitizedSucceeded := make([]MoveCopyItem, len(response.Succeeded))
		response.Succeeded = sanitizedSucceeded
	}

	// Determine status code based on results
	statusCode := http.StatusOK
	if len(response.Failed) > 0 && len(response.Succeeded) == 0 {
		switch {
		case uncertain:
			statusCode = http.StatusServiceUnavailable
		case conflicts == len(response.Failed):
			statusCode = http.StatusConflict
		default:
			statusCode = http.StatusInternalServerError
		}
	} else if len(response.Failed) > 0 && len(response.Succeeded) > 0 {
		// Some succeeded, some failed - return 207 multi-status
		statusCode = http.StatusMultiStatus
	}
	// If all succeeded, statusCode remains 200 OK
	return renderJSON(w, r, response, statusCode)
}

func addVersionSuffix(source string) string {
	counter := 1
	dir, name := path.Split(source)
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for {
		if _, err := os.Stat(source); err != nil {
			break
		}
		renamed := fmt.Sprintf("%s(%d)%s", base, counter, ext)
		source = path.Join(dir, renamed)
		counter++
	}
	return source
}

type patchActionParams struct {
	destination fileutils.Destination
	action      string
	srcIndex    string
	dstIndex    string
	src         string
	dst         string
	d           *requestContext
	isSrcDir    bool
}

func patchAction(ctx context.Context, params patchActionParams) error {
	switch params.action {
	case "copy":
		err := files.CopyResource(params.isSrcDir, params.srcIndex, params.dstIndex, params.src, params.dst, params.destination)
		return err
	case "rename", "move":
		idx := indexing.GetIndex(params.srcIndex)
		srcPath := idx.MakeIndexPath(params.src, params.isSrcDir)
		userScope := ""
		userScope, _ = params.d.user.GetScopeForSourceName(params.srcIndex)
		if userScope != "" && userScope != "/" {
			// Strip the user scope from srcPath so FileInfoFaster doesn't double it
			srcPath = strings.TrimPrefix(srcPath, userScope)
		}

		fileInfo, err := files.FileInfoFaster(utils.FileOptions{
			FollowSymlinks: true,
			Path:           srcPath,
			Source:         params.srcIndex,
			IsDir:          params.isSrcDir,
			ShowHidden:     params.d.user.ShowHidden,
			HideFileExt:    params.d.user.HideFileExt,
		}, store.Access, params.d.user, store.Share)

		if err != nil {
			return err
		}

		// delete thumbnails
		preview.DelThumbs(ctx, *fileInfo)
		return files.MoveResource(params.isSrcDir, params.srcIndex, params.dstIndex, params.src, params.dst, params.destination, store.Share, store.Access)
	default:
		return fmt.Errorf("unsupported action %s: %w", params.action, errors.ErrInvalidRequestParams)
	}
}

func inspectIndex(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	source := r.URL.Query().Get("source")
	isNotDir := r.URL.Query().Get("isDir") == "false" // default to isDir true
	index := indexing.GetIndex(source)
	if index == nil {
		http.Error(w, "source not found", http.StatusNotFound)
		return
	}
	info, _ := index.GetReducedMetadata(path, !isNotDir)
	renderJSON(w, r, info) // nolint:errcheck
}

func mockData(w http.ResponseWriter, r *http.Request) {
	d := r.URL.Query().Get("numDirs")
	f := r.URL.Query().Get("numFiles")
	NumDirs, err := strconv.Atoi(d)
	numFiles, err2 := strconv.Atoi(f)
	if err != nil || err2 != nil {
		return
	}
	mockDir := indexing.CreateMockData(NumDirs, numFiles)
	renderJSON(w, r, mockDir) // nolint:errcheck
}

// itemsGetHandler efficiently returns a basic list of items for a directory.
// @Summary Get directory items
// @Description Efficiently returns a basic list of items for the specified path and source. Use 'only' parameter to filter by only files or folders
// @Tags Resources
// @Accept json
// @Produce json
// @Param path query string true "A directory path to list child items"
// @Param source query string true "The source name which contains the path"
// @Param only query string false "Filter: 'files', 'folders', or omit for both"
// @Success 200 {object} files.Items "lists files and folders"
// @Failure 403 {object} map[string]string "Forbidden (access denied)"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /api/resources/items [get]
func itemsGetHandler(w http.ResponseWriter, r *http.Request, d *requestContext) (int, error) {
	if !d.user.Permissions.Browse {
		return http.StatusForbidden, fmt.Errorf("user is not allowed to browse resources")
	}

	path, err := sanitizeAuthenticatedReadPath(r.URL.Query().Get("path"))
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid resource path: %v", err)
	}

	items, err := files.GetDirItems(utils.FileOptions{
		FollowSymlinks: true,
		Path:           path,
		Source:         r.URL.Query().Get("source"),
		ShowHidden:     d.user.ShowHidden,
		Only:           r.URL.Query().Get("only"),
	}, store.Access, d.user)
	if err != nil {
		if err == errors.ErrAccessDenied {
			return http.StatusForbidden, err
		}
		return http.StatusInternalServerError, err
	}
	return renderJSON(w, r, items)
}
