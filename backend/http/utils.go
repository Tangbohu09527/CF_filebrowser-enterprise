package http

import (
	"errors"
	"net/http"
	"os"

	libErrors "github.com/gtsteffaniak/filebrowser/backend/common/errors"
	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
)

func errToStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, safefile.ErrUncertain):
		return http.StatusServiceUnavailable
	case errors.Is(err, os.ErrPermission):
		return http.StatusForbidden
	case errors.Is(err, libErrors.ErrAccessDenied):
		return http.StatusForbidden
	case errors.Is(err, os.ErrNotExist), err == libErrors.ErrNotExist:
		return http.StatusNotFound
	case errors.Is(err, os.ErrExist), errors.Is(err, safefile.ErrChanged), err == libErrors.ErrExist:
		return http.StatusConflict
	case errors.Is(err, libErrors.ErrPermissionDenied):
		return http.StatusForbidden
	case errors.Is(err, libErrors.ErrInvalidRequestParams):
		return http.StatusBadRequest
	case errors.Is(err, libErrors.ErrIsDirectory):
		return http.StatusMethodNotAllowed
	default:
		return http.StatusInternalServerError
	}
}
