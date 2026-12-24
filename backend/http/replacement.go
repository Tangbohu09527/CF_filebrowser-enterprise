package http

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/gtsteffaniak/filebrowser/backend/adapters/fs/fileutils"
	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"github.com/gtsteffaniak/filebrowser/backend/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/trash"
)

// Keep the previous version in the existing recycle journal. This callback
// runs only after the replacement is complete, never on a failed upload body.
func replaceDestination(d *requestContext, idx *indexing.Index, logical string, previous os.FileInfo) fileutils.Destination {
	name := strings.TrimLeft(filepath.ToSlash(logical), "/")
	preserve := sync.OnceValue(func() error {
		if idx.Config.ReadOnly || idx.Config.Disabled {
			return os.ErrPermission
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		item := trash.Item{Source: idx.Name, OriginalPath: name, OperationID: "replace-" + hex.EncodeToString(id[:])}
		if d.share != nil {
			item.ActorID = d.share.UserID
			item.Actor = "share"
		} else {
			item.ActorID = d.user.ID
			item.Actor = d.user.Username
		}
		store, err := trash.Open(idx.Path)
		if err != nil {
			return err
		}
		defer store.Close()
		if err = store.PreserveReplacement(item, previous); errors.Is(err, trash.ErrUncertain) {
			return safefile.ErrUncertain
		}
		return err
	})
	return fileutils.Destination{Existing: previous, Preserve: preserve}
}
