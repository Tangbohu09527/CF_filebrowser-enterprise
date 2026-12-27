package http

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/gtsteffaniak/filebrowser/backend/common/safefile"
	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	"github.com/gtsteffaniak/filebrowser/backend/common/utils"
)

const extractReceiptSuffix = ".pending"

// Each source keeps only a small, authenticated relative path while an
// extraction is active. This avoids both a startup tree walk and deleting
// arbitrary user directories that happen to have the reserved prefix.
func extractReceipt(root *os.Root, rel string) string {
	mac := hmac.New(sha256.New, []byte(config.Auth.Key))
	_, _ = io.WriteString(mac, "filebrowser-extract-v1\x00"+root.Name()+"\x00"+rel)
	return utils.ExtractPrefix + hex.EncodeToString(mac.Sum(nil)) + extractReceiptSuffix
}

func beginExtraction(root *os.Root, dest string) (string, error) {
	if config.Auth.Key == "" {
		return "", os.ErrPermission
	}
	parent, err := filepath.Rel(root.Name(), dest)
	if err != nil || !filepath.IsLocal(parent) || utils.IsReservedStoragePath(parent) {
		return "", os.ErrPermission
	}
	rel := path.Join(filepath.ToSlash(parent), utils.ExtractPrefix+rand.Text())
	if len(rel) > 4096 {
		return "", safefile.ErrInvalid
	}
	dir, base, err := safefile.Parent(root, rel)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	receipt := extractReceipt(root, rel)
	file, err := root.OpenFile(receipt, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, err = io.WriteString(file, rel)
	err = errors.Join(err, file.Sync(), file.Close())
	if err == nil && runtime.GOOS != "windows" {
		// Make the receipt directory entry durable before writing any data.
		var dirFile *os.File
		dirFile, err = root.Open(".")
		if err == nil {
			err = errors.Join(dirFile.Sync(), dirFile.Close())
		}
	}
	if err == nil {
		err = dir.Mkdir(base, 0700)
	}
	if err != nil {
		return "", errors.Join(err, root.Remove(receipt))
	}
	return rel, nil
}

func clearExtraction(root *os.Root, rel string) error {
	if !fs.ValidPath(rel) || !strings.HasPrefix(path.Base(rel), utils.ExtractPrefix) ||
		utils.IsReservedStoragePath(path.Dir(rel)) {
		return safefile.ErrInvalid
	}
	dir, base, err := safefile.Parent(root, rel)
	if err == nil {
		defer dir.Close()
		var fi os.FileInfo
		fi, err = dir.Lstat(base)
		if err == nil {
			if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
				return safefile.ErrInvalid
			}
			err = dir.RemoveAll(base)
		}
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return root.Remove(extractReceipt(root, rel))
}

// Called before the HTTP listener starts. Never remove unrecognized, linked
// or modified receipts. Keep failed cleanup receipts for the next start.
func cleanupInterruptedExtractions(source *settings.Source) error {
	if source == nil || source.Config.Disabled || source.Config.ReadOnly || config.Auth.Key == "" {
		return nil
	}
	root, err := os.OpenRoot(source.Path)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	var first error
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, utils.ExtractPrefix) || !strings.HasSuffix(name, extractReceiptSuffix) || !entry.Type().IsRegular() {
			continue
		}
		info, statErr := root.Lstat(name)
		if statErr != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
			continue
		}
		data, readErr := root.ReadFile(name)
		if readErr != nil || !hmac.Equal([]byte(name), []byte(extractReceipt(root, string(data)))) {
			continue
		}
		if e := clearExtraction(root, string(data)); e != nil && first == nil {
			first = e
		}
	}
	return first
}
