package safefile

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublishRespectsNameClaimedDuringUpload(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	input := "new original"
	const target = "report.pdf"
	err = Publish(root, target, strings.NewReader(input), fmt.Sprintf("%x", sha256.Sum256([]byte(input))), 0644, func() error {
		return root.WriteFile(target, []byte("employee"), 0644)
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected no-replace conflict, got %v", err)
	}
	if body, e := root.ReadFile(target); e != nil || string(body) != "employee" {
		t.Fatal("destination overwritten")
	}
	entries, err := os.ReadDir(root.Name())
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary staged data left behind", err)
	}
}

func TestTransferChangedSource(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	input := []byte("one")
	if err = root.WriteFile("a", input, 0644); err != nil {
		t.Fatal(err)
	}
	err = Transfer(root, "a", "b", fmt.Sprintf("%x", sha256.Sum256(input)), false, 0644, func() error {
		return root.WriteFile("a", []byte("replacement"), 0644)
	})
	if !errors.Is(err, ErrChanged) {
		t.Fatal("source version not checked", err)
	}
	if _, err = os.Stat(filepath.Join(root.Name(), "b")); !os.IsNotExist(err) {
		t.Fatal("changed source published")
	}
}
