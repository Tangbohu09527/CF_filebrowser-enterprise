package http

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestChunkUploadAuthenticationKeyUsesPersistedSettings(t *testing.T) {
	setupResourcePutTestEnv(t)

	if _, err := chunkUploadAuthenticationKey(); err == nil {
		t.Fatal("missing chunk upload authentication key was accepted")
	}

	config.Auth.Key = "configured-chunk-upload-test-key"
	key, err := chunkUploadAuthenticationKey()
	if err != nil {
		t.Fatalf("read configured chunk upload authentication key: %v", err)
	}
	if string(key) != config.Auth.Key {
		t.Fatalf("configured chunk upload authentication key: expected %q, got %q", config.Auth.Key, key)
	}

	persisted := *config
	persisted.Auth.Key = "persisted-chunk-upload-test-key"
	if saveErr := store.Settings.Save(&persisted); saveErr != nil {
		t.Fatalf("persist chunk upload authentication key: %v", saveErr)
	}
	config.Auth.Key = "different-process-config-key"

	key, err = chunkUploadAuthenticationKey()
	if err != nil {
		t.Fatalf("read persisted chunk upload authentication key: %v", err)
	}
	if string(key) != persisted.Auth.Key {
		t.Fatalf("persisted chunk upload authentication key: expected %q, got %q", persisted.Auth.Key, key)
	}
}

func TestChunkUploadProtocolValidation(t *testing.T) {
	h := newChunkUploadSecurityHarness(t)

	t.Run("valid chunks append and commit at the declared size", func(t *testing.T) {
		indexPath := "/public/valid-resume.bin"
		first := h.authenticatedChunk(indexPath, 0, 8, strings.NewReader("ABCD"), false)
		if first.Code != http.StatusOK {
			t.Fatalf("first chunk status: expected %d, got %d; body=%s", http.StatusOK, first.Code, first.Body.String())
		}
		second := h.authenticatedChunk(indexPath, 4, 8, strings.NewReader("EFGH"), false)
		if second.Code != http.StatusOK {
			t.Fatalf("second chunk status: expected %d, got %d; body=%s", http.StatusOK, second.Code, second.Body.String())
		}

		finalPath := h.realPath(indexPath)
		data, err := os.ReadFile(finalPath)
		if err != nil {
			t.Fatalf("read committed file: %v", err)
		}
		if !bytes.Equal(data, []byte("ABCDEFGH")) {
			t.Fatalf("committed content: expected %q, got %q", "ABCDEFGH", data)
		}
		if temps := snapshotChunkTemps(t, finalPath); len(temps) != 0 {
			t.Fatalf("completed upload retained %d temporary file(s)", len(temps))
		}
	})

	t.Run("total size cannot change during a session", func(t *testing.T) {
		indexPath := "/public/changed-total.bin"
		finalPath := h.realPath(indexPath)
		first := h.authenticatedChunk(indexPath, 0, 8, strings.NewReader("ABCD"), false)
		if first.Code != http.StatusOK {
			t.Fatalf("first chunk status: expected %d, got %d; body=%s", http.StatusOK, first.Code, first.Body.String())
		}
		changed := h.authenticatedChunk(indexPath, 4, 9, strings.NewReader("EFGH"), false)
		if changed.Code != http.StatusConflict {
			t.Fatalf("changed total status: expected %d, got %d; body=%s", http.StatusConflict, changed.Code, changed.Body.String())
		}

		temps := snapshotChunkTemps(t, finalPath)
		if len(temps) != 1 || !bytes.Equal(temps[0].data, []byte("ABCD")) {
			t.Fatalf("changed total modified the active upload: temps=%v", temps)
		}
		if _, err := os.Stat(finalPath); !os.IsNotExist(err) {
			t.Fatalf("changed total committed a final file: stat error=%v", err)
		}
	})

	t.Run("oversized continuation is rolled back", func(t *testing.T) {
		indexPath := "/public/oversized-continuation.bin"
		finalPath := h.realPath(indexPath)
		first := h.authenticatedChunk(indexPath, 0, 6, strings.NewReader("ABCD"), false)
		if first.Code != http.StatusOK {
			t.Fatalf("first chunk status: expected %d, got %d; body=%s", http.StatusOK, first.Code, first.Body.String())
		}
		unknownLengthBody := io.MultiReader(strings.NewReader("XYZ"))
		oversized := h.authenticatedChunk(indexPath, 4, 6, unknownLengthBody, false)
		if oversized.Code != http.StatusBadRequest {
			t.Fatalf("oversized chunk status: expected %d, got %d; body=%s", http.StatusBadRequest, oversized.Code, oversized.Body.String())
		}

		temps := snapshotChunkTemps(t, finalPath)
		if len(temps) != 1 || !bytes.Equal(temps[0].data, []byte("ABCD")) {
			t.Fatalf("oversized chunk changed the accepted prefix: temps=%v", temps)
		}
		if _, err := os.Stat(finalPath); !os.IsNotExist(err) {
			t.Fatalf("oversized chunk committed a final file: stat error=%v", err)
		}
	})

	t.Run("zero byte file commits but empty non-final chunk is rejected", func(t *testing.T) {
		zeroPath := "/public/zero-byte.bin"
		zero := h.authenticatedChunk(zeroPath, 0, 0, bytes.NewReader(nil), false)
		if zero.Code != http.StatusOK {
			t.Fatalf("zero-byte upload status: expected %d, got %d; body=%s", http.StatusOK, zero.Code, zero.Body.String())
		}
		info, err := os.Stat(h.realPath(zeroPath))
		if err != nil {
			t.Fatalf("stat zero-byte file: %v", err)
		}
		if info.Size() != 0 {
			t.Fatalf("zero-byte file size: expected 0, got %d", info.Size())
		}

		emptyPath := "/public/empty-non-final.bin"
		empty := h.authenticatedChunk(emptyPath, 0, 4, bytes.NewReader(nil), false)
		if empty.Code != http.StatusBadRequest {
			t.Fatalf("empty non-final chunk status: expected %d, got %d; body=%s", http.StatusBadRequest, empty.Code, empty.Body.String())
		}
		if temps := snapshotChunkTemps(t, h.realPath(emptyPath)); len(temps) != 0 {
			t.Fatalf("empty non-final chunk retained %d temporary file(s)", len(temps))
		}
	})

	t.Run("share upload preserves chunk validation status", func(t *testing.T) {
		indexPath := "/share-oversized.bin"
		response := h.sharedChunk(indexPath, 0, 1, strings.NewReader("XX"), false)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("share oversized chunk status: expected %d, got %d; body=%s", http.StatusBadRequest, response.Code, response.Body.String())
		}

		finalPath := h.realPath("/public" + indexPath)
		if _, err := os.Stat(finalPath); !os.IsNotExist(err) {
			t.Fatalf("share oversized chunk committed a final file: stat error=%v", err)
		}
		if temps := snapshotChunkTemps(t, finalPath); len(temps) != 0 {
			t.Fatalf("share oversized chunk retained %d temporary file(s)", len(temps))
		}
	})

	t.Run("target appearing during final chunk is not overwritten", func(t *testing.T) {
		indexPath := "/public/final-commit-race.bin"
		finalPath := h.realPath(indexPath)
		arrived := make(chan struct{}, 1)
		release := make(chan struct{})
		body := &coordinatedChunkReader{
			reader:  strings.NewReader("CHUNKED"),
			arrived: arrived,
			release: release,
		}

		var requests sync.WaitGroup
		requests.Add(1)
		responses := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			defer requests.Done()
			responses <- h.authenticatedChunk(indexPath, 0, 7, body, false)
		}()
		if received := waitForChunkReaders(arrived, 1, time.Second); received != 1 {
			close(release)
			requests.Wait()
			t.Fatalf("chunk reader did not start")
		}
		if err := os.WriteFile(finalPath, []byte("RACE"), 0644); err != nil {
			close(release)
			requests.Wait()
			t.Fatalf("create racing target: %v", err)
		}
		close(release)
		requests.Wait()
		response := <-responses
		if response.Code != http.StatusConflict {
			t.Fatalf("final commit race status: expected %d, got %d; body=%s", http.StatusConflict, response.Code, response.Body.String())
		}
		data, err := os.ReadFile(finalPath)
		if err != nil {
			t.Fatalf("read racing target: %v", err)
		}
		if !bytes.Equal(data, []byte("RACE")) {
			t.Fatalf("racing target was overwritten: got %q", data)
		}
		if temps := snapshotChunkTemps(t, finalPath); len(temps) != 0 {
			t.Fatalf("rejected final commit retained %d temporary file(s)", len(temps))
		}
	})

	t.Run("windows target matching is case insensitive", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("Windows filesystem behavior")
		}

		upperPath := "/public/Case-Target.bin"
		lowerPath := "/public/case-target.bin"
		first := h.authenticatedChunk(upperPath, 0, 8, strings.NewReader("ABCD"), false)
		if first.Code != http.StatusOK {
			t.Fatalf("first chunk status: expected %d, got %d; body=%s", http.StatusOK, first.Code, first.Body.String())
		}
		duplicate := h.authenticatedChunk(lowerPath, 0, 8, strings.NewReader("WXYZ"), false)
		if duplicate.Code != http.StatusConflict {
			t.Fatalf("case-variant duplicate status: expected %d, got %d; body=%s", http.StatusConflict, duplicate.Code, duplicate.Body.String())
		}

		temps := snapshotChunkTemps(t, h.realPath(upperPath))
		if len(temps) != 1 || !bytes.Equal(temps[0].data, []byte("ABCD")) {
			t.Fatalf("case-variant duplicate changed the active upload: temps=%v", temps)
		}
	})

	t.Run("stale cleanup ignores unauthenticated temporary names", func(t *testing.T) {
		targetPath := h.realPath("/public/forged-temp.bin")
		forgedPath := targetPath + chunkUploadTempMarker + strings.Repeat("A", chunkUploadTempTokenLen) + chunkUploadTempSuffix
		if err := os.WriteFile(forgedPath, []byte("USER FILE"), 0644); err != nil {
			t.Fatalf("create forged temporary name: %v", err)
		}
		staleTime := time.Now().Add(-72 * time.Hour)
		if err := os.Chtimes(forgedPath, staleTime, staleTime); err != nil {
			t.Fatalf("age forged temporary name: %v", err)
		}

		trigger := h.authenticatedChunk("/public/forged-cleanup-trigger.bin", 0, 4, strings.NewReader("NEXT"), false)
		if trigger.Code != http.StatusOK {
			t.Fatalf("cleanup trigger status: expected %d, got %d; body=%s", http.StatusOK, trigger.Code, trigger.Body.String())
		}
		data, err := os.ReadFile(forgedPath)
		if err != nil {
			t.Fatalf("forged temporary name was removed: %v", err)
		}
		if !bytes.Equal(data, []byte("USER FILE")) {
			t.Fatalf("forged temporary name content changed: got %q", data)
		}
	})

	t.Run("next upload clears expired fragments without in-memory timers", func(t *testing.T) {
		const expired = "/public/expired-before-restart.bin"
		const resumable = "/public/resumable-after-restart.bin"
		for _, target := range []string{expired, resumable} {
			first := h.authenticatedChunk(target, 0, 8, strings.NewReader("ABCD"), false)
			if first.Code != http.StatusOK {
				t.Fatalf("first chunk status for %s: %d, body=%s", target, first.Code, first.Body.String())
			}
			temps := snapshotChunkTemps(t, h.realPath(target))
			if len(temps) != 1 {
				t.Fatalf("expected one temporary file for %s, got %d", target, len(temps))
			}
			// Simulate loss of the in-memory cleanup timer. The previously
			// accepted fragment and persistent authentication key survive.
			stopChunkUploadTempCleanup(temps[0].path)
			if target == expired {
				stale := time.Now().Add(-chunkUploadTempTTL - time.Hour)
				if err := os.Chtimes(temps[0].path, stale, stale); err != nil {
					t.Fatalf("age temporary file: %v", err)
				}
			}
		}
		resumed := h.authenticatedChunk(resumable, 4, 8, strings.NewReader("EFGH"), false)
		if resumed.Code != http.StatusOK {
			t.Fatalf("resumed upload: %d, body=%s", resumed.Code, resumed.Body.String())
		}
		if data, err := os.ReadFile(h.realPath(resumable)); err != nil || string(data) != "ABCDEFGH" {
			t.Fatalf("resumed payload: %q, %v", data, err)
		}
		if temps := snapshotChunkTemps(t, h.realPath(expired)); len(temps) != 0 {
			t.Fatalf("next upload retained %d expired fragments", len(temps))
		}
	})
}

func TestChunkUploadSessionControl(t *testing.T) {
	h := newChunkUploadSecurityHarness(t)
	const oldID = "d491fbf4-c49d-4ac0-a511-4fd1cc398aa1"
	const newID = "be7c49b3-7bef-4103-a903-ad29fd0ec8f4"
	const path = "/public/session-control.bin"
	call := func(path, id, offset, action string, body io.Reader) *httptest.ResponseRecorder {
		query := url.Values{"source": {"source1"}, "path": {path}, "action": {action}}
		route := "/api/resources"
		if action != "" {
			route += "/upload-session"
		}
		req := httptest.NewRequest(http.MethodPost, route+"?"+query.Encode(), body)
		req.Header.Set("X-File-Upload-ID", id)
		req.Header.Set("X-File-Total-Size", strconv.Itoa(8))
		req.Header.Set("X-File-Chunk-Offset", offset)
		res := httptest.NewRecorder()
		h.router.ServeHTTP(res, req)
		return res
	}
	expect := func(res *httptest.ResponseRecorder, code int, body string) {
		t.Helper()
		if res.Code != code || !strings.Contains(res.Body.String(), body) {
			t.Fatalf("expected %d with %q, got %d %s", code, body, res.Code, res.Body.String())
		}
	}
	expect(call(path, oldID, "0", "", strings.NewReader("ABCD")), http.StatusOK, "")
	interrupted := io.MultiReader(strings.NewReader("W"), interruptedChunkReader{})
	expect(call(path, oldID, "4", "", interrupted), http.StatusInternalServerError, "")
	expect(call(path, oldID, "", "status", nil), http.StatusOK, `"offset":4`)
	expect(call(path, oldID, "", "cancel", nil), http.StatusOK, `"state":"cancelled"`)
	if temps := snapshotChunkTemps(t, h.realPath(path)); len(temps) != 0 {
		t.Fatalf("cancel retained %d temporary files", len(temps))
	}
	expect(call(path, newID, "0", "", strings.NewReader("1234")), http.StatusOK, "")
	expect(call(path, oldID, "", "cancel", nil), http.StatusOK, `"state":"cancelled"`)
	expect(call(path, oldID, "0", "", strings.NewReader("ABCD")), http.StatusConflict, "")
	expect(call(path, newID, "4", "", strings.NewReader("5678")), http.StatusOK, "")
	expect(call(path, newID, "", "cancel", nil), http.StatusOK, `"state":"completed"`)
	got, err := os.ReadFile(h.realPath(path))
	if err != nil || string(got) != "12345678" {
		t.Fatalf("downloaded final file %q, %v", got, err)
	}
}

type interruptedChunkReader struct{}

func (interruptedChunkReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestCompactUploadNamesAndLegacyContinuation(t *testing.T) {
	h := newChunkUploadSecurityHarness(t)
	for _, share := range []bool{false, true} {
		prefix := "直传"
		if share {
			prefix = "分享"
		}
		base := prefix + strings.Repeat("图", 70) + ".pdf"
		target := "/public/" + base
		send := func(offset int64, b string) *httptest.ResponseRecorder {
			if share {
				return h.sharedChunk("/"+base, offset, 8, strings.NewReader(b), false)
			}
			return h.authenticatedChunk(target, offset, 8, strings.NewReader(b), false)
		}
		if r := send(0, "ABCD"); r.Code != 200 {
			t.Errorf("long name: share=%v status=%d", share, r.Code)
			continue
		}
		temps, err := chunkUploadTempsForTarget(h.realPath(target))
		if err != nil || len(temps) != 1 {
			t.Fatal("missing temp", err)
		}
		name := filepath.Base(temps[0].path)
		if len(name) > 110 || strings.Contains(name, base) {
			t.Errorf("expected a bounded temporary name, length=%d", len(name))
		}
		stopChunkUploadTempCleanup(temps[0].path)
		if r := send(4, "EFGH"); r.Code != 200 {
			t.Fatalf("resume: %d", r.Code)
		}
		requireBytes(t, h.realPath(target), "ABCDEFGH")
	}
	const old = "/public/before-upgrade.pdf"
	target := h.realPath(old)
	prior := chunkUploadSessionKey("user:1", target, 8)
	token, err := newChunkUploadTempToken(target, prior)
	if err != nil {
		t.Fatal(err)
	}
	fragment := target + chunkUploadTempMarker + token + chunkUploadTempSuffix
	if err = os.WriteFile(fragment, []byte("ABCD"), 0600); err != nil {
		t.Fatal(err)
	}
	if r := h.authenticatedChunk(old, 0, 8, strings.NewReader("busy"), false); r.Code != 409 {
		t.Fatal("old session was ignored", r.Code)
	}
	if r := h.authenticatedChunk(old, 4, 8, strings.NewReader("EFGH"), false); r.Code != 200 {
		t.Fatal("old session could not resume", r.Code)
	}
	requireBytes(t, target, "ABCDEFGH")
}

func TestFullPartialUploadCommitsOnlyOnFinalRequest(t *testing.T) {
	h := newChunkUploadSecurityHarness(t)
	const id = "ed458802-cca1-41ab-aa02-17707b95561f"
	for _, payload := range []string{"data", ""} {
		size := strconv.Itoa(len(payload))
		name := "/public/partial-" + size + ".bin"
		final := h.realPath(name)
		request := func(status bool) *http.Request {
			path := "/api/resources"
			if status {
				path += "/upload-session"
			}
			r := httptest.NewRequest("POST", path+"?source=source1&path="+name+"&action=status", http.NoBody)
			r.Header.Set("X-File-Upload-ID", id)
			r.Header.Set("X-File-Total-Size", size)
			r.Header.Set("X-File-Chunk-Offset", size)
			return r
		}
		key := chunkUploadSessionKey("user:1\x00"+id, final, int64(len(payload)))
		token, err := newChunkUploadTempToken(final, key)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(final+chunkUploadTempMarker+token+chunkUploadTempSuffix, []byte(payload), 0600); err != nil {
			t.Fatal(err)
		}
		check := func(status bool, match string) {
			w := httptest.NewRecorder()
			h.router.ServeHTTP(w, request(status))
			if w.Code != 200 || !strings.Contains(w.Body.String(), match) {
				t.Fatalf("size=%s: %d %s", size, w.Code, w.Body.String())
			}
		}
		check(true, `"state":"partial"`)
		if _, err = os.Stat(final); !os.IsNotExist(err) {
			t.Fatal("status published an unconfirmed temp")
		}
		check(false, "")
		check(true, `"state":"completed"`)
		requireBytes(t, final, payload)
	}
}

func TestCompactUploadCleanupRequiresMatchingAuthenticatedTarget(t *testing.T) {
	h := newChunkUploadSecurityHarness(t)
	name := "/public/owned.bin"
	target := h.realPath(name)
	if response := h.authenticatedChunk(name, 0, 8, strings.NewReader("part"), false); response.Code != 200 {
		t.Fatal(response.Code)
	}
	fragments := snapshotChunkTemps(t, target)
	if len(fragments) != 1 {
		t.Fatal("expected current upload")
	}
	live := fragments[0].path
	stopChunkUploadTempCleanup(live)
	forged := strings.Replace(live, chunkUploadTargetID(target), chunkUploadTargetID(target+"-other"), 1)
	if live == forged {
		t.Fatal("expected compact name")
	}
	if err := os.WriteFile(forged, []byte("ordinary"), 0600); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-chunkUploadTempTTL - time.Hour)
	for _, file := range []string{live, forged} {
		if err := os.Chtimes(file, expired, expired); err != nil {
			t.Fatal(err)
		}
	}
	unlock := lockChunkUploadTarget(target)
	cleanupStaleChunkUploadTemps(filepath.Dir(target), target+"-new")
	unlock()
	requireBytes(t, live, "part")
	cleanupStaleChunkUploadTemps(filepath.Dir(target), target+"-new")
	if _, err := os.Stat(live); !os.IsNotExist(err) {
		t.Fatal("stale temp was not cleaned", err)
	}
	requireBytes(t, forged, "ordinary")
}
