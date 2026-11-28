package server

import (
	"bytes"
	"encoding/json"
	"light-docker-manager/internal/config"
	"light-docker-manager/internal/security"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func newTestServer(t *testing.T) (*State, http.Handler, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.AppConfig{
		DockerContext: "default",
		ComposeRoots:  []string{filepath.Join(dir, "compose")},
		BackupDir:     filepath.Join(dir, "backups"),
		ListenAddr:    "127.0.0.1:19876",
	}
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	st := NewState(cfg, filepath.Join(dir, "config.json"), tok, "test-mac", nil)
	return st, st.Handler(), tok
}

func TestHealthAndStaticAssets(t *testing.T) {
	_, h, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/health", nil)
	req.Host = "127.0.0.1:19876"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"light-docker-manager"`) {
		t.Fatalf("unexpected health response: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/", nil)
	req.Host = "127.0.0.1:19876"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Light Docker Manager") {
		t.Fatalf("unexpected index.html response: %d", rec.Code)
	}
}

func TestSettingsAndContextSelect(t *testing.T) {
	_, h, tok := newTestServer(t)

	body, _ := json.Marshal(map[string]string{"context": "orbstack"})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/context/select", bytes.NewReader(body))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("context select failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/settings", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"orbstack"`) {
		t.Fatalf("settings readback failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestComposeFilePathContainment(t *testing.T) {
	_, h, tok := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/compose/file?path=/etc/passwd", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unauthorized compose file path, got %d", rec.Code)
	}
}

func TestSaveMirrorsRejectsHTTP(t *testing.T) {
	_, h, tok := newTestServer(t)

	body, _ := json.Marshal(map[string][]string{"mirrors": {"http://mirror.example.com"}})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/setup/mirrors", bytes.NewReader(body))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP mirror to be rejected, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestStreamConcurrencyLimit(t *testing.T) {
	st, h, tok := newTestServer(t)

	for i := 0; i < cap(st.streamSem); i++ {
		st.streamSem <- struct{}{}
	}
	defer func() {
		for len(st.streamSem) > 0 {
			<-st.streamSem
		}
	}()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/setup/install-orbstack/stream", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when stream semaphore is full, got %d %s", rec.Code, rec.Body.String())
	}
}
