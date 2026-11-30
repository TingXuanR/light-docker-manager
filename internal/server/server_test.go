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
	"sync/atomic"
	"testing"
	"time"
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

func TestHeartbeatAndIdleAutoExit(t *testing.T) {
	dir := t.TempDir()
	cfg := config.AppConfig{
		DockerContext:   "default",
		ComposeRoots:    []string{filepath.Join(dir, "compose")},
		BackupDir:       filepath.Join(dir, "backups"),
		ListenAddr:      "127.0.0.1:19876",
		AutoExitMinutes: 5,
	}
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var stopped atomic.Bool
	st := NewState(cfg, filepath.Join(dir, "config.json"), tok, "test-mac", func() {
		stopped.Store(true)
	})
	h := st.Handler()

	st.lastActivityUnix.Store(1)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/heartbeat", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || st.lastActivityUnix.Load() <= 1 {
		t.Fatalf("expected heartbeat 200 and activity update, got %d ts=%d", rec.Code, st.lastActivityUnix.Load())
	}

	base := time.Unix(1_700_000_000, 0)
	st.lastActivityUnix.Store(base.Unix())

	// Active stream blocks auto-exit.
	st.streamSem <- struct{}{}
	if st.evaluateIdleExit(base.Add(10*time.Minute), true) || stopped.Load() {
		t.Fatal("expected busy stream semaphore to prevent idle auto-exit")
	}
	<-st.streamSem

	// Within timeout does not exit.
	if st.evaluateIdleExit(base.Add(12*time.Minute), true) {
		t.Fatal("expected recently reset idle timer not to exit immediately")
	}

	// After timeout triggers onShutdown once.
	if !st.evaluateIdleExit(base.Add(16*time.Minute), true) {
		t.Fatal("expected idle auto-exit after 5m inactivity")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && !stopped.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if !stopped.Load() {
		t.Fatal("expected onShutdown callback to be invoked")
	}
}
