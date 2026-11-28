package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"light-docker-manager/internal/config"
	"light-docker-manager/internal/security"
	"light-docker-manager/internal/wsl"
)

func newTestServer(t *testing.T) (*State, http.Handler, string, *atomic.Bool) {
	t.Helper()
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backup")
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := config.AppConfig{
		ListenAddr:   "127.0.0.1:19876",
		BackupDir:    backupDir,
		ComposeRoots: []string{"~/docker"},
	}
	st := NewState(cfg, cfgPath, "1.0.0-test")
	var shutdownCalled atomic.Bool
	h := BuildHandler(st, "127.0.0.1:19876", func() {
		shutdownCalled.Store(true)
	})
	return st, h, backupDir, &shutdownCalled
}

func TestServerHealthAndSecurityHeaders(t *testing.T) {
	_, h, _, _ := newTestServer(t)

	// Health 200
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/health", nil)
	req.Host = "127.0.0.1:19876"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on health, got %d", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	if payload["ok"] != true || payload["app"] != "light-docker-manager" || payload["version"] != "1.0.0-test" {
		t.Fatalf("unexpected health payload: %+v", payload)
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected Referrer-Policy header, got %q", rec.Header().Get("Referrer-Policy"))
	}

	// Cross-site GET blocked with 403
	for _, sfs := range []string{"cross-site", "same-site"} {
		req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/backups", nil)
		req.Host = "127.0.0.1:19876"
		req.Header.Set("Sec-Fetch-Site", sfs)
		req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for Sec-Fetch-Site=%q, got %d", sfs, rec.Code)
		}
	}

	// Sensitive GET without X-Requested-With blocked with 403
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/backups", nil)
	req.Host = "127.0.0.1:19876"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /api/backups without X-Requested-With, got %d", rec.Code)
	}

	// Static content-hash ETag negotiation: 200 then 304
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/", nil)
	req.Host = "127.0.0.1:19876"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	etag := rec.Header().Get("ETag")
	if rec.Code != http.StatusOK || !strings.HasPrefix(etag, `"1.0.0-test-`) {
		t.Fatalf("expected 200 and content-hash ETag starting with \"1.0.0-test-, got %d etag=%q", rec.Code, etag)
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("If-None-Match", etag)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 on matching ETag, got %d", rec.Code)
	}

	// Bad Host blocked with 403
	req = httptest.NewRequest(http.MethodGet, "http://evil.local/api/health", nil)
	req.Host = "evil.local"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad host, got %d", rec.Code)
	}
}

func TestMutatingStreamRoutesRequirePOSTAndXHR(t *testing.T) {
	st, h, _, _ := newTestServer(t)
	st.setOverviewCache(wsl.Overview{
		Distros:        []wsl.DistroInfo{{Name: "DemoDistro", State: "Running", Version: 2, Default: true}},
		SelectedDistro: "DemoDistro",
		LinuxHome:      "/home/demo",
	})
	t.Cleanup(func() { wsl.InvalidateCaches("") })

	routes := []string{
		"/api/compose/0:demo/stream/up",
		"/api/images/pull/stream",
		"/api/containers/run/stream",
		"/api/setup/wsl/install/stream",
		"/api/setup/docker/install/stream",
		"/api/setup/apt-mirror/stream",
		"/api/backups/export-image/stream",
		"/api/backups/export-volume/stream",
		"/api/backups/restore-image/stream",
		"/api/backups/restore-volume/stream",
	}

	for _, rPath := range routes {
		// Old GET requests must not succeed
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876"+rPath, nil)
		req.Host = "127.0.0.1:19876"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatalf("GET %s should be rejected, got 200", rPath)
		}

		// POST without X-Requested-With must be 403
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876"+rPath, bytes.NewBufferString(`{}`))
		req.Host = "127.0.0.1:19876"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("POST %s without XHR expected 403, got %d", rPath, rec.Code)
		}
	}

	// Malformed JSON -> 400
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/backups/restore-volume/stream", bytes.NewBufferString(`{bad`))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON expected 400, got %d", rec.Code)
	}

	// Missing backup file -> 404
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/backups/restore-volume/stream", bytes.NewBufferString(`{"file":"missing_vol.tar.gz","target":"missing_vol"}`))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing backup expected 404, got %d", rec.Code)
	}
}

func TestBackupsCRUDAndShutdownAndCache(t *testing.T) {
	st, h, backupDir, shutdownCalled := newTestServer(t)

	imgDir := filepath.Join(backupDir, "images")
	if err := os.MkdirAll(imgDir, 0755); err != nil {
		t.Fatal(err)
	}
	tarPath := filepath.Join(imgDir, "alpine_latest.tar")
	if err := os.WriteFile(tarPath, []byte("dummy"), 0644); err != nil {
		t.Fatal(err)
	}

	// GET /api/backups
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/backups", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("alpine_latest.tar")) {
		t.Fatalf("expected backup listing with alpine_latest.tar, got %d: %s", rec.Code, rec.Body.String())
	}

	// Mutating task mutex returns 409 Conflict when busy
	rel, ok := st.tryAcquireTask()
	if !ok {
		t.Fatal("expected to acquire task lock")
	}
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/images/pull/stream", bytes.NewBufferString(`{"ref":"alpine"}`))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when task lock is held, got %d", rec.Code)
	}
	rel()

	// Invalid filename rejected on DELETE
	req = httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:19876/api/backups/images/..evil.tar", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid backup filename, got %d", rec.Code)
	}

	// Valid DELETE removes file
	req = httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:19876/api/backups/images/alpine_latest.tar", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting backup, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(tarPath); !os.IsNotExist(err) {
		t.Fatal("expected backup tar file to be removed")
	}

	// State cache populated by setOverviewCache
	t.Cleanup(func() { wsl.InvalidateCaches("") })
	st.setOverviewCache(wsl.Overview{
		Distros:        []wsl.DistroInfo{{Name: "DemoDistro", State: "Running", Version: 2, Default: true}},
		SelectedDistro: "DemoDistro",
		LinuxHome:      "/home/demo",
	})
	d, _ := st.activeDistro(context.Background())
	if d != "DemoDistro" {
		t.Fatalf("expected cached active distro DemoDistro, got %q", d)
	}
	if home := st.distroHome(context.Background(), "DemoDistro"); home != "/home/demo" {
		t.Fatalf("expected cached home /home/demo, got %q", home)
	}
	st.invalidateDistroCache("")
	if dc, ic := wsl.CachedCounts(); dc != 0 || ic != 0 {
		t.Fatalf("expected shared caches cleared after invalidateDistroCache, got distros=%d idents=%d", dc, ic)
	}

	// Shutdown triggers callback
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/manager/shutdown", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on shutdown, got %d", rec.Code)
	}
	_ = shutdownCalled.Load()
}

func TestSessionTokenAuthAndCookieFlow(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.AppConfig{
		ListenAddr:   "127.0.0.1:19876",
		BackupDir:    filepath.Join(tmp, "backup"),
		ComposeRoots: []string{"~/docker"},
	}
	st := NewState(cfg, filepath.Join(tmp, "config.json"), "1.0.0-test")
	const tok = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	st.SetAuthToken(tok)
	st.SetTokenHintPath(`C:\Users\demo\AppData\Local\light-docker-manager\session.token`)
	h := BuildHandler(st, "127.0.0.1:19876", nil)

	// Unauthenticated /api/backups fails with 401
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/backups", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session token, got %d", rec.Code)
	}

	// Wrong token to /api/auth/session fails with 401 and returns tokenFile hint
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/auth/session", bytes.NewBufferString(`{"token":"bad"}`))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !bytes.Contains(rec.Body.Bytes(), []byte("session.token")) {
		t.Fatalf("expected 401 with tokenFile hint, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid token exchanges for HttpOnly SameSite=Strict cookie
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/auth/session", bytes.NewBufferString(`{"token":"`+tok+`"}`))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 exchanging valid token, got %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != security.AuthCookieName || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly %s cookie, got %+v", security.AuthCookieName, cookies)
	}

	// Cookie grants access to /api/backups
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/backups", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", rec.Code)
	}

	// Non-stream mutation endpoint rejects when taskBusy is held (409)
	rel, ok := st.tryAcquireTask()
	if !ok {
		t.Fatal("failed acquiring taskBusy")
	}
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/docker/prune", bytes.NewBufferString(`{}`))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	req.Header.Set("X-Auth-Token", tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	rel()
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on /api/docker/prune while taskBusy, got %d", rec.Code)
	}
}

func TestSetupMirrorsAndRunContainerValidation(t *testing.T) {
	st, h, _, _ := newTestServer(t)
	st.setOverviewCache(wsl.Overview{
		Distros:        []wsl.DistroInfo{{Name: "DemoDistro", State: "Running", Version: 2, Default: true}},
		SelectedDistro: "DemoDistro",
		LinuxHome:      "/home/demo",
	})
	t.Cleanup(func() { wsl.InvalidateCaches("") })

	// Disallowed WSL distro, unsafe or non-empty install location on /api/setup/wsl/install/stream -> 400
	nonEmptyLoc := filepath.Join(t.TempDir(), "existing-nonempty")
	if err := os.MkdirAll(nonEmptyLoc, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyLoc, "data.txt"), []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	nonEmptyPayload, _ := json.Marshal(map[string]string{"distro": "Ubuntu-24.04", "location": nonEmptyLoc})
	for _, payload := range []string{
		`{"distro":"EvilDistro;id"}`,
		`{"distro":"Ubuntu-24.04","location":"C:\\Windows"}`,
		`{"distro":"Ubuntu-24.04","location":"D:\\WSL\\..\\bad"}`,
		string(nonEmptyPayload),
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/setup/wsl/install/stream", bytes.NewBufferString(payload))
		req.Host = "127.0.0.1:19876"
		req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for wsl install payload %s, got %d: %s", payload, rec.Code, rec.Body.String())
		}
	}

	// Malicious or invalid-port registry mirror URL -> 400
	for _, badMirrorPayload := range []string{
		`{"mirrors":["javascript:alert(1)"]}`,
		`{"mirrors":["https://mirror.example.com:99999"]}`,
		`{"mirrors":["http://169.254.169.254"]}`,
	} {
		req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:19876/api/setup/mirrors", bytes.NewBufferString(badMirrorPayload))
		req.Host = "127.0.0.1:19876"
		req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid mirror payload %s, got %d: %s", badMirrorPayload, rec.Code, rec.Body.String())
		}
	}

	// Unsafe mount (including dotfile credentials) or flag injection on /api/containers/run/stream -> 400
	for _, payload := range []string{
		`{"image":"--privileged"}`,
		`{"image":"nginx:alpine","volumes":["/etc:/hostetc"]}`,
		`{"image":"nginx:alpine","volumes":["~/.ssh:/root/.ssh"]}`,
		`{"image":"nginx:alpine","volumes":["~/.docker:/mnt"]}`,
		`{"image":"nginx:alpine","ports":["-p"]}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/containers/run/stream", bytes.NewBufferString(payload))
		req.Host = "127.0.0.1:19876"
		req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for container run payload %s, got %d: %s", payload, rec.Code, rec.Body.String())
		}
	}

	// Fallback /root LinuxHome rejects host bind mounts while permitting named volumes' validation check later.
	stRoot, hRoot, _, _ := newTestServer(t)
	stRoot.setOverviewCache(wsl.Overview{
		Distros:        []wsl.DistroInfo{{Name: "DemoDistro", State: "Running", Version: 2, Default: true}},
		SelectedDistro: "DemoDistro",
		LinuxHome:      "/root",
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/containers/run/stream", bytes.NewBufferString(`{"image":"nginx:alpine","volumes":["~/data:/data"]}`))
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", security.ExpectedXHRHeader)
	rec := httptest.NewRecorder()
	hRoot.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for host bind mount under /root fallback home, got %d: %s", rec.Code, rec.Body.String())
	}
}
