package security

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidators(t *testing.T) {
	for _, good := range []string{"Ubuntu-24.04", "Debian", "archlinux", "Ubuntu 24", "My Linux"} {
		if !IsValidDistroName(good) {
			t.Fatalf("expected valid distro %q", good)
		}
	}
	for _, bad := range []string{"", " lead", "trail ", "a  b", "../bad", "foo;id"} {
		if IsValidDistroName(bad) {
			t.Fatalf("expected invalid distro %q", bad)
		}
	}

	if !IsValidComposeRootPath("~/docker") || !IsValidComposeRootPath("/opt/stacks") {
		t.Fatal("expected valid compose roots")
	}
	for _, bad := range []string{"", "relative/path", "~/../etc", "/opt/a;rm", `C:\win`} {
		if IsValidComposeRootPath(bad) {
			t.Fatalf("expected invalid compose root %q", bad)
		}
	}

	if !IsValidBackupDir(`D:\WSL\backup`) || !IsValidBackupDir(`C:\Users\demo\backup`) {
		t.Fatal("expected valid backup dirs")
	}
	for _, bad := range []string{"", `/mnt/d/foo`, `D:\a\..\b`, `D:\bad|dir`, `D:\`, `C:\`, `C:\Windows`, `C:\Windows\System32`, `C:\Program Files\Demo`} {
		if IsValidBackupDir(bad) {
			t.Fatalf("expected invalid backup dir %q", bad)
		}
	}

	if !IsValidContainerRef("web-app_1") || IsValidContainerRef("../x") {
		t.Fatal("container validator mismatch")
	}
	if !IsValidProjectName("my-stack_1") || !IsValidProjectName("MyWebApp") || !IsValidProjectName("redis-7.2") || IsValidProjectName(".env") || IsValidProjectName("a..b") {
		t.Fatal("project validator mismatch")
	}
	if !IsValidImageRef("ghcr.io/org/app:v1.0") || IsValidImageRef("alpine;id") {
		t.Fatal("image validator mismatch")
	}
	if !IsValidBackupFile("app_v1.tar") || !IsValidBackupFile("vol.tar.gz") || IsValidBackupFile("../x.tar") {
		t.Fatal("backup file validator mismatch")
	}
}

func TestMiddleware(t *testing.T) {
	h := Middleware("127.0.0.1:19876", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "http://evil.com/api/health", nil)
	req.Host = "evil.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad host, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/wsl/start", nil)
	req.Host = "127.0.0.1:19876"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without header, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/wsl/start", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", ExpectedXHRHeader)
	req.Header.Set("Origin", "http://127.0.0.1:19876")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid POST, got %d", rec.Code)
	}

	for _, badSFS := range []string{"cross-site", "same-site"} {
		req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
		req.Host = "127.0.0.1:19876"
		req.Header.Set("Sec-Fetch-Site", badSFS)
		req.Header.Set("X-Requested-With", ExpectedXHRHeader)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for Sec-Fetch-Site=%q, got %d", badSFS, rec.Code)
		}
	}

	// GET /api/health succeeds without X-Requested-With and sets CSP header.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/health", nil)
	req.Host = "127.0.0.1:19876"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("expected 200 and CSP on /api/health, got %d (csp=%q)", rec.Code, rec.Header().Get("Content-Security-Policy"))
	}

	// GET /api/overview without X-Requested-With must be 403.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
	req.Host = "127.0.0.1:19876"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /api/overview without X-Requested-With, got %d", rec.Code)
	}

	for _, goodSFS := range []string{"same-origin", "none", ""} {
		req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
		req.Host = "127.0.0.1:19876"
		req.Header.Set("X-Requested-With", ExpectedXHRHeader)
		if goodSFS != "" {
			req.Header.Set("Sec-Fetch-Site", goodSFS)
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for Sec-Fetch-Site=%q, got %d", goodSFS, rec.Code)
		}
	}

	h6 := Middleware("[::1]:19876", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, goodHost := range []string{"[::1]:19876", "[0000:0000:0000:0000:0000:0000:0000:0001]:19876", "localhost:19876", "127.0.0.1:19876"} {
		req = httptest.NewRequest(http.MethodPost, "http://[::1]:19876/api/wsl/start", nil)
		req.Host = goodHost
		req.Header.Set("X-Requested-With", ExpectedXHRHeader)
		req.Header.Set("Origin", "http://[::1]:19876")
		rec = httptest.NewRecorder()
		h6.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on IPv6 listener for host %q, got %d", goodHost, rec.Code)
		}
	}
	req = httptest.NewRequest(http.MethodGet, "http://[::1]:19876/api/health", nil)
	req.Host = "[::1]:19877"
	rec = httptest.NewRecorder()
	h6.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched port host, got %d", rec.Code)
	}
}

func TestIsLoopbackListenAddr(t *testing.T) {
	for _, good := range []string{"127.0.0.1:19876", "localhost:19876", "[::1]:19876"} {
		if _, _, ok := IsLoopbackListenAddr(good); !ok {
			t.Fatalf("expected valid loopback listen addr %q", good)
		}
	}
	for _, bad := range []string{"", "0.0.0.0:19876", ":19876", "[::]:19876", "192.168.1.10:19876", "127.0.0.1:99999", "127.0.0.1"} {
		if _, _, ok := IsLoopbackListenAddr(bad); ok {
			t.Fatalf("expected invalid/non-loopback listen addr %q", bad)
		}
	}
}

func TestMiddlewareWithTokenAndHeaders(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	h := MiddlewareWithToken("127.0.0.1:19876", tok, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	// /api/health bypasses token auth and still receives strict headers & Cache-Control: no-store
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/health", nil)
	req.Host = "127.0.0.1:19876"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/health, got %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" || rec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("missing hardened security headers: %+v", rec.Header())
	}
	if strings.Contains(rec.Header().Get("Content-Security-Policy"), "unsafe-inline") {
		t.Fatalf("CSP must not allow unsafe-inline: %q", rec.Header().Get("Content-Security-Policy"))
	}

	// Missing or invalid token returns 401
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("X-Requested-With", ExpectedXHRHeader)
	req.Header.Set("X-Auth-Token", "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}

	// Accepts X-Auth-Token, Bearer, and HttpOnly cookie
	for _, setAuth := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("X-Auth-Token", tok) },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) },
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: AuthCookieName, Value: tok}) },
	} {
		req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
		req.Host = "127.0.0.1:19876"
		req.Header.Set("X-Requested-With", ExpectedXHRHeader)
		setAuth(req)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 with valid auth, got %d", rec.Code)
		}
	}
}

func TestRestrictPathToCurrentUser(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := RestrictPathToCurrentUser(dir); err != nil {
		t.Fatalf("RestrictPathToCurrentUser(dir) failed: %v", err)
	}
	f := filepath.Join(dir, "session.token")
	if err := writeRestrictedFileAtomic(f, []byte("abc\n")); err != nil {
		t.Fatalf("writeRestrictedFileAtomic failed: %v", err)
	}
	b, err := os.ReadFile(f)
	if err != nil || string(b) != "abc\n" {
		t.Fatalf("unexpected token file readback: %q err=%v", string(b), err)
	}
}

func TestSetupAndContainerValidators(t *testing.T) {
	for _, good := range []string{"Ubuntu-24.04", "Ubuntu-26.04", "Debian", "FedoraLinux-45", "archlinux", "OracleLinux_9_5"} {
		if !IsValidInstallableDistro(good) {
			t.Fatalf("expected valid installable distro ID %q", good)
		}
	}
	for _, bad := range []string{"", "-d", "--flag", "EvilDistro;id", "a..b", "bad space", "foo'bar"} {
		if IsValidInstallableDistro(bad) {
			t.Fatalf("expected invalid installable distro ID %q", bad)
		}
	}

	got, err := NormalizeAndValidateMirrorURL("abc12345")
	if err != nil || got != "https://abc12345.mirror.aliyuncs.com" {
		t.Fatalf("expected Aliyun ACR ID expansion, got %q err=%v", got, err)
	}
	got, err = NormalizeAndValidateMirrorURL("https://docker.mirrors.ustc.edu.cn/")
	if err != nil || got != "https://docker.mirrors.ustc.edu.cn" {
		t.Fatalf("unexpected normalized mirror URL: %q err=%v", got, err)
	}
	got, err = NormalizeAndValidateMirrorURL("https://registry.example.com:5000/")
	if err != nil || got != "https://registry.example.com:5000" {
		t.Fatalf("expected valid custom port mirror URL, got %q err=%v", got, err)
	}
	for _, badMirror := range []string{
		"",
		"javascript:alert(1)",
		"https://user:pass@example.com",
		"https://example.com?q=1",
		"https://bad host/path",
		"https://evil.com;id",
		"https://mirror.example.com:99999",
		"https://mirror.example.com:0",
		"https://mirror.example.com:",
		"http://169.254.169.254",
		"http://0.0.0.0:5000",
	} {
		if _, err := NormalizeAndValidateMirrorURL(badMirror); err == nil {
			t.Fatalf("expected invalid mirror URL %q to fail", badMirror)
		}
	}

	for _, goodPort := range []string{"8080:80", "127.0.0.1:8080:80", "127.0.0.1:8000-8010:8000-8010/tcp", "[::1]:9000:9000/udp"} {
		if !IsValidPortMapping(goodPort) {
			t.Fatalf("expected valid port mapping %q", goodPort)
		}
	}
	for _, badPort := range []string{"", "-p", "80", "127.0.0.1:99999:80", "127.0.0.1:8010-8000:80", "8080:80/icmp"} {
		if IsValidPortMapping(badPort) {
			t.Fatalf("expected invalid port mapping %q", badPort)
		}
	}

	for _, goodVol := range []string{"app_data:/data", "redis_data:/data:rw", "~/docker/web:/usr/share/nginx/html:ro", "/home/alice/data:/data"} {
		if !IsValidVolumeMount(goodVol, "/home/alice") {
			t.Fatalf("expected valid volume mount %q", goodVol)
		}
	}
	if !IsValidVolumeMount("app_data:/data", "/root") {
		t.Fatal("named volume should still work when linuxHome is /root fallback")
	}
	for _, badVol := range []string{
		"",
		"-v",
		"/etc:/hostetc",
		"/var/run/docker.sock:/var/run/docker.sock",
		"/home/alice/../../etc:/etc",
		"vol:/proc/mem",
		"vol:/data:exec",
		"~/.ssh:/root/.ssh",
		"~/.docker:/mnt",
		"~/.bashrc:/etc/bash.bashrc",
		"/home/alice/.config:/cfg",
		"~/app/.git:/src",
	} {
		if IsValidVolumeMount(badVol, "/home/alice") {
			t.Fatalf("expected invalid/unsafe volume mount %q", badVol)
		}
	}
	if IsValidVolumeMount("~/data:/data", "/root") {
		t.Fatal("host bind mount must be rejected when linuxHome is /root fallback")
	}

	// ValidateWSLInstallDir allows new or empty subfolders and blocks non-empty/system folders.
	nonEmptyDir := filepath.Join(t.TempDir(), "nonempty")
	if err := os.MkdirAll(nonEmptyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyDir, "keep.txt"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateWSLInstallDir(nonEmptyDir); err == nil {
		t.Fatal("expected non-empty WSL install dir to be rejected")
	}
	emptyDir := filepath.Join(t.TempDir(), "empty")
	if err := os.MkdirAll(emptyDir, 0755); err != nil {
		t.Fatal(err)
	}
	if gotDir, err := ValidateWSLInstallDir(emptyDir); err != nil || gotDir != emptyDir {
		t.Fatalf("expected empty WSL install dir to pass, got (%q, %v)", gotDir, err)
	}
	newDir := filepath.Join(t.TempDir(), "Ubuntu-New")
	if gotDir, err := ValidateWSLInstallDir(newDir); err != nil || gotDir != newDir {
		t.Fatalf("expected non-existent subfolder to pass, got (%q, %v)", gotDir, err)
	}
	if _, err := ValidateWSLInstallDir(`C:\Windows`); err == nil {
		t.Fatal("expected system directory to be rejected")
	}

	if !IsValidEnvAssignment("MYSQL_ROOT_PASSWORD=abc=123") || IsValidEnvAssignment("NOEQUALS") || IsValidEnvAssignment("1BAD=x") || IsValidEnvAssignment("A=b\nc") {
		t.Fatal("env assignment validator mismatch")
	}
}
