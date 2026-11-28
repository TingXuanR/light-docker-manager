package security

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidators(t *testing.T) {
	if !IsValidContextName("orbstack") || !IsValidContextName("desktop-linux") {
		t.Fatal("valid context names rejected")
	}
	if IsValidContextName("") || IsValidContextName("bad context") || IsValidContextName("../etc") {
		t.Fatal("invalid context names accepted")
	}

	if !IsValidContainerRef("my_app-1") || !IsValidContainerRef("a1b2c3d4e5f6") {
		t.Fatal("valid container refs rejected")
	}
	if IsValidContainerRef("-bad") || IsValidContainerRef("foo;rm") {
		t.Fatal("invalid container refs accepted")
	}

	if !IsValidImageRef("nginx:alpine") || !IsValidImageRef("ghcr.io/org/app:v1.2.3") {
		t.Fatal("valid image refs rejected")
	}
	if IsValidImageRef("../evil:latest") || IsValidImageRef("bad image") {
		t.Fatal("invalid image refs accepted")
	}

	if !IsValidPortMapping("8080:80") || !IsValidPortMapping("127.0.0.1:5432:5432/tcp") {
		t.Fatal("valid ports rejected")
	}
	if IsValidPortMapping("99999:80") || IsValidPortMapping("80:80/icmp") {
		t.Fatal("invalid ports accepted")
	}
}

func TestIsValidVolumeMount(t *testing.T) {
	valid := []string{
		"/Users/developer/data:/data",
		"/Users/developer/site:/usr/share/nginx/html:ro",
		"pgdata:/var/lib/postgresql/data",
	}
	for _, v := range valid {
		if !IsValidVolumeMount(v) {
			t.Fatalf("expected valid volume mount: %s", v)
		}
	}

	invalid := []string{
		"/var/run/docker.sock:/var/run/docker.sock",
		"/:/hostroot",
		"/etc:/host-etc:ro",
		"/System/Library:/sys:ro",
		"/Users/developer/.ssh:/root/.ssh:ro",
		"~/.orbstack/run:/sock",
		"/Users/developer/.docker/run:/sock",
		"/Users/developer/Library/LaunchAgents:/la",
		"foo:/",
		"/Users/developer/../etc:/x",
		"/opt/homebrew:/brew:ro",
	}
	for _, v := range invalid {
		if IsValidVolumeMount(v) {
			t.Fatalf("expected invalid volume mount to be rejected: %s", v)
		}
	}
}

func TestIsValidBackupDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		tmp := t.TempDir()
		if !IsValidBackupDir(tmp) {
			t.Fatalf("expected temp backup dir %s to pass on Windows test host", tmp)
		}
		if IsValidBackupDir(`C:\`) || IsValidBackupDir(`C:\Windows`) {
			t.Fatal("expected root or Windows dir to fail")
		}
		return
	}

	valid := []string{
		"~/Documents/DockerBackups",
		"/Users/developer/Backups",
		"/Volumes/ExternalSSD/DockerBackups",
	}
	for _, d := range valid {
		if !IsValidBackupDir(d) {
			t.Fatalf("expected valid macOS backup dir: %s", d)
		}
	}

	invalid := []string{
		"/",
		"~",
		"/Users",
		"/Volumes",
		"/var",
		"/private",
		"/tmp",
		"/System",
		"/Library/Preferences",
		"/Applications",
		"/etc",
		"/var/root",
		"/private/var/run",
		"/Users/developer/.ssh",
		"/Users/developer/../etc",
	}
	for _, d := range invalid {
		if IsValidBackupDir(d) {
			t.Fatalf("expected invalid macOS backup dir to be rejected: %s", d)
		}
	}

	if runtime.GOOS == "darwin" {
		tmp := t.TempDir()
		if !IsValidBackupDir(tmp) {
			t.Fatalf("expected macOS t.TempDir() %s to remain valid", tmp)
		}
	}
}

func TestNormalizeAndValidateMirrorURL(t *testing.T) {
	got, err := NormalizeAndValidateMirrorURL("https://registry.example.com/")
	if err != nil || got != "https://registry.example.com" {
		t.Fatalf("unexpected mirror result: got=%q err=%v", got, err)
	}
	bad := []string{
		"http://mirror.example.com",
		"https://user:pass@mirror.example.com",
		"https://mirror.example.com/v2",
		"https://mirror.example.com?a=1",
	}
	for _, raw := range bad {
		if _, err := NormalizeAndValidateMirrorURL(raw); err == nil {
			t.Fatalf("expected error for invalid mirror %s", raw)
		}
	}
}

func TestMiddlewareAuthAndCSRF(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	h := MiddlewareWithToken(tok, inner)

	// /api/health bypasses auth
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/health", nil)
	req.Host = "127.0.0.1:19876"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on health, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "style-src 'self'") {
		t.Fatalf("missing strict CSP header")
	}

	// Non-loopback host rejected
	req = httptest.NewRequest(http.MethodGet, "http://evil.com/api/health", nil)
	req.Host = "evil.com:19876"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on evil host, got %d", rec.Code)
	}

	// Unauthenticated API rejected
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
	req.Host = "127.0.0.1:19876"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Authenticated POST without X-Requested-With rejected
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/settings", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without XHR header, got %d", rec.Code)
	}

	// Authenticated POST with X-Requested-With passes
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/settings", nil)
	req.Host = "127.0.0.1:19876"
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Requested-With", ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with token+XHR, got %d", rec.Code)
	}

	// Cookie auth allowed on GET (for EventSource)
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
	req.Host = "127.0.0.1:19876"
	req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: tok})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET with cookie, got %d", rec.Code)
	}

	// Cookie auth allowed on POST after Cmd+R reload when X-Requested-With is present
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/settings", nil)
	req.Host = "127.0.0.1:19876"
	req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: tok})
	req.Header.Set("X-Requested-With", ExpectedXHRHeader)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST with cookie+XHR, got %d", rec.Code)
	}

	// Cookie auth on POST without X-Requested-With rejected
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19876/api/settings", nil)
	req.Host = "127.0.0.1:19876"
	req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: tok})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on POST with cookie but no XHR header, got %d", rec.Code)
	}

	// Cross-site Sec-Fetch-Site rejected even with valid cookie
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/overview", nil)
	req.Host = "127.0.0.1:19876"
	req.AddCookie(&http.Cookie{Name: AuthCookieName, Value: tok})
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site Sec-Fetch-Site, got %d", rec.Code)
	}
}

func TestWriteRestrictedFileAtomic(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "session.token")
	if err := writeRestrictedFileAtomic(target, []byte("secret-token\n")); err != nil {
		t.Fatalf("writeRestrictedFileAtomic failed: %v", err)
	}
	b, err := os.ReadFile(target)
	if err != nil || string(b) != "secret-token\n" {
		t.Fatalf("unexpected file contents: %q err=%v", string(b), err)
	}
}

func TestHealthProofHMAC(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const nonce = "abcdef0123456789abcdef0123456789"
	proof := ComputeHealthProof(tok, nonce)
	if !VerifyHealthProof(tok, nonce, proof) {
		t.Fatal("expected valid HMAC health proof to verify")
	}
	if VerifyHealthProof("wrong-token", nonce, proof) {
		t.Fatal("expected wrong token to fail health proof verification")
	}
	if VerifyHealthProof(tok, "wrong-nonce", proof) {
		t.Fatal("expected wrong nonce to fail health proof verification")
	}
}
