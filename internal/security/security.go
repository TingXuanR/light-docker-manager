package security

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

const (
	// ExpectedXHRHeader is required on mutating API calls to defend against cross-site form/CORS requests.
	ExpectedXHRHeader = "docker-manager"
	// AuthCookieName carries the session token for browser GET requests such as EventSource streams.
	AuthCookieName = "docker_mgr_token"
)

var (
	contextNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	containerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	projectNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	imageRefRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$`)
	volumeNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	archiveNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.(tar|tar\.gz|tgz)$`)
	envKeyRe        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	restartPolicyRe = regexp.MustCompile(`^(no|always|unless-stopped|on-failure(:[0-9]{1,3})?)$`)
)

// IsValidContextName validates a Docker CLI context name.
func IsValidContextName(s string) bool {
	return contextNameRe.MatchString(s)
}

// IsValidContainerRef validates a container name or ID.
func IsValidContainerRef(s string) bool {
	return containerNameRe.MatchString(s)
}

// IsValidProjectName validates a Compose project name.
func IsValidProjectName(s string) bool {
	return projectNameRe.MatchString(s)
}

// IsValidImageRef validates a container image reference.
func IsValidImageRef(s string) bool {
	if !imageRefRe.MatchString(s) {
		return false
	}
	return !strings.Contains(s, "..")
}

// IsValidVolumeName validates a Docker volume name.
func IsValidVolumeName(s string) bool {
	return volumeNameRe.MatchString(s)
}

// IsValidArchiveName validates a backup filename without directory separators.
func IsValidArchiveName(s string) bool {
	if strings.ContainsAny(s, `/\`) || strings.Contains(s, "..") {
		return false
	}
	return archiveNameRe.MatchString(s)
}

// IsValidEnvKey validates an environment variable key.
func IsValidEnvKey(s string) bool {
	return envKeyRe.MatchString(s)
}

// IsValidEnvValue checks that an environment variable value contains no NUL bytes or line breaks.
func IsValidEnvValue(s string) bool {
	return !strings.ContainsAny(s, "\x00\r\n") && len(s) <= 4096
}

// IsValidRestartPolicy validates a Docker container restart policy.
func IsValidRestartPolicy(s string) bool {
	return s == "" || restartPolicyRe.MatchString(s)
}

// NormalizeAndValidateMirrorURL ensures a registry mirror URL is a clean HTTPS origin (or loopback HTTP).
func NormalizeAndValidateMirrorURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 256 || strings.ContainsAny(trimmed, "\x00\r\n\t ") {
		return "", errors.New("镜像地址格式无效")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("镜像地址解析失败")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("镜像地址不得包含凭据、查询参数或锚点")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("镜像地址缺少主机名")
	}
	if scheme != "https" {
		if !(scheme == "http" && (host == "127.0.0.1" || host == "localhost")) {
			return "", errors.New("仅允许 HTTPS 协议的镜像源")
		}
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("镜像源仅支持协议与域名根地址")
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("镜像源端口无效")
		}
	}
	out := scheme + "://" + strings.ToLower(u.Host)
	return out, nil
}

// IsValidPortMapping validates "hostPort:containerPort[/tcp|udp]" or "127.0.0.1:hostPort:containerPort[/tcp|udp]".
func IsValidPortMapping(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	proto := ""
	if idx := strings.LastIndex(s, "/"); idx != -1 {
		proto = strings.ToLower(s[idx+1:])
		if proto != "tcp" && proto != "udp" {
			return false
		}
		s = s[:idx]
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		return validPortNum(parts[0]) && validPortNum(parts[1])
	case 3:
		if parts[0] != "127.0.0.1" && parts[0] != "0.0.0.0" {
			return false
		}
		return validPortNum(parts[1]) && validPortNum(parts[2])
	default:
		return false
	}
}

func validPortNum(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

// IsValidVolumeMount validates a user-specified container volume binding, rejecting Docker socket
// exposure and critical macOS/Unix system or credential directories.
func IsValidVolumeMount(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 512 || strings.ContainsAny(s, "\x00\r\n") {
		return false
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	if len(parts) == 3 {
		mode := strings.ToLower(parts[2])
		if mode != "ro" && mode != "rw" {
			return false
		}
	}
	src := strings.TrimSpace(parts[0])
	dst := strings.TrimSpace(parts[1])
	if src == "" || dst == "" || dst == "/" || !strings.HasPrefix(dst, "/") {
		return false
	}
	if hasDotDotSegment(dst) || hasDotDotSegment(src) {
		return false
	}

	lowerSrc := strings.ToLower(src)
	lowerDst := strings.ToLower(dst)
	if strings.Contains(lowerSrc, "docker.sock") || strings.Contains(lowerDst, "docker.sock") {
		return false
	}

	// Named volume source
	if !strings.HasPrefix(src, "/") && !strings.HasPrefix(src, "~/") {
		return volumeNameRe.MatchString(src)
	}

	resolvedSrc := expandTildeForValidation(src)
	if resolvedSrc == "" || isSensitiveHostPath(resolvedSrc) {
		return false
	}
	return !symlinkResolvesToSensitive(resolvedSrc)
}

func expandTildeForValidation(p string) string {
	p = strings.TrimSpace(p)
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.ToSlash(filepath.Clean(home))
		}
		return ""
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return path.Clean(filepath.ToSlash(home) + "/" + p[2:])
		}
		return ""
	}
	return path.Clean(strings.ReplaceAll(p, `\`, `/`))
}

func hasDotDotSegment(p string) bool {
	norm := strings.ReplaceAll(p, `\`, `/`)
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isSensitiveHostPath(cleanPOSIX string) bool {
	cleanPOSIX = path.Clean(strings.ReplaceAll(cleanPOSIX, `\`, `/`))
	lower := strings.ToLower(cleanPOSIX)

	switch lower {
	case "/", "/users", "/volumes", "/var", "/private", "/private/var", "/tmp", "/private/tmp":
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		homeClean := strings.ToLower(path.Clean(filepath.ToSlash(home)))
		if lower == homeClean || lower == homeClean+"/library" || strings.HasPrefix(lower, homeClean+"/library/") {
			return true
		}
	}

	forbiddenPrefixes := []string{
		"/system",
		"/library",
		"/applications",
		"/bin",
		"/sbin",
		"/usr",
		"/etc",
		"/run",
		"/private/etc",
		"/var/root",
		"/var/db",
		"/var/run",
		"/private/var/root",
		"/private/var/db",
		"/private/var/run",
		"/opt/homebrew",
		"/cores",
		"/dev",
	}
	for _, pref := range forbiddenPrefixes {
		if lower == pref || strings.HasPrefix(lower, pref+"/") {
			return true
		}
	}

	sensitiveLeafSegments := []string{
		"/.ssh",
		"/.gnupg",
		"/.aws",
		"/.kube",
		"/.docker",
		"/.orbstack",
		"/.colima",
		"/.lima",
		"/.rd",
		"/.config",
		"/.netrc",
		"/.git-credentials",
		"/library/keychains",
		"/library/launchagents",
	}
	for _, seg := range sensitiveLeafSegments {
		if strings.HasSuffix(lower, seg) || strings.Contains(lower, seg+"/") {
			return true
		}
	}
	return false
}

func symlinkResolvesToSensitive(p string) bool {
	if runtime.GOOS == "windows" {
		return false
	}
	cleanP := filepath.Clean(p)
	cur := cleanP
	for cur != "/" && cur != "." {
		if fi, err := os.Lstat(cur); err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return true
				}
				break
			}
			rel, relErr := filepath.Rel(cur, cleanP)
			fullResolved := filepath.ToSlash(resolved)
			if relErr == nil && rel != "." {
				fullResolved = path.Clean(fullResolved + "/" + filepath.ToSlash(rel))
			}
			if isSensitiveHostPath(fullResolved) {
				return true
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return false
}

// IsValidBackupDir validates a host directory suitable for storing image/volume archives on macOS.
func IsValidBackupDir(dir string) bool {
	dir = strings.TrimSpace(dir)
	if dir == "" || len(dir) > 400 || strings.ContainsAny(dir, "\x00\r\n") {
		return false
	}
	if hasDotDotSegment(dir) {
		return false
	}

	// Cross-platform host test compatibility when running `go test -race` on Windows dev machines.
	if runtime.GOOS == "windows" && len(dir) >= 3 && dir[1] == ':' && (dir[2] == '\\' || dir[2] == '/') {
		if strings.HasPrefix(dir, `\\`) {
			return false
		}
		cleaned := filepath.Clean(dir)
		vol := filepath.VolumeName(cleaned)
		if cleaned == vol+`\` || cleaned == vol {
			return false
		}
		lower := strings.ToLower(cleaned)
		for _, bad := range []string{`c:\windows`, `c:\program files`, `c:\program files (x86)`, `c:\programdata`} {
			if lower == bad || strings.HasPrefix(lower, bad+`\`) {
				return false
			}
		}
		return filepath.IsAbs(cleaned)
	}

	expanded := expandTildeForValidation(dir)
	if expanded == "" || !strings.HasPrefix(expanded, "/") {
		return false
	}
	if isSensitiveHostPath(expanded) {
		return false
	}
	return !symlinkResolvesToSensitive(expanded)
}

// IsValidComposeRoot validates a user-configured host directory where Compose projects reside.
func IsValidComposeRoot(dir string) bool {
	return IsValidBackupDir(dir)
}

// IsLoopbackListenAddr validates that listenAddr binds strictly to loopback on a valid TCP port.
func IsLoopbackListenAddr(addr string) (string, int, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost":
		return host, port, true
	default:
		ip := net.ParseIP(host)
		if ip != nil && ip.IsLoopback() {
			return host, port, true
		}
		return "", 0, false
	}
}

// MiddlewareWithToken wraps the HTTP handler with strict loopback Host checking, CSP headers,
// CSRF defense, and session token verification.
func MiddlewareWithToken(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHostHeader(r.Host) {
			WriteError(w, http.StatusForbidden, "forbidden host")
			return
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")

		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			if r.URL.Path != "/api/health" {
				if origin := r.Header.Get("Origin"); origin != "" && !isLoopbackOrigin(origin) {
					WriteError(w, http.StatusForbidden, "forbidden origin")
					return
				}
				if ref := r.Header.Get("Referer"); ref != "" && !isLoopbackOrigin(ref) {
					WriteError(w, http.StatusForbidden, "forbidden referer")
					return
				}
				if secSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); secSite != "" && secSite != "same-origin" && secSite != "none" {
					WriteError(w, http.StatusForbidden, "forbidden cross-site request")
					return
				}

				if !hasValidToken(r, token) {
					WriteError(w, http.StatusUnauthorized, "unauthorized")
					return
				}

				if isMutatingMethod(r.Method) {
					if r.Header.Get("X-Requested-With") != ExpectedXHRHeader {
						WriteError(w, http.StatusForbidden, "missing required header")
						return
					}
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func hasValidToken(r *http.Request, expected string) bool {
	if expected == "" {
		return false
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(auth, "Bearer ") {
		got := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1 {
			return true
		}
	}
	if hdr := strings.TrimSpace(r.Header.Get("X-Session-Token")); hdr != "" {
		if subtle.ConstantTimeCompare([]byte(hdr), []byte(expected)) == 1 {
			return true
		}
	}
	// HttpOnly SameSite=Strict session cookie covers both EventSource GET streams and post-reload
	// browser requests once #token= has been stripped from the URL; mutating methods still enforce
	// loopback Host, Origin/Referer, Sec-Fetch-Site, and X-Requested-With.
	if c, err := r.Cookie(AuthCookieName); err == nil {
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func isLoopbackHostHeader(hostHdr string) bool {
	hostHdr = strings.TrimSpace(hostHdr)
	if hostHdr == "" {
		return false
	}
	host := hostHdr
	if h, _, err := net.SplitHostPort(hostHdr); err == nil {
		host = h
	} else if strings.HasPrefix(hostHdr, "[") && strings.HasSuffix(hostHdr, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(hostHdr, "["), "]")
	}
	switch strings.ToLower(host) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

func isLoopbackOrigin(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return isLoopbackHostHeader(u.Host)
}

// WriteJSON writes a JSON response with status code.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteError writes a structured JSON error message.
func WriteError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

// DecodeJSON decodes a size-limited, strict single-object JSON body.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("JSON 请求体无效: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("请求体只能包含单个 JSON 对象")
	}
	return nil
}
