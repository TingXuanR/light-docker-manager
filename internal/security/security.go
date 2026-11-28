package security

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	ExpectedXHRHeader = "light-docker-manager"
	AuthCookieName    = "wsl_mgr_token"
)

var (
	reDistroName      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._ -]{0,63}$`)
	reContainerRef    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	reProjectName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reImageRef        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,255}$`)
	reVolumeName      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	reBackupFile      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,180}\.(tar|tar\.gz)$`)
	reComposeRootPath = regexp.MustCompile(`^(~|/[a-zA-Z0-9._/@-]+)(/[a-zA-Z0-9._/@-]+)*$`)
	reWinBackupDir    = regexp.MustCompile(`^[A-Za-z]:\\[^<>:"/|?*\x00-\x1f]*$`)
	reAliyunMirrorID  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	reAliyunMirrorDNS = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}\.mirror\.aliyuncs\.com$`)
	reMirrorHost      = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
	rePortSpec        = regexp.MustCompile(`^(?:(127\.0\.0\.1|0\.0\.0\.0|\[::1\]):)?(\d{1,5})(?:-(\d{1,5}))?:(\d{1,5})(?:-(\d{1,5}))?(?:/(tcp|udp))?$`)
	reEnvKey          = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	reInstallDistroID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reBindHostPath    = regexp.MustCompile(`^[a-zA-Z0-9/_.-]+$`)
)

// IsValidInstallableDistro validates a WSL online distribution identifier
// (e.g. Ubuntu-24.04, Ubuntu-26.04, FedoraLinux-45, archlinux, OracleLinux_9_5)
// without restricting users to a static allowlist.
func IsValidInstallableDistro(name string) bool {
	return name == strings.TrimSpace(name) && !strings.Contains(name, "..") && reInstallDistroID.MatchString(name)
}

// NormalizeAndValidateMirrorURL validates registry-mirror URLs and expands
// Aliyun ACR mirror IDs (e.g. "abc12345" -> "https://abc12345.mirror.aliyuncs.com").
func NormalizeAndValidateMirrorURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimRight(s, "/")
	if s == "" {
		return "", errors.New("镜像加速地址不能为空")
	}
	if len(s) > 255 {
		return "", errors.New("镜像加速地址过长")
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || strings.ContainsRune("'\"`;$|&<>\\", r) {
			return "", errors.New("镜像加速地址包含非法字符")
		}
	}
	lower := strings.ToLower(s)
	if reAliyunMirrorID.MatchString(lower) {
		return "https://" + lower + ".mirror.aliyuncs.com", nil
	}
	if reAliyunMirrorDNS.MatchString(lower) {
		return "https://" + lower, nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("无效的镜像加速 URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("镜像加速地址仅支持 https:// 或 http://")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return "", errors.New("镜像加速 URL 不允许包含用户名、查询参数或片段")
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", errors.New("镜像加速 URL 端口不能为空")
	}
	if portStr := u.Port(); portStr != "" {
		pn, err := strconv.Atoi(portStr)
		if err != nil || pn < 1 || pn > 65535 {
			return "", errors.New("镜像加速 URL 端口必须在 1-65535 之间")
		}
	}
	host := u.Hostname()
	if host == "" || strings.Contains(host, "..") {
		return "", errors.New("镜像加速 URL 主机名无效")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return "", errors.New("镜像加速 URL 不允许使用未指定、链路本地或组播 IP 地址")
		}
	} else if !reMirrorHost.MatchString(host) {
		return "", errors.New("镜像加速 URL 主机名无效")
	}
	if u.Path == "/" {
		u.Path = ""
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func IsValidPortMapping(spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || len(spec) > 96 || strings.HasPrefix(spec, "-") {
		return false
	}
	m := rePortSpec.FindStringSubmatch(spec)
	if len(m) != 7 {
		return false
	}
	parsePort := func(s string) (int, bool) {
		n, err := strconv.Atoi(s)
		return n, err == nil && n >= 1 && n <= 65535
	}
	h1, ok := parsePort(m[2])
	if !ok {
		return false
	}
	if m[3] != "" {
		h2, ok := parsePort(m[3])
		if !ok || h2 < h1 {
			return false
		}
	}
	c1, ok := parsePort(m[4])
	if !ok {
		return false
	}
	if m[5] != "" {
		c2, ok := parsePort(m[5])
		if !ok || c2 < c1 {
			return false
		}
	}
	return true
}

func IsValidVolumeMount(spec, linuxHome string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || len(spec) > 512 || strings.HasPrefix(spec, "-") || strings.ContainsAny(spec, "\x00\r\n") {
		return false
	}
	parts := strings.Split(spec, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	src, dst := parts[0], parts[1]
	if len(parts) == 3 && parts[2] != "ro" && parts[2] != "rw" {
		return false
	}
	if dst == "" || !strings.HasPrefix(dst, "/") || strings.Contains(dst, "..") {
		return false
	}
	cleanDst := path.Clean(dst)
	if cleanDst != dst || cleanDst == "/" {
		return false
	}
	for _, blocked := range []string{"/proc", "/sys", "/dev", "/var/run/docker.sock", "/run/docker.sock"} {
		if cleanDst == blocked || strings.HasPrefix(cleanDst, blocked+"/") {
			return false
		}
	}
	if src == "" || strings.HasPrefix(src, "-") || strings.Contains(src, "..") {
		return false
	}
	if IsValidVolumeName(src) {
		return true
	}
	homeClean := path.Clean(strings.TrimSpace(linuxHome))
	if !strings.HasPrefix(homeClean, "/") || homeClean == "/" || homeClean == "/root" {
		return false
	}
	expanded := src
	if expanded == "~" {
		return false
	}
	if strings.HasPrefix(expanded, "~/") {
		expanded = homeClean + "/" + strings.TrimPrefix(expanded, "~/")
	}
	if !strings.HasPrefix(expanded, "/") || !reBindHostPath.MatchString(expanded) {
		return false
	}
	srcClean := path.Clean(expanded)
	if srcClean != expanded || !strings.HasPrefix(srcClean, homeClean+"/") {
		return false
	}
	rel := strings.TrimPrefix(srcClean, homeClean+"/")
	for _, seg := range strings.Split(rel, "/") {
		// Block dot-prefixed segments (~/.ssh, ~/.docker, ~/.aws, ~/.bashrc, etc.).
		if seg == "" || strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}

// ValidateWSLInstallDir ensures a custom WSL `--location` path is a valid local
// subfolder and refuses to overwrite an existing non-empty directory or symlink.
func ValidateWSLInstallDir(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", nil
	}
	if strings.ContainsAny(clean, "'\"\x00\r\n") || !IsValidBackupDir(clean) {
		return "", errors.New(`安装目录必须是有效的本地文件夹路径（例如 D:\WSL\Ubuntu-24.04），且不能为盘符根目录或系统目录`)
	}
	clean = filepath.Clean(clean)
	fi, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return clean, nil
		}
		return "", fmt.Errorf("无法检查目标安装目录: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", errors.New("目标安装路径不能是文件或符号链接，请指定一个新的空子文件夹")
	}
	entries, err := os.ReadDir(clean)
	if err != nil {
		return "", fmt.Errorf("无法读取目标安装目录: %w", err)
	}
	if len(entries) > 0 {
		return "", errors.New(`目标安装目录非空，请指定一个全新的空子文件夹（例如 D:\WSL\Ubuntu-24.04）`)
	}
	return clean, nil
}

func IsValidEnvAssignment(line string) bool {
	if line == "" || len(line) > 4096 || strings.ContainsAny(line, "\x00\r\n") {
		return false
	}
	k, _, ok := strings.Cut(line, "=")
	return ok && reEnvKey.MatchString(k)
}

func IsValidDistroName(s string) bool {
	return s == strings.TrimSpace(s) && !strings.Contains(s, "..") && !strings.Contains(s, "  ") && reDistroName.MatchString(s)
}
func IsValidContainerRef(s string) bool { return reContainerRef.MatchString(s) }
func IsValidProjectName(s string) bool  { return reProjectName.MatchString(s) && !strings.Contains(s, "..") }
func IsValidImageRef(s string) bool     { return reImageRef.MatchString(s) && !strings.Contains(s, "..") }
func IsValidVolumeName(s string) bool   { return reVolumeName.MatchString(s) }
func IsValidBackupFile(s string) bool   { return reBackupFile.MatchString(s) && !strings.Contains(s, "..") }

func IsValidComposeRootPath(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > 256 || strings.Contains(s, "..") {
		return false
	}
	return reComposeRootPath.MatchString(s)
}

func equalOrSubpath(target, parent string) bool {
	if parent == "" {
		return false
	}
	t := strings.TrimRight(filepath.Clean(target), `\`)
	p := strings.TrimRight(filepath.Clean(parent), `\`)
	if strings.EqualFold(t, p) {
		return true
	}
	return len(t) > len(p) && strings.EqualFold(t[:len(p)], p) && t[len(p)] == '\\'
}

func isBlockedWinBackupPath(clean string) bool {
	if len(clean) <= 3 || filepath.Dir(clean) == clean {
		return true
	}
	blockedDirs := []string{
		`C:\Windows`,
		`C:\Program Files`,
		`C:\Program Files (x86)`,
		`C:\ProgramData`,
	}
	if sr := os.Getenv("SystemRoot"); sr != "" {
		blockedDirs = append(blockedDirs, sr)
	}
	for _, b := range blockedDirs {
		if equalOrSubpath(clean, b) {
			return true
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if strings.EqualFold(strings.TrimRight(clean, `\`), strings.TrimRight(filepath.Clean(home), `\`)) {
			return true
		}
	}
	return false
}

func IsValidBackupDir(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 3 || len(s) > 260 || strings.Contains(s, "..") {
		return false
	}
	if !reWinBackupDir.MatchString(s) {
		return false
	}
	clean := filepath.Clean(s)
	if isBlockedWinBackupPath(clean) {
		return false
	}
	// Resolve any existing symlink/junction ancestor to prevent bypassing blocked directories via reparse points.
	cur := clean
	var relParts []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			if realCur, err := filepath.EvalSymlinks(cur); err == nil && realCur != "" {
				realCur = strings.TrimPrefix(realCur, `\\?\`)
				for i := len(relParts) - 1; i >= 0; i-- {
					realCur = filepath.Join(realCur, relParts[i])
				}
				realClean := filepath.Clean(realCur)
				if !reWinBackupDir.MatchString(realClean) || isBlockedWinBackupPath(realClean) {
					return false
				}
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		relParts = append(relParts, filepath.Base(cur))
		cur = parent
	}
	return true
}

// IsLoopbackListenAddr validates that addr is an explicit loopback host:port
// binding (127.0.0.1, localhost, ::1, or any 127.0.0.0/8 loopback IP).
func IsLoopbackListenAddr(addr string) (host, port string, ok bool) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" || port == "" {
		return "", "", false
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 1 || pn > 65535 {
		return "", "", false
	}
	if strings.EqualFold(host, "localhost") {
		return host, port, true
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", "", false
	}
	return host, port, true
}

func isAllowedLoopbackHost(hostPort, expectedPort string) bool {
	h, p, ok := IsLoopbackListenAddr(hostPort)
	return ok && h != "" && p == expectedPort
}

func isAllowedLoopbackOrigin(origin, expectedPort string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return false
	}
	return isAllowedLoopbackHost(u.Host, expectedPort)
}

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

func VerifyTokenConstantTime(provided, expected string) bool {
	if provided == "" || expected == "" || len(provided) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func ExtractRequestToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Auth-Token")); tok != "" {
		return tok
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		if tok := strings.TrimSpace(auth[7:]); tok != "" {
			return tok
		}
	}
	if c, err := r.Cookie(AuthCookieName); err == nil && c != nil {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

// Middleware enforces strict localhost Host/Origin/CSRF checks and CSP headers.
func Middleware(listenAddr string, next http.Handler) http.Handler {
	return MiddlewareWithToken(listenAddr, "", next)
}

// MiddlewareWithToken enforces localhost checks, optional per-user session token auth,
// CSRF custom headers, and hardened browser security headers.
func MiddlewareWithToken(listenAddr, authToken string, next http.Handler) http.Handler {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		_, port, _ = strings.Cut(listenAddr, ":")
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy)

		if !isAllowedLoopbackHost(r.Host, port) {
			WriteError(w, http.StatusForbidden, "forbidden host header")
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
				WriteError(w, http.StatusForbidden, "forbidden cross-site request")
				return
			}
			if r.URL.Path != "/api/health" && r.Header.Get("X-Requested-With") != ExpectedXHRHeader {
				WriteError(w, http.StatusForbidden, "missing or invalid X-Requested-With header")
				return
			}
			if authToken != "" && r.URL.Path != "/api/health" && r.URL.Path != "/api/auth/session" {
				if !VerifyTokenConstantTime(ExtractRequestToken(r), authToken) {
					WriteError(w, http.StatusUnauthorized, "unauthorized: missing or invalid session token")
					return
				}
			}
		}

		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			if r.Header.Get("X-Requested-With") != ExpectedXHRHeader {
				WriteError(w, http.StatusForbidden, "missing or invalid X-Requested-With header")
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && !isAllowedLoopbackOrigin(origin, port) {
				WriteError(w, http.StatusForbidden, "forbidden origin")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func WriteJSON(w http.ResponseWriter, status int, data any) {
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func WriteError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, map[string]string{"error": msg})
}

func DecodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2*1024*1024))
	return dec.Decode(dst)
}
