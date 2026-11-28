package wsl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"light-docker-manager/internal/security"
)

type OnlineDistro struct {
	Name         string `json:"name"`
	FriendlyName string `json:"friendlyName"`
}

const (
	onlineDistrosCacheTTL    = 10 * time.Minute
	onlineDistrosFallbackTTL = 90 * time.Second
	platformCacheTTL         = 15 * time.Second
)

var (
	onlineDistrosMu     sync.Mutex
	onlineDistrosCache  []OnlineDistro
	onlineDistrosCached time.Time
	onlineDistrosLive   bool
	onlineDistrosFlight singleflight[[]OnlineDistro]

	platformMu     sync.Mutex
	platformReady  bool
	platformDetail string
	platformCached time.Time
)

var defaultOnlineDistros = []OnlineDistro{
	{Name: "Ubuntu-24.04", FriendlyName: "Ubuntu 24.04 LTS"},
	{Name: "Ubuntu-22.04", FriendlyName: "Ubuntu 22.04 LTS"},
	{Name: "Ubuntu", FriendlyName: "Ubuntu"},
	{Name: "Debian", FriendlyName: "Debian GNU/Linux"},
	{Name: "archlinux", FriendlyName: "Arch Linux"},
}

// ParseOnlineDistros parses output from `wsl.exe --list --online` across locales.
func ParseOnlineDistros(raw string) []OnlineDistro {
	var out []OnlineDistro
	seen := map[string]bool{}
	for _, line := range strings.Split(CleanWSLText(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		sep := strings.Index(trimmed, "  ")
		if sep <= 0 {
			continue
		}
		name := strings.TrimSpace(trimmed[:sep])
		friendly := strings.TrimSpace(trimmed[sep:])
		if name == "" || friendly == "" || strings.EqualFold(name, "NAME") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(name), "docker-desktop") {
			continue
		}
		if !security.IsValidInstallableDistro(name) || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, OnlineDistro{Name: name, FriendlyName: friendly})
	}
	return out
}

// ListOnlineDistrosCached returns installable WSL distros from `wsl --list --online`,
// cached up to 10 minutes (90s when using offline fallback) with a curated fallback.
func ListOnlineDistrosCached(ctx context.Context) []OnlineDistro {
	return ListOnlineDistrosCachedWithOptions(ctx, false)
}

// ListOnlineDistrosCachedWithOptions refreshes the online distro catalog when force
// is true (or when an offline fallback cache expired), deduplicated via singleflight.
func ListOnlineDistrosCachedWithOptions(ctx context.Context, force bool) []OnlineDistro {
	now := time.Now()
	if !force {
		onlineDistrosMu.Lock()
		ttl := onlineDistrosFallbackTTL
		if onlineDistrosLive {
			ttl = onlineDistrosCacheTTL
		}
		if onlineDistrosCache != nil && now.Sub(onlineDistrosCached) < ttl {
			cp := append([]OnlineDistro(nil), onlineDistrosCache...)
			onlineDistrosMu.Unlock()
			return cp
		}
		onlineDistrosMu.Unlock()
	}

	return onlineDistrosFlight.Do("online", func() []OnlineDistro {
		nowInner := time.Now()
		if !force {
			onlineDistrosMu.Lock()
			ttl := onlineDistrosFallbackTTL
			if onlineDistrosLive {
				ttl = onlineDistrosCacheTTL
			}
			if onlineDistrosCache != nil && nowInner.Sub(onlineDistrosCached) < ttl {
				cp := append([]OnlineDistro(nil), onlineDistrosCache...)
				onlineDistrosMu.Unlock()
				return cp
			}
			onlineDistrosMu.Unlock()
		}

		// Use a bounded 2.5s probe so offline / restricted networks do not stall drawer loading.
		raw, err := RunHidden(ctx, 2500*time.Millisecond, System32Exe("wsl.exe"), "--list", "--online")
		var parsed []OnlineDistro
		if err == nil || raw != "" {
			parsed = ParseOnlineDistros(raw)
		}
		live := len(parsed) > 0
		if !live {
			parsed = append([]OnlineDistro(nil), defaultOnlineDistros...)
		}

		onlineDistrosMu.Lock()
		onlineDistrosCache = append([]OnlineDistro(nil), parsed...)
		onlineDistrosCached = time.Now()
		onlineDistrosLive = live
		onlineDistrosMu.Unlock()
		return parsed
	})
}

var reLinuxUsername = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}\$?$`)

func invalidatePlatformCache() {
	platformMu.Lock()
	platformCached = time.Time{}
	platformMu.Unlock()
}

// CheckWSLPlatformInstalled checks whether Windows has WSL / WSL 2 installed.
func CheckWSLPlatformInstalled(ctx context.Context) (bool, string) {
	wslExe := System32Exe("wsl.exe")
	if _, err := os.Stat(wslExe); err != nil {
		return false, "未找到 wsl.exe，系统可能未启用「适用于 Linux 的 Windows 子系统」"
	}
	if len(ReadLxssRegistry()) > 0 {
		return true, "WSL 平台组件与发行版已就绪"
	}
	platformMu.Lock()
	if !platformCached.IsZero() && time.Since(platformCached) < platformCacheTTL {
		ready, detail := platformReady, platformDetail
		platformMu.Unlock()
		return ready, detail
	}
	platformMu.Unlock()

	ready := false
	detail := "WSL 2 平台组件尚未完成启用（安装时需管理员授权）"
	if _, err := RunHidden(ctx, 3*time.Second, wslExe, "--version"); err == nil {
		ready = true
		detail = "WSL 2 平台组件已就绪（尚未安装 Linux 发行版）"
	}
	platformMu.Lock()
	platformReady = ready
	platformDetail = detail
	platformCached = time.Now()
	platformMu.Unlock()
	return ready, detail
}

// UpdateWSLConfSystemd updates or inserts `[boot]\nsystemd=true` inside
// Linux `/etc/wsl.conf` while preserving existing sections, comments, and keys.
func UpdateWSLConfSystemd(existing string) string {
	cleaned := CleanWSLText(existing)
	if strings.TrimSpace(cleaned) == "" {
		return "[boot]\nsystemd=true\n"
	}
	lines := strings.Split(strings.TrimSuffix(cleaned, "\n"), "\n")
	var out []string
	curSec := ""
	foundBoot := false
	wroteSystemd := false

	insertSystemdInBoot := func() {
		if wroteSystemd {
			return
		}
		var trailing []string
		for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			trailing = append(trailing, out[len(out)-1])
			out = out[:len(out)-1]
		}
		out = append(out, "systemd=true")
		for i := len(trailing) - 1; i >= 0; i-- {
			out = append(out, trailing[i])
		}
		wroteSystemd = true
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if curSec == "boot" && !wroteSystemd {
				insertSystemdInBoot()
			}
			curSec = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			if curSec == "boot" {
				foundBoot = true
			}
			out = append(out, line)
			continue
		}
		if curSec == "boot" && trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
			if k, _, ok := strings.Cut(trimmed, "="); ok && strings.EqualFold(strings.TrimSpace(k), "systemd") {
				if !wroteSystemd {
					out = append(out, "systemd=true")
					wroteSystemd = true
				}
				continue
			}
		}
		out = append(out, line)
	}

	if curSec == "boot" && !wroteSystemd {
		insertSystemdInBoot()
	}
	if !foundBoot {
		if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
			out = append(out, "")
		}
		out = append(out, "[boot]", "systemd=true")
	}
	return strings.Join(out, "\n") + "\n"
}

const readWSLConfScript = `set -eu
if [ -L /etc ] || [ -L /etc/wsl.conf ]; then
  echo "拒绝读取符号链接 /etc/wsl.conf" >&2
  exit 1
fi
if [ -f /etc/wsl.conf ]; then
  head -c 1048576 /etc/wsl.conf
fi
`

const writeWSLConfScript = `set -eu
if [ -L /etc ] || [ -L /etc/wsl.conf ]; then
  echo "拒绝写入符号链接 /etc/wsl.conf" >&2
  exit 1
fi
tmp="/etc/wsl.conf.tmp.$$"
trap 'rm -f "$tmp"' EXIT INT TERM
umask 022
cat > "$tmp"
mv -f "$tmp" /etc/wsl.conf
trap - EXIT INT TERM
`

// EnableSystemdInDistro writes `systemd=true` into `/etc/wsl.conf` atomically without
// terminating the distribution (callers decide when to restart WSL).
func EnableSystemdInDistro(ctx context.Context, distro string) error {
	if !security.IsValidDistroName(distro) {
		return errors.New("invalid distro name")
	}
	existing, err := RunDistroRoot(ctx, distro, 5*time.Second, "sh", "-c", readWSLConfScript)
	if err != nil {
		return err
	}
	updated := UpdateWSLConfSystemd(existing)
	_, err = RunDistroStdin(
		ctx, distro, true, 10*time.Second, updated,
		"sh", "-c", writeWSLConfScript,
	)
	return err
}

// RestartDistro cleanly tears down tracked keep-alive handles, terminates the
// WSL distribution under startStopMu, invalidates caches, and boots it again.
func RestartDistro(ctx context.Context, distro string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("invalid distro name")
	}
	startStopMu.Lock()
	wm := getWindowsProcessMetrics(ctx, distro, true)
	for _, pid := range wm.KeepAlivePIDs {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	}
	clearKeepAliveForDistro(distro)
	_, termErr := RunHidden(ctx, 15*time.Second, System32Exe("wsl.exe"), "--terminate", distro)
	startStopMu.Unlock()
	if termErr != nil {
		return "", termErr
	}
	InvalidateCaches(distro)
	return StartDistro(ctx, distro)
}

// EnableSystemdAndRestart writes `/etc/wsl.conf` (`systemd=true`), restarts the distro,
// and re-activates keep-alive so PID 1 becomes systemd immediately.
func EnableSystemdAndRestart(ctx context.Context, distro string) (string, error) {
	if err := EnableSystemdInDistro(ctx, distro); err != nil {
		return "", err
	}
	return RestartDistro(ctx, distro)
}

// FixDockerGroupPermission adds the distro's default non-root user to the `docker`
// group and restarts the distro so group membership takes effect immediately.
func FixDockerGroupPermission(ctx context.Context, distro string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("invalid distro name")
	}
	ident := GetDistroIdentity(ctx, distro)
	user := strings.TrimSpace(ident.User)
	if user == "" || user == "root" {
		out, _ := RunDistroRoot(ctx, distro, 4*time.Second, "sh", "-c", `awk -F: '$3>=1000 && $3<60000 {print $1; exit}' /etc/passwd`)
		if u := strings.TrimSpace(out); u != "" {
			user = u
		}
	}
	if user == "" || user == "root" {
		if _, err := RunDistroRoot(ctx, distro, 8*time.Second, "sh", "-c", "groupadd -f docker"); err != nil {
			return "", err
		}
		InvalidateCaches(distro)
		return "当前默认用户为 root，已确保 docker 用户组存在", nil
	}
	if !reLinuxUsername.MatchString(user) {
		return "", fmt.Errorf("无效的 Linux 用户名: %q", user)
	}
	if _, err := RunDistroRoot(ctx, distro, 10*time.Second, "sh", "-c", `groupadd -f docker && usermod -aG docker "$1"`, "sh", user); err != nil {
		return "", err
	}

	out, err := RestartDistro(ctx, distro)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("已将 %s 加入 docker 用户组并重启 %s：%s", user, distro, out), nil
}
