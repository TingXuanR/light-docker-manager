package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"light-docker-manager/internal/security"
	"light-docker-manager/internal/wsl"
)

// DefaultRegistryMirror is the default public HTTPS registry mirror used when none is specified.
const DefaultRegistryMirror = "https://docker.m.daocloud.io"

type SetupStatus struct {
	WSLPlatformReady  bool               `json:"wslPlatformReady"`
	WSLPlatformDetail string             `json:"wslPlatformDetail"`
	Distros           []wsl.DistroInfo   `json:"distros"`
	OnlineDistros     []wsl.OnlineDistro `json:"onlineDistros"`
	SelectedDistro    string             `json:"selectedDistro"`
	WSLState          string         `json:"wslState"`
	WSLVersion        int            `json:"wslVersion"`
	LinuxOS           string         `json:"linuxOs,omitempty"`
	LinuxOSID         string         `json:"linuxOsId,omitempty"`
	LinuxUser         string         `json:"linuxUser,omitempty"`
	SystemdEnabled    bool           `json:"systemdEnabled"`
	DockerInstalled   bool           `json:"dockerInstalled"`
	DockerRunning     bool           `json:"dockerRunning"`
	DockerVersion     string         `json:"dockerVersion,omitempty"`
	ComposeVersion    string         `json:"composeVersion,omitempty"`
	DockerPermOK      bool           `json:"dockerPermOk"`
	RegistryMirrors   []string       `json:"registryMirrors"`
	Checks            []wsl.DiagItem `json:"checks"`
}

type RunContainerSpec struct {
	Image   string   `json:"image"`
	Name    string   `json:"name"`
	Ports   []string `json:"ports"`
	Volumes []string `json:"volumes"`
	Env     []string `json:"env"`
	Restart string   `json:"restart"`
	GPUsAll bool     `json:"gpusAll"`
}

// MergeDaemonJSONMirrors updates `registry-mirrors` and/or default `log-driver`
// rotation inside `/etc/docker/daemon.json` while preserving all existing keys
// (such as `runtimes`, `data-root`, `features`, or custom daemon options).
func MergeDaemonJSONMirrors(existing []byte, mirrors []string, updateMirrors bool, ensureLogRotation bool) ([]byte, error) {
	doc := map[string]any{}
	trimmed := bytes.TrimSpace(existing)
	if len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("现有 /etc/docker/daemon.json 不是有效 JSON: %w", err)
		}
		if doc == nil {
			doc = map[string]any{}
		}
	}
	if updateMirrors {
		if len(mirrors) > 0 {
			doc["registry-mirrors"] = mirrors
		} else {
			delete(doc, "registry-mirrors")
		}
	}
	if ensureLogRotation {
		if _, exists := doc["log-driver"]; !exists {
			doc["log-driver"] = "json-file"
			doc["log-opts"] = map[string]any{
				"max-size": "50m",
				"max-file": "3",
			}
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func ParseDaemonJSONMirrors(raw []byte) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var doc struct {
		Mirrors []string `json:"registry-mirrors"`
	}
	if json.Unmarshal(trimmed, &doc) != nil {
		return nil
	}
	var out []string
	for _, m := range doc.Mirrors {
		if m = strings.TrimSpace(m); m != "" {
			out = append(out, m)
		}
	}
	return out
}

const setupStatusCacheTTL = 5 * time.Second

type setupStatusCacheEntry struct {
	st SetupStatus
	at time.Time
}

type setupStatusFlightCall struct {
	wg  sync.WaitGroup
	st  SetupStatus
	err error
}

var (
	setupStatusMu     sync.Mutex
	setupStatusCache  = map[string]setupStatusCacheEntry{}
	setupStatusFlight = map[string]*setupStatusFlightCall{}
)

func invalidateSetupStatusCache(distro string) {
	setupStatusMu.Lock()
	if distro == "" {
		setupStatusCache = map[string]setupStatusCacheEntry{}
	} else {
		delete(setupStatusCache, "")
		delete(setupStatusCache, distro)
		for k, v := range setupStatusCache {
			if v.st.SelectedDistro == distro {
				delete(setupStatusCache, k)
			}
		}
	}
	setupStatusMu.Unlock()
}

const setupProbeScript = `
printf '===OS===\n'
if [ -r /etc/os-release ]; then
  . /etc/os-release 2>/dev/null || true
  printf '%s|%s\n' "${ID:-}" "${PRETTY_NAME:-$ID}"
fi
printf '===PID1===\n'
cat /proc/1/comm 2>/dev/null || true
printf '===USER===\n'
id -un 2>/dev/null || true
printf '===DOCKER_CLI===\n'
if command -v docker >/dev/null 2>&1; then printf '1\n'; else printf '0\n'; fi
printf '===DOCKER_USER_VER===\n'
docker info --format '{{.ServerVersion}}' 2>/dev/null || true
printf '===COMPOSE_VER===\n'
docker compose version --short 2>/dev/null || true
printf '===DAEMON_JSON_STATE===\n'
if [ -L /etc/docker ] || [ -L /etc/docker/daemon.json ]; then
  printf 'symlink\n'
elif [ ! -e /etc/docker/daemon.json ]; then
  printf 'missing\n'
elif [ -r /etc/docker/daemon.json ]; then
  printf 'ok\n'
  printf '===DAEMON_JSON===\n'
  head -c 1048576 /etc/docker/daemon.json 2>/dev/null || true
else
  printf 'unreadable\n'
fi
`

func GetSetupStatus(ctx context.Context, preferredDistro string) (SetupStatus, error) {
	return GetSetupStatusWithOptions(ctx, preferredDistro, false)
}

func GetSetupStatusWithOptions(ctx context.Context, preferredDistro string, force bool) (SetupStatus, error) {
	if !force {
		setupStatusMu.Lock()
		if ent, ok := setupStatusCache[preferredDistro]; ok && time.Since(ent.at) < setupStatusCacheTTL {
			st := ent.st
			setupStatusMu.Unlock()
			return st, nil
		}
		setupStatusMu.Unlock()
	}

	setupStatusMu.Lock()
	if c, ok := setupStatusFlight[preferredDistro]; ok && !force {
		setupStatusMu.Unlock()
		c.wg.Wait()
		return c.st, c.err
	}
	c := &setupStatusFlightCall{}
	c.wg.Add(1)
	setupStatusFlight[preferredDistro] = c
	setupStatusMu.Unlock()

	st, err := computeSetupStatus(ctx, preferredDistro, force)
	c.st, c.err = st, err
	c.wg.Done()

	setupStatusMu.Lock()
	if setupStatusFlight[preferredDistro] == c {
		delete(setupStatusFlight, preferredDistro)
	}
	if err == nil {
		setupStatusCache[preferredDistro] = setupStatusCacheEntry{st: st, at: time.Now()}
	}
	setupStatusMu.Unlock()
	return st, err
}

func computeSetupStatus(ctx context.Context, preferredDistro string, force bool) (SetupStatus, error) {
	var (
		onlineWg      sync.WaitGroup
		onlineDistros []wsl.OnlineDistro
	)
	onlineWg.Add(1)
	go func() {
		defer onlineWg.Done()
		onlineDistros = wsl.ListOnlineDistrosCachedWithOptions(ctx, force)
	}()

	platformOK, platformDetail := wsl.CheckWSLPlatformInstalled(ctx)
	distros := wsl.ListDistrosCached(ctx, force)
	selected := wsl.ResolveActiveDistro(distros, preferredDistro)

	st := SetupStatus{
		WSLPlatformReady:  platformOK,
		WSLPlatformDetail: platformDetail,
		Distros:           distros,
		SelectedDistro:    selected,
		WSLState:          "NotFound",
		RegistryMirrors:   []string{},
	}

	checks := []wsl.DiagItem{{
		ID:     "wsl_platform",
		Label:  "WSL 2 平台",
		Status: "ok",
		Detail: platformDetail,
	}}
	if !platformOK {
		checks[0].Status = "error"
		checks[0].FixCmd = "wsl --install -d Ubuntu-24.04"
		checks[0].Action = "install_wsl"
	}

	if selected == "" {
		checks = append(checks, wsl.DiagItem{
			ID:     "distro",
			Label:  "Linux 发行版",
			Status: "error",
			Detail: "未检测到任何已安装的 WSL 发行版",
			FixCmd: "wsl --install -d Ubuntu-24.04",
			Action: "install_wsl",
		})
		st.Checks = checks
		onlineWg.Wait()
		st.OnlineDistros = onlineDistros
		return st, nil
	}

	var cur wsl.DistroInfo
	for _, d := range distros {
		if d.Name == selected {
			cur = d
			break
		}
	}
	st.WSLState = cur.State
	st.WSLVersion = cur.Version

	checks = append(checks, wsl.DiagItem{
		ID:     "distro",
		Label:  "Linux 发行版",
		Status: "ok",
		Detail: fmt.Sprintf("%s (%s)", cur.Name, cur.State),
	})

	if cur.Version == 2 {
		checks = append(checks, wsl.DiagItem{ID: "wsl2", Label: "WSL 版本", Status: "ok", Detail: "WSL 2"})
	} else {
		checks = append(checks, wsl.DiagItem{
			ID:     "wsl2",
			Label:  "WSL 版本",
			Status: "error",
			Detail: fmt.Sprintf("当前为 WSL %d，原生 Docker Engine 需要 WSL 2", cur.Version),
			FixCmd: fmt.Sprintf("wsl --set-version %s 2", selected),
			Action: "upgrade_wsl2",
		})
	}

	if cur.State != "Running" {
		checks = append(checks, wsl.DiagItem{
			ID:     "wsl_power",
			Label:  "内部环境",
			Status: "warn",
			Detail: "当前发行版处于休眠状态，启动后可检测 Docker Engine 与镜像加速配置",
		})
		st.Checks = checks
		onlineWg.Wait()
		st.OnlineDistros = onlineDistros
		return st, nil
	}

	// Single probe as default user; only escalate to root if daemon.json exists and is unreadable (e.g. chmod 600).
	rawProbe, _ := wsl.RunDistro(ctx, selected, 8*time.Second, "sh", "-c", setupProbeScript)
	sections := parseLabeledSections(rawProbe)
	osID, osPretty, _ := strings.Cut(strings.TrimSpace(sections["===OS==="]), "|")
	pid1 := strings.TrimSpace(sections["===PID1==="])
	linuxUser := strings.TrimSpace(sections["===USER==="])
	hasCLI := strings.TrimSpace(sections["===DOCKER_CLI==="]) == "1"
	userDockerVer := strings.TrimSpace(sections["===DOCKER_USER_VER==="])
	composeVer := strings.TrimSpace(sections["===COMPOSE_VER==="])
	daemonState := strings.TrimSpace(sections["===DAEMON_JSON_STATE==="])
	daemonJSON := strings.TrimSpace(sections["===DAEMON_JSON==="])

	st.LinuxOSID = osID
	st.LinuxOS = osPretty
	st.LinuxUser = linuxUser
	st.SystemdEnabled = pid1 == "systemd"
	st.DockerInstalled = hasCLI
	st.ComposeVersion = composeVer

	if st.SystemdEnabled {
		checks = append(checks, wsl.DiagItem{ID: "systemd", Label: "systemd", Status: "ok", Detail: "PID 1 正在运行 systemd"})
	} else {
		checks = append(checks, wsl.DiagItem{
			ID:     "systemd",
			Label:  "systemd",
			Status: "warn",
			Detail: fmt.Sprintf("PID 1 为 %q，Docker 服务管理建议开启 systemd", pid1),
			Action: "enable_systemd",
		})
	}

	rootDockerVer := ""
	if hasCLI && userDockerVer == "" {
		rootDockerVer, _ = wsl.RunDistroRoot(ctx, selected, 5*time.Second, "sh", "-c", "docker info --format '{{.ServerVersion}}' 2>/dev/null || true")
		rootDockerVer = strings.TrimSpace(rootDockerVer)
	}
	if daemonState == "unreadable" {
		if rootJSON, _, err := readDaemonJSONRoot(ctx, selected); err == nil {
			daemonJSON = strings.TrimSpace(rootJSON)
		}
	}
	if mirrors := ParseDaemonJSONMirrors([]byte(daemonJSON)); len(mirrors) > 0 {
		st.RegistryMirrors = mirrors
	}

	if !hasCLI {
		checks = append(checks, wsl.DiagItem{
			ID:     "docker_cli",
			Label:  "Docker Engine",
			Status: "error",
			Detail: "发行版内尚未安装 Docker Engine",
			Action: "install_docker",
		})
	} else if userDockerVer != "" {
		st.DockerRunning = true
		st.DockerVersion = userDockerVer
		st.DockerPermOK = true
		detail := fmt.Sprintf("Docker %s 运行中", userDockerVer)
		if composeVer != "" {
			detail += fmt.Sprintf(" · Compose %s", composeVer)
		}
		checks = append(checks, wsl.DiagItem{ID: "docker_daemon", Label: "Docker Engine", Status: "ok", Detail: detail})
	} else if rootDockerVer != "" {
		st.DockerRunning = true
		st.DockerVersion = rootDockerVer
		st.DockerPermOK = false
		checks = append(checks, wsl.DiagItem{
			ID:     "docker_perm",
			Label:  "Docker 权限",
			Status: "error",
			Detail: fmt.Sprintf("Docker %s 正在运行，但用户 %q 尚未加入 docker 用户组", rootDockerVer, linuxUser),
			Action: "fix_docker_perm",
		})
	} else {
		checks = append(checks, wsl.DiagItem{
			ID:     "docker_daemon",
			Label:  "Docker 服务",
			Status: "error",
			Detail: "已安装 Docker，但守护进程未启动",
			Action: "start_docker",
		})
	}

	st.Checks = checks
	onlineWg.Wait()
	st.OnlineDistros = onlineDistros
	return st, nil
}

func parseLabeledSections(raw string) map[string]string {
	out := map[string]string{}
	var curKey string
	var cur strings.Builder
	flush := func() {
		if curKey != "" {
			out[curKey] = cur.String()
		}
	}
	for _, ln := range strings.Split(wsl.CleanWSLText(raw), "\n") {
		tr := strings.TrimSpace(ln)
		if strings.HasPrefix(tr, "===") && strings.HasSuffix(tr, "===") {
			flush()
			curKey = tr
			cur.Reset()
			continue
		}
		if curKey != "" {
			cur.WriteString(ln)
			cur.WriteByte('\n')
		}
	}
	flush()
	return out
}

func NormalizeMirrorList(rawMirrors []string) ([]string, error) {
	if len(rawMirrors) > 16 {
		return nil, errors.New("镜像加速地址最多配置 16 个")
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range rawMirrors {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		norm, err := security.NormalizeAndValidateMirrorURL(raw)
		if err != nil {
			return nil, err
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

const readDaemonJSONRootScript = `set -eu
if [ -L /etc/docker ] || [ -L /etc/docker/daemon.json ]; then
  echo "拒绝读取符号链接 /etc/docker/daemon.json" >&2
  exit 1
fi
if [ -f /etc/docker/daemon.json ]; then
  printf '===EXISTS===\n'
  head -c 1048576 /etc/docker/daemon.json
else
  printf '===MISSING===\n'
fi
`

const writeDaemonJSONRootScript = `set -eu
if [ -L /etc ] || [ -L /etc/docker ] || [ -L /etc/docker/daemon.json ]; then
  echo "拒绝写入符号链接 /etc/docker/daemon.json" >&2
  exit 1
fi
mkdir -p -m 0755 /etc/docker
tmp="/etc/docker/daemon.json.tmp.$$"
trap 'rm -f "$tmp"' EXIT INT TERM
umask 022
cat > "$tmp"
mv -f "$tmp" /etc/docker/daemon.json
trap - EXIT INT TERM
`

const removeDaemonJSONRootScript = `set -eu
if [ -L /etc/docker ] || [ -L /etc/docker/daemon.json ]; then
  exit 1
fi
rm -f /etc/docker/daemon.json
`

func readDaemonJSONRoot(ctx context.Context, distro string) (string, bool, error) {
	out, err := wsl.RunDistroRoot(ctx, distro, 5*time.Second, "sh", "-c", readDaemonJSONRootScript)
	if err != nil {
		return "", false, err
	}
	cleaned := wsl.CleanWSLText(out)
	if body, ok := strings.CutPrefix(cleaned, "===EXISTS===\n"); ok {
		return body, true, nil
	}
	if strings.TrimSpace(cleaned) == "===EXISTS===" {
		return "", true, nil
	}
	return "", false, nil
}

func writeDaemonJSONRoot(ctx context.Context, distro, content string) error {
	_, err := wsl.RunDistroStdin(ctx, distro, true, 10*time.Second, content, "sh", "-c", writeDaemonJSONRootScript)
	return err
}

func SaveRegistryMirrors(ctx context.Context, distro string, rawMirrors []string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("未选择有效的 WSL 发行版")
	}
	mirrors, err := NormalizeMirrorList(rawMirrors)
	if err != nil {
		return "", err
	}
	prevContent, prevExists, rErr := readDaemonJSONRoot(ctx, distro)
	if rErr != nil {
		return "", fmt.Errorf("无法安全读取 /etc/docker/daemon.json: %w", rErr)
	}
	merged, err := MergeDaemonJSONMirrors([]byte(prevContent), mirrors, true, false)
	if err != nil {
		return "", err
	}
	if wErr := writeDaemonJSONRoot(ctx, distro, string(merged)); wErr != nil {
		return "", wErr
	}
	if _, err := wsl.RunDistro(ctx, distro, 3*time.Second, "sh", "-c", "command -v docker >/dev/null 2>&1"); err == nil {
		if _, rErr := wsl.RestartDockerService(ctx, distro); rErr != nil {
			// Roll back daemon.json so an invalid option/mirror cannot leave dockerd down.
			if prevExists {
				_ = writeDaemonJSONRoot(ctx, distro, prevContent)
			} else {
				_, _ = wsl.RunDistroRoot(ctx, distro, 5*time.Second, "sh", "-c", removeDaemonJSONRootScript)
			}
			_, _ = wsl.RestartDockerService(ctx, distro)
			wsl.InvalidateCaches(distro)
			InvalidateDockerCaches(distro)
			return "", fmt.Errorf("重启 Docker 失败，已自动回滚 /etc/docker/daemon.json 原配置: %w", rErr)
		}
		wsl.InvalidateCaches(distro)
		InvalidateDockerCaches(distro)
		if len(mirrors) == 0 {
			return "已清空 registry-mirrors 并重启 Docker 服务", nil
		}
		return fmt.Sprintf("已配置 %d 个镜像加速源并重启 Docker 服务", len(mirrors)), nil
	}
	wsl.InvalidateCaches(distro)
	InvalidateDockerCaches(distro)
	return "已写入 /etc/docker/daemon.json（安装 Docker 后自动生效）", nil
}

const switchAptAliyunScript = `set -eu
if [ ! -r /etc/os-release ]; then
  echo "未检测到 /etc/os-release，跳过系统软件源切换"
  exit 0
fi
. /etc/os-release
echo ">>> 检测到发行版: ${PRETTY_NAME:-$ID}"
SCHEME="https"
if [ ! -f /etc/ssl/certs/ca-certificates.crt ]; then
  SCHEME="http"
fi
ALIYUN_HOST="${SCHEME}://mirrors.aliyun.com"
CHANGED=0
safe_patch_ubuntu() {
  f="$1"
  if [ -f "$f" ] && [ ! -L "$f" ] && [ ! -L "${f}.bak.wslmgr" ]; then
    [ -f "${f}.bak.wslmgr" ] || cp -p "$f" "${f}.bak.wslmgr"
    sed -i -E "s|https?://([a-z]{2}\.)?(archive|security)\.ubuntu\.com/ubuntu|${ALIYUN_HOST}/ubuntu|g; s|https?://ports\.ubuntu\.com/ubuntu-ports|${ALIYUN_HOST}/ubuntu-ports|g" "$f"
    CHANGED=1
  fi
}
safe_patch_debian() {
  f="$1"
  if [ -f "$f" ] && [ ! -L "$f" ] && [ ! -L "${f}.bak.wslmgr" ]; then
    [ -f "${f}.bak.wslmgr" ] || cp -p "$f" "${f}.bak.wslmgr"
    sed -i -E "s|https?://deb\.debian\.org|${ALIYUN_HOST}|g; s|https?://security\.debian\.org|${ALIYUN_HOST}|g" "$f"
    CHANGED=1
  fi
}
case "${ID:-}" in
  ubuntu)
    safe_patch_ubuntu /etc/apt/sources.list.d/ubuntu.sources
    safe_patch_ubuntu /etc/apt/sources.list
    ;;
  debian)
    safe_patch_debian /etc/apt/sources.list.d/debian.sources
    safe_patch_debian /etc/apt/sources.list
    ;;
  *)
    echo "当前发行版 (${ID:-unknown}) 不支持自动切换 APT 阿里云源，请手动配置"
    exit 0
    ;;
esac
if [ "$CHANGED" = "1" ] && command -v apt-get >/dev/null 2>&1; then
  echo ">>> 正在刷新 APT 索引 (mirrors.aliyun.com)..."
  DEBIAN_FRONTEND=noninteractive apt-get update -y
  echo ">>> APT 阿里云镜像源切换完成"
fi
`

func StreamSwitchAPTMirrorAliyun(w http.ResponseWriter, r *http.Request, distro string) {
	if !security.IsValidDistroName(distro) {
		security.WriteError(w, http.StatusBadRequest, "invalid distro")
		return
	}
	StreamCommandSSEWithStdin(
		w, r, strings.NewReader(switchAptAliyunScript),
		"正在切换 WSL 系统 APT 源为阿里云 (mirrors.aliyun.com)...",
		func(ok bool) (string, bool) {
			InvalidateDockerCaches(distro)
			if !ok {
				return "", false
			}
			return "系统 APT 阿里云镜像源已就绪", true
		},
		wsl.System32Exe("wsl.exe"), "-d", distro, "-u", "root", "--exec", "sh", "-s",
	)
}

const elevatedInstallWSLScript = `
$ErrorActionPreference = 'Stop'
$distro = $env:WSL_MGR_DISTRO
$loc = $env:WSL_MGR_LOCATION
if ([string]::IsNullOrWhiteSpace($distro)) { throw 'Missing WSL_MGR_DISTRO' }
Write-Output (">>> 正在请求管理员权限启用 WSL 2 平台并安装 " + $distro + "（请在弹出的 UAC 窗口中点击「是」）...")
$wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
$argList = @('--install', '-d', $distro)
if (-not [string]::IsNullOrWhiteSpace($loc)) {
  $argList += @('--location', $loc)
}
$argList += '--web-download'
$p = Start-Process -FilePath $wsl -ArgumentList $argList -Verb RunAs -Wait -PassThru
Write-Output ("退出码: " + $p.ExitCode)
if ($p.ExitCode -eq 3010) {
  Write-Output '>>> WSL 2 Windows 功能已启用，请重启 Windows 电脑后再次启动本工具完成初始化。'
  exit 0
}
if ($p.ExitCode -ne 0) {
  exit $p.ExitCode
}
Write-Output '>>> WSL 2 与发行版安装调用完成'
`

func StreamInstallWSL(w http.ResponseWriter, r *http.Request, distroID, installLocation string) {
	distroID = strings.TrimSpace(distroID)
	if !security.IsValidInstallableDistro(distroID) {
		security.WriteError(w, http.StatusBadRequest, "无效的 WSL 发行版名称（仅允许字母、数字、点、下划线和连字符，例如 Ubuntu-24.04）")
		return
	}
	cleanLoc, locErr := security.ValidateWSLInstallDir(installLocation)
	if locErr != nil {
		security.WriteError(w, http.StatusBadRequest, locErr.Error())
		return
	}
	if cleanLoc != "" {
		if err := os.MkdirAll(cleanLoc, 0755); err != nil {
			security.WriteError(w, http.StatusBadRequest, fmt.Sprintf("创建安装目录失败: %v", err))
			return
		}
	}

	wslExe := wsl.System32Exe("wsl.exe")
	platformReady, _ := wsl.CheckWSLPlatformInstalled(r.Context())
	if !platformReady {
		extraEnv := []string{"WSL_MGR_DISTRO=" + distroID}
		if cleanLoc != "" {
			extraEnv = append(extraEnv, "WSL_MGR_LOCATION="+cleanLoc)
		}
		StreamCommandSSEWithEnv(
			w, r, extraEnv, nil,
			fmt.Sprintf("准备安装 WSL 2 与 %s（需管理员 UAC 授权）...", distroID),
			func(ok bool) (string, bool) {
				wsl.InvalidateCaches("")
				InvalidateDockerCaches("")
				if !ok {
					return "", false
				}
				return "若刚刚首次开启 WSL 功能，请按提示完成首次初始化或重启 Windows 后刷新状态", true
			},
			wsl.System32Exe("powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", elevatedInstallWSLScript,
		)
		return
	}

	wslArgs := []string{"--install", "-d", distroID}
	if cleanLoc != "" {
		wslArgs = append(wslArgs, "--location", cleanLoc)
	}
	wslArgs = append(wslArgs, "--no-launch", "--web-download")

	StreamCommandSSEWithFinalize(
		w, r,
		fmt.Sprintf("正在下载并安装 WSL 发行版 %s（wsl --install --web-download）...", distroID),
		func(ok bool) (string, bool) {
			wsl.InvalidateCaches("")
			InvalidateDockerCaches("")
			if !ok {
				return "", false
			}
			_, _ = wsl.RunHidden(context.Background(), 10*time.Second, wslExe, "--set-default-version", "2")
			if out, err := wsl.StartDistro(context.Background(), distroID); err == nil {
				return fmt.Sprintf("发行版 %s 安装并启动完成：%s", distroID, out), true
			}
			return fmt.Sprintf("发行版 %s 安装完成；若尚未初始化 Linux 用户名/密码，请点击顶部「WSL 终端」完成首次初始化", distroID), true
		},
		wslExe, wslArgs...,
	)
}

func StreamUpgradeWSL2(w http.ResponseWriter, r *http.Request, distro string) {
	if !security.IsValidDistroName(distro) {
		security.WriteError(w, http.StatusBadRequest, "invalid distro")
		return
	}
	StreamCommandSSEWithFinalize(
		w, r,
		fmt.Sprintf("正在将 %s 转换升级至 WSL 2（耗时视磁盘体积而定）...", distro),
		func(ok bool) (string, bool) {
			wsl.InvalidateCaches(distro)
			InvalidateDockerCaches(distro)
			if !ok {
				return "", false
			}
			return fmt.Sprintf("%s 已升级为 WSL 2", distro), true
		},
		wsl.System32Exe("wsl.exe"), "--set-version", distro, "2",
	)
}

const installDockerScript = `set -eu
MIRROR_SRC="${1:-aliyun}"
SWITCH_APT="${2:-1}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

if [ -r /etc/os-release ]; then
  . /etc/os-release
else
  echo "缺少 /etc/os-release，无法识别发行版" >&2
  exit 1
fi

echo ">>> 目标发行版: ${PRETTY_NAME:-$ID} | Docker 源: ${MIRROR_SRC}"

if [ "$SWITCH_APT" = "1" ] && { [ "${ID:-}" = "ubuntu" ] || [ "${ID:-}" = "debian" ]; }; then
  echo ">>> 正在配置阿里云 APT 系统软件源..."
  SCHEME="https"
  [ -f /etc/ssl/certs/ca-certificates.crt ] || SCHEME="http"
  ALIYUN_HOST="${SCHEME}://mirrors.aliyun.com"
  if [ "${ID}" = "ubuntu" ]; then
    for f in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list; do
      if [ -f "$f" ] && [ ! -L "$f" ] && [ ! -L "${f}.bak.wslmgr" ]; then
        [ -f "${f}.bak.wslmgr" ] || cp -p "$f" "${f}.bak.wslmgr"
        sed -i -E "s|https?://([a-z]{2}\.)?(archive|security)\.ubuntu\.com/ubuntu|${ALIYUN_HOST}/ubuntu|g; s|https?://ports\.ubuntu\.com/ubuntu-ports|${ALIYUN_HOST}/ubuntu-ports|g" "$f"
      fi
    done
  elif [ "${ID}" = "debian" ]; then
    for f in /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; do
      if [ -f "$f" ] && [ ! -L "$f" ] && [ ! -L "${f}.bak.wslmgr" ]; then
        [ -f "${f}.bak.wslmgr" ] || cp -p "$f" "${f}.bak.wslmgr"
        sed -i -E "s|https?://deb\.debian\.org|${ALIYUN_HOST}|g; s|https?://security\.debian\.org|${ALIYUN_HOST}|g" "$f"
      fi
    done
  fi
fi

if [ "$MIRROR_SRC" = "aliyun" ]; then
  DOCKER_BASE="https://mirrors.aliyun.com/docker-ce/linux"
  GET_DOCKER_MIRROR="Aliyun"
else
  DOCKER_BASE="https://download.docker.com/linux"
  GET_DOCKER_MIRROR=""
fi

if command -v apt-get >/dev/null 2>&1 && { [ "${ID:-}" = "ubuntu" ] || [ "${ID:-}" = "debian" ]; }; then
  export DEBIAN_FRONTEND=noninteractive
  echo ">>> [1/4] 安装基础依赖 (ca-certificates, curl, gnupg)..."
  apt-get update -y
  apt-get install -y ca-certificates curl gnupg

  echo ">>> [2/4] 配置 Docker GPG 密钥与软件仓库 (${DOCKER_BASE}/${ID})..."
  if [ -L /etc/apt/keyrings ] || [ -L /etc/apt/keyrings/docker.gpg ] || [ -L /etc/apt/sources.list.d/docker.list ]; then
    echo "检测到异常符号链接，中止写入 Docker 软件源配置" >&2
    exit 1
  fi
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL --connect-timeout 15 --max-time 60 "${DOCKER_BASE}/${ID}/gpg" -o "$TMP_DIR/docker.gpg.asc"
  if [ ! -s "$TMP_DIR/docker.gpg.asc" ]; then
    echo "下载 Docker GPG 密钥失败（文件为空）" >&2
    exit 1
  fi
  gpg --dearmor --yes -o "$TMP_DIR/docker.gpg" "$TMP_DIR/docker.gpg.asc"
  install -m 0644 "$TMP_DIR/docker.gpg" /etc/apt/keyrings/docker.gpg
  ARCH="$(dpkg --print-architecture)"
  CODENAME="${VERSION_CODENAME:-}"
  if [ -z "$CODENAME" ] && command -v lsb_release >/dev/null 2>&1; then
    CODENAME="$(lsb_release -cs)"
  fi
  if [ -z "$CODENAME" ]; then
    echo "无法识别系统版本代号 (VERSION_CODENAME)" >&2
    exit 1
  fi
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.gpg] %s/%s %s stable\n' "$ARCH" "$DOCKER_BASE" "$ID" "$CODENAME" > "$TMP_DIR/docker.list"
  install -m 0644 "$TMP_DIR/docker.list" /etc/apt/sources.list.d/docker.list

  echo ">>> [3/4] 安装 Docker Engine 与 Compose 插件..."
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
elif command -v dnf >/dev/null 2>&1 && [ -r /etc/os-release ]; then
  echo ">>> 检测到基于 RPM/DNF 的发行版，配置 Docker CE 仓库..."
  if [ -L /etc/yum.repos.d ] || [ -L /etc/yum.repos.d/docker-ce.repo ]; then
    echo "检测到异常符号链接，中止写入 Docker DNF 仓库配置" >&2
    exit 1
  fi
  dnf -y install dnf-plugins-core >/dev/null 2>&1 || true
  RHEL_REPO="centos"
  [ "${ID:-}" = "fedora" ] && RHEL_REPO="fedora"
  REPO_URL="https://download.docker.com/linux/${RHEL_REPO}/docker-ce.repo"
  if [ "$MIRROR_SRC" = "aliyun" ]; then
    REPO_URL="https://mirrors.aliyun.com/docker-ce/linux/${RHEL_REPO}/docker-ce.repo"
  fi
  dnf config-manager addrepo --from-repofile="$REPO_URL" >/dev/null 2>&1 || dnf config-manager --add-repo "$REPO_URL"
  if [ "$MIRROR_SRC" = "aliyun" ] && [ -f /etc/yum.repos.d/docker-ce.repo ] && [ ! -L /etc/yum.repos.d/docker-ce.repo ]; then
    sed -i 's|https://download.docker.com|https://mirrors.aliyun.com/docker-ce|g' /etc/yum.repos.d/docker-ce.repo
  fi
  dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
elif command -v pacman >/dev/null 2>&1; then
  echo ">>> 检测到 Arch Linux，安装 Docker 与 Compose..."
  pacman -Sy --noconfirm docker docker-compose docker-buildx
elif command -v curl >/dev/null 2>&1; then
  echo ">>> 通过安装脚本下载并安装 Docker Engine..."
  curl -fsSL --connect-timeout 15 --max-time 120 https://get.docker.com -o "$TMP_DIR/get-docker.sh"
  if [ ! -s "$TMP_DIR/get-docker.sh" ]; then
    echo "下载 get.docker.com 安装脚本失败（文件为空）" >&2
    exit 1
  fi
  if [ -n "$GET_DOCKER_MIRROR" ]; then
    sh "$TMP_DIR/get-docker.sh" --mirror "$GET_DOCKER_MIRROR"
  else
    sh "$TMP_DIR/get-docker.sh"
  fi
else
  echo "未找到受支持的包管理器或 curl，请先安装基础包管理工具" >&2
  exit 1
fi

echo ">>> [4/4] 配置 docker 用户组与服务..."
groupadd -f docker
TARGET_USER="$(awk -F: '$3>=1000 && $3<60000 {print $1; exit}' /etc/passwd || true)"
if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "root" ]; then
  usermod -aG docker "$TARGET_USER"
  echo ">>> 已将默认用户 $TARGET_USER 加入 docker 用户组"
fi
echo ">>> Docker Engine 安装步骤完成，正在进行 systemd 与镜像加速收尾..."
`

func StreamInstallDocker(w http.ResponseWriter, r *http.Request, distro, mirrorSource string, switchApt bool, rawMirrors []string) {
	if !security.IsValidDistroName(distro) {
		security.WriteError(w, http.StatusBadRequest, "请先选择有效的 WSL 发行版")
		return
	}
	if mirrorSource != "official" {
		mirrorSource = "aliyun"
	}
	mirrors, err := NormalizeMirrorList(rawMirrors)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if mirrorSource == "aliyun" && len(mirrors) == 0 {
		mirrors = []string{DefaultRegistryMirror}
	}

	// Ensure selected distro is running before piping installation script.
	distros := wsl.ListDistrosCached(r.Context(), true)
	isRunning := false
	for _, d := range distros {
		if d.Name == distro {
			if d.Version != 2 {
				security.WriteError(w, http.StatusBadRequest, fmt.Sprintf("%s 当前为 WSL %d，请先点击「升级至 WSL 2」", distro, d.Version))
				return
			}
			isRunning = d.State == "Running"
			break
		}
	}
	if !isRunning {
		if _, sErr := wsl.StartDistro(r.Context(), distro); sErr != nil {
			security.WriteError(w, http.StatusBadRequest, fmt.Sprintf("启动 %s 失败: %v", distro, sErr))
			return
		}
	}

	switchFlag := "0"
	if switchApt {
		switchFlag = "1"
	}

	StreamCommandSSEWithStdin(
		w, r, strings.NewReader(installDockerScript),
		fmt.Sprintf("正在在 %s 中安装 Docker Engine（源: %s）...", distro, mirrorSource),
		func(ok bool) (string, bool) {
			if !ok {
				return "", false
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()

			// 1. Ensure systemd=true in /etc/wsl.conf cleanly
			_ = wsl.EnableSystemdInDistro(ctx, distro)

			// 2. Merge registry-mirrors (if provided) and safe log rotation in /etc/docker/daemon.json
			if existingJSON, _, rErr := readDaemonJSONRoot(ctx, distro); rErr == nil {
				if merged, mErr := MergeDaemonJSONMirrors([]byte(existingJSON), mirrors, len(mirrors) > 0, true); mErr == nil {
					_ = writeDaemonJSONRoot(ctx, distro, string(merged))
				}
			}

			// 3. Verify PID 1 systemd & non-root docker access; restart distro cleanly via wsl.RestartDistro if needed
			pid1Out, _ := wsl.RunDistro(ctx, distro, 3*time.Second, "cat", "/proc/1/comm")
			_, userDockerErr := wsl.RunDistro(ctx, distro, 4*time.Second, "docker", "info", "--format", "{{.ServerVersion}}")
			if strings.TrimSpace(pid1Out) != "systemd" || userDockerErr != nil {
				_, _ = wsl.RestartDistro(ctx, distro)
			}
			_, _ = wsl.RunDistroRoot(ctx, distro, 20*time.Second, "sh", "-c", `if command -v systemctl >/dev/null 2>&1 && [ "$(cat /proc/1/comm 2>/dev/null)" = "systemd" ]; then systemctl enable --now docker >/dev/null 2>&1 || systemctl restart docker; elif command -v service >/dev/null 2>&1; then service docker start; fi`)

			wsl.InvalidateCaches(distro)
			InvalidateDockerCaches(distro)
			if ver, err := wsl.RunDistro(ctx, distro, 5*time.Second, "docker", "info", "--format", "{{.ServerVersion}}"); err == nil && strings.TrimSpace(ver) != "" {
				return fmt.Sprintf("Docker %s 已安装并完成自检，现在可以直接拉取镜像或运行容器！", strings.TrimSpace(ver)), true
			}
			return "Docker 安装已完成，请点击「刷新」查看状态；若提示未运行 systemd，请休眠并重新启动 WSL。", true
		},
		wsl.System32Exe("wsl.exe"), "-d", distro, "-u", "root", "--exec", "sh", "-s", "--", mirrorSource, switchFlag,
	)
}

const bindPreflightScript = `set -eu
home_real="$(readlink -f -- "$1")"
shift
[ -n "$home_real" ] && [ "$home_real" != "/" ] && [ "$home_real" != "/root" ]
for p in "$@"; do
  mkdir -p -- "$p"
  real="$(readlink -f -- "$p")"
  case "$real" in
    "$home_real"/*) ;;
    *)
      echo "挂载路径解析后超出主目录范围: $p -> $real" >&2
      exit 1
      ;;
  esac
done
`

func expandHomePath(spec, linuxHome string) (expanded string, hostBindPath string) {
	parts := strings.Split(spec, ":")
	if len(parts) >= 2 && strings.HasPrefix(parts[0], "~/") {
		home := strings.TrimRight(strings.TrimSpace(linuxHome), "/")
		if home != "" {
			parts[0] = home + "/" + strings.TrimPrefix(parts[0], "~/")
			return strings.Join(parts, ":"), parts[0]
		}
	}
	if len(parts) >= 2 && strings.HasPrefix(parts[0], "/") {
		return spec, parts[0]
	}
	return spec, ""
}

func StreamRunContainer(w http.ResponseWriter, r *http.Request, distro, linuxHome string, spec RunContainerSpec) {
	if !security.IsValidDistroName(distro) {
		security.WriteError(w, http.StatusBadRequest, "未选择有效的 WSL 发行版")
		return
	}
	spec.Image = strings.TrimSpace(spec.Image)
	spec.Name = strings.TrimSpace(spec.Name)
	spec.Restart = strings.TrimSpace(spec.Restart)
	if spec.Image == "" || strings.HasPrefix(spec.Image, "-") || !security.IsValidImageRef(spec.Image) {
		security.WriteError(w, http.StatusBadRequest, "镜像名称格式无效（例如 nginx:alpine）")
		return
	}
	if spec.Name != "" && (strings.HasPrefix(spec.Name, "-") || !security.IsValidContainerRef(spec.Name)) {
		security.WriteError(w, http.StatusBadRequest, "容器名称仅允许字母、数字、点、下划线和连字符")
		return
	}
	if spec.Restart == "" {
		spec.Restart = "unless-stopped"
	}
	switch spec.Restart {
	case "no", "always", "unless-stopped", "on-failure":
	default:
		security.WriteError(w, http.StatusBadRequest, "不支持的重启策略")
		return
	}

	args := []string{"-d", distro, "--exec", "docker", "run", "-d"}
	if spec.Name != "" {
		args = append(args, "--name", spec.Name)
	}
	args = append(args, "--restart", spec.Restart)

	if len(spec.Ports) > 32 || len(spec.Volumes) > 32 || len(spec.Env) > 64 {
		security.WriteError(w, http.StatusBadRequest, "端口、挂载卷或环境变量数量超出限制")
		return
	}
	for _, p := range spec.Ports {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !security.IsValidPortMapping(p) {
			security.WriteError(w, http.StatusBadRequest, fmt.Sprintf("端口映射格式无效: %q（示例 127.0.0.1:8080:80）", p))
			return
		}
		args = append(args, "-p", p)
	}
	var hostBindPaths []string
	for _, v := range spec.Volumes {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !security.IsValidVolumeMount(v, linuxHome) {
			security.WriteError(w, http.StatusBadRequest, fmt.Sprintf("数据卷挂载路径不受支持: %q（仅支持命名卷或主目录 ~/ 下的非隐藏子目录）", v))
			return
		}
		exp, hostDir := expandHomePath(v, linuxHome)
		if hostDir != "" {
			hostBindPaths = append(hostBindPaths, hostDir)
		}
		args = append(args, "-v", exp)
	}
	if len(hostBindPaths) > 0 {
		homeClean := path.Clean(strings.TrimSpace(linuxHome))
		preflightArgs := append([]string{"sh", "-c", bindPreflightScript, "sh", homeClean}, hostBindPaths...)
		if _, err := wsl.RunDistro(r.Context(), distro, 5*time.Second, preflightArgs...); err != nil {
			security.WriteError(w, http.StatusBadRequest, fmt.Sprintf("数据卷宿主目录安全校验失败: %v", err))
			return
		}
	}
	for _, e := range spec.Env {
		if e == "" {
			continue
		}
		if !security.IsValidEnvAssignment(e) {
			security.WriteError(w, http.StatusBadRequest, fmt.Sprintf("环境变量格式无效: %q（应为 KEY=VALUE）", e))
			return
		}
		args = append(args, "-e", e)
	}
	if spec.GPUsAll {
		args = append(args, "--gpus", "all")
	}
	args = append(args, "--", spec.Image)

	StreamCommandSSEWithFinalize(
		w, r,
		fmt.Sprintf("正在启动容器（镜像: %s）...", spec.Image),
		func(ok bool) (string, bool) {
			wsl.InvalidateCaches(distro)
			InvalidateDockerCaches(distro)
			if !ok {
				return "", false
			}
			return "容器已创建并启动", true
		},
		wsl.System32Exe("wsl.exe"), args...,
	)
}
