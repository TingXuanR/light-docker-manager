package docker

import (
	"context"
	"light-docker-manager/internal/config"
	"light-docker-manager/internal/host"
	"light-docker-manager/internal/security"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// SetupStatus summarizes Docker daemon mirror configuration and installed macOS backends.
type SetupStatus struct {
	DockerInstalled        bool     `json:"dockerInstalled"`
	DockerRunning          bool     `json:"dockerRunning"`
	DockerVersion          string   `json:"dockerVersion"`
	BackendName            string   `json:"backendName"`
	Mirrors                []string `json:"mirrors"`
	DaemonConfigPath       string   `json:"daemonConfigPath"`
	OrbStackInstalled      bool     `json:"orbStackInstalled"`
	DockerDesktopInstalled bool     `json:"dockerDesktopInstalled"`
	BrewInstalled          bool     `json:"brewInstalled"`
}

// RunContainerSpec describes parameters for launching a single container safely without a shell.
type RunContainerSpec struct {
	Image   string            `json:"image"`
	Name    string            `json:"name"`
	Ports   []string          `json:"ports"`
	Volumes []string          `json:"volumes"`
	Env     map[string]string `json:"env"`
	Restart string            `json:"restart"`
	Detach  bool              `json:"detach"`
	Cmd     []string          `json:"cmd"`
}

// DefaultAliyunMirrorPresets returns recommended public HTTPS registry mirror candidates.
var DefaultAliyunMirrorPresets = []string{
	"https://docker.m.daocloud.io",
	"https://docker.1ms.run",
}

func resolveDaemonConfigPaths(activeCtx string) (primary string, allTargets []string) {
	home, _ := os.UserHomeDir()
	if home == "" {
		return "", nil
	}
	dockerJSON := filepath.Join(home, ".docker", "daemon.json")
	orbJSON := filepath.Join(home, ".orbstack", "config", "docker.json")

	_, orbDirErr := os.Stat(filepath.Join(home, ".orbstack", "config"))
	orbApp := host.FindAppBundle("OrbStack.app") != ""
	isOrb := strings.Contains(strings.ToLower(activeCtx), "orbstack") || orbDirErr == nil || orbApp

	if isOrb {
		return orbJSON, []string{orbJSON, dockerJSON}
	}
	return dockerJSON, []string{dockerJSON}
}

func readBoundedDaemonFile(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("配置文件不能是符号链接或非常规文件: %s", path)
	}
	if fi.Size() > 256*1024 {
		return "", fmt.Errorf("配置文件大小超出 256 KiB 上限: %s", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ParseDaemonJSONMirrors parses registry-mirrors from a daemon.json string.
func ParseDaemonJSONMirrors(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var obj map[string]any
	if json.Unmarshal([]byte(raw), &obj) != nil {
		return nil
	}
	arr, ok := obj["registry-mirrors"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

// MergeDaemonJSONMirrors updates registry-mirrors inside an existing daemon.json document while preserving all other fields.
func MergeDaemonJSONMirrors(raw string, mirrors []string) (string, error) {
	obj := make(map[string]any)
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &obj); err != nil {
			return "", fmt.Errorf("现有 daemon.json 格式无效: %w", err)
		}
	}
	if len(mirrors) == 0 {
		delete(obj, "registry-mirrors")
	} else {
		obj["registry-mirrors"] = mirrors
	}
	b, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// NormalizeMirrorList validates and deduplicates registry mirror URLs.
func NormalizeMirrorList(raw []string) ([]string, error) {
	if len(raw) > 12 {
		return nil, errors.New("镜像源数量不能超过 12 个")
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		norm, err := security.NormalizeAndValidateMirrorURL(item)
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

// GetSetupStatus inspects local Docker backends and registry mirror settings on macOS.
func GetSetupStatus(ctx context.Context, dockerCtx string) SetupStatus {
	ov := host.GetOverviewWithOptions(ctx, dockerCtx, "", false)
	primary, _ := resolveDaemonConfigPaths(ov.SelectedContext)
	var mirrors []string
	if primary != "" {
		if raw, err := readBoundedDaemonFile(primary); err == nil && raw != "" {
			mirrors = ParseDaemonJSONMirrors(raw)
		}
	}
	if len(mirrors) == 0 {
		home, _ := os.UserHomeDir()
		if home != "" {
			if raw, err := readBoundedDaemonFile(filepath.Join(home, ".docker", "daemon.json")); err == nil && raw != "" {
				mirrors = ParseDaemonJSONMirrors(raw)
			}
		}
	}
	orbInstalled := host.FindAppBundle("OrbStack.app") != ""
	ddInstalled := host.FindAppBundle("Docker.app") != ""
	_, brewInstalled := host.ResolveBrewBin()

	return SetupStatus{
		DockerInstalled:        ov.DockerInstalled,
		DockerRunning:          ov.DockerRunning,
		DockerVersion:          ov.DockerVersion,
		BackendName:            ov.BackendName,
		Mirrors:                mirrors,
		DaemonConfigPath:       primary,
		OrbStackInstalled:      orbInstalled,
		DockerDesktopInstalled: ddInstalled,
		BrewInstalled:          brewInstalled,
	}
}

// SaveRegistryMirrors writes registry-mirrors to ~/.orbstack/config/docker.json and/or ~/.docker/daemon.json.
func SaveRegistryMirrors(ctx context.Context, dockerCtx string, rawMirrors []string) (string, error) {
	mirrors, err := NormalizeMirrorList(rawMirrors)
	if err != nil {
		return "", err
	}
	ctxs := host.ListContextsCached(ctx, false)
	activeCtx := host.ResolveActiveContext(ctxs, dockerCtx)
	primary, targets := resolveDaemonConfigPaths(activeCtx)
	if len(targets) == 0 {
		return "", errors.New("无法定位用户配置目录")
	}
	for _, target := range targets {
		existing, err := readBoundedDaemonFile(target)
		if err != nil {
			return "", err
		}
		updated, err := MergeDaemonJSONMirrors(existing, mirrors)
		if err != nil {
			return "", err
		}
		if err := config.WriteFileAtomic(target, []byte(updated)); err != nil {
			return "", fmt.Errorf("写入 %s 失败: %w", target, err)
		}
	}
	return fmt.Sprintf("已写入 %d 个镜像源至 %s（重启 Docker 后生效）", len(mirrors), primary), nil
}

// StreamInstallOrbStack installs lightweight OrbStack via Homebrew Cask on macOS and streams progress over SSE.
func StreamInstallOrbStack(ctx context.Context, w http.ResponseWriter, flusher http.Flusher) {
	if runtime.GOOS != "darwin" {
		writeSSEFrame(w, flusher, "error", "仅在 macOS 上支持安装 OrbStack")
		return
	}
	brewBin, ok := host.ResolveBrewBin()
	if !ok {
		writeSSEFrame(w, flusher, "error", "未检测到 Homebrew，请前往 https://orbstack.dev/download 下载安装包")
		return
	}

	writeSSEFrame(w, flusher, "log", "正在通过 Homebrew 安装轻量级容器引擎 OrbStack (brew install --cask orbstack)…")
	cmd := exec.CommandContext(ctx, brewBin, "install", "--cask", "orbstack")
	cmd.WaitDelay = 3 * time.Second
	env := os.Environ()
	updated := make([]string, 0, len(env)+3)
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") || strings.HasPrefix(kv, "NONINTERACTIVE=") || strings.HasPrefix(kv, "HOMEBREW_NO_AUTO_UPDATE=") {
			continue
		}
		updated = append(updated, kv)
	}
	updated = append(updated,
		"PATH="+host.EnrichedPATH(),
		"NONINTERACTIVE=1",
		"HOMEBREW_NO_AUTO_UPDATE=1",
	)
	cmd.Env = updated

	StreamCommandSSE(ctx, w, flusher, cmd)
	host.InvalidateCaches()
}

// StreamRunContainer validates RunContainerSpec and executes `docker run` streaming output over SSE.
func StreamRunContainer(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, dockerCtx string, spec RunContainerSpec) {
	if !security.IsValidImageRef(spec.Image) {
		writeSSEFrame(w, flusher, "error", "镜像名称格式无效")
		return
	}
	if spec.Name != "" && !security.IsValidContainerRef(spec.Name) {
		writeSSEFrame(w, flusher, "error", "容器名称格式无效")
		return
	}
	if !security.IsValidRestartPolicy(spec.Restart) {
		writeSSEFrame(w, flusher, "error", "重启策略无效")
		return
	}
	if len(spec.Ports) > 64 || len(spec.Volumes) > 64 || len(spec.Env) > 128 || len(spec.Cmd) > 64 {
		writeSSEFrame(w, flusher, "error", "端口、卷、环境变量或启动参数数量超出上限")
		return
	}

	args := []string{"run"}
	if spec.Detach {
		args = append(args, "-d")
	}
	if spec.Name != "" {
		args = append(args, "--name", spec.Name)
	}
	if spec.Restart != "" {
		args = append(args, "--restart", spec.Restart)
	}
	for _, p := range spec.Ports {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !security.IsValidPortMapping(p) {
			writeSSEFrame(w, flusher, "error", "端口映射格式无效: "+p)
			return
		}
		args = append(args, "-p", p)
	}
	for _, v := range spec.Volumes {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !security.IsValidVolumeMount(v) {
			writeSSEFrame(w, flusher, "error", "卷挂载路径被拒绝或不安全: "+v)
			return
		}
		args = append(args, "-v", expandVolumeSourceHome(v))
	}
	for k, val := range spec.Env {
		if !security.IsValidEnvKey(k) || !security.IsValidEnvValue(val) {
			writeSSEFrame(w, flusher, "error", "环境变量键值不合法: "+k)
			return
		}
		args = append(args, "-e", k+"="+val)
	}
	args = append(args, "--", spec.Image)
	for _, c := range spec.Cmd {
		if strings.ContainsAny(c, "\x00\r\n") {
			writeSSEFrame(w, flusher, "error", "启动参数包含非法控制字符")
			return
		}
		args = append(args, c)
	}

	cmd := host.NewDockerCmd(ctx, dockerCtx, args...)
	StreamCommandSSE(ctx, w, flusher, cmd)
	host.InvalidateCaches()
}

func expandVolumeSourceHome(spec string) string {
	parts := strings.Split(spec, ":")
	if len(parts) < 2 {
		return spec
	}
	if strings.HasPrefix(parts[0], "~/") {
		parts[0] = config.ExpandPath(parts[0])
	}
	return strings.Join(parts, ":")
}
