package host

import (
	"bytes"
	"context"
	"light-docker-manager/internal/security"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	contextCacheTTL        = 10 * time.Second
	overviewCacheTTL       = 5 * time.Second
	composeVersionCacheTTL = 60 * time.Second
	maxOutputBytes         = 4 * 1024 * 1024
)

// ContextInfo represents one local Docker CLI context (e.g. orbstack, desktop-linux, colima).
type ContextInfo struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	DockerEndpoint string `json:"dockerEndpoint"`
	Current        bool   `json:"current"`
}

// DiagItem represents one pure-macOS Docker readiness or configuration check.
type DiagItem struct {
	Level   string `json:"level"` // ok | warn | error
	Title   string `json:"title"`
	Detail  string `json:"detail"`
	Hint    string `json:"hint,omitempty"`
}

// Overview summarizes local macOS Docker state, contexts, resource usage, and diagnostics.
type Overview struct {
	Contexts          []ContextInfo `json:"contexts"`
	SelectedContext   string        `json:"selectedContext"`
	BackendName       string        `json:"backendName"`
	DockerInstalled   bool          `json:"dockerInstalled"`
	DockerRunning     bool          `json:"dockerRunning"`
	OrbStackInstalled bool          `json:"orbStackInstalled"`
	BackendInstalled  bool          `json:"backendInstalled"`
	BrewInstalled     bool          `json:"brewInstalled"`
	DockerVersion     string        `json:"dockerVersion"`
	ComposeVersion    string        `json:"composeVersion"`
	DockerArch        string        `json:"dockerArch"`
	DockerMemTotalGB  float64       `json:"dockerMemTotalGb"`
	ContainerMemMB    float64       `json:"containerMemMb"`
	ManagerMB         float64       `json:"managerMb"`
	RunningCount      int           `json:"runningCount"`
	ContainerCount    int           `json:"containerCount"`
	ImageCount        int           `json:"imageCount"`
	VolumeCount       int           `json:"volumeCount"`
	DiskFreeGB        float64       `json:"diskFreeGb"`
	DiskTotalGB       float64       `json:"diskTotalGb"`
	HostRAMGB         int           `json:"hostRamGb"`
	HostChip          string        `json:"hostChip"`
	Diagnostics       []DiagItem    `json:"diagnostics"`
	Timestamp         string        `json:"timestamp"`
}

var (
	cacheMu             sync.Mutex
	cachedContexts      []ContextInfo
	cachedContextsAt    time.Time
	cachedOverview      map[string]overviewCacheEntry = make(map[string]overviewCacheEntry)
	cachedComposeVer    string
	cachedComposeVerAt  time.Time
	inflightMu          sync.Mutex
	inflightOverviews   map[string]*overviewCall = make(map[string]*overviewCall)
)

type overviewCall struct {
	done chan struct{}
	val  Overview
}

type overviewCacheEntry struct {
	val Overview
	at  time.Time
}

// InvalidateCaches clears cached Docker context lists, compose version, and overview snapshots.
func InvalidateCaches() {
	cacheMu.Lock()
	cachedContexts = nil
	cachedContextsAt = time.Time{}
	cachedOverview = make(map[string]overviewCacheEntry)
	cachedComposeVer = ""
	cachedComposeVerAt = time.Time{}
	cacheMu.Unlock()
}

// FindAppBundle locates a macOS .app bundle in /Applications or ~/Applications.
func FindAppBundle(appName string) string {
	candidates := []string{filepath.Join("/Applications", appName)}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "Applications", appName))
	}
	for _, cand := range candidates {
		if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
			return cand
		}
	}
	return ""
}

// ResolveBrewBin locates Homebrew on Apple Silicon or Intel Macs (or current PATH).
func ResolveBrewBin() (string, bool) {
	for _, cand := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand, true
		}
	}
	if found, err := exec.LookPath("brew"); err == nil && found != "" {
		return found, true
	}
	return "", false
}

// EnrichedPATH constructs a PATH suitable for macOS GUI-launched apps where Homebrew and Docker Desktop
// binaries are often omitted from launchd's default PATH.
func EnrichedPATH() string {
	home, _ := os.UserHomeDir()
	candidates := []string{
		"/opt/homebrew/bin",
		"/opt/homebrew/sbin",
		"/usr/local/bin",
		"/Applications/OrbStack.app/Contents/MacOS/xbin",
		"/Applications/Docker.app/Contents/Resources/bin",
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".orbstack", "bin"),
			filepath.Join(home, "Applications", "OrbStack.app", "Contents", "MacOS", "xbin"),
			filepath.Join(home, ".rd", "bin"),
			filepath.Join(home, ".docker", "bin"),
			filepath.Join(home, "Applications", "Docker.app", "Contents", "Resources", "bin"),
		)
	}
	candidates = append(candidates, "/usr/bin", "/bin", "/usr/sbin", "/sbin")
	if cur := os.Getenv("PATH"); cur != "" {
		candidates = append(candidates, filepath.SplitList(cur)...)
	}
	seen := make(map[string]bool, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, p := range candidates {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return strings.Join(out, string(os.PathListSeparator))
}

// ResolveDockerBin locates the docker CLI binary on macOS (including Finder-launched GUI sessions).
func ResolveDockerBin() (bin string, envPath string, ok bool) {
	envPath = EnrichedPATH()
	home, _ := os.UserHomeDir()
	staticCandidates := []string{
		"/opt/homebrew/bin/docker",
		"/usr/local/bin/docker",
		"/Applications/OrbStack.app/Contents/MacOS/xbin/docker",
		"/Applications/Docker.app/Contents/Resources/bin/docker",
	}
	if home != "" {
		staticCandidates = append([]string{
			filepath.Join(home, ".orbstack", "bin", "docker"),
			filepath.Join(home, "Applications", "OrbStack.app", "Contents", "MacOS", "xbin", "docker"),
			filepath.Join(home, ".rd", "bin", "docker"),
			filepath.Join(home, ".docker", "bin", "docker"),
			filepath.Join(home, "Applications", "Docker.app", "Contents", "Resources", "bin", "docker"),
		}, staticCandidates...)
	}
	for _, cand := range staticCandidates {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand, envPath, true
		}
	}
	if found, err := exec.LookPath("docker"); err == nil && found != "" {
		return found, envPath, true
	}
	return "docker", envPath, false
}

// NewDockerCmd prepares a Docker CLI command with optional validated `--context` and macOS PATH.
func NewDockerCmd(ctx context.Context, dockerCtx string, args ...string) *exec.Cmd {
	bin, envPath, _ := ResolveDockerBin()
	fullArgs := make([]string, 0, len(args)+2)
	trimmedCtx := strings.TrimSpace(dockerCtx)
	if trimmedCtx != "" && security.IsValidContextName(trimmedCtx) {
		fullArgs = append(fullArgs, "--context", trimmedCtx)
	}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, bin, fullArgs...)
	cmd.WaitDelay = 3 * time.Second
	env := os.Environ()
	updated := make([]string, 0, len(env)+1)
	pathReplaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			updated = append(updated, "PATH="+envPath)
			pathReplaced = true
		} else {
			updated = append(updated, kv)
		}
	}
	if !pathReplaced {
		updated = append(updated, "PATH="+envPath)
	}
	cmd.Env = updated
	return cmd
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// RunDocker executes a short Docker CLI command with bounded output and timeout.
func RunDocker(ctx context.Context, dockerCtx string, timeout time.Duration, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := NewDockerCmd(cctx, dockerCtx, args...)
	out := &limitedBuffer{max: maxOutputBytes}
	errBuf := &limitedBuffer{max: maxOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = errBuf
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errBuf.buf.String())
		if msg == "" {
			msg = strings.TrimSpace(out.buf.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return out.buf.String(), fmt.Errorf("%s", msg)
	}
	return out.buf.String(), nil
}

// RunDockerStdin runs a Docker CLI command passing fixed stdin payload without a shell.
func RunDockerStdin(ctx context.Context, dockerCtx string, timeout time.Duration, stdinText string, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := NewDockerCmd(cctx, dockerCtx, args...)
	cmd.Stdin = strings.NewReader(stdinText)
	out := &limitedBuffer{max: maxOutputBytes}
	errBuf := &limitedBuffer{max: maxOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = errBuf
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errBuf.buf.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.buf.String(), fmt.Errorf("%s", msg)
	}
	return out.buf.String(), nil
}

func parseDockerContexts(raw string) []ContextInfo {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	type rawCtx struct {
		Name           string `json:"Name"`
		Description    string `json:"Description"`
		DockerEndpoint string `json:"DockerEndpoint"`
		Current        bool   `json:"Current"`
	}
	var out []ContextInfo
	appendItem := func(r rawCtx) {
		if strings.TrimSpace(r.Name) == "" {
			return
		}
		out = append(out, ContextInfo{
			Name:           strings.TrimSpace(r.Name),
			Description:    strings.TrimSpace(r.Description),
			DockerEndpoint: strings.TrimSpace(r.DockerEndpoint),
			Current:        r.Current,
		})
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []rawCtx
		if json.Unmarshal([]byte(trimmed), &list) == nil {
			for _, item := range list {
				appendItem(item)
			}
			return out
		}
	}
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item rawCtx
		if json.Unmarshal([]byte(line), &item) == nil {
			appendItem(item)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Current != out[j].Current {
			return out[i].Current
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ListContextsCached returns configured Docker CLI contexts with a short TTL cache.
func ListContextsCached(ctx context.Context, force bool) []ContextInfo {
	cacheMu.Lock()
	if !force && cachedContexts != nil && time.Since(cachedContextsAt) < contextCacheTTL {
		cp := make([]ContextInfo, len(cachedContexts))
		copy(cp, cachedContexts)
		cacheMu.Unlock()
		return cp
	}
	cacheMu.Unlock()

	_, _, installed := ResolveDockerBin()
	var contexts []ContextInfo
	if installed {
		if out, err := RunDocker(ctx, "", 5*time.Second, "context", "ls", "--format", "json"); err == nil {
			contexts = parseDockerContexts(out)
		}
	}
	if len(contexts) == 0 && installed {
		contexts = []ContextInfo{{Name: "default", Description: "Current DOCKER_HOST based configuration", Current: true}}
	}

	cacheMu.Lock()
	cachedContexts = make([]ContextInfo, len(contexts))
	copy(cachedContexts, contexts)
	cachedContextsAt = time.Now()
	cacheMu.Unlock()
	return contexts
}

// ResolveActiveContext selects preferred context if still available, else the current Docker context.
func ResolveActiveContext(contexts []ContextInfo, preferred string) string {
	preferred = strings.TrimSpace(preferred)
	if preferred != "" {
		for _, c := range contexts {
			if c.Name == preferred {
				return c.Name
			}
		}
	}
	for _, c := range contexts {
		if c.Current {
			return c.Name
		}
	}
	if len(contexts) > 0 {
		return contexts[0].Name
	}
	return "default"
}

func detectBackendName(activeCtx string) string {
	lower := strings.ToLower(activeCtx)
	switch {
	case strings.Contains(lower, "orbstack"):
		return "OrbStack"
	case strings.Contains(lower, "colima"):
		return "Colima"
	case strings.Contains(lower, "rancher"):
		return "Rancher Desktop"
	case strings.Contains(lower, "desktop"):
		return "Docker Desktop"
	}
	if FindAppBundle("OrbStack.app") != "" {
		return "OrbStack"
	}
	if FindAppBundle("Docker.app") != "" {
		return "Docker Desktop"
	}
	if FindAppBundle("Rancher Desktop.app") != "" {
		return "Rancher Desktop"
	}
	return "Docker CLI"
}

type dockerInfoPayload struct {
	ServerVersion     string `json:"ServerVersion"`
	Architecture      string `json:"Architecture"`
	MemTotal          uint64 `json:"MemTotal"`
	Containers        int    `json:"Containers"`
	ContainersRunning int    `json:"ContainersRunning"`
	Images            int    `json:"Images"`
	Name              string `json:"Name"`
}

// GetOverviewWithOptions probes local Docker CLI/engine status, stats, disk, and diagnostics.
// Simultaneous identical calls share a single in-flight probe cleanly.
func GetOverviewWithOptions(ctx context.Context, preferredCtx, diskPath string, force bool) Overview {
	cacheKey := preferredCtx + "|" + diskPath
	cacheMu.Lock()
	if !force {
		if entry, ok := cachedOverview[cacheKey]; ok && time.Since(entry.at) < overviewCacheTTL {
			cacheMu.Unlock()
			return entry.val
		}
	}
	cacheMu.Unlock()

	inflightMu.Lock()
	if call, ok := inflightOverviews[cacheKey]; ok {
		inflightMu.Unlock()
		select {
		case <-call.done:
			return call.val
		case <-ctx.Done():
			return Overview{Timestamp: time.Now().Format("15:04:05")}
		}
	}
	call := &overviewCall{done: make(chan struct{})}
	inflightOverviews[cacheKey] = call
	inflightMu.Unlock()

	var ov Overview
	defer func() {
		call.val = ov
		inflightMu.Lock()
		delete(inflightOverviews, cacheKey)
		inflightMu.Unlock()
		close(call.done)
	}()

	probeCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	ov = computeOverview(probeCtx, preferredCtx, diskPath, force)

	if probeCtx.Err() == nil {
		cacheMu.Lock()
		cachedOverview[cacheKey] = overviewCacheEntry{val: ov, at: time.Now()}
		cacheMu.Unlock()
	}

	return ov
}

func getComposeVersionCached(ctx context.Context, activeCtx string, force bool) string {
	cacheMu.Lock()
	if !force && cachedComposeVer != "" && time.Since(cachedComposeVerAt) < composeVersionCacheTTL {
		v := cachedComposeVer
		cacheMu.Unlock()
		return v
	}
	cacheMu.Unlock()

	if verOut, err := RunDocker(ctx, activeCtx, 4*time.Second, "compose", "version", "--short"); err == nil {
		ver := strings.TrimPrefix(strings.TrimSpace(verOut), "v")
		if ver != "" {
			cacheMu.Lock()
			cachedComposeVer = ver
			cachedComposeVerAt = time.Now()
			cacheMu.Unlock()
			return ver
		}
	}
	return ""
}

func computeOverview(ctx context.Context, preferredCtx, diskPath string, force bool) Overview {
	_, _, installed := ResolveDockerBin()
	contexts := ListContextsCached(ctx, force)
	activeCtx := ResolveActiveContext(contexts, preferredCtx)

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	managerMB := float64(ms.Sys) / (1024 * 1024)

	diskFree, diskTotal := DiskSpaceGB(diskPath)
	hostRAM := HostTotalRAMGB()
	hostChip := HostChipName()
	orbInstalled := FindAppBundle("OrbStack.app") != ""
	_, colimaErr := exec.LookPath("colima")
	backendInstalled := orbInstalled || FindAppBundle("Docker.app") != "" || FindAppBundle("Rancher Desktop.app") != "" || colimaErr == nil
	_, brewInstalled := ResolveBrewBin()

	ov := Overview{
		Contexts:          contexts,
		SelectedContext:   activeCtx,
		BackendName:       detectBackendName(activeCtx),
		DockerInstalled:   installed,
		OrbStackInstalled: orbInstalled,
		BackendInstalled:  backendInstalled,
		BrewInstalled:     brewInstalled,
		ManagerMB:         managerMB,
		DiskFreeGB:        diskFree,
		DiskTotalGB:       diskTotal,
		HostRAMGB:         hostRAM,
		HostChip:          hostChip,
		Timestamp:         time.Now().Format("15:04:05"),
	}

	if installed {
		var preWg sync.WaitGroup
		preWg.Add(2)
		go func() {
			defer preWg.Done()
			ov.ComposeVersion = getComposeVersionCached(ctx, activeCtx, force)
		}()
		go func() {
			defer preWg.Done()
			if infoOut, err := RunDocker(ctx, activeCtx, 5*time.Second, "info", "--format", "json"); err == nil {
				var info dockerInfoPayload
				if json.Unmarshal([]byte(infoOut), &info) == nil && info.ServerVersion != "" {
					ov.DockerRunning = true
					ov.DockerVersion = info.ServerVersion
					ov.DockerArch = info.Architecture
					ov.DockerMemTotalGB = float64(info.MemTotal) / (1024 * 1024 * 1024)
					ov.ContainerCount = info.Containers
					ov.RunningCount = info.ContainersRunning
					ov.ImageCount = info.Images
					if info.Name != "" && strings.Contains(strings.ToLower(info.Name), "orbstack") {
						ov.BackendName = "OrbStack"
					}
				}
			}
		}()
		preWg.Wait()

		if ov.DockerRunning {
			var postWg sync.WaitGroup
			postWg.Add(1)
			go func() {
				defer postWg.Done()
				if volOut, err := RunDocker(ctx, activeCtx, 4*time.Second, "volume", "ls", "-q"); err == nil {
					cnt := 0
					for _, line := range strings.Split(strings.TrimSpace(volOut), "\n") {
						if strings.TrimSpace(line) != "" {
							cnt++
						}
					}
					ov.VolumeCount = cnt
				}
			}()
			if ov.RunningCount > 0 {
				postWg.Add(1)
				go func() {
					defer postWg.Done()
					if statOut, err := RunDocker(ctx, activeCtx, 5*time.Second, "stats", "--no-stream", "--format", "{{.MemUsage}}"); err == nil {
						ov.ContainerMemMB = sumDockerStatsMemMB(statOut)
					}
				}()
			}
			postWg.Wait()
		}
	}

	ov.Diagnostics = buildDiagnostics(ov)
	return ov
}

func sumDockerStatsMemMB(raw string) float64 {
	var totalMB float64
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		used := strings.TrimSpace(strings.Split(line, "/")[0])
		totalMB += parseHumanMemToMB(used)
	}
	return totalMB
}

func parseHumanMemToMB(s string) float64 {
	s = strings.TrimSpace(s)
	if s == "" || s == "--" {
		return 0
	}
	units := []struct {
		suffix string
		mult   float64
	}{
		{"GiB", 1024},
		{"GB", 1000},
		{"MiB", 1},
		{"MB", 1},
		{"KiB", 1.0 / 1024},
		{"kB", 1.0 / 1000},
		{"B", 1.0 / (1024 * 1024)},
	}
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			if v, err := strconv.ParseFloat(numStr, 64); err == nil {
				return v * u.mult
			}
		}
	}
	return 0
}

func buildDiagnostics(ov Overview) []DiagItem {
	var items []DiagItem
	if !ov.DockerInstalled {
		if ov.OrbStackInstalled {
			items = append(items, DiagItem{
				Level:  "warn",
				Title:  "检测到 OrbStack 已安装，尚未完成初始化",
				Detail: "首次启动 OrbStack 后将自动配置 docker 命令行工具",
				Hint:   "点击右上角「启动 Docker」打开 OrbStack 完成初始化",
			})
		} else {
			items = append(items, DiagItem{
				Level:  "error",
				Title:  "未检测到 Docker 环境 · 推荐安装 OrbStack",
				Detail: "OrbStack 是专为 Apple Silicon 打造的轻量级容器引擎，秒级启动、低内存占用，可替代笨重的 Docker Desktop",
				Hint:   "可执行 brew install --cask orbstack 一键安装，或前往 orbstack.dev 下载",
			})
		}
		return items
	}
	if !ov.DockerRunning {
		items = append(items, DiagItem{
			Level:  "warn",
			Title:  "Docker 引擎尚未启动",
			Detail: fmt.Sprintf("当前上下文「%s」暂未响应（%s 未运行）", ov.SelectedContext, ov.BackendName),
			Hint:   "点击右上角「启动 Docker」或手动打开 OrbStack / Docker Desktop",
		})
	} else {
		items = append(items, DiagItem{
			Level:  "ok",
			Title:  fmt.Sprintf("%s 运行正常 (v%s)", ov.BackendName, ov.DockerVersion),
			Detail: fmt.Sprintf("上下文 %s · 架构 %s · 运行容器 %d / %d", ov.SelectedContext, ov.DockerArch, ov.RunningCount, ov.ContainerCount),
		})
	}
	if ov.DockerArch != "" && ov.DockerArch != "aarch64" && ov.DockerArch != "arm64" {
		items = append(items, DiagItem{
			Level:  "warn",
			Title:  "非 ARM64 原生引擎架构",
			Detail: fmt.Sprintf("检测到引擎架构为 %s，在 Apple Silicon Mac 上建议使用原生 arm64", ov.DockerArch),
		})
	}
	if ov.DiskTotalGB > 0 && ov.DiskFreeGB < 15 {
		items = append(items, DiagItem{
			Level:  "warn",
			Title:  "磁盘剩余空间偏低",
			Detail: fmt.Sprintf("当前卷仅剩 %.1f GiB，拉取或导出大镜像可能失败", ov.DiskFreeGB),
			Hint:   "可在「安全清理」中释放悬空镜像与构建缓存",
		})
	}
	return items
}

// StartDockerBackend starts OrbStack, Docker Desktop, Rancher Desktop, or Colima on macOS and waits for daemon readiness.
func StartDockerBackend(ctx context.Context, dockerCtx string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("仅在 macOS 上支持自动拉起 Docker 后台应用")
	}

	tctx, cancel := context.WithTimeout(ctx, 28*time.Second)
	defer cancel()

	startedName := ""
	switch {
	case FindAppBundle("OrbStack.app") != "":
		startedName = "OrbStack"
		bundle := FindAppBundle("OrbStack.app")
		if err := exec.CommandContext(tctx, "/usr/bin/open", "-a", bundle).Run(); err != nil {
			return "", fmt.Errorf("启动 OrbStack 失败: %w", err)
		}
	case FindAppBundle("Docker.app") != "":
		startedName = "Docker Desktop"
		bundle := FindAppBundle("Docker.app")
		if err := exec.CommandContext(tctx, "/usr/bin/open", "-a", bundle).Run(); err != nil {
			return "", fmt.Errorf("启动 Docker Desktop 失败: %w", err)
		}
	case FindAppBundle("Rancher Desktop.app") != "":
		startedName = "Rancher Desktop"
		bundle := FindAppBundle("Rancher Desktop.app")
		if err := exec.CommandContext(tctx, "/usr/bin/open", "-a", bundle).Run(); err != nil {
			return "", fmt.Errorf("启动 Rancher Desktop 失败: %w", err)
		}
	default:
		if colimaBin, err := exec.LookPath("colima"); err == nil && colimaBin != "" {
			startedName = "Colima"
			cmd := exec.CommandContext(tctx, colimaBin, "start")
			cmd.Env = append(os.Environ(), "PATH="+EnrichedPATH())
			if out, err := cmd.CombinedOutput(); err != nil {
				return "", fmt.Errorf("colima start 失败: %s", strings.TrimSpace(string(out)))
			}
		}
	}

	if startedName == "" {
		return "", errors.New("未找到 OrbStack、Docker Desktop、Rancher Desktop 或 Colima")
	}

	for tctx.Err() == nil {
		if _, err := RunDocker(tctx, dockerCtx, 3*time.Second, "info", "--format", "{{.ServerVersion}}"); err == nil {
			InvalidateCaches()
			return fmt.Sprintf("%s 已启动并就绪", startedName), nil
		}
		select {
		case <-tctx.Done():
			InvalidateCaches()
			return fmt.Sprintf("已触发启动 %s，引擎仍在初始化中，请稍后刷新", startedName), nil
		case <-time.After(1500 * time.Millisecond):
		}
	}
	InvalidateCaches()
	return fmt.Sprintf("已触发启动 %s，引擎仍在初始化中，请稍后刷新", startedName), nil
}

// OpenInFinder opens a validated local directory in macOS Finder.
func OpenInFinder(targetPath string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("仅在 macOS 上支持打开 Finder")
	}
	clean := filepath.Clean(strings.TrimSpace(targetPath))
	if clean == "" || !security.IsValidBackupDir(clean) {
		return errors.New("目录路径不安全或无效")
	}
	if err := os.MkdirAll(clean, 0700); err != nil {
		return err
	}
	if fi, err := os.Lstat(clean); err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("目标目录无效或禁止打开符号链接")
	}
	return exec.Command("/usr/bin/open", clean).Start()
}

// OpenHostTerminal opens macOS Terminal.app at a validated directory using parameterized argv (no string interpolation).
func OpenHostTerminal(targetPath string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("仅在 macOS 上支持打开 Terminal.app")
	}
	trimmed := strings.TrimSpace(targetPath)
	var clean string
	if trimmed == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return errors.New("无法获取用户主目录")
		}
		clean = filepath.Clean(home)
	} else {
		clean = filepath.Clean(trimmed)
		if !security.IsValidBackupDir(clean) {
			return errors.New("目标目录路径不安全或无效")
		}
		fi, err := os.Stat(clean)
		if err != nil || !fi.IsDir() {
			return errors.New("目标目录不存在或不是文件夹")
		}
	}
	script := `on run argv
	set targetDir to item 1 of argv
	tell application "Terminal"
		activate
		do script "cd " & quoted form of targetDir
	end tell
end run`
	return exec.Command("/usr/bin/osascript", "-e", script, clean).Start()
}
