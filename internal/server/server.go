package server

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"light-docker-manager/internal/backup"
	"light-docker-manager/internal/config"
	"light-docker-manager/internal/docker"
	"light-docker-manager/internal/security"
	"light-docker-manager/internal/wsl"
)

//go:embed web/*
var embeddedWeb embed.FS

const maxConcurrentLogStreams = 6

type State struct {
	mu                sync.RWMutex
	cfg               config.AppConfig
	cfgPath           string
	version           string
	authToken         string
	tokenHintPath     string
	taskBusy          atomic.Bool
	activeLogStreams  atomic.Int32
	lastActivityUnix  atomic.Int64
	idleMu            sync.Mutex
	zeroRunningSince  time.Time
	zeroRunningDistro string
	autoExitFired     atomic.Bool
}

func (s *State) SetAuthToken(token string) {
	s.mu.Lock()
	s.authToken = token
	s.mu.Unlock()
}

func (s *State) SetTokenHintPath(p string) {
	s.mu.Lock()
	s.tokenHintPath = p
	s.mu.Unlock()
}

func (s *State) getAuthToken() (string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.authToken, s.tokenHintPath
}

func (s *State) tryAcquireTask() (func(), bool) {
	if !s.taskBusy.CompareAndSwap(false, true) {
		return nil, false
	}
	return func() { s.taskBusy.Store(false) }, true
}

func NewState(cfg config.AppConfig, cfgPath, version string) *State {
	st := &State{
		cfg:     cfg,
		cfgPath: cfgPath,
		version: version,
	}
	st.lastActivityUnix.Store(time.Now().Unix())
	return st
}

func (s *State) snapshot() (config.AppConfig, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.ComposeRoots = append([]string(nil), s.cfg.ComposeRoots...)
	return cp, s.cfgPath
}

func (s *State) invalidateDistroCache(distro string) {
	wsl.InvalidateCaches(distro)
	docker.InvalidateDockerCaches(distro)
}

func (s *State) setOverviewCache(ov wsl.Overview) {
	wsl.SeedOverviewCaches(ov)
}

func (s *State) listDistrosCached(ctx context.Context) []wsl.DistroInfo {
	return wsl.ListDistrosCached(ctx, false)
}

func (s *State) activeDistro(ctx context.Context) (string, config.AppConfig) {
	cfg, _ := s.snapshot()
	distros := s.listDistrosCached(ctx)
	d := wsl.ResolveActiveDistro(distros, cfg.SelectedDistro)
	return d, cfg
}

func (s *State) distroHome(ctx context.Context, distro string) string {
	if distro == "" {
		return "/root"
	}
	return wsl.GetDistroIdentity(ctx, distro).Home
}

func BuildHandler(st *State, listenAddr string, shutdownFn func()) http.Handler {
	mux := http.NewServeMux()
	authToken, _ := st.getAuthToken()

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		security.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"app":          "light-docker-manager",
			"version":      st.version,
			"authRequired": authToken != "",
		})
	})

	mux.HandleFunc("POST /api/auth/session", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Token string `json:"token"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		expected, hintPath := st.getAuthToken()
		if expected != "" && !security.VerifyTokenConstantTime(strings.TrimSpace(body.Token), expected) {
			security.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":     "会话令牌无效",
				"tokenFile": hintPath,
			})
			return
		}
		if expected != "" {
			http.SetCookie(w, &http.Cookie{
				Name:     security.AuthCookieName,
				Value:    expected,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
				MaxAge:   365 * 24 * 3600,
			})
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/manager/shutdown", func(w http.ResponseWriter, r *http.Request) {
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "管理器正在关闭"})
		if shutdownFn != nil {
			go shutdownFn()
		}
	})

	mux.HandleFunc("POST /api/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		st.TouchActivity()
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/overview", func(w http.ResponseWriter, r *http.Request) {
		force := r.URL.Query().Get("force") == "1"
		if force {
			st.invalidateDistroCache("")
		}
		cfg, cfgPath := st.snapshot()
		ov := wsl.GetOverviewWithOptions(r.Context(), cfg.SelectedDistro, force)
		st.setOverviewCache(ov)
		if ov.SelectedDistro != "" && ov.SelectedDistro != cfg.SelectedDistro {
			st.mu.Lock()
			if st.cfg.SelectedDistro == "" {
				st.cfg.SelectedDistro = ov.SelectedDistro
			}
			st.mu.Unlock()
		}
		wslCfgPath, _ := config.WSLConfigPath()
		security.WriteJSON(w, http.StatusOK, map[string]any{
			"distros":         ov.Distros,
			"selectedDistro":  ov.SelectedDistro,
			"wslState":        ov.WSLState,
			"wslVersion":      ov.WSLVersion,
			"linuxUser":       ov.LinuxUser,
			"linuxHome":       ov.LinuxHome,
			"keepAliveActive": ov.KeepAliveActive,
			"keepAlivePids":   ov.KeepAlivePIDs,
			"vmmemMb":         ov.VmmemMB,
			"managerMb":       ov.ManagerMB,
			"basePath":        ov.BasePath,
			"vhdxPath":        ov.VHDXPath,
			"vhdxSizeGb":      ov.VHDXSizeGB,
			"driveRoot":       ov.DriveRoot,
			"driveFreeGb":     ov.DriveFreeGB,
			"driveTotalGb":    ov.DriveTotalGB,
			"dockerVersion":   ov.DockerVersion,
			"dockerRunning":   ov.DockerRunning,
			"runningCount":    ov.RunningCount,
			"containerCount":  ov.ContainerCount,
			"imageCount":      ov.ImageCount,
			"volumeCount":     ov.VolumeCount,
			"linuxMem":        ov.LinuxMem,
			"gpu":             ov.GPU,
			"wslConfig":       ov.WSLConfig,
			"hostHw":          ov.HostHW,
			"diagnostics":     ov.Diagnostics,
			"timestamp":       ov.Timestamp,
			"appConfig":       cfg,
			"configPath":      cfgPath,
			"wslConfigPath":   wslCfgPath,
			"version":         st.version,
		})
	})

	mux.HandleFunc("POST /api/distro/select", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Distro string `json:"distro"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		if !security.IsValidDistroName(body.Distro) {
			security.WriteError(w, http.StatusBadRequest, "无效的发行版名称")
			return
		}
		distros := wsl.ListDistrosCached(r.Context(), true)
		found := false
		for _, d := range distros {
			if d.Name == body.Distro {
				found = true
				break
			}
		}
		if !found {
			security.WriteError(w, http.StatusNotFound, "未找到该 WSL 发行版")
			return
		}
		st.mu.Lock()
		st.cfg.SelectedDistro = body.Distro
		err := config.SaveTo(st.cfgPath, st.cfg)
		st.mu.Unlock()
		if err != nil {
			security.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		st.invalidateDistroCache("")
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "selectedDistro": body.Distro})
	})

	mux.HandleFunc("POST /api/wsl/start", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		if distro == "" {
			security.WriteError(w, http.StatusBadRequest, "未检测到可用的 WSL 发行版")
			return
		}
		out, err := wsl.StartDistro(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		st.invalidateDistroCache(distro)
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("POST /api/wsl/stop", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		if distro == "" {
			security.WriteError(w, http.StatusBadRequest, "未检测到可用的 WSL 发行版")
			return
		}
		out, err := wsl.StopDistro(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		st.invalidateDistroCache(distro)
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("POST /api/wsl/restart-docker", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		if distro == "" {
			security.WriteError(w, http.StatusBadRequest, "未检测到可用的 WSL 发行版")
			return
		}
		out, err := wsl.RestartDockerService(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		st.invalidateDistroCache(distro)
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("POST /api/wsl/drop-cache", func(w http.ResponseWriter, r *http.Request) {
		distro, _ := st.activeDistro(r.Context())
		if distro == "" {
			security.WriteError(w, http.StatusBadRequest, "未检测到可用的 WSL 发行版")
			return
		}
		out, err := wsl.DropLinuxPageCache(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	// Environment Setup, Aliyun Mirrors & Direct Container Run
	mux.HandleFunc("GET /api/setup/status", func(w http.ResponseWriter, r *http.Request) {
		force := r.URL.Query().Get("force") == "1"
		if force {
			st.invalidateDistroCache("")
		}
		cfg, _ := st.snapshot()
		status, err := docker.GetSetupStatusWithOptions(r.Context(), cfg.SelectedDistro, force)
		if err != nil {
			security.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, status)
	})

	mux.HandleFunc("PUT /api/setup/mirrors", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		var body struct {
			Mirrors []string `json:"mirrors"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, _ := st.activeDistro(r.Context())
		msg, err := docker.SaveRegistryMirrors(r.Context(), distro, body.Mirrors)
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
	})

	mux.HandleFunc("POST /api/setup/apt-mirror/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		docker.StreamSwitchAPTMirrorAliyun(w, r, distro)
	})

	mux.HandleFunc("POST /api/setup/wsl/install/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		var body struct {
			Distro   string `json:"distro"`
			Location string `json:"location"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		docker.StreamInstallWSL(w, r, body.Distro, body.Location)
	})

	mux.HandleFunc("POST /api/setup/wsl/upgrade/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		docker.StreamUpgradeWSL2(w, r, distro)
	})

	mux.HandleFunc("POST /api/setup/wsl/enable-systemd", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		out, err := wsl.EnableSystemdAndRestart(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		st.invalidateDistroCache(distro)
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("POST /api/setup/docker/install/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		var body struct {
			MirrorSource string   `json:"mirrorSource"`
			SwitchApt    bool     `json:"switchApt"`
			Mirrors      []string `json:"mirrors"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, _ := st.activeDistro(r.Context())
		docker.StreamInstallDocker(w, r, distro, body.MirrorSource, body.SwitchApt, body.Mirrors)
	})

	mux.HandleFunc("POST /api/setup/docker/fix-permission", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		out, err := wsl.FixDockerGroupPermission(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		st.invalidateDistroCache(distro)
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("POST /api/wsl/terminal", func(w http.ResponseWriter, r *http.Request) {
		distro, _ := st.activeDistro(r.Context())
		if err := wsl.OpenTerminal(distro); err != nil {
			security.WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/wsl/explorer", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		distro, cfg := st.activeDistro(r.Context())
		if target == "docker" || target == "linux" {
			home := st.distroHome(r.Context(), distro)
			root := "~/docker"
			if len(cfg.ComposeRoots) > 0 {
				root = cfg.ComposeRoots[0]
			}
			linuxPath := docker.ExpandComposeRoot(root, home)
			if err := wsl.OpenExplorer(distro, "linux", linuxPath, cfg.BackupDir); err != nil {
				security.WriteError(w, http.StatusBadRequest, err.Error())
				return
			}
			security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		if err := wsl.OpenExplorer(distro, target, "", cfg.BackupDir); err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		cfg, cfgPath := st.snapshot()
		hw := config.DetectHostHardware()
		wslCfg, _ := wsl.ReadWSLConfig(hw)
		wslCfgPath, _ := config.WSLConfigPath()
		security.WriteJSON(w, http.StatusOK, map[string]any{
			"appConfig":     cfg,
			"configPath":    cfgPath,
			"wslConfig":     wslCfg,
			"wslConfigPath": wslCfgPath,
			"hostHw":        hw,
		})
	})

	mux.HandleFunc("PUT /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			BackupDir        *string         `json:"backupDir"`
			ComposeRoots     []string        `json:"composeRoots"`
			WSLConfig        *wsl.WSLConfigT `json:"wslConfig"`
			AutoExitMinutes  *int            `json:"autoExitMinutes"`
			AutoSleepMinutes *int            `json:"autoSleepMinutes"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		if body.WSLConfig != nil {
			hw := config.DetectHostHardware()
			if err := wsl.WriteWSLConfig(*body.WSLConfig, hw); err != nil {
				security.WriteError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if body.BackupDir != nil || body.ComposeRoots != nil || body.AutoExitMinutes != nil || body.AutoSleepMinutes != nil {
			st.mu.Lock()
			next := st.cfg
			if body.BackupDir != nil {
				next.BackupDir = strings.TrimSpace(*body.BackupDir)
			}
			if body.ComposeRoots != nil {
				next.ComposeRoots = body.ComposeRoots
			}
			if body.AutoExitMinutes != nil {
				next.AutoExitMinutes = *body.AutoExitMinutes
			}
			if body.AutoSleepMinutes != nil {
				next.AutoSleepMinutes = *body.AutoSleepMinutes
			}
			err := config.SaveTo(st.cfgPath, next)
			if err == nil {
				st.cfg = config.LoadFrom(st.cfgPath)
			}
			st.mu.Unlock()
			if err != nil {
				security.WriteError(w, http.StatusBadRequest, err.Error())
				return
			}
			if body.AutoSleepMinutes != nil {
				st.resetZeroRunningTimer()
			}
			docker.InvalidateDockerCaches("")
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "设置已保存"})
	})

	// Containers
	mux.HandleFunc("GET /api/containers", func(w http.ResponseWriter, r *http.Request) {
		distro, _ := st.activeDistro(r.Context())
		list, err := docker.ListContainers(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("POST /api/containers/run/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		var body docker.RunContainerSpec
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, _ := st.activeDistro(r.Context())
		home := st.distroHome(r.Context(), distro)
		docker.StreamRunContainer(w, r, distro, home, body)
	})

	mux.HandleFunc("POST /api/containers/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		distro, _ := st.activeDistro(r.Context())
		id := r.PathValue("id")
		action := r.PathValue("action")
		if action == "shell" {
			if err := docker.OpenContainerTerminal(distro, id); err != nil {
				security.WriteError(w, http.StatusBadRequest, err.Error())
				return
			}
			security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		force := r.URL.Query().Get("force") == "true"
		out, err := docker.ContainerAction(r.Context(), distro, id, action, force)
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("DELETE /api/containers/{id}", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		force := r.URL.Query().Get("force") == "true"
		out, err := docker.ContainerAction(r.Context(), distro, r.PathValue("id"), "remove", force)
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("GET /api/containers/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		distro, _ := st.activeDistro(r.Context())
		tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
		out, err := docker.GetLogs(r.Context(), distro, r.PathValue("id"), tail)
		if err != nil && out == "" {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"logs": out})
	})

	mux.HandleFunc("GET /api/containers/{id}/logs/stream", func(w http.ResponseWriter, r *http.Request) {
		if st.activeLogStreams.Add(1) > maxConcurrentLogStreams {
			st.activeLogStreams.Add(-1)
			security.WriteError(w, http.StatusTooManyRequests, "同时打开的实时日志窗口过多，请先关闭部分日志抽屉")
			return
		}
		defer st.activeLogStreams.Add(-1)
		distro, _ := st.activeDistro(r.Context())
		tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
		docker.StreamLogs(w, r, distro, r.PathValue("id"), tail)
	})

	// Compose
	mux.HandleFunc("GET /api/compose", func(w http.ResponseWriter, r *http.Request) {
		distro, cfg := st.activeDistro(r.Context())
		home := st.distroHome(r.Context(), distro)
		list, err := docker.ListComposeProjects(r.Context(), distro, home, cfg.ComposeRoots)
		if err != nil {
			security.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("POST /api/compose", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		var body struct {
			RootIndex int    `json:"rootIndex"`
			Name      string `json:"name"`
			Content   string `json:"content"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, cfg := st.activeDistro(r.Context())
		home := st.distroHome(r.Context(), distro)
		if err := docker.CreateComposeProject(r.Context(), distro, home, cfg.ComposeRoots, body.RootIndex, body.Name, body.Content); err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/compose/{id}/file", func(w http.ResponseWriter, r *http.Request) {
		distro, cfg := st.activeDistro(r.Context())
		home := st.distroHome(r.Context(), distro)
		proj, content, err := docker.ReadComposeFile(r.Context(), distro, home, cfg.ComposeRoots, r.PathValue("id"))
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{
			"path":     proj.FullPath,
			"name":     proj.Name,
			"content":  content,
			"external": proj.External,
		})
	})

	mux.HandleFunc("PUT /api/compose/{id}/file", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Content      string `json:"content"`
			ValidateOnly bool   `json:"validateOnly"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		if !body.ValidateOnly {
			release, ok := st.tryAcquireTask()
			if !ok {
				security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
				return
			}
			defer release()
		}
		distro, cfg := st.activeDistro(r.Context())
		home := st.distroHome(r.Context(), distro)
		msg, err := docker.SaveComposeFile(r.Context(), distro, home, cfg.ComposeRoots, r.PathValue("id"), body.Content, body.ValidateOnly)
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
	})

	mux.HandleFunc("POST /api/compose/{id}/stream/{action}", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		distro, cfg := st.activeDistro(r.Context())
		home := st.distroHome(r.Context(), distro)
		docker.StreamComposeAction(w, r, distro, home, cfg.ComposeRoots, r.PathValue("id"), r.PathValue("action"))
	})

	// Images & Volumes
	mux.HandleFunc("GET /api/images", func(w http.ResponseWriter, r *http.Request) {
		distro, _ := st.activeDistro(r.Context())
		list, err := docker.ListImages(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("POST /api/images/pull/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		var body struct {
			Ref string `json:"ref"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, _ := st.activeDistro(r.Context())
		docker.StreamPullImage(w, r, distro, body.Ref)
	})

	mux.HandleFunc("DELETE /api/images", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		force := r.URL.Query().Get("force") == "true"
		out, err := docker.RemoveImage(r.Context(), distro, r.URL.Query().Get("ref"), force)
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("GET /api/volumes", func(w http.ResponseWriter, r *http.Request) {
		distro, _ := st.activeDistro(r.Context())
		list, err := docker.ListVolumes(r.Context(), distro)
		if err != nil {
			security.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("DELETE /api/volumes/{name}", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		distro, _ := st.activeDistro(r.Context())
		out, err := docker.RemoveVolume(r.Context(), distro, r.PathValue("name"))
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	mux.HandleFunc("POST /api/docker/prune", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		var body struct {
			DanglingImages bool `json:"danglingImages"`
			BuildCache     bool `json:"buildCache"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, _ := st.activeDistro(r.Context())
		out, err := docker.PruneSafe(r.Context(), distro, body.DanglingImages, body.BuildCache)
		if err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
	})

	// Backups
	mux.HandleFunc("GET /api/backups", func(w http.ResponseWriter, r *http.Request) {
		cfg, _ := st.snapshot()
		security.WriteJSON(w, http.StatusOK, backup.List(cfg.BackupDir))
	})

	mux.HandleFunc("POST /api/backups/export-image/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		var body struct {
			Ref string `json:"ref"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, cfg := st.activeDistro(r.Context())
		backup.StreamExportImage(w, r, distro, cfg.BackupDir, body.Ref)
	})

	mux.HandleFunc("POST /api/backups/export-volume/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		var body struct {
			Name string `json:"name"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, cfg := st.activeDistro(r.Context())
		backup.StreamExportVolume(w, r, distro, cfg.BackupDir, body.Name)
	})

	mux.HandleFunc("POST /api/backups/restore-image/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		var body struct {
			File string `json:"file"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, cfg := st.activeDistro(r.Context())
		backup.StreamRestoreImage(w, r, distro, cfg.BackupDir, body.File)
	})

	mux.HandleFunc("POST /api/backups/restore-volume/stream", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务正在执行，请等待完成后再试")
			return
		}
		defer release()
		var body struct {
			File   string `json:"file"`
			Target string `json:"target"`
		}
		if err := security.DecodeJSON(r, &body); err != nil {
			security.WriteError(w, http.StatusBadRequest, "invalid json")
			return
		}
		distro, cfg := st.activeDistro(r.Context())
		backup.StreamRestoreVolume(w, r, distro, cfg.BackupDir, body.File, body.Target)
	})

	mux.HandleFunc("DELETE /api/backups/{kind}/{file}", func(w http.ResponseWriter, r *http.Request) {
		release, ok := st.tryAcquireTask()
		if !ok {
			security.WriteError(w, http.StatusConflict, "已有后台任务或变更操作正在执行，请稍候再试")
			return
		}
		defer release()
		cfg, _ := st.snapshot()
		if err := backup.Delete(cfg.BackupDir, r.PathValue("kind"), r.PathValue("file")); err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Embedded Web UI with per-file content-hash ETag negotiation cache
	webSub, _ := fs.Sub(embeddedWeb, "web")
	fileSrv := http.FileServer(http.FS(webSub))
	etagPrefix := strings.TrimSpace(st.version)
	if etagPrefix == "" {
		etagPrefix = "dev"
	}
	etagByPath := map[string]string{}
	_ = fs.WalkDir(webSub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if data, rErr := fs.ReadFile(webSub, p); rErr == nil {
			sum := sha256.Sum256(data)
			tag := `"` + etagPrefix + `-` + hex.EncodeToString(sum[:6]) + `"`
			etagByPath["/"+p] = tag
			if p == "index.html" {
				etagByPath["/"] = tag
			}
		}
		return nil
	})
	fallbackETag := `"` + etagPrefix + `"`

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			security.WriteError(w, http.StatusNotFound, "not found")
			return
		}
		etag, ok := etagByPath[r.URL.Path]
		if !ok {
			etag = fallbackETag
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", etag)
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		fileSrv.ServeHTTP(w, r)
	})

	activityMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			st.TouchActivity()
		}
		mux.ServeHTTP(w, r)
	})

	return security.MiddlewareWithToken(listenAddr, authToken, activityMux)
}
