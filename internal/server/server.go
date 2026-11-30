package server

import (
	"context"
	"crypto/sha256"
	"light-docker-manager/internal/backup"
	"light-docker-manager/internal/config"
	"light-docker-manager/internal/docker"
	"light-docker-manager/internal/host"
	"light-docker-manager/internal/security"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed web/*
var webFS embed.FS

// State holds shared server configuration, auth token, and HTTP router.
type State struct {
	mu               sync.RWMutex
	cfg              config.AppConfig
	cfgPath          string
	token            string
	version          string
	onShutdown       context.CancelFunc
	etagPrefix       string
	streamSem        chan struct{}
	lastActivityUnix atomic.Int64
	autoExitFired    atomic.Bool
}

// NewState initializes server State with config, token, version, and shutdown callback.
func NewState(cfg config.AppConfig, cfgPath, token, version string, onShutdown context.CancelFunc) *State {
	sum := sha256.Sum256([]byte(version + ":light-docker-manager-mac"))
	s := &State{
		cfg:        cfg,
		cfgPath:    cfgPath,
		token:      token,
		version:    version,
		onShutdown: onShutdown,
		etagPrefix: `"` + hex.EncodeToString(sum[:8]) + `"`,
		streamSem:  make(chan struct{}, 8),
	}
	s.lastActivityUnix.Store(time.Now().Unix())
	return s
}

// TouchActivity records UI or API activity to reset idle auto-exit countdown.
func (s *State) TouchActivity() {
	s.lastActivityUnix.Store(time.Now().Unix())
}

// IsBusy reports whether any streaming operation is currently running.
func (s *State) IsBusy() bool {
	return s.streamSem != nil && len(s.streamSem) > 0
}

// StartIdleWatchdog checks every 30s if idle auto-exit is configured and no active streams exist.
func (s *State) StartIdleWatchdog(ctx context.Context, allowAutoExit bool) {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if s.evaluateIdleExit(now, allowAutoExit) {
					return
				}
			}
		}
	}()
}

func (s *State) evaluateIdleExit(now time.Time, allowAutoExit bool) bool {
	cfg := s.currentConfig()
	if !allowAutoExit || cfg.AutoExitMinutes <= 0 {
		return false
	}
	if s.IsBusy() {
		s.lastActivityUnix.Store(now.Unix())
		return false
	}
	last := time.Unix(s.lastActivityUnix.Load(), 0)
	if now.Sub(last) < time.Duration(cfg.AutoExitMinutes)*time.Minute {
		return false
	}
	if s.autoExitFired.CompareAndSwap(false, true) && s.onShutdown != nil {
		go s.onShutdown()
		return true
	}
	return false
}

func (s *State) acquireStreamSlot(w http.ResponseWriter) (func(), bool) {
	if s.streamSem == nil {
		return func() {}, true
	}
	select {
	case s.streamSem <- struct{}{}:
		return func() { <-s.streamSem }, true
	default:
		security.WriteError(w, http.StatusTooManyRequests, "并发流式任务过多，请稍后再试")
		return nil, false
	}
}

func (s *State) currentConfig() config.AppConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *State) activeContext() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.DockerContext
}

// Handler constructs the authenticated, CSP-hardened HTTP handler.
func (s *State) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/auth/session", s.handleAuthSession)
	mux.HandleFunc("POST /api/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("POST /api/manager/shutdown", s.handleShutdown)

	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("POST /api/context/select", s.handleSelectContext)
	mux.HandleFunc("POST /api/docker/start", s.handleStartDocker)
	mux.HandleFunc("POST /api/host/open-finder", s.handleOpenFinder)
	mux.HandleFunc("POST /api/host/open-terminal", s.handleOpenTerminal)

	mux.HandleFunc("GET /api/setup/status", s.handleSetupStatus)
	mux.HandleFunc("POST /api/setup/mirrors", s.handleSaveMirrors)
	mux.HandleFunc("POST /api/setup/install-orbstack/stream", s.handleInstallOrbStackStream)
	mux.HandleFunc("POST /api/containers/run/stream", s.handleRunContainerStream)

	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("POST /api/settings", s.handleSaveSettings)

	mux.HandleFunc("GET /api/containers", s.handleListContainers)
	mux.HandleFunc("POST /api/containers/action", s.handleContainerAction)
	mux.HandleFunc("POST /api/containers/terminal", s.handleContainerTerminal)
	mux.HandleFunc("GET /api/containers/logs", s.handleContainerLogs)
	mux.HandleFunc("GET /api/containers/logs/stream", s.handleContainerLogsStream)

	mux.HandleFunc("GET /api/compose", s.handleListCompose)
	mux.HandleFunc("GET /api/compose/file", s.handleReadComposeFile)
	mux.HandleFunc("POST /api/compose/file", s.handleSaveComposeFile)
	mux.HandleFunc("POST /api/compose/create", s.handleCreateCompose)
	mux.HandleFunc("POST /api/compose/action/stream", s.handleComposeActionStream)

	mux.HandleFunc("GET /api/images", s.handleListImages)
	mux.HandleFunc("POST /api/images/pull/stream", s.handlePullImageStream)
	mux.HandleFunc("POST /api/images/remove", s.handleRemoveImage)

	mux.HandleFunc("GET /api/volumes", s.handleListVolumes)
	mux.HandleFunc("POST /api/volumes/remove", s.handleRemoveVolume)
	mux.HandleFunc("POST /api/docker/prune", s.handleDockerPrune)

	mux.HandleFunc("GET /api/backups", s.handleListBackups)
	mux.HandleFunc("POST /api/backups/delete", s.handleDeleteBackup)
	mux.HandleFunc("POST /api/backups/export/image/stream", s.handleExportImageStream)
	mux.HandleFunc("POST /api/backups/export/volume/stream", s.handleExportVolumeStream)
	mux.HandleFunc("POST /api/backups/restore/image/stream", s.handleRestoreImageStream)
	mux.HandleFunc("POST /api/backups/restore/volume/stream", s.handleRestoreVolumeStream)

	mux.Handle("/", s.staticHandler())

	activityHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			s.TouchActivity()
		}
		mux.ServeHTTP(w, r)
	})

	return security.MiddlewareWithToken(s.token, activityHandler)
}

func (s *State) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	s.TouchActivity()
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleHealth(w http.ResponseWriter, r *http.Request) {
	payload := map[string]any{
		"ok":      true,
		"app":     "light-docker-manager",
		"version": s.version,
	}
	if nonce := strings.TrimSpace(r.URL.Query().Get("nonce")); len(nonce) >= 16 && len(nonce) <= 128 {
		payload["proof"] = security.ComputeHealthProof(s.token, nonce)
	}
	security.WriteJSON(w, http.StatusOK, payload)
}

func (s *State) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     security.AuthCookieName,
		Value:    s.token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleShutdown(w http.ResponseWriter, r *http.Request) {
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "服务正在退出"})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	if s.onShutdown != nil {
		go s.onShutdown()
	}
}

func (s *State) handleOverview(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentConfig()
	force := r.URL.Query().Get("refresh") == "1"
	ov := host.GetOverviewWithOptions(r.Context(), cfg.DockerContext, cfg.BackupDir, force)
	security.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"overview": ov,
		"config":   cfg,
	})
}

func (s *State) handleSelectContext(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Context string `json:"context"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctxName := strings.TrimSpace(req.Context)
	if ctxName != "" && !security.IsValidContextName(ctxName) {
		security.WriteError(w, http.StatusBadRequest, "Docker Context 名称无效")
		return
	}

	s.mu.Lock()
	next := s.cfg
	next.DockerContext = ctxName
	if s.cfgPath != "" {
		if err := config.SaveTo(s.cfgPath, next); err != nil {
			s.mu.Unlock()
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	s.cfg = next
	s.mu.Unlock()

	host.InvalidateCaches()
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "context": ctxName})
}

func (s *State) handleStartDocker(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	msg, err := host.StartDockerBackend(r.Context(), s.activeContext())
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *State) handleOpenFinder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if r.ContentLength > 0 {
		if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	target := strings.TrimSpace(req.Path)
	if target == "" {
		target = s.currentConfig().BackupDir
	}
	target = config.ExpandPath(target)
	if err := host.OpenInFinder(target); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleOpenTerminal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if r.ContentLength > 0 {
		if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	target := config.ExpandPath(req.Path)
	if err := host.OpenHostTerminal(target); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	st := docker.GetSetupStatus(r.Context(), s.activeContext())
	security.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"status":  st,
		"presets": docker.DefaultAliyunMirrorPresets,
	})
}

func (s *State) handleSaveMirrors(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mirrors []string `json:"mirrors"`
	}
	if err := security.DecodeJSON(w, r, &req, 32*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	msg, err := docker.SaveRegistryMirrors(r.Context(), s.activeContext(), req.Mirrors)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *State) handleInstallOrbStackStream(w http.ResponseWriter, r *http.Request) {
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	flusher := prepareSSEHeaders(w)
	docker.StreamInstallOrbStack(r.Context(), w, flusher)
}

func (s *State) handleRunContainerStream(w http.ResponseWriter, r *http.Request) {
	var spec docker.RunContainerSpec
	if err := security.DecodeJSON(w, r, &spec, 64*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	flusher := prepareSSEHeaders(w)
	docker.StreamRunContainer(r.Context(), w, flusher, s.activeContext(), spec)
}

func (s *State) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	security.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"config":   s.currentConfig(),
		"hardware": config.DetectHostHardware(),
	})
}

func (s *State) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var next config.AppConfig
	if err := security.DecodeJSON(w, r, &next, 64*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	validated, err := config.ValidateAppConfig(next)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	if s.cfgPath != "" {
		if err := config.SaveTo(s.cfgPath, validated); err != nil {
			s.mu.Unlock()
			security.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	s.cfg = validated
	s.mu.Unlock()

	host.InvalidateCaches()
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "config": validated})
}

func (s *State) handleListContainers(w http.ResponseWriter, r *http.Request) {
	list, err := docker.ListContainers(r.Context(), s.activeContext())
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "containers": list})
}

func (s *State) handleContainerAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := docker.ContainerAction(r.Context(), s.activeContext(), req.ID, req.Action); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleContainerTerminal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := docker.OpenContainerTerminal(r.Context(), s.activeContext(), req.ID); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleContainerLogs(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
	logs, err := docker.GetLogs(r.Context(), s.activeContext(), id, tail)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "logs": logs})
}

func (s *State) handleContainerLogsStream(w http.ResponseWriter, r *http.Request) {
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
	flusher := prepareSSEHeaders(w)
	docker.StreamLogs(r.Context(), w, flusher, s.activeContext(), id, tail)
}

func (s *State) handleListCompose(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentConfig()
	projects, err := docker.ListComposeProjects(r.Context(), cfg.DockerContext, cfg.ComposeRoots)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "projects": projects})
}

func (s *State) handleReadComposeFile(w http.ResponseWriter, r *http.Request) {
	filePath := strings.TrimSpace(r.URL.Query().Get("path"))
	content, err := docker.ReadComposeFile(s.currentConfig().ComposeRoots, filePath)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "content": content})
}

func (s *State) handleSaveComposeFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := security.DecodeJSON(w, r, &req, 600*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := docker.SaveComposeFile(s.currentConfig().ComposeRoots, req.Path, req.Content); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleCreateCompose(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RootDir string `json:"rootDir"`
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if err := security.DecodeJSON(w, r, &req, 600*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	filePath, err := docker.CreateComposeProject(s.currentConfig().ComposeRoots, req.RootDir, req.Name, req.Content)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "path": filePath})
}

func (s *State) handleComposeActionStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WorkDir string `json:"workDir"`
		Project string `json:"project"`
		Action  string `json:"action"`
	}
	if err := security.DecodeJSON(w, r, &req, 32*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	cfg := s.currentConfig()
	flusher := prepareSSEHeaders(w)
	docker.StreamComposeAction(r.Context(), w, flusher, cfg.DockerContext, req.WorkDir, req.Project, req.Action, cfg.ComposeRoots)
}

func (s *State) handleListImages(w http.ResponseWriter, r *http.Request) {
	images, err := docker.ListImages(r.Context(), s.activeContext())
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "images": images})
}

func (s *State) handlePullImageStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image string `json:"image"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	flusher := prepareSSEHeaders(w)
	docker.StreamPullImage(r.Context(), w, flusher, s.activeContext(), req.Image)
}

func (s *State) handleRemoveImage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID    string `json:"id"`
		Force bool   `json:"force"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := docker.RemoveImage(r.Context(), s.activeContext(), req.ID, req.Force); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleListVolumes(w http.ResponseWriter, r *http.Request) {
	volumes, err := docker.ListVolumes(r.Context(), s.activeContext())
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "volumes": volumes})
}

func (s *State) handleRemoveVolume(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := docker.RemoveVolume(r.Context(), s.activeContext(), req.Name); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleDockerPrune(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	out, err := docker.PruneSafe(r.Context(), s.activeContext())
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *State) handleListBackups(w http.ResponseWriter, r *http.Request) {
	sum, err := backup.List(s.currentConfig().BackupDir)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "summary": sum})
}

func (s *State) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := backup.Delete(s.currentConfig().BackupDir, req.Name); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *State) handleExportImageStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image string `json:"image"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	cfg := s.currentConfig()
	flusher := prepareSSEHeaders(w)
	backup.StreamExportImage(r.Context(), w, flusher, cfg.DockerContext, req.Image, cfg.BackupDir)
}

func (s *State) handleExportVolumeStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Volume string `json:"volume"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	cfg := s.currentConfig()
	flusher := prepareSSEHeaders(w)
	backup.StreamExportVolume(r.Context(), w, flusher, cfg.DockerContext, req.Volume, cfg.BackupDir)
}

func (s *State) handleRestoreImageStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Archive string `json:"archive"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	cfg := s.currentConfig()
	flusher := prepareSSEHeaders(w)
	backup.StreamRestoreImage(r.Context(), w, flusher, cfg.DockerContext, cfg.BackupDir, req.Archive)
}

func (s *State) handleRestoreVolumeStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Archive string `json:"archive"`
		Volume  string `json:"volume"`
	}
	if err := security.DecodeJSON(w, r, &req, 8*1024); err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, ok := s.acquireStreamSlot(w)
	if !ok {
		return
	}
	defer release()
	cfg := s.currentConfig()
	flusher := prepareSSEHeaders(w)
	backup.StreamRestoreVolume(r.Context(), w, flusher, cfg.DockerContext, cfg.BackupDir, req.Archive, req.Volume)
}

func prepareSSEHeaders(w http.ResponseWriter) http.Flusher {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, _ := w.(http.Flusher)
	return flusher
}

func (s *State) staticHandler() http.Handler {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(fmt.Sprintf("embedded web assets missing: %v", err))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" || p == "." {
			p = "index.html"
		}
		data, err := fs.ReadFile(sub, p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		switch path.Ext(p) {
		case ".html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
		case ".css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			w.Header().Set("ETag", s.etagPrefix+"-css")
			w.Header().Set("Cache-Control", "no-cache")
		case ".js":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("ETag", s.etagPrefix+"-js")
			w.Header().Set("Cache-Control", "no-cache")
		}
		if match := r.Header.Get("If-None-Match"); match != "" && match == w.Header().Get("ETag") {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(data)
	})
}
