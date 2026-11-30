package config

import (
	"light-docker-manager/internal/host"
	"light-docker-manager/internal/security"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const MaxComposeRoots = 16

// AppConfig stores user preferences for Docker context, Compose directories, backups, and bind address.
type AppConfig struct {
	DockerContext   string   `json:"dockerContext"`
	ComposeRoots    []string `json:"composeRoots"`
	BackupDir       string   `json:"backupDir"`
	ListenAddr      string   `json:"listenAddr"`
	AutoExitMinutes int      `json:"autoExitMinutes"`
}

// HostHardware summarizes Apple Silicon / macOS host resources.
type HostHardware struct {
	Chip       string `json:"chip"`
	TotalRAMGB int    `json:"totalRamGb"`
	CPUCores   int    `json:"cpuCores"`
}

// DetectHostHardware probes host CPU cores, architecture/chip, and physical memory.
func DetectHostHardware() HostHardware {
	return HostHardware{
		Chip:       host.HostChipName(),
		TotalRAMGB: host.HostTotalRAMGB(),
		CPUCores:   runtime.NumCPU(),
	}
}

// ExpandPath expands a leading "~" or "~/" to the current user's home directory.
func ExpandPath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return trimmed
	}
	if trimmed == "~" {
		return filepath.Clean(home)
	}
	if strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		return filepath.Clean(filepath.Join(home, trimmed[2:]))
	}
	return filepath.Clean(trimmed)
}

func isPortableDirCandidate(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(dir)))
	if strings.Contains(norm, ".app/contents/") {
		return false
	}
	for _, sys := range []string{"/applications", "/usr/local", "/opt/homebrew", `c:\program files`, `c:\windows`} {
		if strings.HasPrefix(norm, strings.ToLower(filepath.ToSlash(sys))) {
			return false
		}
	}
	probe, err := os.CreateTemp(dir, ".perm-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true
}

// ResolveConfigPath returns the config file path, using portable mode only in user-writable folders.
func ResolveConfigPath() (string, error) {
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		if isPortableDirCandidate(exeDir) {
			portableCfg := filepath.Join(exeDir, "config.json")
			if _, statErr := os.Stat(portableCfg); statErr == nil {
				return portableCfg, nil
			}
			// Keep dev runs portable if already running outside .app bundle and explicitly writable,
			// unless running inside go test temporary binary folders.
			if !strings.Contains(strings.ToLower(exeDir), "go-build") {
				return portableCfg, nil
			}
		}
	}
	stateDir, err := security.RuntimeStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(stateDir, "config.json"), nil
}

// DefaultAppConfig returns clean macOS-first default settings.
func DefaultAppConfig() AppConfig {
	backupDir := ExpandPath("~/Documents/DockerBackups")
	if !security.IsValidBackupDir(backupDir) {
		backupDir = ExpandPath("~/DockerBackups")
		if !security.IsValidBackupDir(backupDir) {
			backupDir = filepath.Join(os.TempDir(), "DockerBackups")
		}
	}

	var roots []string
	for _, cand := range []string{"~/Projects", "~/Docker", "~/Workspace"} {
		expanded := ExpandPath(cand)
		if fi, err := os.Stat(expanded); err == nil && fi.IsDir() && security.IsValidComposeRoot(expanded) {
			roots = append(roots, expanded)
		}
	}
	if roots == nil {
		roots = []string{}
	}

	return AppConfig{
		DockerContext: "",
		ComposeRoots:  roots,
		BackupDir:     backupDir,
		ListenAddr:    "127.0.0.1:19876",
	}
}

// LoadFrom reads config.json from disk and fills defaults on missing files.
func LoadFrom(path string) (AppConfig, error) {
	def := DefaultAppConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return def, nil
		}
		return def, err
	}
	var cfg AppConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return def, err
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = def.ListenAddr
	}
	if cfg.BackupDir == "" {
		cfg.BackupDir = def.BackupDir
	}
	if cfg.ComposeRoots == nil {
		cfg.ComposeRoots = []string{}
	}
	if cfg.AutoExitMinutes < 0 || cfg.AutoExitMinutes > 1440 {
		cfg.AutoExitMinutes = 0
	}
	return cfg, nil
}

// WriteFileAtomic writes data atomically with 0600 permissions.
func WriteFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cfg-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	_ = os.Chmod(targetPath, 0600)
	return nil
}

// SaveTo validates and atomically writes AppConfig.
func SaveTo(path string, cfg AppConfig) error {
	cleanCfg, err := ValidateAppConfig(cfg)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(cleanCfg, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(b, '\n'))
}

// ValidateAppConfig normalizes and validates every field in AppConfig.
func ValidateAppConfig(cfg AppConfig) (AppConfig, error) {
	out := cfg
	out.DockerContext = strings.TrimSpace(out.DockerContext)
	if out.DockerContext != "" && !security.IsValidContextName(out.DockerContext) {
		return out, errors.New("Docker Context 名称格式无效")
	}

	if len(out.ComposeRoots) > MaxComposeRoots {
		return out, fmt.Errorf("Compose 目录最多配置 %d 个", MaxComposeRoots)
	}
	seen := make(map[string]bool, len(out.ComposeRoots))
	cleanRoots := make([]string, 0, len(out.ComposeRoots))
	for _, r := range out.ComposeRoots {
		expanded := ExpandPath(r)
		if expanded == "" {
			continue
		}
		if !security.IsValidComposeRoot(expanded) {
			return out, fmt.Errorf("Compose 目录不安全或格式无效: %s", r)
		}
		if !seen[expanded] {
			seen[expanded] = true
			cleanRoots = append(cleanRoots, expanded)
		}
	}
	out.ComposeRoots = cleanRoots

	out.BackupDir = ExpandPath(out.BackupDir)
	if out.BackupDir == "" {
		out.BackupDir = DefaultAppConfig().BackupDir
	}
	if !security.IsValidBackupDir(out.BackupDir) {
		return out, errors.New("备份目录路径不安全或格式无效")
	}

	out.ListenAddr = strings.TrimSpace(out.ListenAddr)
	if out.ListenAddr == "" {
		out.ListenAddr = "127.0.0.1:19876"
	}
	if _, _, ok := security.IsLoopbackListenAddr(out.ListenAddr); !ok {
		return out, errors.New("监听地址必须限定在本地回环（127.0.0.1 / localhost）")
	}
	if out.AutoExitMinutes < 0 || out.AutoExitMinutes > 1440 {
		return out, errors.New("管理端自动退出时间需为 0（关闭）或 1–1440 分钟")
	}
	return out, nil
}
