package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"light-docker-manager/internal/security"
)

const MaxComposeRoots = 16

type AppConfig struct {
	SelectedDistro   string   `json:"selectedDistro"`
	ComposeRoots     []string `json:"composeRoots"`
	BackupDir        string   `json:"backupDir"`
	ListenAddr       string   `json:"listenAddr"`
	AutoExitMinutes  int      `json:"autoExitMinutes"`
	AutoSleepMinutes int      `json:"autoSleepMinutes"`
}

type HostHardware struct {
	TotalRAMGB  int `json:"totalRamGb"`
	MaxWSLMemGB int `json:"maxWslMemGb"`
	LogicalCPUs int `json:"logicalCpus"`
}

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
)

type memoryStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func DetectHostHardware() HostHardware {
	cpus := runtime.NumCPU()
	if cpus < 1 {
		cpus = 1
	}
	totalGB := 8
	var ms memoryStatusEx
	ms.dwLength = uint32(unsafe.Sizeof(ms))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms))); r != 0 && ms.ullTotalPhys > 0 {
		totalGB = int((ms.ullTotalPhys + (1<<29)) >> 30)
		if totalGB < 2 {
			totalGB = 2
		}
	}
	maxWSL := totalGB - 2
	if maxWSL < 2 {
		maxWSL = 2
	}
	return HostHardware{
		TotalRAMGB:  totalGB,
		MaxWSLMemGB: maxWSL,
		LogicalCPUs: cpus,
	}
}

func isPortableDirCandidate(dir string) bool {
	if dir == "" || dir == "." {
		return false
	}
	clean := filepath.Clean(dir)
	if len(clean) <= 3 || filepath.Dir(clean) == clean {
		return false
	}
	if !security.IsValidBackupDir(filepath.Join(clean, "backup")) {
		return false
	}
	tmp := strings.TrimRight(filepath.Clean(os.TempDir()), `\`)
	lowClean := strings.ToLower(strings.TrimRight(clean, `\`))
	lowTmp := strings.ToLower(tmp)
	if lowTmp != "" && (lowClean == lowTmp || strings.HasPrefix(lowClean, lowTmp+`\`)) {
		return false
	}
	// Avoid writing beside tests built by `go test`.
	if strings.HasSuffix(lowClean, `\go-build`) || strings.Contains(lowClean, `\temp\go-build`) {
		return false
	}
	if fi, err := os.Stat(clean); err == nil {
		if !fi.IsDir() {
			return false
		}
		probe, pErr := os.CreateTemp(clean, ".wslmgr-writecheck-*")
		if pErr != nil {
			return false
		}
		name := probe.Name()
		_ = probe.Close()
		_ = os.Remove(name)
	}
	return true
}

func ResolveConfigPath() string {
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
		portable := filepath.Join(exeDir, "config.json")
		if _, err := os.Stat(portable); err == nil {
			return portable
		}
	}
	appCfg := ""
	if appData, err := os.UserConfigDir(); err == nil && appData != "" {
		appCfg = filepath.Join(appData, "light-docker-manager", "config.json")
		if _, err := os.Stat(appCfg); err == nil {
			return appCfg
		}
	}
	if isPortableDirCandidate(exeDir) {
		return filepath.Join(exeDir, "config.json")
	}
	if appCfg != "" {
		return appCfg
	}
	return "config.json"
}

func DefaultAppConfig(cfgPath string) AppConfig {
	baseDir := filepath.Dir(cfgPath)
	if baseDir == "" || baseDir == "." {
		baseDir, _ = os.Getwd()
	}
	backupDir := filepath.Join(baseDir, "backup")
	if baseName := filepath.Base(baseDir); strings.EqualFold(baseName, "dist") || strings.EqualFold(baseName, "bin") {
		parentBackup := filepath.Join(filepath.Dir(baseDir), "backup")
		if security.IsValidBackupDir(parentBackup) {
			backupDir = parentBackup
		}
	}
	return AppConfig{
		ComposeRoots: []string{"~/docker"},
		BackupDir:    backupDir,
		ListenAddr:   "127.0.0.1:19876",
	}
}

func LoadFrom(cfgPath string) AppConfig {
	def := DefaultAppConfig(cfgPath)
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return def
	}
	var cfg AppConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return def
	}
	normalizeConfig(&cfg, def)
	return cfg
}

// WriteFileAtomic writes data to a temporary file in the target directory,
// flushes it to disk, and atomically renames it over targetPath.
func WriteFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(targetPath)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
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
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func SaveTo(cfgPath string, cfg AppConfig) error {
	if err := validateLifecycleConfig(cfg); err != nil {
		return err
	}
	def := DefaultAppConfig(cfgPath)
	normalizeConfig(&cfg, def)
	if err := ValidateAppConfig(cfg); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return WriteFileAtomic(cfgPath, b, 0644)
}

func validateLifecycleConfig(cfg AppConfig) error {
	if cfg.AutoExitMinutes < 0 || cfg.AutoExitMinutes > 1440 {
		return errors.New("管理端自动退出时间需为 0（关闭）或 1–1440 分钟")
	}
	if cfg.AutoSleepMinutes < 0 || (cfg.AutoSleepMinutes > 0 && cfg.AutoSleepMinutes < 5) || cfg.AutoSleepMinutes > 1440 {
		return errors.New("WSL 自动休眠时间需为 0（关闭）或 5–1440 分钟")
	}
	return nil
}

func normalizeConfig(cfg *AppConfig, def AppConfig) {
	cfg.SelectedDistro = strings.TrimSpace(cfg.SelectedDistro)
	cfg.BackupDir = strings.TrimSpace(cfg.BackupDir)
	if cfg.BackupDir == "" {
		cfg.BackupDir = def.BackupDir
	}
	cfg.ListenAddr = strings.TrimSpace(cfg.ListenAddr)
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = def.ListenAddr
	} else if _, _, ok := security.IsLoopbackListenAddr(cfg.ListenAddr); !ok {
		cfg.ListenAddr = def.ListenAddr
	}
	if cfg.AutoExitMinutes < 0 || cfg.AutoExitMinutes > 1440 {
		cfg.AutoExitMinutes = 0
	}
	if cfg.AutoSleepMinutes < 0 || (cfg.AutoSleepMinutes > 0 && cfg.AutoSleepMinutes < 5) || cfg.AutoSleepMinutes > 1440 {
		cfg.AutoSleepMinutes = 0
	}
	var cleaned []string
	seen := map[string]bool{}
	for _, r := range cfg.ComposeRoots {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		cleaned = append(cleaned, r)
	}
	if len(cleaned) == 0 {
		cleaned = def.ComposeRoots
	}
	cfg.ComposeRoots = cleaned
}

func ValidateAppConfig(cfg AppConfig) error {
	if _, _, ok := security.IsLoopbackListenAddr(cfg.ListenAddr); !ok {
		return errors.New("listenAddr 必须为本机回环地址（例如 127.0.0.1:19876）")
	}
	if cfg.SelectedDistro != "" && !security.IsValidDistroName(cfg.SelectedDistro) {
		return errors.New("invalid selectedDistro")
	}
	if !security.IsValidBackupDir(cfg.BackupDir) {
		return errors.New("备份目录必须是有效的 Windows 盘符路径（例如 D:\\WSL\\backup）")
	}
	if len(cfg.ComposeRoots) == 0 {
		return errors.New("至少需要一个 Compose 扫描目录")
	}
	if len(cfg.ComposeRoots) > MaxComposeRoots {
		return fmt.Errorf("Compose 扫描目录最多允许 %d 个", MaxComposeRoots)
	}
	for _, r := range cfg.ComposeRoots {
		if !security.IsValidComposeRootPath(r) {
			return errors.New("Compose 目录必须是有效的 Linux 路径（以 ~ 或 / 开头）: " + r)
		}
	}
	return validateLifecycleConfig(cfg)
}

func WSLConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("无法定位当前 Windows 用户目录")
	}
	return filepath.Join(home, ".wslconfig"), nil
}

// WinToWSLPath converts an arbitrary Windows drive path (e.g. "D:\WSL\backup" or "\\?\D:\...")
// to its corresponding WSL mount path ("/mnt/d/WSL/backup").
func WinToWSLPath(winPath string) (string, error) {
	p := strings.TrimSpace(winPath)
	p = strings.TrimPrefix(p, `\\?\`)
	p = filepath.Clean(p)
	if len(p) < 2 || p[1] != ':' {
		return "", errors.New("仅支持本地盘符路径转换为 WSL 路径: " + winPath)
	}
	drive := strings.ToLower(p[:1])
	if drive[0] < 'a' || drive[0] > 'z' {
		return "", errors.New("无效的 Windows 盘符: " + winPath)
	}
	rest := strings.ReplaceAll(p[2:], `\`, `/`)
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		return "/mnt/" + drive, nil
	}
	return "/mnt/" + drive + "/" + rest, nil
}
