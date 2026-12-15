package wsl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"light-docker-manager/internal/config"
	"light-docker-manager/internal/security"
)

type DistroInfo struct {
	Name        string  `json:"name"`
	State       string  `json:"state"`
	Version     int     `json:"version"`
	Default     bool    `json:"default"`
	BasePath    string  `json:"basePath,omitempty"`
	VHDXPath    string  `json:"vhdxPath,omitempty"`
	VHDXSizeGB  float64 `json:"vhdxSizeGb"`
	DriveRoot   string  `json:"driveRoot,omitempty"`
	DriveFreeGB float64 `json:"driveFreeGb"`
	DriveTotGB  float64 `json:"driveTotalGb"`
}

type Overview struct {
	Distros         []DistroInfo        `json:"distros"`
	SelectedDistro  string              `json:"selectedDistro"`
	WSLState        string              `json:"wslState"`
	WSLVersion      int                 `json:"wslVersion"`
	LinuxUser       string              `json:"linuxUser,omitempty"`
	LinuxHome       string              `json:"linuxHome,omitempty"`
	KeepAliveActive bool                `json:"keepAliveActive"`
	KeepAlivePIDs   []int               `json:"keepAlivePids"`
	VmmemMB         float64             `json:"vmmemMb"`
	ManagerMB       float64             `json:"managerMb"`
	BasePath        string              `json:"basePath,omitempty"`
	VHDXPath        string              `json:"vhdxPath,omitempty"`
	VHDXSizeGB      float64             `json:"vhdxSizeGb"`
	DriveRoot       string              `json:"driveRoot,omitempty"`
	DriveFreeGB     float64             `json:"driveFreeGb"`
	DriveTotalGB    float64             `json:"driveTotalGb"`
	DockerVersion   string              `json:"dockerVersion"`
	DockerRunning   bool                `json:"dockerRunning"`
	RunningCount    int                 `json:"runningCount"`
	ContainerCount  int                 `json:"containerCount"`
	ImageCount      int                 `json:"imageCount"`
	VolumeCount     int                 `json:"volumeCount"`
	LinuxMem        *LinuxMem           `json:"linuxMem,omitempty"`
	GPU             *GPUInfo            `json:"gpu,omitempty"`
	WSLConfig       *WSLConfigT         `json:"wslConfig,omitempty"`
	HostHW          config.HostHardware `json:"hostHw"`
	Diagnostics     []DiagItem          `json:"diagnostics,omitempty"`
	Timestamp       string              `json:"timestamp"`
}

type LinuxMem struct {
	TotalMB     int `json:"totalMb"`
	UsedMB      int `json:"usedMb"`
	BuffCacheMB int `json:"buffCacheMb"`
	AvailableMB int `json:"availableMb"`
	SwapTotalMB int `json:"swapTotalMb"`
	SwapUsedMB  int `json:"swapUsedMb"`
}

type GPUInfo struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	UtilPct    int    `json:"utilPct"`
	MemUsedMB  int    `json:"memUsedMb"`
	MemTotalMB int    `json:"memTotalMb"`
	TempC      int    `json:"tempC"`
}

type WSLConfigT struct {
	MemoryGB            int    `json:"memoryGb"`
	Processors          int    `json:"processors"`
	SwapGB              int    `json:"swapGb"`
	LocalhostForwarding bool   `json:"localhostForwarding"`
	AutoProxy           bool   `json:"autoProxy"`
	AutoMemoryReclaim   string `json:"autoMemoryReclaim"`
}

type DistroIdentity struct {
	User string
	Home string
}

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceExW  = kernel32.NewProc("GetDiskFreeSpaceExW")
	psapi                    = syscall.NewLazyDLL("psapi.dll")
	procGetProcessMemoryInfo = psapi.NewProc("GetProcessMemoryInfo")
)

type processMemoryCounters struct {
	cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

func SelfWorkingSetMB() float64 {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0
	}
	var pmc processMemoryCounters
	pmc.cb = uint32(unsafe.Sizeof(pmc))
	r, _, _ := procGetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb))
	if r == 0 {
		return 0
	}
	return round1(float64(pmc.WorkingSetSize) / (1024 * 1024))
}

func DriveSpaceGB(drive string) (freeGB, totalGB float64) {
	if drive == "" {
		return 0, 0
	}
	p, err := syscall.UTF16PtrFromString(drive)
	if err != nil {
		return 0, 0
	}
	var freeBytes, totalBytes, totalFree uint64
	r, _, _ := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&freeBytes)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r == 0 {
		return 0, 0
	}
	const gb = 1024 * 1024 * 1024
	return round2(float64(freeBytes) / gb), round2(float64(totalBytes) / gb)
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }
func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100 }

var resolvedExeCache sync.Map

// System32Exe resolves trusted Windows system executables to their absolute
// SystemRoot paths so an untrusted directory in PATH or CWD can never shadow them.
func System32Exe(name string) string {
	if cached, ok := resolvedExeCache.Load(name); ok {
		return cached.(string)
	}
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	var candidates []string
	switch strings.ToLower(name) {
	case "wsl.exe":
		candidates = []string{filepath.Join(sysRoot, "System32", "wsl.exe")}
	case "rundll32.exe":
		candidates = []string{filepath.Join(sysRoot, "System32", "rundll32.exe")}
	case "powershell.exe":
		candidates = []string{filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")}
	case "explorer.exe":
		candidates = []string{
			filepath.Join(sysRoot, "explorer.exe"),
			filepath.Join(sysRoot, "System32", "explorer.exe"),
		}
	}
	resolved := name
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			resolved = c
			break
		}
	}
	resolvedExeCache.Store(name, resolved)
	return resolved
}

// WindowsTerminalExe returns the standard per-user WindowsApps path for wt.exe if installed.
func WindowsTerminalExe() (string, bool) {
	localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if localAppData == "" {
		return "", false
	}
	p := filepath.Join(localAppData, "Microsoft", "WindowsApps", "wt.exe")
	if _, err := os.Stat(p); err == nil {
		return p, true
	}
	return "", false
}

func resolveCommandBinary(name string) string {
	switch strings.ToLower(filepath.Base(name)) {
	case "wsl.exe", "powershell.exe", "explorer.exe", "rundll32.exe":
		if filepath.Dir(name) == "." {
			return System32Exe(name)
		}
	}
	return name
}

type singleflight[T any] struct {
	mu    sync.Mutex
	calls map[string]*sfCall[T]
}

type sfCall[T any] struct {
	wg  sync.WaitGroup
	val T
}

func (g *singleflight[T]) Do(key string, fn func() T) T {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = map[string]*sfCall[T]{}
	}
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val
	}
	c := &sfCall[T]{}
	c.wg.Add(1)
	g.calls[key] = c
	g.mu.Unlock()

	c.val = fn()
	c.wg.Done()

	g.mu.Lock()
	delete(g.calls, key)
	g.mu.Unlock()
	return c.val
}

func NewHiddenCmd(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, resolveCommandBinary(name), args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	return cmd
}

func RunHidden(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := NewHiddenCmd(cctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := CleanWSLText(stdout.String())
	errText := CleanWSLText(stderr.String())
	if err != nil {
		if errText != "" {
			return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(errText))
		}
		if out != "" {
			return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
		}
		return out, err
	}
	return out, nil
}

func RunDistro(ctx context.Context, distro string, timeout time.Duration, args ...string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("invalid distro name")
	}
	full := append([]string{"-d", distro, "--exec"}, args...)
	return RunHidden(ctx, timeout, "wsl.exe", full...)
}

func RunDistroRoot(ctx context.Context, distro string, timeout time.Duration, args ...string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("invalid distro name")
	}
	full := append([]string{"-d", distro, "-u", "root", "--exec"}, args...)
	return RunHidden(ctx, timeout, "wsl.exe", full...)
}

func RunDistroCombined(ctx context.Context, distro string, timeout time.Duration, args ...string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("invalid distro name")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	full := append([]string{"-d", distro, "--exec"}, args...)
	cmd := NewHiddenCmd(cctx, "wsl.exe", full...)
	out, err := cmd.CombinedOutput()
	return CleanWSLText(string(out)), err
}

func RunDistroStdin(ctx context.Context, distro string, asRoot bool, timeout time.Duration, stdinText string, args ...string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("invalid distro name")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	full := []string{"-d", distro}
	if asRoot {
		full = append(full, "-u", "root")
	}
	full = append(full, "--exec")
	full = append(full, args...)
	cmd := NewHiddenCmd(cctx, "wsl.exe", full...)
	cmd.Stdin = strings.NewReader(stdinText)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := CleanWSLText(stdout.String())
	errText := CleanWSLText(stderr.String())
	if err != nil {
		if errText != "" {
			return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(errText))
		}
		if out != "" {
			return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
		}
		return out, err
	}
	return out, nil
}

func CleanWSLText(s string) string {
	s = strings.TrimPrefix(s, "\xff\xfe")
	s = strings.TrimPrefix(s, "\xfe\xff")
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.TrimPrefix(s, "\xef\xbb\xbf")
	s = strings.TrimPrefix(s, "\ufeff")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}

// ResolveWSLPath converts a Windows path to a WSL Linux path via `wslpath -u`,
// falling back to deterministic `/mnt/<drive>/...` mapping if wslpath fails.
func ResolveWSLPath(ctx context.Context, distro, winPath string) (string, error) {
	if distro != "" && security.IsValidDistroName(distro) {
		if out, err := RunDistro(ctx, distro, 3*time.Second, "wslpath", "-u", winPath); err == nil {
			resolved := strings.TrimSpace(out)
			if strings.HasPrefix(resolved, "/") {
				return resolved, nil
			}
		}
	}
	return config.WinToWSLPath(winPath)
}

func ParseWSLListVerbose(raw string) []DistroInfo {
	var res []DistroInfo
	for _, line := range strings.Split(CleanWSLText(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "NAME") {
			continue
		}
		isDef := false
		if strings.HasPrefix(line, "*") {
			isDef = true
			line = strings.TrimSpace(strings.TrimPrefix(line, "*"))
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		ver, err := strconv.Atoi(fields[len(fields)-1])
		if err != nil {
			continue
		}
		state := fields[len(fields)-2]
		name := strings.Join(fields[:len(fields)-2], " ")
		if strings.HasPrefix(name, "docker-desktop") {
			continue
		}
		res = append(res, DistroInfo{
			Name:    name,
			State:   state,
			Version: ver,
			Default: isDef,
		})
	}
	return res
}

func ParseWSLQuietList(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(CleanWSLText(raw), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "docker-desktop") {
			continue
		}
		if !seen[lower] {
			seen[lower] = true
			out = append(out, name)
		}
	}
	return out
}

func AssembleDistros(allQuiet, runningQuiet []string, reg map[string]RegDistroInfo) []DistroInfo {
	runningSet := map[string]bool{}
	for _, r := range runningQuiet {
		runningSet[strings.ToLower(r)] = true
	}

	regByLower := map[string]RegDistroInfo{}
	for k, v := range reg {
		regByLower[strings.ToLower(k)] = v
	}

	var names []string
	seen := map[string]bool{}
	for _, rawName := range allQuiet {
		lower := strings.ToLower(rawName)
		if len(regByLower) > 0 {
			meta, ok := regByLower[lower]
			if !ok {
				// Ignore localized status messages (e.g. "WSL has no installed distributions.")
				continue
			}
			rawName = meta.Name
			lower = strings.ToLower(meta.Name)
		} else if !security.IsValidDistroName(rawName) {
			continue
		}
		if !seen[lower] {
			seen[lower] = true
			names = append(names, rawName)
		}
	}

	// Include any user distros found in registry even if `wsl -l -q` missed them.
	for _, meta := range reg {
		lower := strings.ToLower(meta.Name)
		if strings.HasPrefix(lower, "docker-desktop") || seen[lower] {
			continue
		}
		seen[lower] = true
		names = append(names, meta.Name)
	}

	list := make([]DistroInfo, 0, len(names))
	hasDefault := false
	for _, name := range names {
		state := "Stopped"
		if runningSet[strings.ToLower(name)] {
			state = "Running"
		}
		d := DistroInfo{
			Name:    name,
			State:   state,
			Version: 2,
		}
		if meta, ok := regByLower[strings.ToLower(name)]; ok {
			if meta.Version > 0 {
				d.Version = int(meta.Version)
			}
			d.Default = meta.Default
			if d.Default {
				hasDefault = true
			}
			d.BasePath = meta.BasePath
			d.VHDXPath = meta.VHDXPath
			d.DriveRoot = meta.DriveRoot
			if meta.VHDXPath != "" {
				if st, err := os.Stat(meta.VHDXPath); err == nil {
					d.VHDXSizeGB = round2(float64(st.Size()) / (1024 * 1024 * 1024))
				}
			}
			if meta.DriveRoot != "" {
				d.DriveFreeGB, d.DriveTotGB = DriveSpaceGB(meta.DriveRoot)
			}
		}
		list = append(list, d)
	}
	if len(list) > 0 && !hasDefault {
		list[0].Default = true
	}
	return list
}

func ListDistros(ctx context.Context) []DistroInfo {
	reg := ReadLxssRegistry()
	if len(reg) > 0 {
		// Registry already provides authoritative installed user distros; only spawn
		// `wsl.exe -l --running -q` to discover live running states (halving process spawns).
		runOut, runErr := RunHidden(ctx, 4*time.Second, "wsl.exe", "-l", "--running", "-q")
		if runErr == nil || runOut != "" {
			names := make([]string, 0, len(reg))
			for name := range reg {
				names = append(names, name)
			}
			return AssembleDistros(names, ParseWSLQuietList(runOut), reg)
		}
	}

	var (
		allOut, runOut string
		allErr         error
		wg             sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		allOut, allErr = RunHidden(ctx, 4*time.Second, "wsl.exe", "-l", "-q")
	}()
	go func() {
		defer wg.Done()
		runOut, _ = RunHidden(ctx, 4*time.Second, "wsl.exe", "-l", "--running", "-q")
	}()
	wg.Wait()

	if allErr != nil && allOut == "" && len(reg) == 0 {
		return nil
	}
	return AssembleDistros(ParseWSLQuietList(allOut), ParseWSLQuietList(runOut), reg)
}

func ResolveActiveDistro(distros []DistroInfo, preferred string) string {
	for _, d := range distros {
		if d.Name == preferred {
			return d.Name
		}
	}
	for _, d := range distros {
		if d.Default {
			return d.Name
		}
	}
	if len(distros) > 0 {
		return distros[0].Name
	}
	return ""
}

const (
	distrosCacheTTL  = 8 * time.Second
	identCacheTTL    = 5 * time.Minute
	volCountCacheTTL = 30 * time.Second
	gpuCacheTTL      = 15 * time.Second
	overviewCacheTTL = 3500 * time.Millisecond
)

type cachedIdentEntry struct {
	ident DistroIdentity
	at    time.Time
}

type cachedVolEntry struct {
	count int
	at    time.Time
}

type cachedGPUEntry struct {
	gpu *GPUInfo
	at  time.Time
}

type cachedOverviewEntry struct {
	ov Overview
	at time.Time
}

type cachedWSLConfigEntry struct {
	exists  bool
	modTime time.Time
	size    int64
	hw      config.HostHardware
	cfg     WSLConfigT
}

var (
	wslCacheMu     sync.Mutex
	startStopMu    sync.Mutex
	distrosCache   []DistroInfo
	distrosAt      time.Time
	identCache     = map[string]cachedIdentEntry{}
	volCountCache  = map[string]cachedVolEntry{}
	gpuCache       = map[string]cachedGPUEntry{}
	overviewCache  = map[string]cachedOverviewEntry{}
	wslCfgCache    cachedWSLConfigEntry
	distrosFlight  singleflight[[]DistroInfo]
	identFlight    singleflight[DistroIdentity]
	overviewFlight singleflight[Overview]
)

// ListDistrosCached returns cached distro inventory up to 8s unless force is true.
func ListDistrosCached(ctx context.Context, force bool) []DistroInfo {
	if !force {
		wslCacheMu.Lock()
		if distrosCache != nil && time.Since(distrosAt) < distrosCacheTTL {
			cp := append([]DistroInfo(nil), distrosCache...)
			wslCacheMu.Unlock()
			return cp
		}
		wslCacheMu.Unlock()
	}
	return distrosFlight.Do("list", func() []DistroInfo {
		if !force {
			wslCacheMu.Lock()
			if distrosCache != nil && time.Since(distrosAt) < distrosCacheTTL {
				cp := append([]DistroInfo(nil), distrosCache...)
				wslCacheMu.Unlock()
				return cp
			}
			wslCacheMu.Unlock()
		}
		fresh := ListDistros(ctx)
		wslCacheMu.Lock()
		distrosCache = append([]DistroInfo(nil), fresh...)
		distrosAt = time.Now()
		wslCacheMu.Unlock()
		return fresh
	})
}

// SeedOverviewCaches populates the shared distro inventory and user identity caches
// from a freshly computed Overview snapshot.
func SeedOverviewCaches(ov Overview) {
	now := time.Now()
	wslCacheMu.Lock()
	if ov.Distros != nil {
		distrosCache = append([]DistroInfo(nil), ov.Distros...)
		distrosAt = now
	}
	if ov.SelectedDistro != "" && ov.LinuxHome != "" {
		u := ov.LinuxUser
		if u == "" {
			u = "root"
		}
		identCache[ov.SelectedDistro] = cachedIdentEntry{
			ident: DistroIdentity{User: u, Home: ov.LinuxHome},
			at:    now,
		}
	}
	wslCacheMu.Unlock()
}

// CachedCounts reports the number of cached distros and identities (primarily for tests).
func CachedCounts() (distros, idents int) {
	wslCacheMu.Lock()
	defer wslCacheMu.Unlock()
	return len(distrosCache), len(identCache)
}

// InvalidateCaches clears cached diagnostics, distro list, identity, GPU, overview,
// and volume counts for the given distro (or all distros if distro == "").
func InvalidateCaches(distro string) {
	InvalidateDiagCache(distro)
	if distro == "" {
		invalidatePlatformCache()
	}
	wslCacheMu.Lock()
	distrosCache = nil
	distrosAt = time.Time{}
	if distro == "" {
		identCache = map[string]cachedIdentEntry{}
		volCountCache = map[string]cachedVolEntry{}
		gpuCache = map[string]cachedGPUEntry{}
		overviewCache = map[string]cachedOverviewEntry{}
	} else {
		delete(identCache, distro)
		delete(volCountCache, distro)
		delete(gpuCache, distro)
		delete(overviewCache, distro)
		delete(overviewCache, "")
	}
	wslCacheMu.Unlock()
}

func GetDistroIdentity(ctx context.Context, distro string) DistroIdentity {
	if distro != "" {
		wslCacheMu.Lock()
		ent, ok := identCache[distro]
		wslCacheMu.Unlock()
		if ok && time.Since(ent.at) < identCacheTTL {
			return ent.ident
		}
	}

	return identFlight.Do(distro, func() DistroIdentity {
		if distro != "" {
			wslCacheMu.Lock()
			ent, ok := identCache[distro]
			wslCacheMu.Unlock()
			if ok && time.Since(ent.at) < identCacheTTL {
				return ent.ident
			}
		}
		out, err := RunDistro(ctx, distro, 4*time.Second, "sh", "-c", `printf '%s|%s' "$(id -un)" "$HOME"`)
		if err != nil {
			return DistroIdentity{User: "root", Home: "/root"}
		}
		u, h, ok := strings.Cut(strings.TrimSpace(out), "|")
		if !ok || h == "" {
			return DistroIdentity{User: "root", Home: "/root"}
		}
		res := DistroIdentity{User: u, Home: h}
		if distro != "" {
			wslCacheMu.Lock()
			identCache[distro] = cachedIdentEntry{ident: res, at: time.Now()}
			wslCacheMu.Unlock()
		}
		return res
	})
}

func ParseProcMeminfo(raw string) *LinuxMem {
	vals := map[string]int{}
	for _, line := range strings.Split(CleanWSLText(raw), "\n") {
		k, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.Atoi(fields[0])
		if err == nil {
			vals[strings.TrimSpace(k)] = n
		}
	}
	totKB, ok := vals["MemTotal"]
	if !ok || totKB <= 0 {
		return nil
	}
	freeKB := vals["MemFree"]
	bufKB := vals["Buffers"] + vals["Cached"] + vals["SReclaimable"]
	availKB := vals["MemAvailable"]
	if availKB == 0 {
		availKB = freeKB + bufKB
	}
	usedKB := totKB - freeKB - bufKB
	if usedKB < 0 {
		usedKB = 0
	}
	swapTotKB := vals["SwapTotal"]
	swapFreeKB := vals["SwapFree"]
	swapUsedKB := swapTotKB - swapFreeKB
	if swapUsedKB < 0 {
		swapUsedKB = 0
	}
	return &LinuxMem{
		TotalMB:     totKB / 1024,
		UsedMB:      usedKB / 1024,
		BuffCacheMB: bufKB / 1024,
		AvailableMB: availKB / 1024,
		SwapTotalMB: swapTotKB / 1024,
		SwapUsedMB:  swapUsedKB / 1024,
	}
}

func ParseFreeMem(raw string) *LinuxMem {
	cleaned := CleanWSLText(raw)
	for _, line := range strings.Split(cleaned, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 7 && strings.HasPrefix(fields[0], "Mem:") {
			tot, _ := strconv.Atoi(fields[1])
			used, _ := strconv.Atoi(fields[2])
			buf, _ := strconv.Atoi(fields[5])
			avail, _ := strconv.Atoi(fields[6])
			lm := &LinuxMem{TotalMB: tot, UsedMB: used, BuffCacheMB: buf, AvailableMB: avail}
			for _, sline := range strings.Split(cleaned, "\n") {
				sf := strings.Fields(sline)
				if len(sf) >= 3 && strings.HasPrefix(sf[0], "Swap:") {
					lm.SwapTotalMB, _ = strconv.Atoi(sf[1])
					lm.SwapUsedMB, _ = strconv.Atoi(sf[2])
					break
				}
			}
			return lm
		}
	}
	return nil
}

func ParseGPU(raw string) *GPUInfo {
	line := strings.TrimSpace(CleanWSLText(raw))
	if line == "" {
		return nil
	}
	parts := strings.Split(line, ",")
	if len(parts) < 6 {
		return nil
	}
	util, _ := strconv.Atoi(strings.TrimSpace(parts[2]))
	mUsed, _ := strconv.Atoi(strings.TrimSpace(parts[3]))
	mTotal, _ := strconv.Atoi(strings.TrimSpace(parts[4]))
	temp, _ := strconv.Atoi(strings.TrimSpace(parts[5]))
	return &GPUInfo{
		Name:       strings.TrimSpace(parts[0]),
		Driver:     strings.TrimSpace(parts[1]),
		UtilPct:    util,
		MemUsedMB:  mUsed,
		MemTotalMB: mTotal,
		TempC:      temp,
	}
}

const overviewProbeScript = `printf '===IDENT===\n%s|%s\n' "$(id -un 2>/dev/null)" "$HOME"
printf '===PID1===\n'
cat /proc/1/comm 2>/dev/null || true
printf '===MEM===\n'
cat /proc/meminfo 2>/dev/null || true
if [ "${1:-0}" = "1" ]; then
  printf '===GPU===\n'
  if [ -x /usr/lib/wsl/lib/nvidia-smi ]; then
    /usr/lib/wsl/lib/nvidia-smi --query-gpu=name,driver_version,utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv,noheader,nounits 2>/dev/null || true
  fi
fi
printf '===DOCKER===\n'
if docker info --format '{{.ServerVersion}}|{{.Containers}}|{{.ContainersRunning}}|{{.Images}}' 2>/dev/null; then
  printf '\n===DOCKER_OK===\n1\n'
  if [ "${2:-0}" = "1" ]; then
    printf '===VOLS===\n'
    docker volume ls -q 2>/dev/null | wc -l || true
  fi
else
  printf '\n===DOCKER_OK===\n0\n'
fi`

func parseOverviewProbe(raw string) (ident DistroIdentity, pid1 string, mem *LinuxMem, gpu *GPUInfo, hasGPU bool, dockerLine string, dockerOK bool, volCount int, hasVols bool) {
	sections := map[string]*strings.Builder{}
	var cur *strings.Builder
	for _, line := range strings.Split(CleanWSLText(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case "===IDENT===", "===PID1===", "===MEM===", "===GPU===", "===DOCKER===", "===DOCKER_OK===", "===VOLS===":
			b := &strings.Builder{}
			sections[trimmed] = b
			cur = b
		default:
			if cur != nil {
				cur.WriteString(line)
				cur.WriteByte('\n')
			}
		}
	}
	ident = DistroIdentity{User: "root", Home: "/root"}
	if b, ok := sections["===IDENT==="]; ok {
		u, h, hasSep := strings.Cut(strings.TrimSpace(b.String()), "|")
		if hasSep && h != "" {
			ident = DistroIdentity{User: u, Home: h}
		}
	}
	if b, ok := sections["===PID1==="]; ok {
		pid1 = strings.TrimSpace(b.String())
	}
	if b, ok := sections["===MEM==="]; ok {
		mem = ParseProcMeminfo(b.String())
	}
	if b, ok := sections["===GPU==="]; ok {
		hasGPU = true
		gpu = ParseGPU(b.String())
	}
	if b, ok := sections["===DOCKER==="]; ok {
		dockerLine = strings.TrimSpace(b.String())
	}
	if b, ok := sections["===DOCKER_OK==="]; ok {
		dockerOK = strings.TrimSpace(b.String()) == "1"
	}
	if b, ok := sections["===VOLS==="]; ok {
		if n, err := strconv.Atoi(strings.TrimSpace(b.String())); err == nil && n >= 0 {
			volCount = n
			hasVols = true
		}
	}
	return ident, pid1, mem, gpu, hasGPU, dockerLine, dockerOK, volCount, hasVols
}

func buildOverviewDiags(d DistroInfo, pid1 string) []DiagItem {
	var items []DiagItem
	if d.Version == 2 {
		items = append(items, DiagItem{ID: "wsl2", Label: "WSL 版本", Status: "ok", Detail: "WSL 2"})
	} else {
		items = append(items, DiagItem{
			ID:     "wsl2",
			Label:  "WSL 版本",
			Status: "error",
			Detail: fmt.Sprintf("当前为 WSL %d，原生 Docker Engine 需要 WSL 2", d.Version),
			FixCmd: fmt.Sprintf("wsl --set-version %s 2", quoteArg(d.Name)),
			Action: "upgrade_wsl2",
		})
	}
	if pid1 == "systemd" {
		items = append(items, DiagItem{ID: "systemd", Label: "systemd", Status: "ok", Detail: "PID 1 正在运行 systemd"})
	} else {
		items = append(items, DiagItem{
			ID:     "systemd",
			Label:  "systemd",
			Status: "warn",
			Detail: fmt.Sprintf("PID 1 为 %q，Docker 服务管理建议开启 systemd", pid1),
			FixCmd: fmt.Sprintf(`wsl -d %s -u root -- sh -c "printf '[boot]\nsystemd=true\n' >> /etc/wsl.conf" && wsl --terminate %s`, quoteArg(d.Name), quoteArg(d.Name)),
			Action: "enable_systemd",
		})
	}
	items = append(items, DiagItem{ID: "docker_daemon", Label: "Docker 服务", Status: "ok", Detail: "服务运行正常且当前用户有访问权限"})
	return items
}

func GetOverview(ctx context.Context, preferredDistro string) Overview {
	return GetOverviewWithOptions(ctx, preferredDistro, false)
}

func computeOverview(ctx context.Context, preferredDistro string, force bool) Overview {
	hw := config.DetectHostHardware()
	ov := Overview{
		WSLState:  "NotFound",
		ManagerMB: SelfWorkingSetMB(),
		HostHW:    hw,
		Timestamp: time.Now().Format("15:04:05"),
	}
	if cfg, err := ReadWSLConfig(hw); err == nil {
		ov.WSLConfig = &cfg
	}

	distros := ListDistrosCached(ctx, force)
	ov.Distros = distros
	selected := ResolveActiveDistro(distros, preferredDistro)
	ov.SelectedDistro = selected
	if selected == "" {
		ok, detail := CheckWSLPlatformInstalled(ctx)
		msg := "未检测到任何已安装的 WSL 发行版"
		if !ok {
			msg = detail
		}
		ov.Diagnostics = []DiagItem{{
			ID:     "distro",
			Label:  "WSL 发行版",
			Status: "error",
			Detail: msg,
			FixCmd: "wsl --install -d Ubuntu-24.04",
			Action: "install_wsl",
		}}
		return ov
	}

	var cur DistroInfo
	for _, d := range distros {
		if d.Name == selected {
			cur = d
			break
		}
	}
	ov.WSLState = cur.State
	ov.WSLVersion = cur.Version
	ov.BasePath = cur.BasePath
	ov.VHDXPath = cur.VHDXPath
	ov.VHDXSizeGB = cur.VHDXSizeGB
	ov.DriveRoot = cur.DriveRoot
	ov.DriveFreeGB = cur.DriveFreeGB
	ov.DriveTotalGB = cur.DriveTotGB

	// Never trigger heavy PowerShell CIM scans on routine ?force=1 overview refreshes.
	wm := getWindowsProcessMetrics(ctx, selected, false)
	ov.VmmemMB = wm.VmmemMB
	ov.KeepAlivePIDs = wm.KeepAlivePIDs
	ov.KeepAliveActive = len(wm.KeepAlivePIDs) > 0

	if cur.State != "Running" {
		wslCacheMu.Lock()
		delete(identCache, selected)
		delete(volCountCache, selected)
		delete(gpuCache, selected)
		wslCacheMu.Unlock()
		ov.Diagnostics = DiagnoseCached(ctx, cur, false, false, force)
		return ov
	}

	wslCacheMu.Lock()
	volEnt, volCached := volCountCache[selected]
	gpuEnt, hasGPUCache := gpuCache[selected]
	wslCacheMu.Unlock()
	needVolProbe := force || !volCached || time.Since(volEnt.at) >= volCountCacheTTL
	needGPUProbe := force || !hasGPUCache || time.Since(gpuEnt.at) >= gpuCacheTTL

	gpuArg, volArg := "0", "0"
	if needGPUProbe {
		gpuArg = "1"
	}
	if needVolProbe {
		volArg = "1"
	}

	probeOut, probeErr := RunDistro(ctx, selected, 6*time.Second, "sh", "-c", overviewProbeScript, "sh", gpuArg, volArg)
	if probeErr != nil && probeOut == "" {
		ov.LinuxUser = "root"
		ov.LinuxHome = "/root"
		ov.Diagnostics = DiagnoseCached(ctx, cur, true, false, force)
		return ov
	}

	ident, pid1, linuxMem, gpu, hasGPUOut, dockerLine, dockerOK, volCount, hasVols := parseOverviewProbe(probeOut)
	wslCacheMu.Lock()
	identCache[selected] = cachedIdentEntry{ident: ident, at: time.Now()}
	if needGPUProbe && hasGPUOut {
		gpuCache[selected] = cachedGPUEntry{gpu: gpu, at: time.Now()}
	}
	wslCacheMu.Unlock()

	ov.LinuxUser = ident.User
	ov.LinuxHome = ident.Home
	ov.LinuxMem = linuxMem
	if needGPUProbe && hasGPUOut {
		ov.GPU = gpu
	} else if hasGPUCache {
		ov.GPU = gpuEnt.gpu
	}

	if dockerOK {
		diags := buildOverviewDiags(cur, pid1)
		setDiagCache(selected, diags, true)
		ov.Diagnostics = diags

		parts := strings.Split(strings.TrimSpace(dockerLine), "|")
		if len(parts) == 4 {
			ov.DockerRunning = true
			ov.DockerVersion = parts[0]
			ov.ContainerCount, _ = strconv.Atoi(parts[1])
			ov.RunningCount, _ = strconv.Atoi(parts[2])
			ov.ImageCount, _ = strconv.Atoi(parts[3])
		}
		if needVolProbe && hasVols {
			ov.VolumeCount = volCount
			wslCacheMu.Lock()
			volCountCache[selected] = cachedVolEntry{count: volCount, at: time.Now()}
			wslCacheMu.Unlock()
		} else if volCached {
			ov.VolumeCount = volEnt.count
		}
	} else {
		ov.Diagnostics = DiagnoseCached(ctx, cur, true, false, force)
	}
	return ov
}

func GetOverviewWithOptions(ctx context.Context, preferredDistro string, force bool) Overview {
	if !force {
		wslCacheMu.Lock()
		if ent, ok := overviewCache[preferredDistro]; ok && time.Since(ent.at) < overviewCacheTTL {
			ov := ent.ov
			ov.Timestamp = time.Now().Format("15:04:05")
			wslCacheMu.Unlock()
			return ov
		}
		wslCacheMu.Unlock()

		return overviewFlight.Do(preferredDistro, func() Overview {
			wslCacheMu.Lock()
			if ent, ok := overviewCache[preferredDistro]; ok && time.Since(ent.at) < overviewCacheTTL {
				ov := ent.ov
				ov.Timestamp = time.Now().Format("15:04:05")
				wslCacheMu.Unlock()
				return ov
			}
			wslCacheMu.Unlock()

			ov := computeOverview(ctx, preferredDistro, false)
			wslCacheMu.Lock()
			overviewCache[preferredDistro] = cachedOverviewEntry{ov: ov, at: time.Now()}
			wslCacheMu.Unlock()
			return ov
		})
	}

	ov := computeOverview(ctx, preferredDistro, true)
	wslCacheMu.Lock()
	overviewCache[preferredDistro] = cachedOverviewEntry{ov: ov, at: time.Now()}
	wslCacheMu.Unlock()
	return ov
}

const (
	winCreateNoWindow        = 0x08000000
	winCreateNewProcessGroup = 0x00000200
	winCreateBreakawayJob    = 0x01000000
)

func keepAliveCreationFlagAttempts() []uint32 {
	// Never combine CREATE_NO_WINDOW with DETACHED_PROCESS: Win32 ignores CREATE_NO_WINDOW
	// when both are set, allowing child processes like Program Files\WSL\wsl.exe to show a console.
	baseFlags := uint32(winCreateNoWindow | winCreateNewProcessGroup)
	return []uint32{baseFlags | winCreateBreakawayJob, baseFlags}
}

func spawnDetachedKeepAlive(distro string) (int, error) {
	args := []string{"-d", distro, "--exec", "/bin/sleep", "infinity"}
	wslExe := System32Exe("wsl.exe")

	for _, flags := range keepAliveCreationFlagAttempts() {
		cmd := exec.Command(wslExe, args...)
		cmd.Env = append(os.Environ(), "WSL_UTF8=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: flags,
		}
		if err := cmd.Start(); err == nil {
			pid := cmd.Process.Pid
			_ = cmd.Process.Release()
			return pid, nil
		}
	}
	return 0, errors.New("无法启动后台保活进程")
}

func StartDistro(ctx context.Context, distro string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("invalid distro name")
	}
	startStopMu.Lock()
	defer startStopMu.Unlock()

	InvalidateCaches(distro)
	wm := getWindowsProcessMetrics(ctx, distro, true)
	pids, dupPIDs := splitDuplicateKeepAlivePIDs(wm.KeepAlivePIDs, wm.WSLParentPIDs)
	for _, dup := range dupPIDs {
		if p, err := os.FindProcess(dup); err == nil {
			_ = p.Kill()
		}
		forgetKeepAlivePID(dup)
	}
	if len(pids) == 0 {
		pid, err := spawnDetachedKeepAlive(distro)
		if err != nil {
			return "", err
		}
		registerKeepAlivePID(pid, distro)
		pids = []int{pid}
	}

	var dockerVer string
	for i := 0; i < 20; i++ {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if out, err := RunDistro(ctx, distro, 3*time.Second, "docker", "info", "--format", "{{.ServerVersion}}"); err == nil {
			dockerVer = strings.TrimSpace(out)
			if dockerVer != "" {
				break
			}
		}
		time.Sleep(1 * time.Second)
	}
	InvalidateCaches(distro)
	if dockerVer == "" {
		return fmt.Sprintf("%s 已唤醒并开启保活（PID %v），但 Docker 未就绪（请查看环境自检提示）", distro, pids), nil
	}
	return fmt.Sprintf("%s 已启动（保活 PID %v，Docker %s）", distro, pids, dockerVer), nil
}

func StopDistro(ctx context.Context, distro string) (string, error) {
	if !security.IsValidDistroName(distro) {
		return "", errors.New("invalid distro name")
	}
	startStopMu.Lock()
	defer startStopMu.Unlock()

	distros := ListDistros(ctx)
	var isRunning, otherRunning bool
	for _, d := range distros {
		if d.Name == distro && d.State == "Running" {
			isRunning = true
		} else if d.Name != distro && d.State == "Running" {
			otherRunning = true
		}
	}

	if isRunning {
		// Gracefully stop the Docker daemon first so containers with `restart: unless-stopped`
		// retain their auto-start policy when Docker starts again next time.
		const stopDaemonScript = `if command -v systemctl >/dev/null 2>&1 && [ "$(cat /proc/1/comm 2>/dev/null)" = "systemd" ]; then systemctl stop docker.socket docker >/dev/null 2>&1 || systemctl stop docker; elif command -v rc-service >/dev/null 2>&1; then rc-service docker stop; elif command -v service >/dev/null 2>&1; then service docker stop; else exit 1; fi`
		if _, err := RunDistroRoot(ctx, distro, 25*time.Second, "sh", "-c", stopDaemonScript); err != nil {
			if out, err := RunDistro(ctx, distro, 5*time.Second, "docker", "ps", "-q"); err == nil {
				var ids []string
				for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
					if id := strings.TrimSpace(ln); id != "" {
						ids = append(ids, id)
					}
				}
				if len(ids) > 0 {
					args := append([]string{"docker", "stop"}, ids...)
					_, _ = RunDistro(ctx, distro, 30*time.Second, args...)
				}
			}
		}
	}

	wm := getWindowsProcessMetrics(ctx, distro, true)
	for _, pid := range wm.KeepAlivePIDs {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	}
	clearKeepAliveForDistro(distro)
	InvalidateCaches(distro)

	if otherRunning {
		if _, err := RunHidden(ctx, 15*time.Second, "wsl.exe", "--terminate", distro); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s 已停止（检测到其他 WSL 发行版仍在运行，未执行全局 shutdown）", distro), nil
	}
	if _, err := RunHidden(ctx, 15*time.Second, "wsl.exe", "--shutdown"); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s 已休眠并释放全部 vmmemWSL 内存", distro), nil
}

func RestartDockerService(ctx context.Context, distro string) (string, error) {
	InvalidateCaches(distro)
	const script = `if command -v systemctl >/dev/null 2>&1 && [ "$(cat /proc/1/comm 2>/dev/null)" = "systemd" ]; then systemctl restart docker; elif command -v rc-service >/dev/null 2>&1; then rc-service docker restart; else service docker restart; fi`
	return RunDistroRoot(ctx, distro, 25*time.Second, "sh", "-c", script)
}

func DropLinuxPageCache(ctx context.Context, distro string) (string, error) {
	return RunDistroStdin(ctx, distro, true, 10*time.Second, "sync && echo 3 > /proc/sys/vm/drop_caches\n", "sh", "-s")
}

func OpenTerminal(distro string) error {
	if !security.IsValidDistroName(distro) {
		return errors.New("invalid distro name")
	}
	wslExe := System32Exe("wsl.exe")
	if wtExe, ok := WindowsTerminalExe(); ok {
		return exec.Command(wtExe, wslExe, "-d", distro, "--cd", "~").Start()
	}
	return exec.Command(wslExe, "-d", distro, "--cd", "~").Start()
}

func OpenExplorer(distro, target, linuxPath, winBackupDir string) error {
	expExe := System32Exe("explorer.exe")
	switch target {
	case "backup":
		if !security.IsValidBackupDir(winBackupDir) {
			return errors.New("invalid backup dir")
		}
		_ = os.MkdirAll(winBackupDir, 0755)
		return exec.Command(expExe, winBackupDir).Start()
	case "linux":
		if !security.IsValidDistroName(distro) {
			return errors.New("invalid distro name")
		}
		clean := strings.TrimPrefix(linuxPath, "/")
		rel := strings.ReplaceAll(clean, "/", `\`)
		prefix := `\\wsl.localhost\`
		if _, err := os.Stat(prefix + distro); err != nil {
			prefix = `\\wsl$\`
		}
		unc := prefix + distro
		if rel != "" {
			unc += `\` + rel
		}
		return exec.Command(expExe, unc).Start()
	default:
		return errors.New("unknown explorer target")
	}
}

func ReadWSLConfig(hw config.HostHardware) (WSLConfigT, error) {
	defMem := hw.TotalRAMGB / 2
	if defMem < 4 {
		defMem = 4
	}
	if defMem > hw.MaxWSLMemGB {
		defMem = hw.MaxWSLMemGB
	}
	defCPU := hw.LogicalCPUs / 2
	if defCPU < 2 {
		defCPU = hw.LogicalCPUs
	}
	cfg := WSLConfigT{
		MemoryGB:            defMem,
		Processors:          defCPU,
		SwapGB:              4,
		LocalhostForwarding: true,
		AutoProxy:           true,
		AutoMemoryReclaim:   "gradual",
	}
	p, err := config.WSLConfigPath()
	if err != nil {
		return cfg, err
	}
	st, statErr := os.Stat(p)
	wslCacheMu.Lock()
	if statErr != nil {
		if wslCfgCache.hw == hw && !wslCfgCache.exists && wslCfgCache.cfg.MemoryGB > 0 {
			cached := wslCfgCache.cfg
			wslCacheMu.Unlock()
			return cached, nil
		}
	} else if wslCfgCache.hw == hw && wslCfgCache.exists && wslCfgCache.modTime.Equal(st.ModTime()) && wslCfgCache.size == st.Size() {
		cached := wslCfgCache.cfg
		wslCacheMu.Unlock()
		return cached, nil
	}
	wslCacheMu.Unlock()

	if statErr != nil {
		wslCacheMu.Lock()
		wslCfgCache = cachedWSLConfigEntry{exists: false, hw: hw, cfg: cfg}
		wslCacheMu.Unlock()
		return cfg, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return cfg, nil
	}
	parsed := ParseWSLConfigText(string(b), cfg)
	wslCacheMu.Lock()
	wslCfgCache = cachedWSLConfigEntry{exists: true, modTime: st.ModTime(), size: st.Size(), hw: hw, cfg: parsed}
	wslCacheMu.Unlock()
	return parsed, nil
}

func parseWSLSizeGB(raw string, allowZero bool) (int, bool) {
	uv := strings.ToUpper(strings.Trim(strings.TrimSpace(raw), `"`))
	if uv == "" {
		return 0, false
	}
	type unitDef struct {
		suffix string
		divMB  bool
		kbOnly bool
	}
	units := []unitDef{
		{suffix: "GB"},
		{suffix: "G"},
		{suffix: "MB", divMB: true},
		{suffix: "M", divMB: true},
		{suffix: "KB", kbOnly: true},
		{suffix: "K", kbOnly: true},
		{suffix: "B", kbOnly: true},
	}
	for _, u := range units {
		if strings.HasSuffix(uv, u.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(uv, u.suffix))
			n, err := strconv.Atoi(numStr)
			if err != nil || n < 0 || (!allowZero && n == 0) {
				return 0, false
			}
			if u.divMB {
				if n == 0 {
					return 0, true
				}
				gb := (n + 512) / 1024
				if gb < 1 {
					gb = 1
				}
				return gb, true
			}
			if u.kbOnly {
				if n == 0 {
					return 0, true
				}
				return 1, true
			}
			return n, true
		}
	}
	n, err := strconv.Atoi(uv)
	if err != nil || n < 0 || (!allowZero && n == 0) {
		return 0, false
	}
	return n, true
}

func ParseWSLConfigText(raw string, base WSLConfigT) WSLConfigT {
	cfg := base
	curSec := ""
	for _, line := range strings.Split(CleanWSLText(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			curSec = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if idx := strings.IndexAny(v, "#;"); idx >= 0 {
			v = v[:idx]
		}
		v = strings.TrimSpace(v)
		switch k {
		case "memory":
			if curSec == "" || curSec == "wsl2" {
				if gb, ok := parseWSLSizeGB(v, false); ok {
					cfg.MemoryGB = gb
				}
			}
		case "processors":
			if curSec == "" || curSec == "wsl2" {
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					cfg.Processors = n
				}
			}
		case "swap":
			if curSec == "" || curSec == "wsl2" {
				if gb, ok := parseWSLSizeGB(v, true); ok {
					cfg.SwapGB = gb
				}
			}
		case "localhostforwarding":
			if curSec == "" || curSec == "wsl2" {
				cfg.LocalhostForwarding = strings.EqualFold(v, "true")
			}
		case "autoproxy":
			if curSec == "" || curSec == "wsl2" {
				cfg.AutoProxy = strings.EqualFold(v, "true")
			}
		case "automemoryreclaim":
			if curSec == "" || curSec == "experimental" || curSec == "wsl2" {
				lv := strings.ToLower(v)
				if lv == "disabled" || lv == "gradual" || lv == "dropcache" {
					cfg.AutoMemoryReclaim = lv
				}
			}
		}
	}
	return cfg
}

func validateWSLConfig(cfg WSLConfigT, hw config.HostHardware) error {
	if cfg.MemoryGB < 2 || cfg.MemoryGB > hw.MaxWSLMemGB {
		return fmt.Errorf("memoryGb 必须在 2 到 %d GB 之间", hw.MaxWSLMemGB)
	}
	if cfg.Processors < 1 || cfg.Processors > hw.LogicalCPUs {
		return fmt.Errorf("processors 必须在 1 到 %d 核之间", hw.LogicalCPUs)
	}
	if cfg.SwapGB < 0 || cfg.SwapGB > 32 {
		return errors.New("swapGb 必须在 0 到 32 GB 之间")
	}
	switch cfg.AutoMemoryReclaim {
	case "disabled", "gradual", "dropcache":
		return nil
	default:
		return errors.New("autoMemoryReclaim 仅支持 disabled、gradual 或 dropcache")
	}
}

func FormatWSLConfigText(cfg WSLConfigT, hw config.HostHardware) (string, error) {
	return UpdateWSLConfigText("", cfg, hw)
}

type wslCfgKV struct {
	key string
	val string
}

// UpdateWSLConfigText updates managed `.wslconfig` keys in place while preserving
// user comments, unknown sections, and custom keys (such as networkingMode=mirrored).
func UpdateWSLConfigText(existing string, cfg WSLConfigT, hw config.HostHardware) (string, error) {
	if err := validateWSLConfig(cfg, hw); err != nil {
		return "", err
	}

	sectionKeys := map[string][]wslCfgKV{
		"wsl2": {
			{key: "memory", val: fmt.Sprintf("%dGB", cfg.MemoryGB)},
			{key: "processors", val: fmt.Sprintf("%d", cfg.Processors)},
			{key: "swap", val: fmt.Sprintf("%dGB", cfg.SwapGB)},
			{key: "localhostForwarding", val: strconv.FormatBool(cfg.LocalhostForwarding)},
			{key: "autoProxy", val: strconv.FormatBool(cfg.AutoProxy)},
		},
		"experimental": {
			{key: "autoMemoryReclaim", val: cfg.AutoMemoryReclaim},
		},
	}

	if strings.TrimSpace(existing) == "" {
		return fmt.Sprintf(`[wsl2]
memory=%dGB
processors=%d
swap=%dGB
localhostForwarding=%t
autoProxy=%t

[experimental]
autoMemoryReclaim=%s
`, cfg.MemoryGB, cfg.Processors, cfg.SwapGB, cfg.LocalhostForwarding, cfg.AutoProxy, cfg.AutoMemoryReclaim), nil
	}

	valBySec := map[string]map[string]wslCfgKV{}
	seenBySec := map[string]map[string]bool{}
	for sec, kvs := range sectionKeys {
		valBySec[sec] = map[string]wslCfgKV{}
		seenBySec[sec] = map[string]bool{}
		for _, kv := range kvs {
			valBySec[sec][strings.ToLower(kv.key)] = kv
		}
	}

	rawLines := strings.Split(strings.TrimSuffix(CleanWSLText(existing), "\n"), "\n")
	var out []string
	curSec := ""
	foundSec := map[string]bool{}

	appendMissingForSec := func(sec string) {
		kvs, ok := sectionKeys[sec]
		if !ok {
			return
		}
		// Insert missing keys before trailing blank lines of the section.
		var trailing []string
		for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			trailing = append(trailing, out[len(out)-1])
			out = out[:len(out)-1]
		}
		for _, kv := range kvs {
			if !seenBySec[sec][strings.ToLower(kv.key)] {
				out = append(out, kv.key+"="+kv.val)
				seenBySec[sec][strings.ToLower(kv.key)] = true
			}
		}
		for i := len(trailing) - 1; i >= 0; i-- {
			out = append(out, trailing[i])
		}
	}

	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if curSec != "" {
				appendMissingForSec(curSec)
			}
			curSec = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			foundSec[curSec] = true
			out = append(out, line)
			continue
		}
		if curSec != "" && trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
			if k, _, ok := strings.Cut(trimmed, "="); ok {
				lk := strings.ToLower(strings.TrimSpace(k))
				if kv, managed := valBySec[curSec][lk]; managed {
					if !seenBySec[curSec][lk] {
						out = append(out, kv.key+"="+kv.val)
						seenBySec[curSec][lk] = true
					}
					continue
				}
			}
		}
		out = append(out, line)
	}
	if curSec != "" {
		appendMissingForSec(curSec)
	}

	for _, sec := range []string{"wsl2", "experimental"} {
		if !foundSec[sec] {
			if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
				out = append(out, "")
			}
			out = append(out, "["+sec+"]")
			for _, kv := range sectionKeys[sec] {
				out = append(out, kv.key+"="+kv.val)
			}
		}
	}

	return strings.Join(out, "\n") + "\n", nil
}

var wslConfigMu sync.Mutex

func WriteWSLConfig(cfg WSLConfigT, hw config.HostHardware) error {
	p, err := config.WSLConfigPath()
	if err != nil {
		return err
	}
	wslConfigMu.Lock()
	defer wslConfigMu.Unlock()

	existingBytes, _ := os.ReadFile(p)
	text, err := UpdateWSLConfigText(string(existingBytes), cfg, hw)
	if err != nil {
		return err
	}
	if err := config.WriteFileAtomic(p, []byte(text), 0644); err != nil {
		return err
	}
	wslCacheMu.Lock()
	wslCfgCache = cachedWSLConfigEntry{}
	overviewCache = map[string]cachedOverviewEntry{}
	wslCacheMu.Unlock()
	return nil
}
