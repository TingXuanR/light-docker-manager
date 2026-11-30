package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"light-docker-manager/internal/security"
	"light-docker-manager/internal/wsl"
)

type PortBinding struct {
	Display       string `json:"display"`
	URL           string `json:"url,omitempty"`
	CopyVal       string `json:"copyVal"`
	IsHTTP        bool   `json:"isHttp"`
	ContainerPort string `json:"containerPort,omitempty"`
}

type ContainerInfo struct {
	ID      string        `json:"id"`
	ShortID string        `json:"shortId"`
	Name    string        `json:"name"`
	Image   string        `json:"image"`
	State   string        `json:"state"`
	Status  string        `json:"status"`
	Ports   []PortBinding `json:"ports"`
	CPUPerc string        `json:"cpuPerc"`
	MemUse  string        `json:"memUse"`
	MemPerc string        `json:"memPerc"`
	Project string        `json:"project"`
}

type ComposeProject struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	ComposeName string `json:"composeName,omitempty"`
	Root        string `json:"root"`
	RootIndex   int    `json:"rootIndex"`
	ComposeFile string `json:"composeFile"`
	FullPath    string `json:"fullPath"`
	HasEnv      bool   `json:"hasEnv"`
	Status      string `json:"status"`
	Running     bool   `json:"running"`
	External    bool   `json:"external,omitempty"`
}

type ImageInfo struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Size       string `json:"size"`
	Created    string `json:"created"`
	InUse      bool   `json:"inUse"`
}

type VolumeInfo struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	Mountpoint string `json:"mountpoint"`
	Size       string `json:"size"`
	Links      int    `json:"links"`
}

type dockerPSRow struct {
	ID     string `json:"ID"`
	Names  string `json:"Names"`
	Image  string `json:"Image"`
	State  string `json:"State"`
	Status string `json:"Status"`
	Ports  string `json:"Ports"`
	Labels string `json:"Labels"`
}

type dockerStatRow struct {
	Name     string `json:"Name"`
	CPUPerc  string `json:"CPUPerc"`
	MemUsage string `json:"MemUsage"`
	MemPerc  string `json:"MemPerc"`
}

var rePortMapping = regexp.MustCompile(`^([0-9a-fA-F.:*\[\]]+):(\d+(?:-\d+)?)->(\d+(?:-\d+)?)/(tcp|udp)$`)

func ParsePortBindings(raw string) []PortBinding {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []PortBinding
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		m := rePortMapping.FindStringSubmatch(part)
		if len(m) != 5 {
			continue
		}
		hostIP, hostPort, containerPort, proto := m[1], m[2], m[3], m[4]
		if hostIP == "::" || hostIP == "[::]" {
			continue
		}
		displayHost := hostIP
		switch hostIP {
		case "0.0.0.0", "*":
			displayHost = "127.0.0.1"
		case "::1":
			displayHost = "[::1]"
		}
		key := displayHost + ":" + hostPort + "/" + proto
		if seen[key] {
			continue
		}
		seen[key] = true
		scheme, isHTTP := httpSchemeForPort(hostPort, containerPort)
		if proto != "tcp" || strings.Contains(hostPort, "-") {
			isHTTP = false
		}
		var url string
		if isHTTP {
			url = scheme + "://" + displayHost + ":" + hostPort
		}
		out = append(out, PortBinding{
			Display:       hostPort + "/" + proto,
			URL:           url,
			CopyVal:       displayHost + ":" + hostPort,
			IsHTTP:        isHTTP,
			ContainerPort: containerPort,
		})
	}
	return out
}

func httpSchemeForPort(hostPort, containerPort string) (string, bool) {
	if hostPort == "" || strings.Contains(hostPort, "-") || strings.Contains(containerPort, "-") {
		return "", false
	}
	n, err := strconv.Atoi(hostPort)
	if err != nil || n < 1 || n > 65535 {
		return "", false
	}
	for _, p := range []string{containerPort, hostPort} {
		switch p {
		case "443", "4443", "7443", "8443", "9443":
			return "https", true
		case "20", "21", "22", "23", "25", "53", "110", "143", "465", "587", "993", "995",
			"1080", "1081", "1433", "1521", "2181", "2375", "2376", "3306", "3307", "3389",
			"4222", "5432", "5433", "5672", "6379", "6380", "9042", "9092", "11211",
			"27017", "27018", "27019":
			return "", false
		}
	}
	return "http", true
}

func extractComposeProject(labels string) string {
	for _, kv := range strings.Split(labels, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok && k == "com.docker.compose.project" {
			return v
		}
	}
	return ""
}

const (
	statsCacheTTL   = 15 * time.Second
	composeCacheTTL = 12 * time.Second
	volDFCacheTTL   = 60 * time.Second
)

type statsCacheEntry struct {
	stats      map[string]dockerStatRow
	at         time.Time
	refreshing bool
}

type composeCacheEntry struct {
	projects []ComposeProject
	at       time.Time
}

type volDFCacheEntry struct {
	sizes      map[string]string
	links      map[string]int
	at         time.Time
	refreshing bool
	done       chan struct{}
}

type composeFlightCall struct {
	wg       sync.WaitGroup
	projects []ComposeProject
	err      error
}

var (
	dockerCacheMu sync.Mutex
	statsCache    = map[string]*statsCacheEntry{}
	composeCache  = map[string]composeCacheEntry{}
	composeFlight = map[string]*composeFlightCall{}
	volDFCache    = map[string]*volDFCacheEntry{}
)

// InvalidateDockerCaches clears cached Compose, volume df, setup status, and stats data
// for the given distro (or all distros if distro == "").
func InvalidateDockerCaches(distro string) {
	invalidateSetupStatusCache(distro)
	dockerCacheMu.Lock()
	if distro == "" {
		statsCache = map[string]*statsCacheEntry{}
		composeCache = map[string]composeCacheEntry{}
		volDFCache = map[string]*volDFCacheEntry{}
	} else {
		delete(statsCache, distro)
		delete(volDFCache, distro)
		prefix := distro + "\x00"
		for k := range composeCache {
			if strings.HasPrefix(k, prefix) {
				delete(composeCache, k)
			}
		}
	}
	dockerCacheMu.Unlock()
}

func parseDockerStats(raw string) map[string]dockerStatRow {
	statsMap := map[string]dockerStatRow{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var st dockerStatRow
		if json.Unmarshal([]byte(line), &st) == nil && st.Name != "" {
			statsMap[st.Name] = st
		}
	}
	return statsMap
}

func triggerStatsRefresh(distro string) {
	dockerCacheMu.Lock()
	ent := statsCache[distro]
	if ent == nil {
		ent = &statsCacheEntry{}
		statsCache[distro] = ent
	}
	if ent.refreshing {
		dockerCacheMu.Unlock()
		return
	}
	ent.refreshing = true
	dockerCacheMu.Unlock()

	go func() {
		ctxBg, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		out, err := wsl.RunDistro(ctxBg, distro, 8*time.Second, "docker", "stats", "--no-stream", "--format", "{{json .}}")

		dockerCacheMu.Lock()
		cur := statsCache[distro]
		if cur == nil {
			cur = &statsCacheEntry{}
			statsCache[distro] = cur
		}
		if err == nil {
			cur.stats = parseDockerStats(out)
			cur.at = time.Now()
		}
		cur.refreshing = false
		dockerCacheMu.Unlock()
	}()
}

func ListContainers(ctx context.Context, distro string) ([]ContainerInfo, error) {
	psOut, psErr := wsl.RunDistro(ctx, distro, 8*time.Second, "docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}")
	if psErr != nil {
		return nil, psErr
	}

	var rows []dockerPSRow
	hasRunning := false
	for _, line := range strings.Split(strings.TrimSpace(psOut), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row dockerPSRow
		if json.Unmarshal([]byte(line), &row) == nil {
			if row.State == "running" {
				hasRunning = true
			}
			rows = append(rows, row)
		}
	}

	var statsMap map[string]dockerStatRow
	if hasRunning {
		dockerCacheMu.Lock()
		ent := statsCache[distro]
		var needRefresh bool
		if ent != nil && ent.stats != nil {
			statsMap = ent.stats
			needRefresh = time.Since(ent.at) >= statsCacheTTL && !ent.refreshing
		} else {
			needRefresh = ent == nil || !ent.refreshing
		}
		dockerCacheMu.Unlock()
		if needRefresh {
			triggerStatsRefresh(distro)
		}
	} else {
		dockerCacheMu.Lock()
		delete(statsCache, distro)
		dockerCacheMu.Unlock()
	}

	var list []ContainerInfo
	for _, row := range rows {
		shortID := row.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		st := statsMap[row.Names]
		list = append(list, ContainerInfo{
			ID:      row.ID,
			ShortID: shortID,
			Name:    row.Names,
			Image:   row.Image,
			State:   row.State,
			Status:  row.Status,
			Ports:   ParsePortBindings(row.Ports),
			CPUPerc: st.CPUPerc,
			MemUse:  st.MemUsage,
			MemPerc: st.MemPerc,
			Project: extractComposeProject(row.Labels),
		})
	}
	return list, nil
}

func ContainerAction(ctx context.Context, distro, id, action string, force bool) (string, error) {
	if !security.IsValidContainerRef(id) {
		return "", errors.New("invalid container identifier")
	}
	var (
		out string
		err error
	)
	switch action {
	case "start", "stop", "restart":
		out, err = wsl.RunDistro(ctx, distro, 30*time.Second, "docker", action, id)
	case "remove":
		if force {
			out, err = wsl.RunDistro(ctx, distro, 30*time.Second, "docker", "rm", "-f", id)
		} else {
			out, err = wsl.RunDistro(ctx, distro, 30*time.Second, "docker", "rm", id)
		}
	default:
		return "", errors.New("unsupported container action")
	}
	if err == nil {
		InvalidateDockerCaches(distro)
	}
	return out, err
}

func OpenContainerTerminal(distro, id string) error {
	if !security.IsValidDistroName(distro) || !security.IsValidContainerRef(id) {
		return errors.New("invalid distro or container identifier")
	}
	wslExe := wsl.System32Exe("wsl.exe")
	shellCmd := "command -v bash >/dev/null 2>&1 && exec bash || exec sh"
	if wtExe, ok := wsl.WindowsTerminalExe(); ok {
		return exec.Command(wtExe, wslExe, "-d", distro, "--exec", "docker", "exec", "-it", id, "sh", "-c", shellCmd).Start()
	}
	return exec.Command(wslExe, "-d", distro, "--exec", "docker", "exec", "-it", id, "sh", "-c", shellCmd).Start()
}

const maxLogSnapshotBytes = 4 * 1024 * 1024

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = c.buf.Write(p[:rem])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

func GetLogs(ctx context.Context, distro, id string, tail int) (string, error) {
	if !security.IsValidDistroName(distro) || !security.IsValidContainerRef(id) {
		return "", errors.New("invalid distro or container identifier")
	}
	if tail <= 0 || tail > 5000 {
		tail = 300
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := wsl.NewHiddenCmd(cctx, "wsl.exe", "-d", distro, "--exec", "docker", "logs", "--tail", fmt.Sprintf("%d", tail), id)
	outBuf := &cappedBuffer{max: maxLogSnapshotBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	err := cmd.Run()
	return wsl.CleanWSLText(outBuf.buf.String()), err
}

func StreamLogs(w http.ResponseWriter, r *http.Request, distro, id string, tail int) {
	if !security.IsValidDistroName(distro) || !security.IsValidContainerRef(id) {
		security.WriteError(w, http.StatusBadRequest, "invalid distro or container identifier")
		return
	}
	if tail <= 0 || tail > 2000 {
		tail = 100
	}
	StreamCommandSSE(w, r, "wsl.exe", "-d", distro, "--exec", "docker", "logs", "-f", "--tail", fmt.Sprintf("%d", tail), id)
}

func ExpandComposeRoot(root, homeDir string) string {
	r := strings.TrimSpace(root)
	if r == "~" {
		return homeDir
	}
	if strings.HasPrefix(r, "~/") {
		return strings.TrimRight(homeDir, "/") + "/" + strings.TrimPrefix(r, "~/")
	}
	return r
}

const composeScanScript = `for item in "$@"; do
  idx="${item%%:*}"
  root="${item#*:}"
  if [ -d "$root" ]; then
    for d in "$root"/*; do
      [ -d "$d" ] && [ ! -L "$d" ] || continue
      name=$(basename "$d")
      cf=""
      if [ -f "$d/docker-compose.yml" ] && [ ! -L "$d/docker-compose.yml" ]; then cf="docker-compose.yml"
      elif [ -f "$d/compose.yaml" ] && [ ! -L "$d/compose.yaml" ]; then cf="compose.yaml"
      elif [ -f "$d/compose.yml" ] && [ ! -L "$d/compose.yml" ]; then cf="compose.yml"
      fi
      [ -n "$cf" ] || continue
      has_env=0
      [ -f "$d/.env" ] && has_env=1
      printf '%s|%s|%s|%s|%s\n' "$idx" "$name" "$cf" "$has_env" "$d/$cf"
    done
  fi
done
`

type composeLSRow struct {
	Name        string `json:"Name"`
	Status      string `json:"Status"`
	ConfigFiles string `json:"ConfigFiles"`
}

var reExternalComposeBase = regexp.MustCompile(`^(docker-)?compose([._-][a-z0-9._-]+)?\.ya?ml$`)

func isSafeComposeFilePath(p string) bool {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, "\x00\r\n") {
		return false
	}
	lower := strings.ToLower(p)
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

func isSafeExternalComposeFilePath(p string) bool {
	if !isSafeComposeFilePath(p) {
		return false
	}
	base := strings.ToLower(path.Base(strings.TrimSpace(p)))
	return reExternalComposeBase.MatchString(base)
}

func ListComposeProjects(ctx context.Context, distro, homeDir string, roots []string) ([]ComposeProject, error) {
	cacheKey := distro + "\x00" + homeDir + "\x00" + strings.Join(roots, "\x00")
	dockerCacheMu.Lock()
	if ent, ok := composeCache[cacheKey]; ok && time.Since(ent.at) < composeCacheTTL {
		cp := append([]ComposeProject(nil), ent.projects...)
		dockerCacheMu.Unlock()
		return cp, nil
	}
	if fc, ok := composeFlight[cacheKey]; ok {
		dockerCacheMu.Unlock()
		fc.wg.Wait()
		if fc.err != nil {
			return nil, fc.err
		}
		return append([]ComposeProject(nil), fc.projects...), nil
	}
	fc := &composeFlightCall{}
	fc.wg.Add(1)
	composeFlight[cacheKey] = fc
	dockerCacheMu.Unlock()

	defer func() {
		fc.wg.Done()
		dockerCacheMu.Lock()
		delete(composeFlight, cacheKey)
		dockerCacheMu.Unlock()
	}()

	shArgs := []string{"sh", "-s", "--"}
	for idx, r := range roots {
		if !security.IsValidComposeRootPath(r) {
			continue
		}
		expanded := ExpandComposeRoot(r, homeDir)
		shArgs = append(shArgs, fmt.Sprintf("%d:%s", idx, expanded))
	}

	var (
		scanOut, lsOut string
		scanErr        error
		wg             sync.WaitGroup
	)
	if len(shArgs) > 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			scanOut, scanErr = wsl.RunDistroStdin(ctx, distro, false, 6*time.Second, composeScanScript, shArgs...)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		lsOut, _ = wsl.RunDistro(ctx, distro, 6*time.Second, "docker", "compose", "ls", "-a", "--format", "json")
	}()
	wg.Wait()
	if scanErr != nil {
		fc.err = scanErr
		return nil, scanErr
	}

	var lsRows []composeLSRow
	_ = json.Unmarshal([]byte(strings.TrimSpace(lsOut)), &lsRows)
	projects := buildComposeProjects(scanOut, roots, lsRows)
	fc.projects = projects
	dockerCacheMu.Lock()
	composeCache[cacheKey] = composeCacheEntry{projects: append([]ComposeProject(nil), projects...), at: time.Now()}
	dockerCacheMu.Unlock()
	return projects, nil
}

var reComposeFlagName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func normalizeComposeProjectName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return strings.TrimLeft(b.String(), "_-")
}

func buildComposeProjects(scanOut string, roots []string, lsRows []composeLSRow) []ComposeProject {
	statusByFile := map[string]string{}
	lsNameByFile := map[string]string{}
	statusByName := map[string]string{}
	configKnownForName := map[string]bool{}
	for _, r := range lsRows {
		statusByName[r.Name] = r.Status
		if strings.TrimSpace(r.ConfigFiles) != "" {
			configKnownForName[r.Name] = true
			for _, cf := range strings.Split(r.ConfigFiles, ",") {
				trimmedCF := strings.TrimSpace(cf)
				statusByFile[trimmedCF] = r.Status
				if lsNameByFile[trimmedCF] == "" {
					lsNameByFile[trimmedCF] = r.Name
				}
			}
		}
	}

	var projects []ComposeProject
	seenName := map[string]bool{}
	seenFile := map[string]bool{}

	for _, line := range strings.Split(strings.TrimSpace(scanOut), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) != 5 {
			continue
		}
		idx, _ := strconv.Atoi(parts[0])
		name, cf, hasEnv, fullPath := parts[1], parts[2], parts[3] == "1", parts[4]
		if !security.IsValidProjectName(name) || !isSafeComposeFilePath(fullPath) {
			continue
		}
		st := statusByFile[fullPath]
		composeName := lsNameByFile[fullPath]
		if st == "" {
			// Only fall back to name matching when docker compose ls had no ConfigFiles path
			// for that stack, preventing cross-hijack of unrelated same-named stacks elsewhere.
			if s, ok := statusByName[name]; ok && !configKnownForName[name] {
				st = s
				composeName = name
			} else if norm := normalizeComposeProjectName(name); norm != "" {
				if s, ok := statusByName[norm]; ok && !configKnownForName[norm] {
					st = s
					composeName = norm
				}
			}
		}
		if st == "" {
			st = "stopped"
		}
		running := strings.Contains(strings.ToLower(st), "running")
		rootLabel := ""
		if idx >= 0 && idx < len(roots) {
			rootLabel = roots[idx]
		}
		if composeName != "" {
			seenName[composeName] = true
		} else {
			seenName[name] = true
		}
		seenFile[fullPath] = true
		projects = append(projects, ComposeProject{
			ID:          fmt.Sprintf("%d:%s", idx, name),
			Name:        name,
			ComposeName: composeName,
			Root:        rootLabel,
			RootIndex:   idx,
			ComposeFile: cf,
			FullPath:    fullPath,
			HasEnv:      hasEnv,
			Status:      st,
			Running:     running,
		})
	}

	for _, r := range lsRows {
		if !security.IsValidProjectName(r.Name) {
			continue
		}
		firstCF := ""
		if r.ConfigFiles != "" {
			firstCF = strings.TrimSpace(strings.Split(r.ConfigFiles, ",")[0])
		}
		if !isSafeExternalComposeFilePath(firstCF) || seenFile[firstCF] || (seenName[r.Name] && firstCF == "") {
			continue
		}
		seenName[r.Name] = true
		seenFile[firstCF] = true
		rootDir := path.Dir(firstCF)
		if rootDir == "" || rootDir == "." {
			rootDir = "外部项目"
		}
		projects = append(projects, ComposeProject{
			ID:          "ext:" + r.Name,
			Name:        r.Name,
			ComposeName: r.Name,
			Root:        rootDir,
			RootIndex:   9999,
			ComposeFile: path.Base(firstCF),
			FullPath:    firstCF,
			Status:      r.Status,
			Running:     strings.Contains(strings.ToLower(r.Status), "running"),
			External:    true,
		})
	}

	sort.Slice(projects, func(i, j int) bool {
		if projects[i].RootIndex != projects[j].RootIndex {
			return projects[i].RootIndex < projects[j].RootIndex
		}
		return projects[i].Name < projects[j].Name
	})
	return projects
}

func ResolveComposeProject(ctx context.Context, distro, homeDir string, roots []string, idOrName string) (ComposeProject, error) {
	projects, err := ListComposeProjects(ctx, distro, homeDir, roots)
	if err != nil {
		return ComposeProject{}, err
	}
	for _, p := range projects {
		if p.ID == idOrName || p.Name == idOrName {
			return p, nil
		}
	}
	return ComposeProject{}, fmt.Errorf("compose project %q not found", idOrName)
}

const (
	readComposeFileScript  = `if [ -L "$1" ] || [ ! -f "$1" ]; then echo "拒绝读取符号链接或非常规文件" >&2; exit 1; fi; sz=$(wc -c < "$1" 2>/dev/null || echo 0); if [ "$sz" -gt 1048576 ]; then echo "配置文件超过 1 MiB 上限" >&2; exit 1; fi; cat -- "$1"`
	atomicWriteComposeFile = `set -e; target="$1"; if [ -L "$target" ]; then echo "拒绝写入符号链接文件" >&2; exit 1; fi; tmp="${target}.tmp.$$"; trap 'rm -f "$tmp"' EXIT; cat > "$tmp"; mv -f "$tmp" "$target"; trap - EXIT`
)

func ReadComposeFile(ctx context.Context, distro, homeDir string, roots []string, id string) (ComposeProject, string, error) {
	proj, err := ResolveComposeProject(ctx, distro, homeDir, roots, id)
	if err != nil {
		return ComposeProject{}, "", err
	}
	if !isSafeComposeFilePath(proj.FullPath) || (proj.External && !isSafeExternalComposeFilePath(proj.FullPath)) {
		return ComposeProject{}, "", errors.New("unsafe compose file path")
	}
	content, err := wsl.RunDistro(ctx, distro, 5*time.Second, "sh", "-c", readComposeFileScript, "sh", proj.FullPath)
	return proj, content, err
}

func writeComposeFileAtomic(ctx context.Context, distro, targetPath, normalized string) error {
	_, err := wsl.RunDistroStdin(ctx, distro, false, 6*time.Second, normalized, "sh", "-c", atomicWriteComposeFile, "sh", targetPath)
	return err
}

func validateComposeYAML(ctx context.Context, distro, projectDir, content string) (string, error) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if strings.TrimSpace(normalized) == "" {
		return "", errors.New("compose YAML content cannot be empty")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := []string{"-d", distro, "--exec", "docker", "compose"}
	if projectDir != "" {
		args = append(args, "--project-directory", projectDir)
	}
	args = append(args, "-f", "-", "config", "-q")
	cmd := wsl.NewHiddenCmd(cctx, "wsl.exe", args...)
	cmd.Stdin = strings.NewReader(normalized)
	out, err := cmd.CombinedOutput()
	msg := strings.TrimSpace(wsl.CleanWSLText(string(out)))
	if err != nil {
		if msg == "" {
			msg = err.Error()
		}
		return msg, errors.New(msg)
	}
	return "配置校验通过", nil
}

func SaveComposeFile(ctx context.Context, distro, homeDir string, roots []string, id, content string, validateOnly bool) (string, error) {
	proj, err := ResolveComposeProject(ctx, distro, homeDir, roots, id)
	if err != nil {
		return "", err
	}
	if !isSafeComposeFilePath(proj.FullPath) {
		return "", errors.New("unsafe compose file path")
	}
	if proj.External && !validateOnly {
		return "", errors.New("外部 Compose 项目为只读，如需编辑请先将其所在目录添加到设置中的 Compose 扫描目录")
	}
	projectDir := strings.TrimSuffix(proj.FullPath, "/"+proj.ComposeFile)
	msg, err := validateComposeYAML(ctx, distro, projectDir, content)
	if err != nil || validateOnly {
		return msg, err
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasSuffix(normalized, "\n") {
		normalized += "\n"
	}
	if err := writeComposeFileAtomic(ctx, distro, proj.FullPath, normalized); err != nil {
		return strings.TrimSpace(err.Error()), err
	}
	InvalidateDockerCaches(distro)
	return "已保存并通过配置校验", nil
}

func CreateComposeProject(ctx context.Context, distro, homeDir string, roots []string, rootIdx int, name, content string) error {
	if !security.IsValidProjectName(name) {
		return errors.New("项目名仅允许字母、数字、点号、中划线和下划线")
	}
	if rootIdx < 0 || rootIdx >= len(roots) {
		return errors.New("无效的 Compose 根目录索引")
	}
	base := ExpandComposeRoot(roots[rootIdx], homeDir)
	projDir := strings.TrimRight(base, "/") + "/" + name
	if _, err := wsl.RunDistro(ctx, distro, 4*time.Second, "test", "!", "-e", projDir); err != nil {
		return fmt.Errorf("项目 %q 已存在", name)
	}
	if _, err := wsl.RunDistro(ctx, distro, 4*time.Second, "mkdir", "-p", projDir); err != nil {
		return err
	}
	if _, err := validateComposeYAML(ctx, distro, projDir, content); err != nil {
		_, _ = wsl.RunDistro(ctx, distro, 4*time.Second, "rmdir", projDir)
		return err
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasSuffix(normalized, "\n") {
		normalized += "\n"
	}
	err := writeComposeFileAtomic(ctx, distro, projDir+"/docker-compose.yml", normalized)
	if err == nil {
		InvalidateDockerCaches(distro)
	}
	return err
}

func StreamComposeAction(w http.ResponseWriter, r *http.Request, distro, homeDir string, roots []string, id, action string) {
	proj, err := ResolveComposeProject(r.Context(), distro, homeDir, roots, id)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	composeArgs := []string{"docker", "compose"}
	projectDir := path.Dir(proj.FullPath)
	if !proj.External && projectDir != "" && strings.HasPrefix(projectDir, "/") {
		composeArgs = append(composeArgs, "--project-directory", projectDir)
	}
	if proj.External {
		pName := proj.ComposeName
		if pName == "" {
			pName = proj.Name
		}
		if !reComposeFlagName.MatchString(pName) {
			security.WriteError(w, http.StatusBadRequest, "invalid external compose project name")
			return
		}
		composeArgs = append(composeArgs, "-p", pName)
	} else if proj.ComposeName != "" && reComposeFlagName.MatchString(proj.ComposeName) {
		composeArgs = append(composeArgs, "-p", proj.ComposeName)
	}
	composeArgs = append(composeArgs, "-f", proj.FullPath)
	switch action {
	case "up":
		composeArgs = append(composeArgs, "up", "-d")
	case "down":
		composeArgs = append(composeArgs, "down")
	case "restart":
		composeArgs = append(composeArgs, "restart")
	case "pull":
		composeArgs = append(composeArgs, "pull")
	default:
		security.WriteError(w, http.StatusBadRequest, "unsupported compose action")
		return
	}
	args := append([]string{"-d", distro, "--exec"}, composeArgs...)
	finalize := func(ok bool) (string, bool) {
		InvalidateDockerCaches(distro)
		return "", ok
	}
	StreamCommandSSEWithFinalize(w, r, "", finalize, "wsl.exe", args...)
}

type dockerImageRow struct {
	ID           string `json:"ID"`
	Repository   string `json:"Repository"`
	Tag          string `json:"Tag"`
	Size         string `json:"Size"`
	CreatedSince string `json:"CreatedSince"`
}

func shortImageID(id string) string {
	id = strings.TrimPrefix(strings.TrimSpace(id), "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func ListImages(ctx context.Context, distro string) ([]ImageInfo, error) {
	const script = `docker images --no-trunc --format '{{json .}}' && printf '===PS===\n' && docker ps -a --no-trunc --format '{{.Image}}'`
	out, err := wsl.RunDistro(ctx, distro, 8*time.Second, "sh", "-c", script)
	if err != nil {
		return nil, err
	}
	imgOut, psOut, _ := strings.Cut(out, "===PS===")

	usedImages := map[string]bool{}
	for _, ln := range strings.Split(strings.TrimSpace(psOut), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			usedImages[ln] = true
			if sid := shortImageID(ln); sid != "" {
				usedImages[sid] = true
			}
		}
	}

	var list []ImageInfo
	for _, line := range strings.Split(strings.TrimSpace(imgOut), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r dockerImageRow
		if json.Unmarshal([]byte(line), &r) != nil {
			continue
		}
		ref := r.Repository + ":" + r.Tag
		sid := shortImageID(r.ID)
		inUse := usedImages[ref] || usedImages[r.ID] || (sid != "" && usedImages[sid]) ||
			(r.Tag == "latest" && usedImages[r.Repository])
		displayID := sid
		if displayID == "" {
			displayID = r.ID
		}
		list = append(list, ImageInfo{
			ID:         displayID,
			Repository: r.Repository,
			Tag:        r.Tag,
			Size:       r.Size,
			Created:    r.CreatedSince,
			InUse:      inUse,
		})
	}
	return list, nil
}

func StreamPullImage(w http.ResponseWriter, r *http.Request, distro, ref string) {
	if !security.IsValidDistroName(distro) || !security.IsValidImageRef(ref) {
		security.WriteError(w, http.StatusBadRequest, "invalid distro or image reference")
		return
	}
	finalize := func(ok bool) (string, bool) {
		if ok {
			InvalidateDockerCaches(distro)
		}
		return "", ok
	}
	StreamCommandSSEWithFinalize(w, r, "", finalize, "wsl.exe", "-d", distro, "--exec", "docker", "pull", ref)
}

func RemoveImage(ctx context.Context, distro, id string, force bool) (string, error) {
	if !security.IsValidImageRef(id) {
		return "", errors.New("invalid image id or ref")
	}
	var (
		out string
		err error
	)
	if force {
		out, err = wsl.RunDistro(ctx, distro, 20*time.Second, "docker", "rmi", "-f", id)
	} else {
		out, err = wsl.RunDistro(ctx, distro, 20*time.Second, "docker", "rmi", id)
	}
	if err == nil {
		InvalidateDockerCaches(distro)
	}
	return out, err
}

func ActiveContainersUsingVolume(ctx context.Context, distro, volumeName string) ([]string, error) {
	if !security.IsValidVolumeName(volumeName) {
		return nil, errors.New("invalid volume name")
	}
	out, err := wsl.RunDistro(ctx, distro, 5*time.Second, "docker", "ps", "--filter", "volume="+volumeName, "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		if n := strings.TrimSpace(ln); n != "" {
			names = append(names, n)
		}
	}
	return names, nil
}

// InspectSafeVolumeMountpoint verifies the target Docker volume is a standard
// Docker-managed local volume (never a bind mount or remote driver) before clearing/extracting.
func InspectSafeVolumeMountpoint(ctx context.Context, distro, volumeName string) (string, error) {
	if !security.IsValidVolumeName(volumeName) {
		return "", errors.New("invalid volume name")
	}
	out, err := wsl.RunDistro(ctx, distro, 5*time.Second, "docker", "volume", "inspect", "--format", "{{json .}}", volumeName)
	if err != nil {
		return "", fmt.Errorf("无法检查目标数据卷详情: %w", err)
	}
	return parseSafeVolumeMountpoint(out, volumeName)
}

func parseSafeVolumeMountpoint(rawJSON, expectedName string) (string, error) {
	trimmed := strings.TrimSpace(wsl.CleanWSLText(rawJSON))
	if trimmed == "" {
		return "", errors.New("无法获取目标卷挂载路径")
	}
	type volInspect struct {
		Name       string            `json:"Name"`
		Driver     string            `json:"Driver"`
		Mountpoint string            `json:"Mountpoint"`
		Options    map[string]string `json:"Options"`
	}
	var vi volInspect
	if strings.HasPrefix(trimmed, "[") {
		var list []volInspect
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil || len(list) == 0 {
			return "", errors.New("目标卷元数据解析失败")
		}
		vi = list[0]
	} else {
		if err := json.Unmarshal([]byte(trimmed), &vi); err != nil {
			return "", errors.New("目标卷元数据解析失败")
		}
	}
	if vi.Name != "" && vi.Name != expectedName {
		return "", errors.New("目标卷名称与预期不符")
	}
	if vi.Driver != "local" {
		return "", fmt.Errorf("拒绝覆盖非 local 驱动数据卷 (%q)", vi.Driver)
	}
	if vi.Options["device"] != "" || vi.Options["type"] != "" || vi.Options["o"] != "" {
		return "", errors.New("拒绝覆盖 bind/自定义设备挂载型数据卷，以防误删宿主机或外部目录")
	}
	mp := strings.TrimSpace(vi.Mountpoint)
	if !strings.HasPrefix(mp, "/") || strings.Contains(mp, "..") || strings.ContainsAny(mp, " \t\r\n") || !strings.HasSuffix(mp, "/volumes/"+expectedName+"/_data") {
		return "", errors.New("目标卷挂载路径异常")
	}
	return mp, nil
}

func triggerVolDFRefresh(distro string) <-chan struct{} {
	dockerCacheMu.Lock()
	ent := volDFCache[distro]
	if ent == nil {
		ent = &volDFCacheEntry{}
		volDFCache[distro] = ent
	}
	if ent.refreshing && ent.done != nil {
		ch := ent.done
		dockerCacheMu.Unlock()
		return ch
	}
	ent.refreshing = true
	ch := make(chan struct{})
	ent.done = ch
	dockerCacheMu.Unlock()

	go func() {
		defer close(ch)
		ctxBg, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		dfOut, dfErr := wsl.RunDistro(ctxBg, distro, 10*time.Second, "docker", "system", "df", "-v", "--format", "{{json .Volumes}}")
		var dfSizes map[string]string
		var dfLinks map[string]int
		if dfErr == nil {
			dfSizes, dfLinks = parseVolumeDFJSON(dfOut)
			if dfSizes == nil {
				dfSizes, dfLinks = parseVolumeDF(dfOut)
			}
		}

		dockerCacheMu.Lock()
		cur := volDFCache[distro]
		if cur == nil {
			cur = &volDFCacheEntry{}
			volDFCache[distro] = cur
		}
		if dfErr == nil && dfSizes != nil {
			cur.sizes = dfSizes
			cur.links = dfLinks
			cur.at = time.Now()
		}
		cur.refreshing = false
		dockerCacheMu.Unlock()
	}()
	return ch
}

func ListVolumes(ctx context.Context, distro string) ([]VolumeInfo, error) {
	type volLSRow struct {
		Name       string `json:"Name"`
		Driver     string `json:"Driver"`
		Mountpoint string `json:"Mountpoint"`
	}

	dockerCacheMu.Lock()
	dfEnt, hasDF := volDFCache[distro]
	hasValidSizes := hasDF && dfEnt.sizes != nil
	needDF := !hasValidSizes || time.Since(dfEnt.at) >= volDFCacheTTL
	dockerCacheMu.Unlock()

	var dfDone <-chan struct{}
	if needDF {
		dfDone = triggerVolDFRefresh(distro)
	}

	lsOut, lsErr := wsl.RunDistro(ctx, distro, 6*time.Second, "docker", "volume", "ls", "--format", "{{json .}}")
	if lsErr != nil {
		return nil, lsErr
	}

	if !hasValidSizes && dfDone != nil {
		// On cold start, wait briefly for volume df without letting huge filesystems stall the API.
		timer := time.NewTimer(1500 * time.Millisecond)
		select {
		case <-dfDone:
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
	}

	dockerCacheMu.Lock()
	var dfSizes map[string]string
	var dfLinks map[string]int
	if ent := volDFCache[distro]; ent != nil && ent.sizes != nil {
		dfSizes = ent.sizes
		dfLinks = ent.links
	}
	dockerCacheMu.Unlock()

	var vols []VolumeInfo
	for _, line := range strings.Split(strings.TrimSpace(lsOut), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r volLSRow
		if json.Unmarshal([]byte(line), &r) != nil {
			continue
		}
		vols = append(vols, VolumeInfo{
			Name:       r.Name,
			Driver:     r.Driver,
			Mountpoint: r.Mountpoint,
			Size:       dfSizes[r.Name],
			Links:      dfLinks[r.Name],
		})
	}
	return vols, nil
}

func parseVolumeDFJSON(raw string) (map[string]string, map[string]int) {
	trimmed := strings.TrimSpace(wsl.CleanWSLText(raw))
	if !strings.HasPrefix(trimmed, "[") {
		return nil, nil
	}
	var rows []struct {
		Name  string `json:"Name"`
		Size  string `json:"Size"`
		Links string `json:"Links"`
	}
	if json.Unmarshal([]byte(trimmed), &rows) != nil {
		return nil, nil
	}
	sizes := make(map[string]string, len(rows))
	links := make(map[string]int, len(rows))
	for _, r := range rows {
		if r.Name == "" {
			continue
		}
		sizes[r.Name] = r.Size
		links[r.Name], _ = strconv.Atoi(strings.TrimSpace(r.Links))
	}
	return sizes, links
}

func parseVolumeDF(raw string) (map[string]string, map[string]int) {
	sizes := map[string]string{}
	links := map[string]int{}
	inVols := false
	for _, line := range strings.Split(wsl.CleanWSLText(raw), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "Local Volumes space usage:") {
			inVols = true
			continue
		}
		if inVols && (strings.HasPrefix(t, "Build cache usage:") || strings.HasPrefix(t, "Images space usage:")) {
			break
		}
		if !inVols || t == "" || strings.HasPrefix(t, "VOLUME NAME") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) >= 3 {
			name := fields[0]
			lnk, _ := strconv.Atoi(fields[1])
			sizes[name] = fields[2]
			links[name] = lnk
		}
	}
	return sizes, links
}

func RemoveVolume(ctx context.Context, distro, name string) (string, error) {
	if !security.IsValidVolumeName(name) {
		return "", errors.New("invalid volume name")
	}
	out, err := wsl.RunDistro(ctx, distro, 15*time.Second, "docker", "volume", "rm", name)
	if err == nil {
		InvalidateDockerCaches(distro)
	}
	return out, err
}

func PruneSafe(ctx context.Context, distro string, danglingImages, buildCache bool) (string, error) {
	var logs []string
	if danglingImages {
		out, err := wsl.RunDistro(ctx, distro, 30*time.Second, "docker", "image", "prune", "-f")
		logs = append(logs, "[image prune]\n"+out)
		if err != nil {
			return strings.Join(logs, "\n"), err
		}
	}
	if buildCache {
		out, err := wsl.RunDistro(ctx, distro, 30*time.Second, "docker", "builder", "prune", "-f")
		logs = append(logs, "[builder prune]\n"+out)
		if err != nil {
			return strings.Join(logs, "\n"), err
		}
	}
	if len(logs) == 0 {
		return "未选择任何清理项", nil
	}
	InvalidateDockerCaches(distro)
	return strings.Join(logs, "\n\n"), nil
}

func StreamCommandSSE(w http.ResponseWriter, r *http.Request, name string, args ...string) {
	StreamCommandSSEWithHooks(w, r, "", nil, name, args...)
}

func StreamCommandSSEWithHooks(w http.ResponseWriter, r *http.Request, introLine string, doneHintFn func() string, name string, args ...string) {
	var finalizeFn func(ok bool) (string, bool)
	if doneHintFn != nil {
		finalizeFn = func(ok bool) (string, bool) {
			if !ok {
				return "", false
			}
			return doneHintFn(), true
		}
	}
	StreamCommandSSEWithFinalize(w, r, introLine, finalizeFn, name, args...)
}

func StreamCommandSSEWithFinalize(w http.ResponseWriter, r *http.Request, introLine string, finalizeFn func(ok bool) (string, bool), name string, args ...string) {
	StreamCommandSSEWithStdin(w, r, nil, introLine, finalizeFn, name, args...)
}

func StreamCommandSSEWithStdin(w http.ResponseWriter, r *http.Request, stdin io.Reader, introLine string, finalizeFn func(ok bool) (string, bool), name string, args ...string) {
	StreamCommandSSEWithEnv(w, r, nil, stdin, introLine, finalizeFn, name, args...)
}

func StreamCommandSSEWithEnv(w http.ResponseWriter, r *http.Request, extraEnv []string, stdin io.Reader, introLine string, finalizeFn func(ok bool) (string, bool), name string, args ...string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		security.WriteError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	// Clear read deadline inherited from http.Server.ReadTimeout while applying
	// bounded write deadlines per flush so stalled clients cannot wedge taskBusy forever.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	var outBuf bytes.Buffer
	if introLine != "" {
		writeSSEFrame(&outBuf, "line", introLine)
		_, _ = w.Write(outBuf.Bytes())
		outBuf.Reset()
	}
	flusher.Flush()

	cmdCtx, cmdCancel := context.WithCancel(r.Context())
	defer cmdCancel()

	cmd := wsl.NewHiddenCmd(cmdCtx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(cmd.Env, extraEnv...)
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	pr, pw := io.Pipe()
	defer pr.Close()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		if finalizeFn != nil {
			_, _ = finalizeFn(false)
		}
		writeSSEFrame(&outBuf, "line", "启动失败: "+err.Error())
		writeSSEFrame(&outBuf, "done", `{"ok":false}`)
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, _ = w.Write(outBuf.Bytes())
		flusher.Flush()
		return
	}

	waitErrCh := make(chan error, 1)
	go func() {
		waitErrCh <- cmd.Wait()
		_ = pw.Close()
	}()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-cmdCtx.Done():
			_ = pr.Close()
			_ = pw.Close()
			if c, ok := stdin.(io.Closer); ok {
				_ = c.Close()
			}
		case <-done:
		}
	}()

	lineCh := make(chan string, 256)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer close(lineCh)
		readStreamLines(pr, 64*1024, func(line string) {
			cleaned := wsl.CleanWSLText(line)
			select {
			case lineCh <- cleaned:
			case <-cmdCtx.Done():
			}
		})
		// Always close read side immediately after reading stops so child writes cannot deadlock cmd.Wait.
		_ = pr.Close()
	}()

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	writeAndFlush := func() bool {
		if outBuf.Len() == 0 {
			return true
		}
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_, wErr := w.Write(outBuf.Bytes())
		if wErr == nil {
			flusher.Flush()
		}
		outBuf.Reset()
		if wErr != nil {
			cmdCancel()
			_ = pr.Close()
			_ = pw.Close()
			if c, ok := stdin.(io.Closer); ok {
				_ = c.Close()
			}
			return false
		}
		return true
	}

	writeFailed := false
streamLoop:
	for !writeFailed {
		select {
		case line, open := <-lineCh:
			if !open {
				break streamLoop
			}
			writeSSEFrame(&outBuf, "line", line)
			for n := 0; n < 63; n++ {
				select {
				case more, openMore := <-lineCh:
					if !openMore {
						if !writeAndFlush() {
							writeFailed = true
						}
						break streamLoop
					}
					writeSSEFrame(&outBuf, "line", more)
				default:
					n = 63
				}
			}
			if !writeAndFlush() {
				writeFailed = true
			}
		case <-heartbeat.C:
			outBuf.WriteString(": ping\n\n")
			if !writeAndFlush() {
				writeFailed = true
			}
		}
	}
	<-readDone

	waitErr := <-waitErrCh
	if writeFailed || r.Context().Err() != nil {
		if finalizeFn != nil {
			_, _ = finalizeFn(false)
		}
		return
	}
	exitOK := waitErr == nil
	var hint string
	if finalizeFn != nil {
		hint, exitOK = finalizeFn(exitOK)
	}
	if exitOK && strings.TrimSpace(hint) != "" {
		writeSSEFrame(&outBuf, "line", strings.TrimSpace(hint))
	}
	writeSSEFrame(&outBuf, "done", fmt.Sprintf(`{"ok":%t}`, exitOK))
	_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, _ = w.Write(outBuf.Bytes())
	flusher.Flush()
}

func readStreamLines(r io.Reader, maxChunk int, onLine func(string)) {
	if maxChunk <= 0 {
		maxChunk = 64 * 1024
	}
	tmp := make([]byte, 16*1024)
	var lineBuf []byte
	lastWasCR := false

	flushUTF8Chunk := func() {
		cut := len(lineBuf)
		// Avoid splitting a multi-byte UTF-8 sequence across chunks.
		for back := 1; back <= 3 && back <= len(lineBuf); back++ {
			pos := len(lineBuf) - back
			if utf8.RuneStart(lineBuf[pos]) {
				if !utf8.FullRune(lineBuf[pos:]) {
					cut = pos
				}
				break
			}
		}
		if cut == 0 {
			cut = len(lineBuf)
		}
		onLine(string(lineBuf[:cut]))
		rem := copy(lineBuf, lineBuf[cut:])
		lineBuf = lineBuf[:rem]
	}

	for {
		n, err := r.Read(tmp)
		for i := 0; i < n; i++ {
			b := tmp[i]
			switch b {
			case '\n':
				if lastWasCR {
					lastWasCR = false
					continue
				}
				onLine(string(lineBuf))
				lineBuf = lineBuf[:0]
			case '\r':
				onLine(string(lineBuf))
				lineBuf = lineBuf[:0]
				lastWasCR = true
			default:
				lastWasCR = false
				lineBuf = append(lineBuf, b)
				if len(lineBuf) >= maxChunk {
					flushUTF8Chunk()
				}
			}
		}
		if err != nil {
			if len(lineBuf) > 0 {
				onLine(string(lineBuf))
			}
			return
		}
	}
}

func writeSSEFrame(buf *bytes.Buffer, event, data string) {
	if event != "" {
		buf.WriteString("event: ")
		buf.WriteString(event)
		buf.WriteByte('\n')
	}
	if data == "" {
		buf.WriteString("data: \n\n")
		return
	}
	for {
		i := strings.IndexByte(data, '\n')
		buf.WriteString("data: ")
		if i < 0 {
			buf.WriteString(data)
			buf.WriteByte('\n')
			break
		}
		buf.WriteString(data[:i])
		buf.WriteByte('\n')
		data = data[i+1:]
	}
	buf.WriteByte('\n')
}

// CountRunningContainers queries `docker ps -q` inside distro so idle sleep guards
// can verify zero active containers before shutting down WSL.
func CountRunningContainers(ctx context.Context, distro string) (int, error) {
	out, err := wsl.RunDistro(ctx, distro, 5*time.Second, "docker", "ps", "-q")
	if err != nil {
		return 0, err
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count, nil
}
