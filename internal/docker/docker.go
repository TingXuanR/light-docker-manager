package docker

import (
	"bufio"
	"context"
	"light-docker-manager/internal/config"
	"light-docker-manager/internal/host"
	"light-docker-manager/internal/security"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

const maxStreamLineBytes = 64 * 1024

// PortBinding represents one published container port.
type PortBinding struct {
	HostIP        string `json:"hostIp"`
	HostPort      string `json:"hostPort"`
	ContainerPort string `json:"containerPort"`
	Protocol      string `json:"protocol"`
	URL           string `json:"url,omitempty"`
	CopyVal       string `json:"copyVal,omitempty"`
	IsHTTP        bool   `json:"isHttp"`
}

// ContainerInfo represents one container returned by `docker ps -a`.
type ContainerInfo struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	Image   string        `json:"image"`
	State   string        `json:"state"`
	Status  string        `json:"status"`
	Ports   string        `json:"ports"`
	Bindings []PortBinding `json:"bindings"`
	Project string        `json:"project"`
	Service string        `json:"service"`
	Created string        `json:"created"`
}

// ComposeProject represents a discovered Docker Compose directory or running Compose stack.
type ComposeProject struct {
	Name       string   `json:"name"`
	ConfigFile string   `json:"configFile"`
	WorkDir    string   `json:"workDir"`
	Status     string   `json:"status"`
	Running    int      `json:"running"`
	Total      int      `json:"total"`
	Services   []string `json:"services"`
}

// ImageInfo represents one local Docker image.
type ImageInfo struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Size       string `json:"size"`
	Created    string `json:"created"`
}

// VolumeInfo represents one Docker volume with optional usage count.
type VolumeInfo struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	Mountpoint string `json:"mountpoint"`
	Size       string `json:"size"`
	Links      int    `json:"links"`
}

// ParsePortBindings extracts structured port bindings from Docker CLI's Ports column.
func ParsePortBindings(raw string) []PortBinding {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []PortBinding
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		arrow := strings.Index(part, "->")
		if arrow == -1 {
			continue
		}
		hostSide := strings.TrimSpace(part[:arrow])
		contSide := strings.TrimSpace(part[arrow+2:])

		proto := "tcp"
		if slash := strings.LastIndex(contSide, "/"); slash != -1 {
			proto = contSide[slash+1:]
			contSide = contSide[:slash]
		}
		lastColon := strings.LastIndex(hostSide, ":")
		if lastColon == -1 {
			continue
		}
		hostIP := strings.Trim(hostSide[:lastColon], "[]")
		hostPort := hostSide[lastColon+1:]
		if hostIP == "" || hostIP == "::" || hostIP == "0.0.0.0" {
			hostIP = "127.0.0.1"
		}
		key := hostIP + ":" + hostPort + "->" + contSide + "/" + proto
		if seen[key] {
			continue
		}
		seen[key] = true
		scheme, isHTTP := httpSchemeForPort(hostPort, contSide)
		if proto != "tcp" || strings.Contains(hostPort, "-") {
			isHTTP = false
		}
		urlHost := hostIP
		if strings.Contains(urlHost, ":") {
			urlHost = "[" + urlHost + "]"
		}
		copyVal := urlHost + ":" + hostPort
		var urlStr string
		if isHTTP {
			urlStr = scheme + "://" + copyVal
		}
		out = append(out, PortBinding{
			HostIP:        hostIP,
			HostPort:      hostPort,
			ContainerPort: contSide,
			Protocol:      proto,
			URL:           urlStr,
			CopyVal:       copyVal,
			IsHTTP:        isHTTP,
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

// ListContainers lists all containers (running and stopped) in the selected Docker context.
func ListContainers(ctx context.Context, dockerCtx string) ([]ContainerInfo, error) {
	out, err := host.RunDocker(ctx, dockerCtx, 8*time.Second, "ps", "-a", "--no-trunc", "--format", "json")
	if err != nil {
		return nil, err
	}
	type rawRow struct {
		ID      string `json:"ID"`
		Names   string `json:"Names"`
		Image   string `json:"Image"`
		State   string `json:"State"`
		Status  string `json:"Status"`
		Ports   string `json:"Ports"`
		Labels  string `json:"Labels"`
		Created string `json:"CreatedAt"`
	}
	var list []ContainerInfo
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r rawRow
		if json.Unmarshal([]byte(line), &r) != nil {
			continue
		}
		shortID := r.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		proj, svc := extractComposeLabels(r.Labels)
		list = append(list, ContainerInfo{
			ID:       shortID,
			Name:     strings.TrimPrefix(r.Names, "/"),
			Image:    r.Image,
			State:    strings.ToLower(r.State),
			Status:   r.Status,
			Ports:    r.Ports,
			Bindings: ParsePortBindings(r.Ports),
			Project:  proj,
			Service:  svc,
			Created:  r.Created,
		})
	}
	sort.SliceStable(list, func(i, j int) bool {
		ri := list[i].State == "running"
		rj := list[j].State == "running"
		if ri != rj {
			return ri
		}
		return list[i].Name < list[j].Name
	})
	return list, nil
}

func extractComposeLabels(labels string) (string, string) {
	var proj, svc string
	for _, kv := range strings.Split(labels, ",") {
		if strings.HasPrefix(kv, "com.docker.compose.project=") {
			proj = strings.TrimPrefix(kv, "com.docker.compose.project=")
		} else if strings.HasPrefix(kv, "com.docker.compose.service=") {
			svc = strings.TrimPrefix(kv, "com.docker.compose.service=")
		}
	}
	return proj, svc
}

// ContainerAction performs start/stop/restart/rm on a validated container reference.
func ContainerAction(ctx context.Context, dockerCtx, containerRef, action string) error {
	if !security.IsValidContainerRef(containerRef) {
		return errors.New("无效的容器名称或 ID")
	}
	var args []string
	switch action {
	case "start", "stop", "restart":
		args = []string{action, "--", containerRef}
	case "rm":
		args = []string{"rm", "-f", "--", containerRef}
	default:
		return errors.New("不支持的容器操作")
	}
	_, err := host.RunDocker(ctx, dockerCtx, 20*time.Second, args...)
	host.InvalidateCaches()
	return err
}

// OpenContainerTerminal opens macOS Terminal.app attached to an interactive shell inside containerRef.
func OpenContainerTerminal(ctx context.Context, dockerCtx, containerRef string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("仅在 macOS 上支持拉起 Terminal.app 进入容器")
	}
	if !security.IsValidContainerRef(containerRef) {
		return errors.New("无效的容器名称或 ID")
	}
	if dockerCtx != "" && !security.IsValidContextName(dockerCtx) {
		return errors.New("无效的 Docker Context")
	}

	bin, _, ok := host.ResolveDockerBin()
	if !ok {
		return errors.New("未找到 docker 命令")
	}

	// Parameterized AppleScript avoids shell/AppleScript injection even for unusual paths.
	if dockerCtx != "" {
		script := `on run argv
	set dockerBin to item 1 of argv
	set ctxName to item 2 of argv
	set contRef to item 3 of argv
	set cmd to quoted form of dockerBin & " --context " & quoted form of ctxName & " exec -it " & quoted form of contRef & " /bin/sh -c 'command -v bash >/dev/null && exec bash || exec sh'"
	tell application "Terminal"
		activate
		do script cmd
	end tell
end run`
		return exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script, bin, dockerCtx, containerRef).Start()
	}

	script := `on run argv
	set dockerBin to item 1 of argv
	set contRef to item 2 of argv
	set cmd to quoted form of dockerBin & " exec -it " & quoted form of contRef & " /bin/sh -c 'command -v bash >/dev/null && exec bash || exec sh'"
	tell application "Terminal"
		activate
		do script cmd
	end tell
end run`
	return exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script, bin, containerRef).Start()
}

// GetLogs fetches recent logs for a container.
func GetLogs(ctx context.Context, dockerCtx, containerRef string, tail int) (string, error) {
	if !security.IsValidContainerRef(containerRef) {
		return "", errors.New("无效的容器名称或 ID")
	}
	if tail <= 0 || tail > 2000 {
		tail = 200
	}
	return host.RunDocker(ctx, dockerCtx, 8*time.Second, "logs", "--tail", strconv.Itoa(tail), "--", containerRef)
}

// StreamLogs streams container logs over SSE until client disconnects or container exits.
func StreamLogs(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, dockerCtx, containerRef string, tail int) {
	if !security.IsValidContainerRef(containerRef) {
		writeSSEFrame(w, flusher, "error", "无效的容器名称或 ID")
		return
	}
	if tail <= 0 || tail > 1000 {
		tail = 200
	}
	cmd := host.NewDockerCmd(ctx, dockerCtx, "logs", "-f", "--tail", strconv.Itoa(tail), "--", containerRef)
	StreamCommandSSE(ctx, w, flusher, cmd)
}

type composeLSRow struct {
	Name        string `json:"Name"`
	Status      string `json:"Status"`
	ConfigFiles string `json:"ConfigFiles"`
}

func buildComposeProjects(lsOut string, scannedFiles []string) []ComposeProject {
	byDir := make(map[string]*ComposeProject)

	addFile := func(file string) {
		file = filepath.Clean(strings.TrimSpace(file))
		if file == "" {
			return
		}
		dir := filepath.Dir(file)
		if _, exists := byDir[dir]; exists {
			return
		}
		name := strings.ToLower(filepath.Base(dir))
		byDir[dir] = &ComposeProject{
			Name:       name,
			ConfigFile: file,
			WorkDir:    dir,
			Status:     "stopped",
		}
	}

	for _, f := range scannedFiles {
		addFile(f)
	}

	raw := strings.TrimSpace(lsOut)
	if raw != "" {
		var rows []composeLSRow
		if strings.HasPrefix(raw, "[") {
			_ = json.Unmarshal([]byte(raw), &rows)
		} else {
			for _, line := range strings.Split(raw, "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				var r composeLSRow
				if json.Unmarshal([]byte(line), &r) == nil {
					rows = append(rows, r)
				}
			}
		}
		for _, r := range rows {
			cfgFile := strings.TrimSpace(strings.Split(r.ConfigFiles, ",")[0])
			workDir := ""
			if cfgFile != "" {
				workDir = filepath.Dir(filepath.Clean(cfgFile))
			}
			key := workDir
			if key == "" {
				key = "runtime:" + r.Name
			}
			p, ok := byDir[key]
			if !ok {
				p = &ComposeProject{
					Name:       r.Name,
					ConfigFile: cfgFile,
					WorkDir:    workDir,
				}
				byDir[key] = p
			} else if r.Name != "" {
				p.Name = r.Name
			}
			p.Status = r.Status
		}
	}

	out := make([]ComposeProject, 0, len(byDir))
	for _, p := range byDir {
		out = append(out, *p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].WorkDir < out[j].WorkDir
	})
	return out
}

func scanComposeFilesInRoots(roots []string) []string {
	var found []string
	seen := make(map[string]bool)
	names := []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}

	for _, root := range roots {
		root = config.ExpandPath(root)
		if root == "" || !security.IsValidComposeRoot(root) {
			continue
		}
		fi, err := os.Stat(root)
		if err != nil || !fi.IsDir() {
			continue
		}
		// Depth 0..2 scan (root + immediate subdirectories + 1 nested level) to keep scanning instant.
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return nil
			}
			depth := 0
			if rel != "." {
				depth = len(strings.Split(filepath.ToSlash(rel), "/"))
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				base := d.Name()
				if strings.HasPrefix(base, ".") || base == "node_modules" || base == "vendor" || depth > 2 {
					return filepath.SkipDir
				}
				return nil
			}
			for _, candidate := range names {
				if d.Name() == candidate {
					clean := filepath.Clean(p)
					if !seen[clean] {
						seen[clean] = true
						found = append(found, clean)
					}
					break
				}
			}
			return nil
		})
	}
	return found
}

// ListComposeProjects merges running `docker compose ls` stacks with local compose files under roots concurrently.
func ListComposeProjects(ctx context.Context, dockerCtx string, roots []string) ([]ComposeProject, error) {
	var (
		lsOut      string
		scanned    []string
		containers []ContainerInfo
		contErr    error
		wg         sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		lsOut, _ = host.RunDocker(ctx, dockerCtx, 6*time.Second, "compose", "ls", "-a", "--format", "json")
	}()
	go func() {
		defer wg.Done()
		scanned = scanComposeFilesInRoots(roots)
	}()
	go func() {
		defer wg.Done()
		containers, contErr = ListContainers(ctx, dockerCtx)
	}()
	wg.Wait()

	projects := buildComposeProjects(lsOut, scanned)
	if contErr == nil {
		for i := range projects {
			svcSet := make(map[string]bool)
			for _, c := range containers {
				if c.Project == projects[i].Name {
					projects[i].Total++
					if c.State == "running" {
						projects[i].Running++
					}
					if c.Service != "" {
						svcSet[c.Service] = true
					}
				}
			}
			for svc := range svcSet {
				projects[i].Services = append(projects[i].Services, svc)
			}
			sort.Strings(projects[i].Services)
		}
	}
	return projects, nil
}

func isAllowedComposeFilename(base string) bool {
	switch base {
	case "compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml":
		return true
	default:
		return false
	}
}

func isPathWithinRoots(roots []string, targetFile string) (string, error) {
	cleanTarget := filepath.Clean(config.ExpandPath(targetFile))
	if cleanTarget == "" || !filepath.IsAbs(cleanTarget) {
		return "", errors.New("文件路径必须是绝对路径")
	}
	base := filepath.Base(cleanTarget)
	if !isAllowedComposeFilename(base) {
		return "", errors.New("仅允许读写 compose.yaml / docker-compose.yml 文件")
	}

	resolvedTarget := cleanTarget
	if fi, err := os.Lstat(cleanTarget); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("拒绝读写符号链接 Compose 文件")
		}
		evalFile, evalErr := filepath.EvalSymlinks(cleanTarget)
		if evalErr != nil {
			return "", errors.New("无法解析 Compose 文件真实路径")
		}
		if !isAllowedComposeFilename(filepath.Base(evalFile)) {
			return "", errors.New("仅允许读写 compose.yaml / docker-compose.yml 文件")
		}
		resolvedTarget = evalFile
	} else if eval, dirErr := filepath.EvalSymlinks(filepath.Dir(cleanTarget)); dirErr == nil {
		resolvedTarget = filepath.Join(eval, base)
	}

	for _, r := range roots {
		cleanRoot := filepath.Clean(config.ExpandPath(r))
		if cleanRoot == "" {
			continue
		}
		if evalRoot, err := filepath.EvalSymlinks(cleanRoot); err == nil {
			cleanRoot = evalRoot
		}
		rel, err := filepath.Rel(cleanRoot, resolvedTarget)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return resolvedTarget, nil
		}
	}
	return "", errors.New("目标文件不在已授权的 Compose 目录范围内")
}

// ReadComposeFile reads a validated compose YAML file inside configured roots.
func ReadComposeFile(roots []string, filePath string) (string, error) {
	safePath, err := isPathWithinRoots(roots, filePath)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(safePath)
	if err != nil {
		return "", err
	}
	if len(b) > 512*1024 {
		return "", errors.New("Compose 文件超过 512 KiB 上限")
	}
	return string(b), nil
}

// SaveComposeFile atomically writes a compose YAML file inside configured roots.
func SaveComposeFile(roots []string, filePath, content string) error {
	if len(content) > 512*1024 {
		return errors.New("Compose 文件超过 512 KiB 上限")
	}
	safePath, err := isPathWithinRoots(roots, filePath)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(safePath, []byte(content))
}

// CreateComposeProject scaffolds a new Compose project folder and YAML file under rootDir.
func CreateComposeProject(roots []string, rootDir, projectName, content string) (string, error) {
	if !security.IsValidProjectName(projectName) {
		return "", errors.New("项目名仅允许小写字母、数字、连字符和下划线")
	}
	if len(content) > 512*1024 {
		return "", errors.New("Compose 文件超过 512 KiB 上限")
	}
	cleanRoot := filepath.Clean(config.ExpandPath(rootDir))
	if evalRoot, err := filepath.EvalSymlinks(cleanRoot); err == nil {
		cleanRoot = evalRoot
	}
	allowed := false
	for _, r := range roots {
		cr := filepath.Clean(config.ExpandPath(r))
		if cr == "" {
			continue
		}
		if evalR, err := filepath.EvalSymlinks(cr); err == nil {
			cr = evalR
		}
		if cr == cleanRoot {
			allowed = true
			break
		}
	}
	if !allowed || !security.IsValidComposeRoot(cleanRoot) {
		return "", errors.New("目标根目录未配置或不安全")
	}
	projDir := filepath.Join(cleanRoot, projectName)
	if err := os.MkdirAll(projDir, 0700); err != nil {
		return "", err
	}
	if fi, err := os.Lstat(projDir); err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", errors.New("项目目录无效或禁止符号链接")
	}
	filePath := filepath.Join(projDir, "docker-compose.yml")
	safePath, err := isPathWithinRoots(roots, filePath)
	if err != nil {
		return "", err
	}
	if err := config.WriteFileAtomic(safePath, []byte(content)); err != nil {
		return "", err
	}
	return safePath, nil
}

// StreamComposeAction runs `docker compose` up/down/restart/pull inside a validated workDir or project.
func StreamComposeAction(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, dockerCtx, workDir, projectName, action string, roots []string) {
	var args []string
	switch action {
	case "up":
		args = []string{"compose"}
		if projectName != "" && security.IsValidProjectName(projectName) {
			args = append(args, "-p", projectName)
		}
		args = append(args, "up", "-d", "--remove-orphans")
	case "down":
		args = []string{"compose"}
		if projectName != "" && security.IsValidProjectName(projectName) {
			args = append(args, "-p", projectName)
		}
		args = append(args, "down")
	case "restart":
		args = []string{"compose"}
		if projectName != "" && security.IsValidProjectName(projectName) {
			args = append(args, "-p", projectName)
		}
		args = append(args, "restart")
	case "pull":
		args = []string{"compose"}
		if projectName != "" && security.IsValidProjectName(projectName) {
			args = append(args, "-p", projectName)
		}
		args = append(args, "pull")
	default:
		writeSSEFrame(w, flusher, "error", "不支持的 Compose 操作")
		return
	}

	if strings.TrimSpace(workDir) == "" && !security.IsValidProjectName(projectName) {
		writeSSEFrame(w, flusher, "error", "缺少有效的 Compose 工作目录或项目名称")
		return
	}

	cmd := host.NewDockerCmd(ctx, dockerCtx, args...)
	if strings.TrimSpace(workDir) != "" {
		cleanDir := filepath.Clean(config.ExpandPath(workDir))
		fi, statErr := os.Stat(cleanDir)
		if statErr != nil || !fi.IsDir() {
			writeSSEFrame(w, flusher, "error", "Compose 工作目录不存在或不是文件夹")
			return
		}
		resolvedDir, evalErr := filepath.EvalSymlinks(cleanDir)
		if evalErr != nil {
			writeSSEFrame(w, flusher, "error", "无法解析 Compose 工作目录")
			return
		}
		allowed := false
		for _, r := range roots {
			cr := filepath.Clean(config.ExpandPath(r))
			if cr == "" {
				continue
			}
			if evalRoot, err := filepath.EvalSymlinks(cr); err == nil {
				cr = evalRoot
			}
			rel, err := filepath.Rel(cr, resolvedDir)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				allowed = true
				break
			}
		}
		if !allowed {
			writeSSEFrame(w, flusher, "error", "Compose 工作目录未授权")
			return
		}
		cmd.Dir = resolvedDir
	}
	StreamCommandSSE(ctx, w, flusher, cmd)
	host.InvalidateCaches()
}

// ListImages lists local Docker images.
func ListImages(ctx context.Context, dockerCtx string) ([]ImageInfo, error) {
	out, err := host.RunDocker(ctx, dockerCtx, 8*time.Second, "images", "--format", "json")
	if err != nil {
		return nil, err
	}
	type rawRow struct {
		ID         string `json:"ID"`
		Repository string `json:"Repository"`
		Tag        string `json:"Tag"`
		Size       string `json:"Size"`
		Created    string `json:"CreatedSince"`
	}
	var list []ImageInfo
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r rawRow
		if json.Unmarshal([]byte(line), &r) != nil {
			continue
		}
		id := r.ID
		if strings.HasPrefix(id, "sha256:") && len(id) > 19 {
			id = id[7:19]
		} else if len(id) > 12 {
			id = id[:12]
		}
		list = append(list, ImageInfo{
			ID:         id,
			Repository: r.Repository,
			Tag:        r.Tag,
			Size:       r.Size,
			Created:    r.Created,
		})
	}
	return list, nil
}

// StreamPullImage streams `docker pull <imageRef>` over SSE.
func StreamPullImage(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, dockerCtx, imageRef string) {
	if !security.IsValidImageRef(imageRef) {
		writeSSEFrame(w, flusher, "error", "镜像名称格式无效")
		return
	}
	cmd := host.NewDockerCmd(ctx, dockerCtx, "pull", "--", imageRef)
	StreamCommandSSE(ctx, w, flusher, cmd)
	host.InvalidateCaches()
}

// RemoveImage deletes a local image by ID or ref.
func RemoveImage(ctx context.Context, dockerCtx, imageRef string, force bool) error {
	if !security.IsValidImageRef(imageRef) {
		return errors.New("镜像名称或 ID 无效")
	}
	args := []string{"rmi"}
	if force {
		args = append(args, "-f")
	}
	args = append(args, "--", imageRef)
	_, err := host.RunDocker(ctx, dockerCtx, 20*time.Second, args...)
	host.InvalidateCaches()
	return err
}

func parseVolumeDFJSON(raw string) map[string]struct {
	Size  string
	Links int
} {
	res := make(map[string]struct {
		Size  string
		Links int
	})
	type dfVolume struct {
		Name  string `json:"Name"`
		Size  string `json:"Size"`
		Links string `json:"Links"`
	}
	type dfPayload struct {
		Volumes []dfVolume `json:"Volumes"`
	}
	var p dfPayload
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &p) == nil && len(p.Volumes) > 0 {
		for _, v := range p.Volumes {
			links, _ := strconv.Atoi(strings.TrimSpace(v.Links))
			res[v.Name] = struct {
				Size  string
				Links int
			}{Size: v.Size, Links: links}
		}
	}
	return res
}

// ListVolumes lists all Docker volumes enriched with size/links where available (probed concurrently).
func ListVolumes(ctx context.Context, dockerCtx string) ([]VolumeInfo, error) {
	var (
		out   string
		err   error
		dfMap = make(map[string]struct {
			Size  string
			Links int
		})
		wg sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		out, err = host.RunDocker(ctx, dockerCtx, 8*time.Second, "volume", "ls", "--format", "json")
	}()
	go func() {
		defer wg.Done()
		if dfOut, dfErr := host.RunDocker(ctx, dockerCtx, 4*time.Second, "system", "df", "-v", "--format", "json"); dfErr == nil {
			dfMap = parseVolumeDFJSON(dfOut)
		}
	}()
	wg.Wait()
	if err != nil {
		return nil, err
	}
	type rawRow struct {
		Name       string `json:"Name"`
		Driver     string `json:"Driver"`
		Mountpoint string `json:"Mountpoint"`
	}
	var list []VolumeInfo
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r rawRow
		if json.Unmarshal([]byte(line), &r) != nil {
			continue
		}
		meta := dfMap[r.Name]
		list = append(list, VolumeInfo{
			Name:       r.Name,
			Driver:     r.Driver,
			Mountpoint: r.Mountpoint,
			Size:       meta.Size,
			Links:      meta.Links,
		})
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].Name < list[j].Name
	})
	return list, nil
}

// ActiveContainersUsingVolume lists container names referencing volumeName.
func ActiveContainersUsingVolume(ctx context.Context, dockerCtx, volumeName string) ([]string, error) {
	if !security.IsValidVolumeName(volumeName) {
		return nil, errors.New("数据卷名称无效")
	}
	out, err := host.RunDocker(ctx, dockerCtx, 6*time.Second, "ps", "-a", "--filter", "volume="+volumeName, "--format", "{{.Names}} ({{.State}})")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// RemoveVolume deletes an unused Docker volume.
func RemoveVolume(ctx context.Context, dockerCtx, volumeName string) error {
	if !security.IsValidVolumeName(volumeName) {
		return errors.New("数据卷名称无效")
	}
	if used, err := ActiveContainersUsingVolume(ctx, dockerCtx, volumeName); err == nil && len(used) > 0 {
		return fmt.Errorf("数据卷正被容器引用: %s", strings.Join(used, ", "))
	}
	_, err := host.RunDocker(ctx, dockerCtx, 15*time.Second, "volume", "rm", "--", volumeName)
	host.InvalidateCaches()
	return err
}

// PruneSafe reclaims dangling images and build cache without deleting named volumes.
func PruneSafe(ctx context.Context, dockerCtx string) (string, error) {
	var summary []string
	if out, err := host.RunDocker(ctx, dockerCtx, 30*time.Second, "image", "prune", "-f"); err == nil {
		summary = append(summary, strings.TrimSpace(out))
	} else {
		return "", err
	}
	if out, err := host.RunDocker(ctx, dockerCtx, 30*time.Second, "builder", "prune", "-f"); err == nil {
		summary = append(summary, strings.TrimSpace(out))
	}
	host.InvalidateCaches()
	return strings.Join(summary, "\n"), nil
}

// StreamCommandSSE executes a command and streams stdout/stderr lines over SSE.
func StreamCommandSSE(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, cmd *exec.Cmd) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		writeSSEFrame(w, flusher, "error", err.Error())
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		writeSSEFrame(w, flusher, "error", err.Error())
		return
	}
	if err := cmd.Start(); err != nil {
		writeSSEFrame(w, flusher, "error", err.Error())
		return
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)
	streamPipe := func(r io.Reader) {
		defer wg.Done()
		_ = readStreamLines(r, func(line string) {
			mu.Lock()
			writeSSEFrame(w, flusher, "log", line)
			mu.Unlock()
		})
	}
	go streamPipe(stdout)
	go streamPipe(stderr)

	wg.Wait()
	if err := cmd.Wait(); err != nil {
		if ctx.Err() == nil {
			writeSSEFrame(w, flusher, "error", err.Error())
		}
		return
	}
	writeSSEFrame(w, flusher, "done", "ok")
}

func readStreamLines(r io.Reader, onLine func(string)) error {
	br := bufio.NewReaderSize(r, maxStreamLineBytes)
	for {
		line, isPrefix, err := br.ReadLine()
		if len(line) > 0 {
			text := string(line)
			for isPrefix {
				more, p, err2 := br.ReadLine()
				text += string(more)
				isPrefix = p
				if err2 != nil || len(text) >= maxStreamLineBytes {
					break
				}
			}
			for _, part := range strings.Split(strings.ReplaceAll(text, "\r", "\n"), "\n") {
				if part != "" {
					onLine(part)
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func writeSSEFrame(w io.Writer, flusher http.Flusher, event, data string) {
	clean := strings.ReplaceAll(strings.ReplaceAll(data, "\r\n", "\n"), "\r", "\n")
	_, _ = fmt.Fprintf(w, "event: %s\n", event)
	for _, line := range strings.Split(clean, "\n") {
		_, _ = fmt.Fprintf(w, "data: %s\n", line)
	}
	_, _ = fmt.Fprint(w, "\n")
	if flusher != nil {
		flusher.Flush()
	}
}
