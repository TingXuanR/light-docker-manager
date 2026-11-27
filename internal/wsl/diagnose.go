package wsl

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

type DiagItem struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"` // "ok" | "warn" | "error"
	Detail string `json:"detail"`
	FixCmd string `json:"fixCmd,omitempty"`
	Action string `json:"action,omitempty"`
}

const diagCacheTTL = 60 * time.Second

type diagCacheEntry struct {
	items       []DiagItem
	dockerValid bool
	at          time.Time
}

var (
	diagMu    sync.Mutex
	diagCache = map[string]diagCacheEntry{}
)

func InvalidateDiagCache(distro string) {
	diagMu.Lock()
	if distro == "" {
		diagCache = map[string]diagCacheEntry{}
	} else {
		delete(diagCache, distro)
	}
	diagMu.Unlock()
}

func setDiagCache(distro string, items []DiagItem, dockerValid bool) {
	if distro == "" {
		return
	}
	diagMu.Lock()
	diagCache[distro] = diagCacheEntry{
		items:       append([]DiagItem(nil), items...),
		dockerValid: dockerValid,
		at:          time.Now(),
	}
	diagMu.Unlock()
}

func quoteArg(s string) string {
	if strings.Contains(s, " ") {
		return `"` + s + `"`
	}
	return s
}

func Diagnose(ctx context.Context, d DistroInfo, isRunning bool) []DiagItem {
	return DiagnoseCached(ctx, d, isRunning, false, true)
}

func DiagnoseCached(ctx context.Context, d DistroInfo, isRunning, dockerKnownOK, force bool) []DiagItem {
	if !isRunning {
		InvalidateDiagCache(d.Name)
		if d.Version == 2 {
			return []DiagItem{{ID: "wsl2", Label: "WSL 版本", Status: "ok", Detail: "WSL 2"}}
		}
		return []DiagItem{{
			ID:     "wsl2",
			Label:  "WSL 版本",
			Status: "error",
			Detail: fmt.Sprintf("当前为 WSL %d，原生 Docker Engine 需要 WSL 2", d.Version),
			FixCmd: fmt.Sprintf("wsl --set-version %s 2", quoteArg(d.Name)),
			Action: "upgrade_wsl2",
		}}
	}

	if !force {
		diagMu.Lock()
		ent, ok := diagCache[d.Name]
		if ok && time.Since(ent.at) < diagCacheTTL && (!dockerKnownOK || ent.dockerValid) && (dockerKnownOK == ent.dockerValid) {
			cp := append([]DiagItem(nil), ent.items...)
			diagMu.Unlock()
			return cp
		}
		diagMu.Unlock()
	}

	var items []DiagItem

	// 1. WSL Version check
	if d.Version == 2 {
		items = append(items, DiagItem{
			ID:     "wsl2",
			Label:  "WSL 版本",
			Status: "ok",
			Detail: "WSL 2",
		})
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

	// 2. systemd PID 1 check
	pid1, _ := RunDistro(ctx, d.Name, 3*time.Second, "cat", "/proc/1/comm")
	if strings.TrimSpace(pid1) == "systemd" {
		items = append(items, DiagItem{
			ID:     "systemd",
			Label:  "systemd",
			Status: "ok",
			Detail: "PID 1 正在运行 systemd",
		})
	} else {
		items = append(items, DiagItem{
			ID:     "systemd",
			Label:  "systemd",
			Status: "warn",
			Detail: fmt.Sprintf("PID 1 为 %q，Docker 服务管理建议开启 systemd", strings.TrimSpace(pid1)),
			FixCmd: fmt.Sprintf(`wsl -d %s -u root -- sh -c "printf '[boot]\nsystemd=true\n' >> /etc/wsl.conf" && wsl --terminate %s`, quoteArg(d.Name), quoteArg(d.Name)),
			Action: "enable_systemd",
		})
	}

	// 3. Docker CLI + daemon + user permission check
	if dockerKnownOK {
		items = append(items, DiagItem{
			ID:     "docker_daemon",
			Label:  "Docker 服务",
			Status: "ok",
			Detail: "服务运行正常且当前用户有访问权限",
		})
	} else if _, err := RunDistro(ctx, d.Name, 3*time.Second, "sh", "-c", "command -v docker"); err != nil {
		items = append(items, DiagItem{
			ID:     "docker_cli",
			Label:  "Docker Engine",
			Status: "error",
			Detail: "发行版内未安装 docker 命令（支持通过阿里云镜像源一键安装）",
			FixCmd: `tmp=$(mktemp) && curl -fsSL https://get.docker.com -o "$tmp" && DOWNLOAD_URL=https://mirrors.aliyun.com/docker-ce sh "$tmp"; rm -f "$tmp"`,
			Action: "install_docker",
		})
	} else if _, err := RunDistro(ctx, d.Name, 4*time.Second, "docker", "info", "--format", "{{.ServerVersion}}"); err == nil {
		items = append(items, DiagItem{
			ID:     "docker_daemon",
			Label:  "Docker 服务",
			Status: "ok",
			Detail: "服务运行正常且当前用户有访问权限",
		})
	} else if _, rErr := RunDistroRoot(ctx, d.Name, 4*time.Second, "docker", "info", "--format", "{{.ServerVersion}}"); rErr == nil {
		ident := GetDistroIdentity(ctx, d.Name)
		safeUser := strings.TrimSpace(ident.User)
		if !reLinuxUsername.MatchString(safeUser) {
			safeUser = "$USER"
		}
		items = append(items, DiagItem{
			ID:     "docker_perm",
			Label:  "Docker 权限",
			Status: "error",
			Detail: fmt.Sprintf("Docker 正在运行，但用户 %q 尚未加入 docker 用户组", ident.User),
			FixCmd: fmt.Sprintf("wsl -d %s -u root -- usermod -aG docker %s && wsl --terminate %s", quoteArg(d.Name), safeUser, quoteArg(d.Name)),
			Action: "fix_docker_perm",
		})
	} else {
		items = append(items, DiagItem{
			ID:     "docker_daemon",
			Label:  "Docker 服务",
			Status: "error",
			Detail: "Docker 守护进程未启动",
			FixCmd: fmt.Sprintf("wsl -d %s -u root -- systemctl enable --now docker", quoteArg(d.Name)),
			Action: "start_docker",
		})
	}

	diagMu.Lock()
	diagCache[d.Name] = diagCacheEntry{
		items:       append([]DiagItem(nil), items...),
		dockerValid: dockerKnownOK,
		at:          time.Now(),
	}
	diagMu.Unlock()

	return items
}
