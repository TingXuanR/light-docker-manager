# Light Docker Manager · macOS (Apple Silicon)

> **分支说明**：当前 `macos` 分支为 **macOS Apple Silicon (`darwin/arm64`)** 独立纯 Docker 版本；Windows + WSL 2 版本请切换至 [`main` 分支](https://github.com/TingXuanR/light-docker-manager/tree/main)（双分支独立维护，无需互相合并）。

专为 **macOS Apple Silicon (M1/M2/M3/M4, `darwin/arm64`)** 设计的轻量级纯本地 Docker 控制台，零外部运行时依赖，直接通过本地 `docker` CLI 与已安装的 **OrbStack / Docker Desktop / Colima / Rancher Desktop** 协同工作。

## 功能特性

- **多上下文切换**：一键切换本地 `docker context`（如 `orbstack`、`desktop-linux`、`colima`）。
- **引擎诊断与拉起**：自动探测引擎版本、ARM64 架构、内存配额与磁盘剩余空间，支持一键启动本机 Docker 后端。
- **容器全生命周期**：搜索筛选、启动/停止/重启/删除、实时 SSE 日志流、点击直达本地映射端口、拉起 `Terminal.app` 进入容器 Shell。
- **Compose 编排**：扫描自定义根目录、创建模板项目（Nginx / Redis / PostgreSQL）、在线编辑 YAML 与流式 `Up / Down / Pull`。
- **镜像加速配置**：安全读写 `~/.orbstack/config/docker.json` 与 `~/.docker/daemon.json` 中的 HTTPS `registry-mirrors`。
- **备份与安全恢复**：导出镜像归档（`docker save | gzip`）与容器化安全导出/恢复数据卷（严格拦截符号链接、设备节点与路径穿越）。

## 安全模型

- **仅绑定本地回环**：监听地址强制限制在 `127.0.0.1` / `localhost`。
- **零泄露令牌鉴权**：首次访问生成 256-bit 随机令牌并写入 `~/Library/Application Support/LightDockerManager/session.token`（权限 `0600`），通过 URL `#token=` 注入并配合 `X-Requested-With: light-docker-manager` 与 `SameSite=Strict` Cookie 防护跨站请求。
- **严格 CSP**：禁用所有内联脚本与内联样式。

## 本地构建

在 macOS（Apple Silicon）上执行：

```bash
chmod +x scripts/build-macos.sh
./scripts/build-macos.sh
open "dist/Light Docker Manager.app"
```

在 Windows 上交叉编译与校验 `darwin/arm64` 产物：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-darwin-arm64.ps1
```

## 开源协议

[GNU General Public License v3.0](LICENSE)
