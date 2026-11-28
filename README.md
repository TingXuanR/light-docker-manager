# Light Docker Manager

> **分支说明**：当前 `main` 分支为 **Windows + WSL 2** 版本；Apple Silicon macOS 纯 Docker 版本请切换至 [`macos` 分支](https://github.com/TingXuanR/light-docker-manager/tree/macos)（双分支独立维护，无需互相合并）。

一款专为 **Windows 10/11 + WSL 2 + 原生 Docker Engine** 打造的极轻量桌面管理控制台（单文件可执行程序，运行时约 `10–16 MB` 内存，零第三方依赖），可作为 Docker Desktop 的纯轻量替代方案。

## 核心特性

- **零额外虚拟化外壳**：直接接管你自己在 WSL 2 中安装的 Linux 发行版（Ubuntu、Debian、Arch 等）与原生 Docker Engine，不自带冗余桌面客户端或隐藏 VM。
- **开箱即用、零硬编码**：
  - 自动从 Windows 注册表读取全部 WSL 2 发行版、虚拟磁盘（优先 `ext4.vhdx`，自动回退扫描任意 `*.vhdx`）及所在盘符空间；
  - 自动探测本机内存上限、逻辑核心数与 NVIDIA GPU（无独显机器自动隐藏 GPU 指标）；
  - 全部特权操作通过 `wsl.exe -d <distro> -u root` 执行，**无需提前配置 Linux 免密 `sudo`**；
  - 自动识别发行版默认用户名与 `$HOME` 目录，并在更新 `.wslconfig` 时原位保留注释与其他自定义配置项（如 `networkingMode=mirrored`）。
- **环境自检与一键保活**：
  - 内置脱离终端进程树的无窗后台保活，关闭所有终端和浏览器后容器依然持续运行；
  - 一键休眠发行版并立刻归零 `vmmemWSL` 内存占用（通过原生 Win32 `NtQuerySystemInformation` 统计内存）；
  - 自动检测 WSL 2、`systemd`、Docker CLI、`dockerd` 服务状态及 `docker` 用户组权限，缺项时给出可直接复制的修复命令。
- **环境安装与国内加速**：
  - 一键检测 WSL 2、发行版、`systemd`、Docker Engine 与用户组权限；支持动态读取在线发行版清单并指定安装目录（如 `D:\WSL\Ubuntu-24.04`）以节省 C 盘空间；
  - 支持从阿里云源或官方源一键安装 Docker Engine + Compose 插件，支持配置阿里云 ACR 镜像加速器及切换 Ubuntu/Debian APT 为阿里云源。
- **容器、Compose 与备份全链路**：
  - 支持点击「`+ 运行容器`」直接创建并启动容器，提供启停/重启/删除、实时 SSE 日志流（关键字过滤）、一键弹出容器终端、HTTP 端口直达与代理端口一键复制；
  - 支持多目录自动扫描 Docker Compose 项目、在线编辑与 `docker compose config` 校验 YAML（绝不读取或暴露 `.env` 敏感信息，扫描根目录外发现的外部项目以只读展示）、模板新建项目；
  - 支持镜像在线拉取、筛选检索、安全清理悬空镜像与构建缓存，以及自定义本地目录的镜像 `.tar` / 数据卷 `.tar.gz` 备份与恢复（数据卷恢复采用独占文件锁句柄 + Go 原生二进制 Tar/Gzip 安全校验与尾部炸弹拦截，拒绝覆盖运行中容器占用卷及 `bind` 挂载卷）。
- **本地安全隔离**：仅绑定本机回环地址（`127.0.0.1` / `localhost` / `[::1]`，交互模式默认端口被占用时自动降级为随机可用本地端口），强制校验 `Host`、`Origin`、`Sec-Fetch-Site`、全 `/api/*` 自定义头及 CSP 安全响应头；所有写操作接口（含流式变更接口）均要求 `POST`/`PUT`/`DELETE` + 自定义头 + JSON Body，防 CSRF 与路径穿越。

## 环境要求

- Windows 10 (Build 19041+) 或 Windows 11
- 若尚未安装 **WSL 2** 或 **Docker Engine**，可直接通过工具右上角「**环境与源**」向导一键安装与配置

## 快速开始

1. 从 Releases 下载 `light-docker-manager-windows-amd64.exe`（或自行编译），放到任意非系统目录（例如 `D:\WSL\light-docker-manager\`）。
2. 双击运行即可自动打开本地浏览器界面（默认 `http://127.0.0.1:19876`）。
3. **便携优先配置**：默认在程序同级目录保存 `config.json` 与 `backup\`（例如 `D:\WSL\light-docker-manager\backup`），可在 **「设置 → 通用路径」** 中随时自定义备份目录（如 `D:\WSL\backup`）与多个 Compose 扫描目录（默认 `~/docker`）。

### 命令行参数

```text
light-docker-manager.exe -addr 127.0.0.1:19876 -no-browser
```

- `-addr`：自定义本地监听地址（默认 `127.0.0.1:19876`；交互模式下若被占用将自动分配空闲端口，搭配 `-no-browser` 时若端口不可用则直接报错退出）
- `-no-browser`：启动服务但不自动弹出浏览器

## 从源码构建

需要 **Go 1.24+**（可选 `windres` 用于嵌入 `.ico` 图标，可选 `Node.js` 用于 JS 语法校验）：

```powershell
.\scripts\build.ps1 -Version 1.0.0
```

编译产物位于 `dist\light-docker-manager.exe`。

## 常见问题

- **Windows SmartScreen 提示“未知发布者”？**  
  开源编译的可执行文件未购买商业 EV 代码签名证书，首次运行点击「更多信息」→「仍要运行」即可，也可使用本仓库源代码和 GitHub Actions 自行编译验证。
- **为什么需要点一下「启动 <发行版>」后容器才保持运行？**  
  WSL 2 在没有任何前台客户端或保活进程连接时会自动休眠。通过界面点击「启动」会派生一个完全脱离终端的静默保活进程；不需要使用时点击「休眠释放内存」即可将 `vmmemWSL` 归零。

## 开源协议

[GNU General Public License v3.0](LICENSE)
