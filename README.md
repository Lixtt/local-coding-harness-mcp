# Local Coding Harness MCP (v0.4.0)

跨平台（**Windows / WSL2 / Linux / macOS**）本地编码 Agent 的通用 MCP 服务基座。通过 **Streamable HTTP** 或 **stdio** 传输协议，向任何支持 MCP 的云端或本地客户端（**Gemini、Claude、ChatGPT、Cursor、Codex** 等）提供受工作区边界保护的文件读写与批量读取、精确增删移动、代码检索、只读 Git 审查、ConPTY/POSIX PTY 交互式终端及持久化任务检查点。

## v0.4.0 核心特性

- **全客户端通用化与多节点标识**：解除单一平台命名绑定，统一提供 `remote-access/` 远程接入与跨平台守护套件；支持 `HARNESS_NODE_NAME`（`--node-name`），在多台机器同时挂载至同一客户端时清晰区分节点身份与审计日志。
- **完整 MCP `ToolAnnotations` 与高频文件工具**：全部 15 个核心工具（启用 CLI 调度时为 16 个）均显式声明 `readOnlyHint`、`destructiveHint`、`idempotentHint`、`openWorldHint`；新增批量读取 `read_files`、防符号链接越界删除 `delete_path`、双端写边界移动/重命名 `move_path`。
- **零静默假阴性与终端输出降噪**：`grep_search` 严格校验 `rg` 退出码与正则语法错误；`execute_bash` / `manage_task` 默认自动剥离 ConPTY/PTY 的 ANSI/OSC 控制序列（`strip_ansi=True`），并内置后台已结束任务的 TTL/数量自动回收与 `action="prune"`。
- **无状态高可靠 Streamable HTTP 与日志全脱敏**：HTTP 模式默认启用 `stateless_http=True`（可通过 `HARNESS_STATELESS_HTTP=false` 切回有状态会话），消除云端多 Worker IP 并发调用或本地服务重启时的 `404 Session not found` 断连问题，单次工具调用仅需 1 次 HTTP 往返；Uvicorn 访问日志内置密钥过滤器，本地落盘日志与权限（POSIX `0600`）全程不留明文密钥。
- **跨平台一键体检（`harness_ctl.py doctor`）与公网指纹收敛**：纯标准库运维 CLI 覆盖 Windows / Linux / macOS / WSL2；公网 `/healthz` 自动最小化为 `{"status": "ok"}`，仅本机直连回环返回版本与节点元数据。
- **Windows ↔ WSL2 双模协作与平滑接管**：既支持从 Windows 实例直接通过 `\\wsl.localhost\<Distro>\...` 跨界读写并自动路由 `wsl.exe -d <Distro> --cd <path>`，也支持通过 `remote-access\switch-to-wsl.ps1` 一键将常驻守护迁入原生 WSL2 `systemd --user`（自动注册无窗口开机唤醒任务 `LocalCodingHarnessWslBoot`，同时在 WSL2 内自动发现 Windows `pwsh.exe` / `powershell.exe` / `cmd.exe`）。

## ⚠️ 安全边界（必读）

启用 `code_writer` / `full` 档位与 `execute_bash` 的 MCP 端点等同于**运行账户级别的远程命令执行入口**。任何持有完整 `HARNESS_URL_SECRET` 连接地址或 `HARNESS_AUTH_TOKEN` 的客户端均可：

- 在当前操作系统账户权限下执行任意终端命令、切换工作区目录（`switch_workspace`），并读取该账户可访问的本地文件、SSH 私钥、Git/云凭据与环境变量；
- 若该本机账户具备免密 SSH 登录其他服务器（如存有敏感数据的生产 VPS）的权限，远程客户端亦可通过终端间接跳板访问。

**安全实践建议**：

1. 仓库保持 Private；`.env`、`remote-access/relay.json`、`remote-access/ngrok.yml`、`remote-access/current-url.txt`、私钥与日志均已被 `.gitignore` 排除，切勿强制提交。
2. 公网中继 VPS 建议创建**无 `sudo`、无敏感数据、仅作端口转发**的专用低权限账号；若需强隔离，请在独立低权限系统用户、虚拟机或容器中运行本服务。
3. 本机端口（默认 `8765`）与 VPS 中继端口（默认 `18765`、`18766`...）必须始终绑定 `127.0.0.1` 回环地址，绝不对公网直接开放。
4. 怀疑连接地址泄露时，立即运行 `python3 remote-access/bootstrap.py --force ...` 轮换 `HARNESS_URL_SECRET` 并重启服务。

## 环境要求

- **Python 3.10+**（推荐 Python 3.12）。
- **`uv`**（推荐）或标准 `venv` + `pip`。
- Windows 需系统自带 OpenSSH 客户端（`ssh.exe`，用于 VPS 反向隧道）及自动安装的 `pywinpty`（ConPTY 支持）。
- 可选：`git`、`ripgrep`（`rg`，缺失时自动回退至多编码纯 Python 正则引擎）、`ngrok` 或一台安装 Caddy 的公网 Linux VPS。

## 快速开始

### 1. 安装依赖与初始化配置

```powershell
# Windows (PowerShell)
git clone https://github.com/Lixtt/local-coding-harness-mcp.git
cd local-coding-harness-mcp
uv sync --no-install-project --python 3.12

# 生成本机专属 .env（含高熵随机 HARNESS_URL_SECRET 与节点名，绝不覆盖已有密钥）
.venv\Scripts\python.exe remote-access\bootstrap.py --workspace D:\Projects\demo --mode code_writer --node-name win-dev
```

```bash
# Linux / macOS / WSL2
git clone https://github.com/Lixtt/local-coding-harness-mcp.git
cd local-coding-harness-mcp
uv sync --no-install-project --python 3.12

.venv/bin/python remote-access/bootstrap.py --workspace ~/projects/demo --mode code_writer --node-name unix-dev
```

> 未安装 `uv` 时可使用标准虚拟环境：`python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt`（Windows 为 `py -3.12 -m venv .venv; .venv\Scripts\python.exe -m pip install -r requirements.txt`）。

### 2. 本地启动方式（HTTP 或 stdio）

```bash
# 方式 A：受守护的本地 Streamable HTTP 服务（监听 127.0.0.1:8765，5MB 日志自动轮转 + PID 管理）
.venv/bin/python remote-access/server_runner.py          # Windows: .venv\Scripts\python.exe remote-access\server_runner.py

# 方式 B：前台快速启动脚本（自动复用 .env）
./scripts/start_harness.sh                               # Windows: .\scripts\start_harness.ps1

# 方式 C：stdio 模式（供 Claude Desktop / Cursor / Claude Code / Gemini CLI 本地直接拉起）
.venv/bin/python src/harness_server.py --transport stdio --workspace ~/projects/demo --mode code_writer
```

## MCP 工具清单与 `ToolAnnotations`

所有工具均声明标准 MCP `ToolAnnotations`，方便客户端对只读工具免确认自动放行、对写入或终端工具按策略提示确认：

| 工具名 | 功能说明 | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
| --- | --- | :---: | :---: | :---: | :---: |
| `harness_init` | 查看节点名、系统/WSL2 环境、可用 Shell、目录树、Git 状态与任务清单（传入 `workspace`/`mode` 时可同步切换） | `true` | `false` | `true` | `false` |
| `view_file` | 按行号切片读取单文件（自动识别并保留 UTF-8 BOM / UTF-16 / GB18030 / CRLF，记录编辑安全锁） | `true` | `false` | `true` | `false` |
| `read_files` | 单次请求批量读取多个文件（最多 64 个，自动为每个文件记录 `_record_read` 编辑校验锁，显著降低远程隧道往返延迟） | `true` | `false` | `true` | `false` |
| `grep_search` | 基于 `ripgrep` 或多编码 Python 回退引擎搜索代码（严格捕获非法正则与退出码错误） | `true` | `false` | `true` | `false` |
| `find_files` | 按文件名或相对路径通配符快速检索工作区文件 | `true` | `false` | `true` | `false` |
| `git_inspect` | 只读 Git 审查（`status` / `diff` / `staged_diff` / `log` / `show`，`architect` 只读模式下亦可用） | `true` | `false` | `true` | `false` |
| `switch_mode` | 运行时切换权限档位（`architect` 只读 / `code_writer` 受限可写 / `full` 全写）及 `allowed_write_subpaths` 白名单 | `false` | `false` | `true` | `false` |
| `switch_workspace` | 运行时热切换工作区根目录（支持 Windows 盘符、`/mnt/<drive>` 及 `\\wsl.localhost\<Distro>\...` 路径） | `false` | `false` | `true` | `false` |
| `task_tracker` | 读写 `.harness/task.md` 持久化多步执行计划 | `false` | `false` | `true` | `false` |
| `edit_file` | 基于精确 `SEARCH/REPLACE` 块修改已有文件（强制“先读后改”哈希校验，无损保留原编码与换行符） | `false` | `false` | `false` | `false` |
| `write_file` | 创建新文件，或覆盖/追加已有文件（原子临时文件替换 + Windows 文件锁指数退避重试） | `false` | `true` | `false` | `false` |
| `delete_path` | 安全删除文件、空目录、递归目录树或符号链接/Junction 本身（绝不跟进删除指向外部的链接目标，禁止删除工作区根目录） | `false` | `true` | `false` | `false` |
| `move_path` | 安全移动或重命名文件/目录/符号链接（同时校验源路径 `src` 与目标路径 `dst` 的写白名单边界） | `false` | `true` | `false` | `false` |
| `execute_bash` | 在 Windows ConPTY 或 Linux/macOS/WSL2 POSIX PTY 中执行命令（默认 `strip_ansi=True` 清洗控制符，超时自动转后台） | `false` | `true` | `false` | `true` |
| `manage_task` | 管理后台终端任务：`list`、`status`、`send_input`、`kill`（整棵进程树清理）及 `prune`（清理全部已结束任务） | `false` | `true` | `false` | `false` |
| `dispatch_local_agent`* | *（可选，需 `HARNESS_ENABLE_CLI_DISPATCH=true`）* 委派重度子任务给本机安装的 `gemini` / `claude` / `codex` CLI | `false` | `true` | `false` | `true` |

## 三平台后台常驻自启与远程 HTTPS 接入

详细的 VPS + Caddy + OpenSSH 反向隧道部署指南与 ngrok 备用方案请参阅 [`remote-access/README.md`](remote-access/README.md)。

### Windows（无窗口登录自启双计划任务）

```powershell
# 注册 LocalCodingHarnessServer 与 LocalCodingHarnessRelay（自动平滑迁移并卸载旧版 LocalCodingHarnessGemini* 任务）
.\remote-access\install-windows-tasks.ps1

# 重启服务与隧道、查看状态、运行一键体检
.\remote-access\gateway.ps1 -Action Restart
.\remote-access\gateway.ps1 -Action Status
.\remote-access\gateway.ps1 -Action Doctor

# 需要复制完整密钥 URL 粘贴到客户端时加 -Reveal
.\remote-access\gateway.ps1 -Action ShowUrl -Reveal
```

### Linux / WSL2（`systemd --user` 用户级双服务）

安装脚本优先复用已有 `.env`（不会重刷随机密钥导致客户端 URL 失效）；当检测到 `remote-access/relay.json` 存在或传入 `--with-relay` 时，自动一并安装并启动 `local-harness-relay.service`：

```bash
./scripts/install_systemd_user_service.sh ~/projects/demo 8765 --with-relay
# 卸载：./scripts/install_systemd_user_service.sh --uninstall
```

### macOS（`launchd` LaunchAgents 双守护）

```bash
./scripts/install_macos_launchagent.sh ~/projects/demo 8765 --with-relay
# 同时注册 com.local.coding-harness-mcp 与 com.local.harness-relay
# 卸载：./scripts/install_macos_launchagent.sh --uninstall
```

### 跨平台统一运维与一键体检（`harness_ctl.py`）

```bash
python3 remote-access/harness_ctl.py status
python3 remote-access/harness_ctl.py show-url [--reveal]
python3 remote-access/harness_ctl.py configure --workspace /new/path --mode code_writer --node-name dev-box
python3 remote-access/harness_ctl.py doctor
```

`doctor` 按序自动核验：`.env` 与密钥强度 → 本机 `127.0.0.1:<port>/healthz` → `ssh <ssh_target> true` 免密连通性 → 公网 `<public_base_url>/healthz` 可达性与指纹最小化 → 公网无密钥访问 `/mcp` 是否严格返回 **HTTP `401`**（全程严禁向终端输出明文密钥）。

## Windows 与 WSL2 工作空间协作指南

在装有 WSL2 的 Windows 开发机上，根据项目特征可选择以下两种模式：

1. **单实例跨界模式（直接从 Windows 服务切入 WSL 目录）**：
   - Windows 上的服务可直接调用 `switch_workspace(workspace="\\\\wsl.localhost\\Ubuntu\\home\\<user>\\<repo>")`（或 `\\wsl$\...`）。
   - v0.4.0 检测到工作区位于 `\\wsl.localhost\<Distro>\...` 时，`execute_bash`（`shell="auto"` 或 `shell="wsl"`）与 `git_inspect` 会自动通过 `wsl.exe -d <Distro> --cd /home/<user>/<repo>` 路由到对应发行版原生执行，避免 Windows `git.exe` 跨 9P 的 `dubious ownership` 报错与 `cmd.exe` UNC 目录限制。适合轻量跨系统读写。
2. **原生 WSL2 主力模式 / 双实例并存模式（重度 Linux / CUDA / 大型仓库强烈推荐）**：
   - Windows 进程通过 `\\wsl.localhost` 访问 ext4 走的是 9P 文件系统桥，遇到高频小文件读写与大型仓库扫描时，直接在 WSL2 内启动原生 Linux 实例（拥有原生 `posix-pty`、Linux `.venv`、`inotify` 与 5~20 倍 ext4 I/O 吞吐，同时仍可直接读写 `/mnt/c`、`/mnt/d` 并调用 `shell="pwsh"`）体验最佳。
   - **一键从 Windows 守护切换到 WSL2 原生守护**：在 WSL2 仓库装好 `install_systemd_user_service.sh --no-start` 后，在 Windows PowerShell 运行 `.\remote-access\switch-to-wsl.ps1`，即可自动停用并卸载 Windows 端计划任务、注册无窗口开机唤醒触发器 `LocalCodingHarnessWslBoot`，并在 WSL2 内启动双服务与 `doctor` 体检。
   - 若需 Windows 与 WSL2 **同时在线**，只需在 WSL2 内执行 `bootstrap.py --port 8766 --remote-port 18766 --node-name wsl2-ubuntu ...` 并用 `install_systemd_user_service.sh` 自启，即可按下方多机器方案与 Windows 宿主（`8765` / `18765`）同时接入客户端。

## 多机器同时接入同一客户端 / 复用同一台 VPS

多台开发机（如 **机器 A：Windows 主力机** + **机器 B：macOS 笔记本或 Linux/WSL2 训练机**）可共用同一台公网 VPS 上的 Caddy，同时挂载为一个客户端里的多个 MCP Connector：

- **端口规划**：机器 A 在 `bootstrap.py` 使用默认 `--remote-port 18765`，机器 B 指定 `--remote-port 18766`（机器 C 用 `18767`，均仅监听在 VPS 的 `127.0.0.1` 回环网卡上）。
- **双重认证机制**：
  1. **URL 路径密钥（`HARNESS_URL_SECRET`）**：每台机器拥有独立生成的 256-bit `sec_...` 随机路径前缀（`https://<endpoint>/<HARNESS_URL_SECRET>/mcp`），适配不支持自定义 HTTP Header 的网页端 MCP 连接器（Gemini、Claude Web、ChatGPT 等）；
  2. **Bearer Token（`HARNESS_AUTH_TOKEN`，可选叠加）**：可在 `.env` 中配置 `HARNESS_AUTH_TOKEN`，供支持 `Authorization: Bearer <token>` 请求头的桌面/CLI 客户端使用。每台机器密钥彼此隔离，单机轮换不影响其他节点。

### 方案一：Caddy 多子域名反代（推荐）

- 机器 A：`python3 remote-access/bootstrap.py --workspace D:\code --node-name win-a --ssh-target my-vps --remote-port 18765 --public-base-url https://win-a.mcp.example.com`
- 机器 B：`python3 remote-access/bootstrap.py --workspace ~/code --node-name linux-b --ssh-target my-vps --remote-port 18766 --public-base-url https://linux-b.mcp.example.com`

VPS `/etc/caddy/Caddyfile`：

```caddyfile
win-a.mcp.example.com {
    reverse_proxy 127.0.0.1:18765 {
        flush_interval -1
    }
}

linux-b.mcp.example.com {
    reverse_proxy 127.0.0.1:18766 {
        flush_interval -1
    }
}
```

### 方案二：Caddy 单域名 `handle_path` 路径分流（单域名 / 单张 TLS 证书）

若只有一个域名（或使用 `.sslip.io`），利用 Caddy 的 `handle_path` 自动剥离节点路径前缀后转发至对应回环隧道端口：

- 机器 A：`python3 remote-access/bootstrap.py --workspace D:\code --node-name win-a --ssh-target my-vps --remote-port 18765 --public-base-url https://mcp.example.com/win-a`
- 机器 B：`python3 remote-access/bootstrap.py --workspace ~/code --node-name linux-b --ssh-target my-vps --remote-port 18766 --public-base-url https://mcp.example.com/linux-b`

VPS `/etc/caddy/Caddyfile`：

```caddyfile
mcp.example.com {
    handle_path /win-a/* {
        reverse_proxy 127.0.0.1:18765 {
            flush_interval -1
        }
    }
    handle_path /linux-b/* {
        reverse_proxy 127.0.0.1:18766 {
            flush_interval -1
        }
    }
}
```

配置完成后在两台机器分别运行 `python3 remote-access/harness_ctl.py doctor` 验证，随后将各自的 `https://mcp.example.com/win-a/<secret_A>/mcp` 与 `https://mcp.example.com/linux-b/<secret_B>/mcp` 添加到客户端即可。

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `src/harness_server.py` | 核心跨平台编码引擎、MCP 工具定义（含 `ToolAnnotations`）与纯 ASGI 流式鉴权中间件 |
| `remote-access/bootstrap.py` | 机器初始化脚本（生成 `.env`、支持 `--node-name` 与多机 `--remote-port`） |
| `remote-access/harness_ctl.py` | 跨平台运维与五步健康体检 CLI（`status` / `show-url` / `configure` / `doctor`） |
| `remote-access/server_runner.py` | 本地 HTTP MCP 守护器（5 MB 日志轮转、`server.pid`、`.env` 配置全透传） |
| `remote-access/relay_runner.py` | OpenSSH 反向隧道守护器（断线重连、5 MB 日志轮转、`relay.pid`） |
| `remote-access/ngrok_runner.py` | ngrok 备用隧道守护器（5 MB 日志轮转、`ngrok.pid`） |
| `remote-access/gateway.ps1` | Windows 守护控制与体检入口（无硬编码端口/目录，基于 PID 树精准控制） |
| `remote-access/install-windows-tasks.ps1` | Windows 无窗口计划任务注册/卸载与旧版 `LocalCodingHarnessGemini*` 自动迁移 |
| `remote-access/switch-to-wsl.ps1` | Windows 后台计划任务一键平滑移交至原生 WSL2 `systemd --user`（含无窗口开机唤醒触发器） |
| `remote-access/Caddyfile.example`、`relay.example.json` | 单机与多机 VPS Caddy 反代模板及中继配置模板 |
| `scripts/` | Linux `systemd --user`、macOS `launchd` 双守护安装脚本及跨平台前台启动器 |
| `bridges/`、`tunnels/`、`docker-compose.yml` | 可选第三方桥接器、快速隧道脚本与容器化编排模板 |
| `tests/` | 跨平台自动化单元测试套件 |

## 运行测试

```powershell
# Windows
.venv\Scripts\python.exe -W ignore::ResourceWarning -m unittest discover -s tests -v
```

```bash
# Linux / macOS / WSL2
.venv/bin/python -W ignore::ResourceWarning -m unittest discover -s tests -v
```
