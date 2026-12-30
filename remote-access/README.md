# 本地客户端与免 VPS / 自有 VPS 远程 HTTPS 接入套件（`remote-access/`）

本目录提供纯 Python 标准库编写的跨平台客户端配置生成器、**免 VPS 公网 HTTPS 隧道守护器**（Cloudflare Quick / Named Tunnel、ngrok 免费固定域名、Tailscale Funnel）、自有 VPS OpenSSH 反向隧道守护器及六步端到端健康体检工具。

> **安全边界提示（URL 即凭证）**：在 HTTP / 隧道模式下，`http(s)://<host>/<HARNESS_URL_SECRET>/mcp` 这串带密钥的 URL 本身就是访问凭证——严禁将其粘贴到公开聊天、截图或工单！暴露启用了 `code_writer` / `full` 档位与 `execute_bash` 的 MCP 端点等同于授予持有 URL 密钥者本机当前系统账户的远程执行权限。请务必阅读根目录 [`README.md`](../README.md) 的“安全边界”章节：不要公开或提交 `.env`、`tunnel.json`、`relay.json`、`ngrok.yml`、`current-url.txt`。

> **验证范围说明**：本目录的自动化测试覆盖配置生成、命令构造、URL/日志解析与安全脱敏；Cloudflare Quick/Named、Tailscale Funnel、ngrok 等第三方服务的真实连通性仍取决于你的网络、客户端二进制版本和账号套餐，首次部署后请运行 `harness_ctl.py doctor` 实测。免费额度、域名后缀与可用性由第三方服务商调整，不代表项目保证永久可用。

## 1. 组件一览

| 文件 | 作用 |
| --- | --- |
| `bootstrap.py` | 新机器初始化 `.env`（自动生成高熵 `HARNESS_URL_SECRET`，支持 `--proxy`）并可选一步写入免 VPS `tunnel.json` 或 VPS `relay.json` |
| `harness_ctl.py` | 跨平台统一运维、零 SSH 中继部署与令牌签发（`deploy-relay`、`relay-token`）、多机编排、自更新与历史孤儿清理与六步体检 CLI（`status`、`show-url`、`set-workspace`、`install-local-launcher`、`client-config`、`use-tunnel`、`update`、`cleanup-orphans`、`fleet`、`configure`、`doctor`） |
| `vps_relay_server.py`、`ws_tunnel_client.py`、`ws_relay_proto.py` | **零 SSH 纯标准库 HTTPS/WSS 反向中继套件**：VPS 以无登录权限的 `harness-relay` 监听回环 `127.0.0.1:18760`，开发机仅凭单机可吊销 `HARNESS_RELAY_TOKEN` 出站 443 挂载 `/n/<node_slug>/*`，0 秒重连接管且零 SSH 密钥暴露 |
| `server_runner.py` | 跨平台本地 HTTP MCP 服务守护进程（5 MB 日志自动轮转、`logs/server.pid` 维护、`.env` 全量透传） |
| `tunnel_runner.py` | **统一隧道守护进程**：原生支持 `vps-ws`（零 SSH 中继）、`cloudflare-quick`、`ngrok`、`cloudflare-named`、`tailscale-funnel` 及 `vps-ssh` 模式（密钥均走环境变量不进进程命令行、自动发布 `current-url.txt`） |
| `relay_runner.py` / `ngrok_runner.py` | 独立 OpenSSH / ngrok 单一用途守护脚本（与 `tunnel_runner.py` 并存） |
| `install-windows-tasks.ps1` | Windows 无窗口登录自启计划任务注册/卸载（`LocalCodingHarnessServer` + `LocalCodingHarnessRelay`，自动平滑迁移并清理旧版 `LocalCodingHarnessGemini*` 任务） |
| `switch-to-wsl.ps1` | 一键停用 Windows 端计划任务并移交至 WSL2 `systemd --user` 双守护，同时注册无窗口 `LocalCodingHarnessWslBoot` 登录自唤醒触发器 |
| `gateway.ps1` | Windows 一站式服务控制（动态读取 `.env` 与 `relay.json`，基于 PID 树与项目路径精准启停，集成 `-Action Doctor`） |
| `tunnel.example.json` / `Caddyfile.example` / `relay.example.json` | 免 VPS 隧道配置模板、VPS Caddy 反代配置模板与 SSH 中继模板 |

## 2. 没有 VPS 的用户怎么用？（4 种零服务器方案）

### 方式 0：仅在本地使用（Claude Code / Gemini CLI / Codex / Cursor / Claude Desktop）

**完全不需要开启任何公网隧道**。初始化 `.env` 后直接生成对应客户端的 `stdio` 配置：

```bash
python3 remote-access/bootstrap.py --workspace ~/projects/demo
python3 remote-access/harness_ctl.py client-config
```

按终端打印出的命令（如 `claude mcp add ...`）或 JSON 片段粘贴到客户端即可使用。

### 方式 1：Cloudflare Quick Tunnel（0 元 · 免注册 · 免域名 · 免 VPS，最快体验网页端 AI）

只需本机安装 [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)（macOS: `brew install cloudflared`；Windows: `winget install Cloudflare.cloudflared`；Ubuntu/WSL2: 官方 deb 包或直接放入本仓库 `tools/cloudflared`）：

```bash
# 1. 初始化并选择 cloudflare-quick（国内网络若直连 Cloudflare 不通，加 --proxy http://127.0.0.1:7897，自动注入 NO_PROXY=127.0.0.1,localhost,::1）
python3 remote-access/bootstrap.py --workspace ~/projects/demo --tunnel cloudflare-quick [--proxy http://127.0.0.1:7897]

# 2. 注册开机后台守护（Linux/WSL2 用 install_systemd_user_service.sh；macOS 桌面终端用 install_macos_launchagent.sh；Windows 用 install-windows-tasks.ps1 + gateway.ps1 -Action Restart）
./scripts/install_systemd_user_service.sh

# 3. 等待 3~5 秒隧道建立后，打印完整 HTTPS 连接地址粘贴到 Gemini / Claude / ChatGPT 网页端并跑六步体检
python3 remote-access/harness_ctl.py show-url --reveal
python3 remote-access/harness_ctl.py doctor
```

> 注：Quick Tunnel 无需注册账号，但每次重启隧道进程后 `https://<随机名>.trycloudflare.com` 域名会变化。若希望重启后 URL 保持不变，可考虑下方方式 2、3 或 4；域名的长期可用性、配额和免费政策由对应服务商控制，并非项目能保证“永久”。

### 方式 2：ngrok 静态域名（0 元 · 免 VPS · 免买域名 · 重启后 URL 通常不变）

ngrok 免费账号可在后台（Domains 页面）获得静态子域名（域名后缀、数量、带宽和具体免费政策以 ngrok 当前套餐为准）：

```bash
# 1. 安装 ngrok，并在初始化时保存 authtoken 与免费静态域名（token 仅保存在本机 0600 权限 .env 中）
python3 remote-access/bootstrap.py \
  --workspace ~/projects/demo \
  --tunnel ngrok \
  --public-base-url https://<你的静态域名> \
  --ngrok-authtoken <YOUR_NGROK_AUTHTOKEN>

# 2. 启动后台双服务（Linux/WSL2 示例；Windows 执行 .\remote-access\install-windows-tasks.ps1 && .\remote-access\gateway.ps1 -Action Restart）
./scripts/install_systemd_user_service.sh

# 3. 查看客户端 MCP 连接 URL 并体检
python3 remote-access/harness_ctl.py show-url --reveal
python3 remote-access/harness_ctl.py doctor
```

### 方式 3：Tailscale Funnel（0 元 · 免 VPS · 免买域名 · 使用 `*.ts.net` 域名）

如果你已经在用免费的 Tailscale，在 Tailscale 管理台开启 Funnel 权限后：

```bash
python3 remote-access/bootstrap.py --workspace ~/projects/demo --tunnel tailscale
./scripts/install_systemd_user_service.sh
python3 remote-access/harness_ctl.py show-url --reveal
```

`tunnel_runner.py` 会自动通过 `tailscale status --json` 识别本机 `https://<machine>.<tailnet>.ts.net` 域名并发布加密连接地址。

### 方式 4：Cloudflare Named Tunnel（0 元免买 VPS · 自有域名固定 URL）

如果你有一个托管在免费 Cloudflare DNS 下的域名（无需买任何 VPS 服务器），在 Cloudflare Zero Trust → Networks → Tunnels 创建一个 Tunnel，将 Public Hostname（如 `mcp.yourdomain.com`）指向 `http://127.0.0.1:8765`，复制 Tunnel Token：

```bash
python3 remote-access/bootstrap.py \
  --workspace ~/projects/demo \
  --tunnel cloudflare-named \
  --public-base-url https://mcp.yourdomain.com \
  --cf-tunnel-token <YOUR_CLOUDFLARE_TUNNEL_TOKEN>
./scripts/install_systemd_user_service.sh
python3 remote-access/harness_ctl.py doctor
```

## 3. 自有 VPS 最推荐方案：零 SSH 纯 HTTPS/WSS 多机反向中继（`vps-ws`）

传统 SSH 反向隧道需要给每台开发机发放 VPS SSH 权限；改用内置纯标准库 `vps-ws` 中继后，**开发机完全不需要 VPS 的 SSH 密钥或登录权限**，仅凭管理员签发的单机可吊销 Token 出站访问 HTTPS 443 即可：

```bash
# 1. 仅在管理员本机执行一次：部署无特权 harness-relay systemd 服务并自动更新 Caddy /_relay/* 与 /n/* 路由
python3 remote-access/harness_ctl.py deploy-relay --ssh-target my-relay-vps

# 2. 管理员为每台开发机签发独立 Token（VPS 仅保存 SHA-256 哈希，支持 list / revoke 随时吊销）
python3 remote-access/harness_ctl.py relay-token issue --ssh-target my-relay-vps --node win-workstation --reveal

# 3. 在目标开发机执行（零 SSH 密钥依赖，Token 仅保存在 0600 .env 中，重启守护即可生效）
python3 remote-access/harness_ctl.py use-tunnel --provider vps-ws \
  --relay-url wss://mcp.example.com/_relay/connect \
  --node-slug win-workstation \
  --relay-token <hrly_...>
python3 remote-access/harness_ctl.py doctor
```

公网接入地址统一为 `https://<domain>/n/<node_slug>/<HARNESS_URL_SECRET>/mcp`，且可与既有 `vps-ssh` 路由在同一台 Caddy 上无痛共存。

## 4. 自有 VPS 传统兼容方案：VPS + Caddy + SSH 反向隧道（`vps-ssh`）

```powershell
# Windows（在仓库根目录执行）
.venv\Scripts\python.exe remote-access\bootstrap.py `
  --workspace D:\Projects\demo `
  --mode code_writer `
  --node-name win-workstation `
  --ssh-target my-relay-vps `
  --remote-port 18765 `
  --public-base-url https://mcp.example.com
```

```bash
# Linux / macOS / WSL2
.venv/bin/python remote-access/bootstrap.py \
  --workspace ~/projects/demo \
  --mode code_writer \
  --node-name macbook-pro \
  --ssh-target my-relay-vps \
  --remote-port 18765 \
  --public-base-url https://mcp.example.com
```

- 已存在 `.env` 时**绝不覆盖**既有 `HARNESS_URL_SECRET`（除非显式加 `--force`）；若仅传 `--node-name` 可在不轮换密钥的前提下更新节点标识。
- 仅在本地使用、暂不配 VPS 时，省略 `--ssh-target` 与 `--public-base-url` 即可。

中继链路如下：

```text
MCP Client (Gemini / Claude / ChatGPT / Cursor)
   │  HTTPS :443  (https://<domain>/<HARNESS_URL_SECRET>/mcp)
   ▼
VPS Caddy (TLS 自动续期 + flush_interval -1 流式反代)
   │  VPS Loopback 127.0.0.1:<remote_port> (默认 18765)
   ▼
SSH 反向隧道 (本机主动连出 ssh -N -T -R 127.0.0.1:18765:127.0.0.1:8765)
   │  Local Loopback 127.0.0.1:<HARNESS_PORT> (默认 8765)
   ▼
Local Coding Harness MCP Server
```

### A1. VPS 端配置 Caddy

1. 云防火墙/安全组仅放行入站 **TCP 80、443**（以及管理用 SSH 22），**严禁**对公网开放 `18765`/`18766` 等回环中继端口。
2. 将域名 A/AAAA 记录指向 VPS 公网 IP。
3. 安装最新稳定版 Caddy（建议 2.8+），参考 [`Caddyfile.example`](Caddyfile.example) 编辑 `/etc/caddy/Caddyfile`：

   ```caddyfile
   mcp.example.com {
       reverse_proxy 127.0.0.1:18765 {
           flush_interval -1
       }
   }
   ```

4. 校验并启动 Caddy：

   ```bash
   sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
   sudo systemctl enable --now caddy
   sudo systemctl reload caddy
   ```

### A2. 本机配置 SSH 免密别名

在 `~/.ssh/config`（Windows 为 `C:\Users\<user>\.ssh\config`）配置专用于端口转发的 VPS 别名（建议在 VPS 建立无 `sudo` 权限的专用低权限中继用户）：

```sshconfig
Host my-relay-vps
    HostName <VPS_PUBLIC_IP>
    User mcp-relay
    Port 22
    IdentityFile ~/.ssh/id_ed25519_mcp_relay
    IdentitiesOnly yes
    ServerAliveInterval 20
    ServerAliveCountMax 3
```

先在终端验证 `ssh my-relay-vps true` 返回 `0`。

### A3. 三平台后台自启与守护管理

#### Windows（无窗口计划任务 `pythonw.exe`）

```powershell
.\remote-access\install-windows-tasks.ps1
.\remote-access\gateway.ps1 -Action Restart
.\remote-access\gateway.ps1 -Action Doctor
```

常用操作：

- 查看状态（密钥自动脱敏）：`.\remote-access\gateway.ps1 -Action Status`
- 查看完整客户端连接 URL：`.\remote-access\gateway.ps1 -Action ShowUrl -Reveal`
- 修改默认工作区/档位/端口/节点名并热重启本地服务（隧道不断）：
  `.\remote-access\gateway.ps1 -Action Configure -Workspace D:\Projects\app -Mode code_writer -NodeName win-main`
- 停止或卸载：
  `.\remote-access\gateway.ps1 -Action Stop`
  `.\remote-access\install-windows-tasks.ps1 -Uninstall`

#### Linux / WSL2（`systemd --user` 双守护）

当 `remote-access/relay.json` 存在（或显式传 `--with-relay`）时，安装脚本会自动同时注册并启动 `local-harness-mcp.service` 与 `local-harness-relay.service`，且复用已有 `.env` 密钥：

```bash
./scripts/install_systemd_user_service.sh ~/projects/demo 8765 --with-relay
systemctl --user status local-harness-mcp.service local-harness-relay.service
# 若从已有 Windows 计划任务平滑切换至 WSL2 原生常驻（在 Windows PowerShell 中执行）：
# .\remote-access\switch-to-wsl.ps1 -Distro Ubuntu -WslRepoPath "~/workspace/local-coding-harness-mcp"
# 卸载双服务
./scripts/install_systemd_user_service.sh --uninstall
```

#### macOS（`launchd` LaunchAgents 双守护）

```bash
./scripts/install_macos_launchagent.sh ~/projects/demo 8765 --with-relay
# 同时安装 com.local.coding-harness-mcp 与 com.local.harness-relay
# 卸载双服务
./scripts/install_macos_launchagent.sh --uninstall
```

## 4. 跨平台运维与一键体检（`harness_ctl.py`）

`remote-access/harness_ctl.py` 仅依赖 Python 标准库，在 Windows / Linux / macOS / WSL2 上用法完全一致：

```bash
# 1. 查看本地服务、PID 状态、中继配置与脱敏 URL
python3 remote-access/harness_ctl.py status

# 2. 显示连接地址（默认脱敏；加 --reveal 向 stderr 输出凭证安全警告并打印完整密钥地址）
python3 remote-access/harness_ctl.py show-url
python3 remote-access/harness_ctl.py show-url --reveal

# 3. 一键全局切换默认工作目录（同步 .env、~/.workbuddy/mcp.json、~/.gemini/config/mcp_config.json、启动器并热重载 launchd/systemd）
python3 remote-access/harness_ctl.py set-workspace ~/Desktop

# 4. 更新 .env 配置（保留既有 HARNESS_URL_SECRET）
python3 remote-access/harness_ctl.py configure --workspace ~/projects/new-repo --mode code_writer --node-name studio-mac

# 5. 一键六步端到端体检（全程不打印任何明文密钥；运行代码与磁盘漂移时输出 [WARN]）
python3 remote-access/harness_ctl.py doctor

# 6. 一键自更新（Linux / macOS / Windows）：git pull --ff-only → uv lock/sync → 单测门禁 → 独立定时器重启/热重载 → doctor 验收
python3 remote-access/harness_ctl.py update
# 仅热重载子进程（不重启整个 systemd 单元）并顺带清理历史孤儿进程（三平台通用）：
python3 remote-access/harness_ctl.py update --via-sentinel --clean-orphans

# 7. 历史孤儿进程预览与清理（Linux / macOS / Windows 三平台通用；默认只预览，加 --apply 才终止）
python3 remote-access/harness_ctl.py cleanup-orphans
python3 remote-access/harness_ctl.py cleanup-orphans --apply
python3 remote-access/harness_ctl.py cleanup-orphans --matching "next-server|uvicorn|runserver" --apply
python3 remote-access/harness_ctl.py cleanup-orphans --pids 12345,12346 --apply
```

> **升级与历史孤儿提醒（Linux / macOS / Windows）**：
> - `git pull` 后常驻的 `server_runner` / `tunnel_runner` / MCP 子进程**不会自动换内存里的旧代码**，请用 `update` 或 `doctor` 检查是否有代码漂移告警；多机部署时**每台开发机都要各自执行一次 `update`**（远端 `origin/main` 需先包含目标提交）。
> - **升级后新版本的三平台孤儿防护**：
>   - **Linux**：`pgid`/`killpg` 整组管理，专用 systemd 服务还受 `KillMode=control-group` 保护（`OOMPolicy=continue` 防单任务 OOM 连带杀整个服务）。
>   - **macOS**：`killpg` 进程组管理 + 跨重启注册表（重启恢复时用 `ps` 启动时间戳校验 `pgid` 未复用才接管）。
>   - **Windows**：原生 **Job Object** 关联子进程树，`manage_task(action='kill')` 通过 `TerminateJobObject` 在 shell 已退出后也能整树结束（并用 `taskkill /T` 兜底）；跨重启通过持久化的 PID 列表 + `GetProcessTimes` 创建时间戳校验后精确终止（防 PID 复用误杀）。三平台都支持 `prune(kill_orphans=True)` 和 `execute_bash(cleanup_group_on_exit=True)`。
> - **升级前已经存在的历史孤儿**（旧版本 shell 先退出留下的孤儿孙进程）：
>   - **Linux systemd 服务**：默认 `update` 完整重启 `local-harness-mcp.service` 时 systemd 自动扫净服务 cgroup；`--via-sentinel` 热重载时加 `--clean-orphans` 也可清理。
>   - **Windows / macOS / 非 systemd Linux**：用 `cleanup-orphans` 先预览、确认后加 `--apply`（自动识别父进程已退出/由 launchd 或 systemd 托管且命令含 `vite preview` / `vite.js preview` 或 `esbuild --service` 的孤儿；用 `--matching "<正则>"` 匹配其它自定义服务命令，用 `--pids <列表>` 精确指定 PID）。终止时 Windows 走 `taskkill /T /F` 整棵进程树，macOS/Linux 按进程组或精确 PID 列表处理；始终保护当前 `server_runner`/MCP 子进程任务树、隧道进程树与本进程祖先链，不会全局误杀 `PPID=1` 的系统或用户守护进程。

`doctor` 按序执行 6 项检查：

1. **`.env`、文件权限与 `.venv` 路径完整性**：工作区目录存在、端口合法、`HARNESS_URL_SECRET` / `HARNESS_AUTH_TOKEN` 强度达标、密钥配置文件 POSIX `0600` 权限审计，以及安装目录迁移后的 `.venv/bin` 残留路径告警；
2. **本机回环健康检查**：直连 `http://127.0.0.1:<HARNESS_PORT>/healthz`（自动绕过系统代理）确认服务存活并校验版本号与 `node_name`；
3. **隧道配置、依赖与出站代理核查**：按当前生效模式（`tunnel.json` 免 VPS 隧道 / `relay.json` VPS SSH 隧道 / 纯本机直连）校验对应二进制（`cloudflared`、`ngrok`、`tailscale` 或 `ssh -o BatchMode=yes <ssh_target> true`）、令牌完整性与 `HARNESS_TUNNEL_PROXY` / `HTTPS_PROXY` + `NO_PROXY` 设置；
4. **公网 `/healthz` 可达性与指纹收敛**：请求 `<public_base_url>/healthz`，确认公网仅返回最小化 `{"status": "ok"}`（若配置了公网隧道但尚未生成可用 `current-url.txt`，严格判 **FAIL**）；
5. **公网未授权拦截校验**：不带密钥请求 `<public_base_url>/mcp`，确认严格返回 **HTTP `401 Unauthorized`**；
6. **公网带密钥端到端 MCP `initialize` 握手实测**：经公网 URL 发送真实 JSON-RPC `initialize` POST 请求，校验 HTTP `200` 与 `protocolVersion=2025-06-18` 返回。

## 5. 多机器同时接入同一客户端 / 复用同一台 VPS

当你拥有多台开发机（例如 **机器 A：Windows 台式机** + **机器 B：macOS 笔记本 / Linux GPU 机**），可以复用**同一台 VPS** 同时挂载到同一个 AI 客户端中协同工作：

- **节点身份区分**：每台机器在 `.env` 配置各自独立的 `HARNESS_NODE_NAME`（如 `win-desktop`、`linux-gpu`）与各自独立生成的 `HARNESS_URL_SECRET`。模型调用 `harness_init` 时会看到清晰的 `node_name` 与 `hostname`，审计日志 `.harness/audit.jsonl` 也会标记 `node`。
- **远端端口隔离**：机器 A 的 `relay.json` 使用 `"remote_port": 18765`，机器 B 使用 `"remote_port": 18766`（以此类推 `18767`...），本机 `HARNESS_PORT` 均可保持 `8765` 互不冲突。

### 写法一：独立子域名方案（推荐，兼容所有客户端）

- 机器 A：`bootstrap.py --node-name win-a --remote-port 18765 --ssh-target my-vps --public-base-url https://win-a.mcp.example.com`
- 机器 B：`bootstrap.py --node-name gpu-b --remote-port 18766 --ssh-target my-vps --public-base-url https://gpu-b.mcp.example.com`

VPS `/etc/caddy/Caddyfile`：

```caddyfile
win-a.mcp.example.com {
    reverse_proxy 127.0.0.1:18765 {
        flush_interval -1
    }
}

gpu-b.mcp.example.com {
    reverse_proxy 127.0.0.1:18766 {
        flush_interval -1
    }
}
```

### 写法二：单域名路径前缀（`handle_path`）方案（只需一个域名/一张证书）

Caddy 的 `handle_path` 会在转发前自动剥离节点前缀（如 `/win-a`），后端 `harness_server.py` 依然正常匹配 `/<HARNESS_URL_SECRET>/mcp` 与 `/healthz`：

- 机器 A：`bootstrap.py --node-name win-a --remote-port 18765 --ssh-target my-vps --public-base-url https://mcp.example.com/win-a`
- 机器 B：`bootstrap.py --node-name gpu-b --remote-port 18766 --ssh-target my-vps --public-base-url https://mcp.example.com/gpu-b`

VPS `/etc/caddy/Caddyfile`：

```caddyfile
mcp.example.com {
    handle_path /win-a/* {
        reverse_proxy 127.0.0.1:18765 {
            flush_interval -1
        }
    }
    handle_path /gpu-b/* {
        reverse_proxy 127.0.0.1:18766 {
            flush_interval -1
        }
    }
}
```

此时两台机器的完整连接地址分别为 `https://mcp.example.com/win-a/<secret_A>/mcp` 和 `https://mcp.example.com/gpu-b/<secret_B>/mcp`，均可直接通过 `harness_ctl.py doctor` 五步体检！

## 6. 附：独立 `ngrok_runner.py`（旧版单独运行脚本）

推荐使用第 1–3 节统一的 `tunnel_runner.py` + `harness_ctl.py use-tunnel --provider ngrok`（无需手写 `ngrok.yml`，通过环境变量安全注入 `NGROK_AUTHTOKEN`）。若已有现成 `remote-access/ngrok.yml` 配置，也可单独运行旧版 `ngrok_runner.py`：

```powershell
ngrok config add-authtoken <YOUR_NGROK_TOKEN> --config .\remote-access\ngrok.yml
.venv\Scripts\python.exe .\remote-access\ngrok_runner.py
```

`ngrok_runner.py` 会自动剥离代理环境变量（避免免费版 `ERR_NGROK_9009`），捕获公网 HTTPS 地址并拼接 `.env` 中的 `HARNESS_URL_SECRET` 写入 `remote-access/current-url.txt`。
