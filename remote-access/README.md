# 远程 HTTPS 接入与多机守护套件（`remote-access/`）

本目录提供与平台无关的远程 MCP HTTPS 接入、后台常驻守护及一键健康体检工具，使仅监听本机回环 `127.0.0.1:<HARNESS_PORT>` 的 Local Coding Harness MCP 可安全接入任何支持 **Streamable HTTP MCP** 的远程或桌面客户端（**Gemini、Claude、ChatGPT、Cursor、Codex** 等）。

> **安全边界提示**：暴露启用了 `code_writer` / `full` 档位与 `execute_bash` 的 MCP 端点等同于授予持有 URL 密钥者本机当前系统账户的远程执行权限。请务必阅读根目录 [`README.md`](../README.md) 的“安全边界”章节：不要公开或提交 `.env`、`relay.json`、`ngrok.yml`、`current-url.txt`；若需强隔离，请使用无敏感凭据的专用低权限系统账户、容器或独立虚拟机运行。

## 1. 组件一览

| 文件 | 作用 |
| --- | --- |
| `bootstrap.py` | 新机器初始化 `.env`（自动生成高熵 `HARNESS_URL_SECRET`、写入 `HARNESS_NODE_NAME`）并可选生成 `relay.json`（支持 `--remote-port` 多机端口分配） |
| `harness_ctl.py` | 跨平台统一运维与体检 CLI（纯标准库，支持 `status`、`show-url`、`configure`、`doctor`） |
| `server_runner.py` | 跨平台本地 HTTP MCP 服务守护进程（5 MB 日志自动轮转、`logs/server.pid` 维护、`.env` 全量透传） |
| `relay_runner.py` | 跨平台 OpenSSH 反向隧道守护进程（自动重连、5 MB 日志轮转、`logs/relay.pid` 维护、自动发布 `current-url.txt`） |
| `ngrok_runner.py` | 跨平台 ngrok 备用隧道守护进程（自动解析公网地址、5 MB 日志轮转、`logs/ngrok.pid` 维护） |
| `install-windows-tasks.ps1` | Windows 无窗口登录自启计划任务注册/卸载（`LocalCodingHarnessServer` + `LocalCodingHarnessRelay`，自动平滑迁移并清理旧版 `LocalCodingHarnessGemini*` 任务） |
| `switch-to-wsl.ps1` | 一键停用 Windows 端计划任务并移交至 WSL2 `systemd --user` 双守护，同时注册无窗口 `LocalCodingHarnessWslBoot` 登录自唤醒触发器 |
| `gateway.ps1` | Windows 一站式服务控制（动态读取 `.env` 与 `relay.json`，基于 PID 树与项目路径精准启停，集成 `-Action Doctor`） |
| `Caddyfile.example` / `relay.example.json` | VPS Caddy 反代配置模板（含单机、多机子域名、多机单域名路径前缀三种写法）与中继配置模板 |

## 2. 新机器初始化（`bootstrap.py`）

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

## 3. 方案 A（推荐）：VPS + Caddy + SSH 反向隧道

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
Local Coding Harness MCP Server (v0.4.0)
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

# 2. 显示连接地址（默认脱敏；加 --reveal 输出完整密钥地址以粘贴到客户端）
python3 remote-access/harness_ctl.py show-url
python3 remote-access/harness_ctl.py show-url --reveal

# 3. 更新 .env 配置（保留既有 HARNESS_URL_SECRET）
python3 remote-access/harness_ctl.py configure --workspace ~/projects/new-repo --mode code_writer --node-name studio-mac

# 4. 一键五步端到端体检（全程不打印任何明文密钥）
python3 remote-access/harness_ctl.py doctor
```

`doctor` 按序执行 5 项检查：

1. **`.env` 与密钥完整性**：工作区目录存在、端口合法、`HARNESS_URL_SECRET` / `HARNESS_AUTH_TOKEN` 非占位符且长度达标；
2. **本机回环健康检查**：直连 `http://127.0.0.1:<HARNESS_PORT>/healthz`（自动绕过系统代理）确认服务存活并校验版本号与 `node_name`；
3. **SSH 中继连通性**：若存在 `relay.json`，执行 `ssh -o BatchMode=yes <ssh_target> true` 验证免密连通；
4. **公网 `/healthz` 可达性与指纹收敛**：请求 `<public_base_url>/healthz`，确认公网仅返回最小化 `{"status": "ok"}`；
5. **公网未授权拦截校验**：不带密钥请求 `<public_base_url>/mcp`，确认严格返回 **HTTP `401 Unauthorized`**。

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

## 6. 方案 B（备用）：ngrok 隧道

当没有自有 VPS 时，可使用 ngrok 官方 Agent（二进制置于已忽略的 `tools/` 目录或系统 `PATH`）：

```powershell
ngrok config add-authtoken <YOUR_NGROK_TOKEN> --config .\remote-access\ngrok.yml
.venv\Scripts\python.exe .\remote-access\ngrok_runner.py
```

`ngrok_runner.py` 会自动剥离代理环境变量（避免免费版 `ERR_NGROK_9009`），捕获公网 HTTPS 地址并拼接 `.env` 中的 `HARNESS_URL_SECRET` 写入 `remote-access/current-url.txt`。
