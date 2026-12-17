# 让 Gemini 网页版通过 HTTPS 使用本机 Harness MCP

这个目录把仅监听 `127.0.0.1:8765` 的 MCP 服务暴露成一个带随机密钥路径的 HTTPS Streamable HTTP 端点，供 Gemini 网页版的自定义应用（Settings → Connected Apps → Custom apps → Add a custom app，具体入口取决于账号/地区）连接。认证密钥在 URL 路径里，不需要额外请求头。

> **重要安全提示**：这等于把本地编码 Agent 的远程执行权限交给能访问该 URL 的客户端。`execute_bash`、`switch_workspace`、文件读写能力都运行在启动服务的本机账户下，可使用该账户可读的本地密钥和 SSH 配置。如果该账户能 `ssh` 到存有敏感数据的 VPS，MCP 也可以间接访问 VPS。详见根目录 README 的“安全边界”。不要公开 URL、不要提交 `.env`；怀疑泄露时更换 `HARNESS_URL_SECRET` 并重启服务。若需要强隔离，请用专用低权限系统账号或无凭据的隔离虚拟机，不要用有敏感数据访问权的主账号。

## 在每台新机器上准备

```powershell
# 仓库根目录；先按根 README 创建 .venv
.venv\Scripts\python.exe gemini-access\bootstrap.py --workspace D:\Projects\demo --mode code_writer
```

Linux/macOS 把解释器换成 `.venv/bin/python`。这会生成机器专属的 `.env`（含随机 `HARNESS_URL_SECRET`），不会被提交。需要固定主工作区或改默认档位时，改 `.env` 的 `HARNESS_WORKSPACE`、`HARNESS_MODE`；模型仍可在运行时用 `switch_workspace`/`switch_mode` 修改当前进程。

## 方案 A（推荐）：VPS + Caddy + SSH 反向隧道

```text
Gemini Web → https://<domain>/<secret>/mcp → VPS Caddy :443
    → VPS 127.0.0.1:18765 → SSH 反向隧道（本机主动连出）
    → 本机 127.0.0.1:8765 → Harness MCP
```

本方案不依赖第三方隧道域名轮换；本机无需公网入站端口，VPS 只作为 TLS 终结与回环反代。每次请求的目标仍是**本机** MCP，但请阅读上方安全提示。

### A1. 在 VPS 上准备 Caddy

1. 准备一台有公网 IP 的 Linux VPS（Ubuntu 24.04 已验证），云防火墙/安全组放行入站 TCP **80 和 443**，保留 SSH 22，**不要**对公网开放 18765。
2. 域名解析到 VPS 公网 IP。没有自有域名时，可用把 IP 编码进域名的免费通配 DNS，例如 `https://<ip-with-dashes或dotted>.sslip.io`（文档示例地址：`203.0.113.10.sslip.io`）；这类域名随 IP 变化，不适合 IP 会变的场景，建议生产用自有域名。Let's Encrypt HTTP-01 验证需要公网能访问 80，TLS 访问需要 443。
3. 安装 Caddy（官方文档：<https://caddyserver.com/docs/install>）。Ubuntu 仓库的 Caddy 2.6.2 较旧，建议使用官方最新稳定二进制或官方软件源；本项目验证版本为 2.11.9。Debian 包安装示例：`sudo apt update && sudo apt install -y caddy`，然后按官方方式升级到较新稳定版并 `sudo systemctl enable --now caddy`。
4. 参考 [Caddyfile.example](Caddyfile.example) 写 `/etc/caddy/Caddyfile`：

   ```caddyfile
   mcp.example.com {
       reverse_proxy 127.0.0.1:18765 {
           flush_interval -1
       }
   }
   ```

   `flush_interval -1` 对 MCP 的 SSE 流式响应很重要。保存后运行：

   ```bash
   sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
   sudo systemctl restart caddy
   sudo journalctl -u caddy -f   # 首次会自动申请 Let's Encrypt 证书
   ```

### A2. 在本机配置 SSH 别名

`~/.ssh/config`（Windows 为 `C:\Users\<user>\.ssh\config`）增加一个只用于中继的别名。下例假设你已经把公钥部署到该 VPS：

```sshconfig
Host my-relay-vps
    HostName <VPS_PUBLIC_IP>
    User <ssh_user>
    Port 22
    ServerAliveInterval 20
    ServerAliveCountMax 3
    IdentitiesOnly yes
    # IdentityFile ~/.ssh/id_ed25519_mcp_relay   # 建议用专用密钥；勿把敏感账号给远程 MCP 使用
```

先验证 `ssh my-relay-vps true`。Windows 需要系统自带的 `ssh.exe`。为了隔离，VPS 上可建立专用低权限中继用户，仅允许端口转发、无 sudo、不能读敏感目录，并只把该用户的对应用公钥授权给本机运行 MCP 的受限账户。

### A3. 本机配置并启动 relay

复制模板并修改（本机运行期文件，Git 已忽略）：

```powershell
Copy-Item .\gemini-access\relay.example.json .\gemini-access\relay.json
# 编辑 relay.json：ssh_target=你的 SSH 别名，public_base_url=https://你的域名
```

或在 `bootstrap.py` 时一并写入：

```powershell
.venv\Scripts\python.exe gemini-access\bootstrap.py --workspace D:\Projects\demo `
  --ssh-target my-relay-vps --public-base-url https://mcp.example.com
```

配置文件字段：

| 字段 | 含义 |
| --- | --- |
| `ssh_target` | `~/.ssh/config` 中的 Host 别名 |
| `remote_port` | VPS 回环监听端口，默认 `18765`；必须与 Caddyfile 的 `reverse_proxy` 一致 |
| `public_base_url` | 公网 HTTPS 根地址，不含 `/<secret>/mcp` |
| `publish_url` | `true` 时在成功连接后把完整连接地址写入 `current-url.txt` |

直接前台运行：`.venv/bin/python gemini-access/relay_runner.py`（Windows `.venv\Scripts\python.exe gemini-access\relay_runner.py`）。它使用系统 OpenSSH 执行 `ssh -N -T ... -R 127.0.0.1:18765:127.0.0.1:8765 <ssh_target>`，失败/断线自动重连，日志在 `gemini-access/logs/relay-runner.log` 与 `relay.stdout.log`。

Windows 建议用静默后台任务：

```powershell
.\gemini-access\install-windows-tasks.ps1
.\gemini-access\gateway.ps1 -Action Restart
.\gemini-access\gateway.ps1 -Action Status
```

- 两个计划任务 `LocalCodingHarnessGeminiServer`、`LocalCodingHarnessGeminiVpsRelay` 都通过 `pythonw.exe` 启动，无前台终端窗口；子进程重定向到日志并带 `CREATE_NO_WINDOW`。
- `gateway.ps1 -Action Restart` 重启本地服务与中继；`-Action Stop` 停止当前运行；`-Action Configure -Workspace ... -Mode ...` 改写 `.env` 默认值并只重启 HTTP 服务；`-Action RestartTunnel` 只重启中继。
- `install-windows-tasks.ps1 -Uninstall` 删除这两个任务；脚本不会动旧版 ngrok 任务。

### A4. 验证

`gateway.ps1 -Action Status` 会显示本地 `ok` 和 `Connector URL`。也可以直接测：

```powershell
# 健康检查（无需密钥）
Invoke-RestMethod https://mcp.example.com/healthz
# 未带路径密钥应返回 401
# 用完整 current-url.txt（https://.../<secret>/mcp）在 Gemini 自定义应用中保存
```

真正可用的 MCP 客户端应完成 `initialize`、`tools/list`（正常为 12 个工具）及一次工具调用。外部端口排错优先检查：云防火墙是否放行 TCP 443（也要保留 80 给 ACME）；`sudo ss -ltnp | grep -E ':80 |:443 '`；`sudo journalctl -u caddy -n 80`；`sudo ss -ltnp | grep 18765`；本机 `relay-runner.log`/`relay.stdout.log`。若 Caddy 有证书但外部 443 超时，而服务器本机 `curl --resolve <domain>:443:127.0.0.1 https://<domain>/healthz` 正常，则是云侧防火墙未放行，而不是 Caddy 故障。

## 方案 B（备用）：ngrok

客户端必须能访问 ngrok 且账户有 authtoken。安装官方 Agent（Windows 放到 `tools\ngrok.exe`，Linux/macOS 放到 `tools/ngrok` 并 `chmod +x`；也可用系统包管理/官方下载页 <https://ngrok.com/download>）。不要把二进制提交进仓库（`tools/` 已忽略）。

```powershell
.\tools\ngrok.exe version
.\tools\ngrok.exe config add-authtoken <YOUR_TOKEN> --config .\gemini-access\ngrok.yml
.\.venv\Scripts\python.exe .\gemini-access\ngrok_runner.py
```

`ngrok_runner.py` 用该机器 `.env` 的随机路径密钥生成 `https://<你的ngrok域名>/<secret>/mcp` 并写入 `current-url.txt`；它读取 ngrok 的 JSON 日志/本地 agent API，断线自动重连。`ngrok.yml` 是真实令牌，已被 `.gitignore` 排除，绝不要提交或贴到聊天里。Windows 旧脚本 `run-tunnel.ps1` 在存在 `ngrok.yml` 时会优先调用 `ngrok_runner.py`，否则回退到已弃用的 localhost.run 匿名隧道（仅临时排障）。ngrok 免费层、代理/企业 TLS 检查可能影响连接，长期稳定仍优先方案 A。

## 维护与清理

- 日志：`gemini-access/logs/`（被忽略，可能含敏感 URL/请求信息，分享日志前先脱敏）。
- 当前地址：`gemini-access/current-url.txt`（被忽略，含完整密钥 URL）。
- 修改默认工作区/档位后运行 `gateway.ps1 -Action RestartServer`（保留中继/公网 URL 不变）；运行时切换由模型调用 MCP 工具完成，重启服务后才回到 `.env` 默认值。
- 不需要公网服务时：本机 `gateway.ps1 -Action Stop`，或登录 VPS `sudo systemctl stop caddy`。长期禁用 Windows 自启用 `Disable-ScheduledTask -TaskName LocalCodingHarnessGeminiServer,LocalCodingHarnessGeminiVpsRelay`（恢复用 `Enable-ScheduledTask`）。
- 轮换 URL 密钥：在 `.env` 更换随机 `HARNESS_URL_SECRET` 后 `gateway.ps1 -Action Restart`，再更新 Gemini 中的地址。
- 本机若安装了 ngrok 备用任务 `LocalCodingHarnessGeminiTunnel`，应保持 `Disabled`，避免同时存在两个公网入口；它不在新机器的安装脚本里自动创建。
