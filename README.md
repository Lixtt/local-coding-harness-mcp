# Local Coding Harness MCP

本地编码 Agent 的 MCP 服务基座，支持 **Windows、WSL2、Linux、macOS**。通过 Streamable HTTP 或 stdio 向 Gemini 网页版自定义应用、Claude、ChatGPT 等客户端提供受工作区约束的读文件、精确编辑、搜索、只读 Git 审查、交互终端和任务检查点。

在原始 v0.3 基础上增加了：

- 模型可在运行时调用工具切换**工作区**、**权限档位**和**可写子目录**，不再固定启动时的目录。
- 配套的 Gemini 网页版 HTTPS 接入方案：VPS + Caddy + SSH 反向隧道（首选），以及 ngrok 备用脚本。
- Windows 静默后台运行脚本（`pythonw.exe`，无前台终端窗口）和跨平台 Python 守护脚本。
- 可移植的初始化脚本、配置模板和自动化测试。

## ⚠️ 安全边界（务必先读）

支持 `execute_bash`/终端和 `full`/`code_writer` 的 MCP 端点等同于**远程命令执行入口**。URL 路径中的 `HARNESS_URL_SECRET` 是持有即用的凭证，任何拿到完整 URL 的人都可以：

- 读写运行服务的操作系统用户可访问的文件（不仅是工作区，终端可绕过工作区路径限制；`switch_workspace` 也可选择其他目录）；
- 使用该用户已有的 SSH 密钥、云凭据、浏览器/cookie、git 凭证等访问其他机器或服务；
- 通过该用户的 `sudo`/管理员权限影响整台机器。

如果运行 MCP 的本机用户能免密/持密钥 SSH 到存有敏感数据的 VPS，那么拿到 MCP URL 的人也可能通过 `execute_bash → ssh` 访问那台 VPS。**仅把 MCP 服务放在另一台 VPS 上并不能隔离这种间接访问；要隔离，必须让运行 MCP 的账号没有敏感数据的读取权限和跳板凭据（例如专用低权限用户/虚拟机/容器，并为其单独建立无 sudo 的中继账户）。**

建议：

- 仓库保持 Private；`.env`、隧道令牌、SSH 私钥、日志和 `current-url.txt` 已在 `.gitignore` 中排除，绝不要强制提交。
- 不使用时停止本地服务/中继并关闭远端 Caddy；不要把本机 `8765` 或 VPS `18765` 对公网开放。
- 定期轮换 `HARNESS_URL_SECRET` 和 ngrok/SSH 凭据。URL 泄露后立即更换并重启服务。
- 若只需只读分析，仍应配合专用低权限操作系统账户；单靠 `architect` 模式不能阻止同账户可读的本地文件、密钥被读取。

## 环境要求

- Python 3.10+，推荐 3.12（本仓库由 `uv` 创建并验证的版本是 3.12.12）。
- `uv`（推荐）或系统自带的 `venv`/`pip`。
- Windows 还需要系统自带的 OpenSSH 客户端（`ssh.exe`）；PTY 依赖会自动安装 `pywinpty`。
- 可选：Git、ripgrep（`rg`）、ngrok、VPS/Caddy（仅 Gemini 公网接入时需要）。

## 快速开始：在新机器上启动本机 MCP 服务

```powershell
# 1. 获取代码
git clone https://github.com/Lixtt/local-coding-harness-mcp.git
cd local-coding-harness-mcp

# 2. 安装依赖（Linux/macOS 把 .venv\Scripts\python.exe 换成 .venv/bin/python）
uv sync --no-install-project --python 3.12
# 没装 uv 的替代方案：
#   Windows:       py -3.12 -m venv .venv; .venv\Scripts\python.exe -m pip install -r requirements.txt
#   Linux/macOS:   python3 -m venv .venv; .venv/bin/python -m pip install -r requirements.txt

# 3. 生成该机器专属的 .env：随机 URL 密钥、默认工作区与档位
.venv\Scripts\python.exe gemini-access\bootstrap.py --workspace D:\Projects\demo --mode code_writer

# 4. 启动本地 HTTP MCP（只监听 127.0.0.1:8765）
.venv\Scripts\python.exe gemini-access\server_runner.py
```

Linux/macOS 同样使用 `.venv/bin/python gemini-access/bootstrap.py --workspace ~/projects/demo` 和 `.venv/bin/python gemini-access/server_runner.py`。`bootstrap.py` 只使用标准库，不会覆盖已存在的 `.env`（除非显式传 `--force`）。

本地健康检查：

```powershell
Invoke-RestMethod http://127.0.0.1:8765/healthz
```

本地 MCP 地址为 `http://127.0.0.1:8765/<HARNESS_URL_SECRET>/mcp`（密钥在 `.env` 中，不要直接暴露到公网）。若要使用旧版一键前台启动器，`scripts/start_harness.ps1` 和 `scripts/start_harness.sh` 仍可用；它们会读取 `.env`。

### 使用 stdio（本地 CLI 直接拉起）

```powershell
.venv\Scripts\python.exe src\harness_server.py --transport stdio --workspace D:\Projects\demo --mode code_writer
```

## 模型在运行时切换工作区与权限

服务共暴露 12 个 MCP 工具：

`harness_init`、`switch_mode`、`switch_workspace`、`view_file`、`edit_file`、`write_file`、`grep_search`、`find_files`、`execute_bash`、`manage_task`、`git_inspect`、`task_tracker`。启用 `--enable-cli-dispatch` 时额外提供 `dispatch_local_agent`。

新增/扩展的切换工具：

- `switch_workspace(workspace, mode?, allowed_write_subpaths?)`：切换到指定已存在目录，可同时设置档位和写入白名单。`workspace` 可为绝对路径或相对当前工作区；目录必须存在。
- `switch_mode(mode, allowed_write_subpaths?)`：在当前工作区内切换档位；空的 `allowed_write_subpaths` 表示不限制子目录。
- `harness_init(workspace?, mode?, allowed_write_subpaths?, max_tree_entries?)`：不传参数时只检查环境；传入 `workspace`/`mode` 时先切换再返回新环境的目录树、Git 状态等。

档位：

- `architect`：只读，拒绝文件写入和终端工具。
- `code_writer`：允许写入/终端；`allowed_write_subpaths` 仅限制文件写工具，不限制终端命令。
- `full`：不限制写入子目录。

路径逻辑是跨平台的：Windows 与 WSL 互认盘符路径和 `/mnt/<drive>/...`，Linux/macOS 使用自身 POSIX 路径，`~` 会展开为用户主目录。运行期切换仅保存在当前进程内存中，重启服务后恢复 `.env` 的默认值；可通过 `gateway.ps1 -Action Configure -Workspace ... -Mode ...` 或直接编辑 `.env` 修改持久默认值。

示例指令：“先把工作区切到 `/home/me/project`，权限设为 `architect`，只允许以后写 `docs` 子目录”，模型应调用 `switch_workspace(workspace="/home/me/project", mode="architect", allowed_write_subpaths=["docs"])`。

## 让 Gemini 网页版通过 HTTPS 使用

完整的新机器配置步骤、VPS 反向代理方案、ngrok 备用方案和排错见 [`gemini-access/README.md`](gemini-access/README.md)。推荐架构：

```text
Gemini Web → HTTPS(443) → VPS 上的 Caddy → VPS 回环 127.0.0.1:18765
           → SSH 反向隧道（从本地主动连出） → 本机 127.0.0.1:8765 → Harness MCP
```

每台机器应生成自己的 `.env`（随机密钥）和 `gemini-access/relay.json`（自己的 SSH 目标、远端端口、HTTPS 域名）。`relay.json` 的模板是 [`gemini-access/relay.example.json`](gemini-access/relay.example.json)，Caddy 配置模板是 [`gemini-access/Caddyfile.example`](gemini-access/Caddyfile.example)。

Windows 可一键注册两个**无前台窗口**的登录自启任务：

```powershell
# 先完成上面的 bootstrap，并按 gemini-access/README.md 配置 relay.json 与 SSH 别名
.\gemini-access\install-windows-tasks.ps1
.\gemini-access\gateway.ps1 -Action Status     # 查看服务/中继/当前 URL
.\gemini-access\gateway.ps1 -Action Restart    # 重启本地服务和 VPS 中继
.\gemini-access\gateway.ps1 -Action Stop       # 停止（重新登录后自启任务仍会启动）
```

两个任务都使用 GUI 子系统的 `pythonw.exe` 启动 Python 守护器，子进程 `CREATE_NO_WINDOW` 且 stdout/stderr 重定向到 `gemini-access/logs/`，不会在前台显示终端窗口。

## 目录结构

| 路径 | 用途 |
| --- | --- |
| `src/harness_server.py` | 核心 MCP 服务、引擎、HTML/ASGI 鉴权中间件 |
| `gemini-access/bootstrap.py` | 新机器生成 `.env`（随机密钥）和可选 `relay.json` |
| `gemini-access/server_runner.py` | 跨平台 HTTP 服务守护器（Windows 用 `pythonw` 静默） |
| `gemini-access/relay_runner.py` | 跨平台 SSH 反向隧道守护器 |
| `gemini-access/ngrok_runner.py` | 跨平台 ngrok 守护器（备用方案） |
| `gemini-access/gateway.ps1` | Windows 服务/中继状态、启动、停止、重启、改默认配置 |
| `gemini-access/install-windows-tasks.ps1` | 注册/卸载静默登录自启任务 |
| `gemini-access/relay.example.json`、`Caddyfile.example` | VPS 中继配置模板 |
| `gemini-access/README.md` | Gemini 接入、隧道/VPS 部署与安全指南 |
| `scripts/`、`bridges/`、`tunnels/` | 上游提供的跨平台启动器、桥接与隧道脚本 |
| `tests/` | 单元测试（见下） |
| `.env.example`、`requirements.txt`、`pyproject.toml` | 环境与依赖模板 |

以下运行期内容**不会**进入 Git：`.venv/`、`.env`、`tools/` 下下载的二进制、`gemini-access/relay.json`、`gemini-access/ngrok.yml`、`gemini-access/keys/`、`gemini-access/logs/`、`gemini-access/current-url.txt`、`.harness/`、`__pycache__/`。

## 运行测试

```powershell
# Windows（仓库根目录）
.venv\Scripts\python.exe -W ignore::ResourceWarning -m unittest discover -s tests -v
```

```bash
# Linux / macOS / WSL
.venv/bin/python -W ignore::ResourceWarning -m unittest discover -s tests -v
```

当前测试覆盖路径转换、多编码读写、文件锁重试、PTY/管道终端、鉴权、只读锁和运行时工作区/档位切换。仓库不含任何真实密钥；其它机器首次运行前请先执行 `bootstrap.py`。

## 上游桥接与容器（可选）

原始 v0.3 的 DesktopCommanderMCP、wcgw、winremote-mcp 桥接脚本及 Docker Compose 编排仍保留在 `bridges/`、`tunnels/`、`docker-compose.yml` 中，按需使用即可。`tunnels/start_tunnel.*` 是通用快速隧道脚本；生产/长期使用请优先参考 `gemini-access/README.md` 的 VPS+Caddy 方案。
