# Local Coding Harness MCP

> **English Summary**: A cross-platform (**Windows / WSL2 / Linux / macOS**) **Web-First Local & Remote-SSH (`ssh://`) Coding Agent IDE** over **Streamable HTTP** or **stdio** MCP — built specifically for **Web, Mobile, and Desktop chat clients** (Gemini Web, Claude Web, ChatGPT Web, Gemini for macOS `Task` mode, WorkBuddy, Claude Desktop) that cannot directly operate your local machine or SSH servers, with **zero dependency on local coding CLIs**. Combines core engineering ideas from **VS Code Remote-SSH, Cursor, Antigravity, OpenAI Codex, Claude Code, and Anthropic Long-Running Agent Harnesses** in **16 orthogonal IDE tools**: first-class Context Management & Compaction Handoff (`context_manage`: live `focus` & `steps` checklists, durable `decisions`/`findings`/`key_files`, `.harness/notes/` scratchpad artifacts, external-change detection, and `HANDOFF.md`), persistent long-horizon Mission Contracts, unattended pure-Python multi-stage pipeline execution (`mission_control(action="run_pipeline")`), and executable Definition-of-Done gates (`verify_cmd`), MCP-safe bounded task waits (`manage_task(action="wait")`, `<=12s`) + zero-roundtrip `[MISSION HUD]` & `[CONTEXT HUD]`, agentless OpenSSH-multiplexed Remote-SSH workspaces (`harness_init(workspace="ssh://<host>/<path>")`), IDE static diagnostics (`code_diagnostics` + sub-2ms post-edit syntax snippets), Session Checkpoints & one-click Undo (`fs_manage(action="checkpoints"|"undo")`), cross-host `upload`/`download`/remote-to-remote file sync, `@skill:<name>` local Agent Skill discovery, 1-roundtrip `path@Symbol` & centered `path:~line` slices, multi-symbol `code_outline`, sub-3s `SIGKILL`-sandboxed `.pdf`/`.pptx`/`.docx`/`.xlsx`, read-only `.sqlite`/`.db` & `.zip`/`.tar.*` viewers, full `.ipynb` cell lifecycle + `ImageContent` vision, 4-tier space/tab adaptive `edit_file`, dual-grammar atomic `apply_patch`, and cross-OS self-healing PTY terminals. Licensed under [MIT](LICENSE).

跨平台（**Windows / WSL2 / Linux / macOS**）**面向网页端 / 移动端 / 沙盒桌面客户端**的本机与 Remote-SSH 编码 IDE MCP 服务基座。专为本身无法直接操作本地机器或本机 Coding CLI 额度耗尽/不可用时的 **Gemini Web、Claude Web、ChatGPT Web、Gemini for macOS、WorkBuddy、Claude Desktop** 等客户端打造——**100% 由网页端大模型担任推理大脑，本机纯 Python 运行时负责确定性执行、长周期流水线推进与验收门禁，完全不依赖本机任何 Coding CLI**。

## 没有自己的 VPS 怎么用？（5 种接入方式一键选型）

**绝大多数使用者完全不需要购买或配置 VPS**。按你的客户端场景直接任选一种：

| 你的使用场景 | 推荐接入模式 | 费用 / 前置条件 | URL 是否固定 | 初始化命令（克隆并 `uv sync --no-install-project` 后） |
| :--- | :--- | :--- | :---: | :--- |
| **1. 桌面对话 App 直连**（**Gemini for macOS `Task` 模式**、WorkBuddy、Claude Desktop；注：本机原生 Coding CLI 自带本地能力，无需挂载本 MCP） | **`stdio`（`~/.local/bin` 启动器） / 本机 `127.0.0.1`** | **0 元** · 免公网隧道、免 VPS、免域名 | 本机直连 | `python3 remote-access/bootstrap.py --workspace ~/code` 后运行 `python3 remote-access/harness_ctl.py install-local-launcher` 与 `client-config` |
| **2. 网页 / 手机端远程**（Gemini Web、Claude Web、ChatGPT）— **零注册立刻体验** | **`cloudflare-quick`** | **0 元** · 免注册、免域名、免 VPS，仅装 `cloudflared` | 重启后变化 | `python3 remote-access/bootstrap.py --workspace ~/code --tunnel cloudflare-quick` |
| **3. 网页 / 手机端远程** — **既无 VPS 也无域名，希望重启后 URL 保持不变** | **`ngrok`（免费静态域名）** | **0 元** · 免 VPS、免买域名（当前免费套餐提供静态域名，配额与域名后缀以 ngrok 最新政策为准） | **通常固定**（取决于 ngrok 账号/政策） | `python3 remote-access/bootstrap.py --workspace ~/code --tunnel ngrok --public-base-url https://<你的免费静态域名>` |
| **4. 网页 / 手机端远程** — **已装 Tailscale 或拥有自有域名（免买服务器）** | **`tailscale` / `cloudflare-named`** | **0 元** · 免 VPS（Tailscale Funnel 提供 `*.ts.net` 域名，或使用 Cloudflare Zero Trust 托管域名；以服务商政策为准） | **通常固定**（取决于服务商/自有域名） | `python3 remote-access/bootstrap.py --workspace ~/code --tunnel tailscale` |
| **5. 自有云服务器进阶（最推荐多机方案）**（免 SSH 最小权限 / 0 秒重连 / 国内低延迟直连） | **`vps-ws`（零 SSH 纯 HTTPS/WSS 中继）** / `vps-ssh` | 需自有 Linux VPS（仅管理员一次性部署，开发机**零 SSH 权限**，仅凭单机 Token 出站 443） | **固定**（`/n/<node>/<secret>/mcp`） | 管理员执行 `deploy-relay` 与 `relay-token issue`，开发机执行 `harness_ctl.py use-tunnel --provider vps-ws --relay-url wss://<domain>/_relay/connect --node-slug <node> --relay-token <tok>` |

> 初始化后随时可通过 `python3 remote-access/harness_ctl.py use-tunnel --provider <模式>` 无损切换隧道方案（自动保留 `.env` 既有密钥），并用 `python3 remote-access/harness_ctl.py show-url --reveal` 或 `client-config --reveal` 获取完整接入配置。

## 核心架构与特性（纯 Web 大脑 + 多机 VPS 自愈编排 + 本机/Remote-SSH 长周期全栈 IDE）

- **多机共用 VPS 零 SSH 安全中继（`vps-ws`，最推荐）与传统 SSH 自愈编排（`provision-vps` + `fleet`）**：
  - **零 SSH 最小权限 HTTPS/WSS 中继（`deploy-relay` + `relay-token` + `use-tunnel --provider vps-ws`）**：纯 Python 标准库编写，VPS 仅运行无登录 Shell、无 sudo、锁定 `ProtectSystem=strict` 的 `harness-relay` 进程（监听 `127.0.0.1:18760`）；每台开发机**不再需要 VPS SSH 密钥或 22 端口权限**，仅凭管理员签发的单机可吊销 `HARNESS_RELAY_TOKEN`（VPS 仅存 SHA-256 哈希，开发机仅存 `0600` `.env`）经 443 端口建立 WSS 长连接（支持代理穿透与零缓冲 SSE 流式转发），并严格限定只能响应自己的 `/n/<node_slug>/*` 路径；重连时 0 秒原子接管旧连接，彻底告别僵尸 `sshd` 端口锁；
  - **传统 `vps-ssh` 一键编排与自愈保留兼容（`provision-vps`）**：支持与 `vps-ws` 在同一台 VPS Caddy 上平滑共存零中断迁移，自动分配无冲突回环端口、加固 `ClientAliveInterval` 并在断网休眠后自动回收半开僵尸 `sshd` 端口；
  - **全集群统一状态总览（`harness_ctl.py fleet`）与跨平台守护加固**：一条命令同时查看同一台 VPS 上所有 `vps-ws` 与 `vps-ssh` 开发机的路由、在线状态、平台与版本号；Linux `install_systemd_user_service.sh` 自动开启 `loginctl enable-linger`；Windows 侧按整棵进程树清理子进程，Remote-SSH 改用 `<200B` `zlib` 标准输入微内核引导。

- **纯 Web 驱动的三层长周期持续推进架构（零本机 Coding CLI 依赖）**：
  - **抗压缩失忆目标契约与硬验收门禁（`mission_control` → `.harness/mission.json` & `.harness/PROGRESS.md`）**：里程碑可绑定执行命令 `run_cmd`、验收命令 `verify_cmd`、预期产物 `expect_files` 与确定性重试次数 `max_retries`；标记 `completed` 时自动跑验收——未跑通自动拦截打回，彻底根治“半途虚假报完工”；内置 `dead_ends` 死胡同账本与连续无进展打转告警（`STALL ALERT`），上下文压缩或新开网页会话接手也能零失忆续跑；
  - **会话内防 20s 超时的有界连续挂起（`manage_task(action="wait")`，硬上限 `12s`）与顺带式 `[MISSION HUD]` 定时器**：网页端单轮对话内可循环调用 `wait` 并配合 `until_regex`（如 `"Uvicorn running|Epoch 10/10|ERROR"`）分段跟踪长任务，绝不触发 20 秒 `MCPError code=4` 断连；支持倒计时、周期巡检与后台任务退出触发器（`watch_task_id`），零额外轮次自动附着在工具输出末尾；
  - **关掉网页也能跑的纯 Python 多阶段无人值守流水线（`mission_control(action="run_pipeline")` / `autopilot_runner.py`）+ 云端定时巡检协同**：网页端 AI 写好代码并编排多阶段 `run_cmd` + `verify_cmd` 后，一键调用 `run_pipeline` 启动本机纯标准库守护进程（**完全不调用 `claude` / `codex` / `gemini` 等本机 CLI，等待与执行全程 0 LLM Token**），后台自动串联 `m1 → m2 → ... → completed` 并实时写入 `.harness/logs/pipeline_<id>.log`；一旦某阶段超出 `max_retries` 仍失败需修改代码，立即切换为 `status="needs_attention"` 并保留错误栈停机待命，配合 Gemini Web `Scheduled Actions` 等云端定时任务即可实现由网页端大模型全权接管的闭环排障续跑。
- **网页端免 `@` 自动识别（`serverInfo.description` + 云端配套 `skills/local-coding-harness/SKILL.md`）**：专为无法直接操作本机的 Web / 手机端及沙盒桌面端设计——在 MCP `initialize` 握手中注入高信噪比语义 `description`，配合保存在云端平台（如 Gemini App `Customise → Skills`）的配套 `SKILL.md`，网页对话即使不手打 `@Harness_...` 也能首轮自动识别并加载本机与 Remote-SSH 工具（**无需、也不会写入本机 `~/.agents/skills/` 等本地 CLI 技能目录**，保持本机 Coding CLI 纯净）。
- **免装远端插件的 Native Remote-SSH 工作区（VS Code Remote-SSH 同构体验）**：远端服务器无需预装 MCP 服务、无需开放额外端口，只要你本机 `~/.ssh/config` 能免密 SSH 登录，调用 `harness_init(workspace="ssh://<主机别名>/path/to/repo", session_id="gpu")` 即可把全部 **15 个 IDE 工具**（文件切片、`.ipynb`/PDF/Office 解析、远端训练图表多模态 `ImageContent` 回传、AST 符号跳转、四级自适应 `edit_file`、多文件原子 `apply_patch`、远端 `rg`/`git_inspect`、远端 `code_diagnostics`、长周期 `mission_control`、持久终端任务与跨机 `upload`/`download`/双远端直传）透明挂载到远程主机；POSIX 下自动启用 OpenSSH `ControlMaster` 连接复用与休眠断线自愈，单次交互仅需 `20~40ms`。
- **IDE 级实时语法护栏、静态诊断面板（`code_diagnostics`）与重启不丢的磁盘快照回滚（`checkpoints` / `undo`）**：每次 `edit_file` / `apply_patch` / `write_file` 落盘后 `<2ms` 内自动校验 `.py`/`.ipynb`/`.json`/`.toml`/`.xml` 语法并即时告警，同时自动将快照点（`cp_0001`...，含单文件误删保护）持久化至 `.harness/checkpoints/`（重启后仍可一键 `fs_manage(action="undo")` 回滚）；`code_diagnostics` 在统一时间预算内聚合内置语法检查与工作区 `ruff` / `pyright` / `mypy` / `tsc` / `cargo` / `go vet`（本机与 Remote-SSH 完全对齐，超时/缺失显式上报 `checker_warnings`）。
- **单一事实来源配置 + 持久化多会话隔离（`session_id` / `cwd` / `env`）**：核心代码位于高内聚的 `src/local_harness/` 模块包（`_version.py` 单源版本、`config.py` 环境变量可覆盖强类型限额与命名注册表、`fs_utils.py` 共享原子 I/O、独立可静态校验的 `_remote_agent.py` 微内核，以及拆分的 `engine_read`/`engine_edit`/`engine_fs`/`checkpoints`/`session_store` 模块）；每个 `session_id` 的工作区、`cwd`、`env` 与已读锁可跨服务重启自动恢复。
- **负偏移尾部秒读、流式 `rg`、分页 `git_inspect` 与单次环境变量覆盖**：`view_file(path, start_line=-80)` 与 `read_files(["app.log:-80"])` 原生支持负偏移尾部读取（超大日志文件自动走 O(tail) 末尾反向寻址）；`grep_search` 采用流式 `rg --json` 早停且自动搜索 `.github/` 等隐藏配置并跳过 `.harness/` 噪音；`git_inspect` 全部子命令支持 `start_line`/`end_line` 分页及 `HEAD~1..HEAD` 版本区间；`execute_bash` 支持单次 `env=['KEY=VAL']` 覆盖且与 `autopilot_runner` 共享一致的 Shell/环境上下文。
- **项目上下文 + 本机 Agent Skills 与用户 CLI 工具链自动感知**：`harness_init` 第一轮自动探测工作区 `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`、构建栈标记，以及本机已安装的 **Agent Skills**（工作区与用户目录下的 `.agents/skills`、`.claude/skills`、`.codex/skills`、`.gemini/skills`、`.cursor/skills`）；在保持工作区写入沙箱隔离的前提下，允许跨工作区只读查阅技能 `SKILL.md` / `references/*`，并自动把 `nvm`、`pnpm`、`bun`、`cargo`、`go`、`conda`、`~/.local/bin` 等用户 CLI 目录注入后台守护进程 `PATH`。
- **全库符号定义 + 引用点直达（`code_outline(symbol=..., include_references=True)`）、分文件切片读取与模糊路径纠错**：`code_outline` 既能提取单文件/整目录 AST 符号图，也能毫秒级跨全库定位类/函数定义行及全仓调用引用位置；`read_files` 支持 `["src/a.py:40-120", "exp.ipynb:1-60"]` 单次跨文件精准切片；路径拼写偏差时自动给出 `Did you mean: ...?` 提示；`find_files` 原生支持 `**/` 与 `{py,ts}` 通配符。
- **PDF / Office 文档（`.pdf` / `.pptx` / `.docx` / `.xlsx`）+ Jupyter Notebook（`.ipynb`）+ 本地图片多模态视觉（`≤2.8s` 子进程 `SIGKILL` 硬抢占 + `#page`/`#slide`/`#sheet` 定向分页架构）**：
  - `view_file` / `read_files` 采用 **`os.stat()` 前置秒拒 + 独立子进程 `SIGKILL` 硬超时抢占（默认 `2.8s`）+ 按需窗口早停**：原生支持 **`report.pdf#page=1-5`**、**`deck.pptx#slide=10-20`**、**`data.xlsx#sheet=2`**、**`spec.docx#para=1-60`** 定向读取；`>512KB` 文档一律在隔离工作子进程内解析（超时由内核 `SIGKILL` 立即回收，彻底根治纯 Python `pypdf` 单页复杂矢量流或 XRef 阻塞无法打断的问题）；`>10MB` 无 `pdftotext` 的大 PDF 默认 `<1ms` 秒返元数据与 `#page=1-5` 分页指引；PPTX 跳过 `<p:spPr>` 几何路径节点并对超重矢量页启用 C 正则快径，XLSX/DOCX 采用 `ET.iterparse` 流式即停；大文本（`>1MB`）采用 `64KB` 分块 `readline`（防百 MB 单行压缩 JSON 撑爆内存与 `stdio` 管道）并识别 macOS iCloud 未下载占位文件（`SF_DATALESS`）；
  - 读取 **`.ipynb`** 时自动解析为 `# %% [Cell N | code]` 清爽源码视图并折叠巨型 base64 图片噪音，`edit_file` 原生支持按单元格精准改写 `.ipynb` 并保留输出与元数据；
  - 读取 **`.png`/`.jpg`/`.webp`/`.gif`** 时直接通过 MCP `ImageContent` 回传多模态图像与像素尺寸（`>5MB` 大图仅探查 64KB 文件头返回像素尺寸免内存暴涨）。
- **四级自适应匹配编辑（`edit_file`）与双语法多文件原子事务（`apply_patch`）**：
  - `edit_file` 顺序执行 `exact`（精确）→ `rstrip`（行尾空白容错）→ `indent_shift`（缩进自动对齐）→ `line_num_stripped`（自动剥离误复制的 `12 | ` 行号前缀），未命中时直接附带最相近处 5 行带行号代码窗口，免额外 `view_file` 重试；
  - `apply_patch` 同时原生支持 **Codex V4A 补丁语法**（`*** Begin Patch` ... `*** End Patch`）、**标准 Git Unified Diff**（`--- a/...` / `+++ b/...` / `@@ -l,c +l,c @@`）与结构化 `operations` 列表，两阶段全量预校验 + 失败快照自动回滚，绝不留半成品脏工作树。
- **正交精简 15 核心 IDE 工具集 + 免转义紧凑输出**：收敛为 15 个高正交核心 IDE 原语（8 只读 + 7 写入/状态控制）并内置 MCP `instructions` 与 `serverInfo.description`；默认 `compact` 输出省 ~30% Token 并避免 JSON 双重转义失真。
- **注解权限档位（`HARNESS_ANNOTATION_PROFILE=standard|trusted`）与 `.gitignore` 智能过滤**：支持通过 `harness_ctl.py configure --annotation-profile trusted` 将全部 15 个核心工具标记为 `readOnlyHint=true`（供开启“自动运行只读工具”的本地 IDE 客户端免弹窗调用；Gemini / Claude 网页端等按 MCP 规范将远程注解视为非可信提示的客户端，需在刷新连接器后在客户端连接器设置中开启“始终允许 / Always allow”）；服务端始终严格执行 `architect`/`code_writer` 沙箱、先读后改 SHA-256 锁与高危命令熔断；`find_files` 默认遵守 `.gitignore` 并过滤运行态噪音。
- **尾优先（20/80）终端截断与完整日志自动溢写**：`execute_bash` 遇到超长测试/编译输出时优先保留底部 80% 关键报错栈，并将完整未截断输出自动落盘至 `.harness/tmp/cmd_<id>.log`（环形保留最近 24 份），随时可用 `view_file` / `grep_search` 回溯任意细节。
- **无状态 Streamable HTTP、日志全脱敏与 Windows ↔ WSL2 双模协作**：默认 `stateless_http=True` 防多 Worker 并发/重启 `404` 断连；Uvicorn 访问日志内置密钥过滤与 POSIX `0600` 权限保护；支持 `remote-access\switch-to-wsl.ps1` 一键移交至 WSL2 `systemd --user` 并自动发现 Windows `pwsh.exe` / `cmd.exe`。

## 复用本机已安装的 Agent Skills 与终端 CLI 工具（如 `lark-cli`、`gh` 等）

通过 MCP 接入网页端客户端（Gemini Web、Claude Web、ChatGPT）或本地客户端时，无需把本机技能重复上传到各个云端平台，服务采用与 Claude Code / Codex 一致的**渐进式技能加载 + 本机终端执行**闭环：

1. **首轮自动建立技能索引（`harness_init`）**：按 `工作区技能目录` → `~/.agents/skills` → `~/.claude/skills` → `~/.codex/skills` → `~/.gemini/skills` → `~/.cursor/skills`（可通过环境变量 `HARNESS_SKILL_DIRS` 追加自定义目录）扫描所有 `SKILL.md` 的 YAML Frontmatter，仅向模型输出技能名、路径、简短描述与依赖二进制（`requires.bins`）状态，零正文 Token 浪费。
2. **`@skill:<name>` 跨平台虚拟路径只读直达（`view_file` / `read_files` / `find_files`）**：当任务命中某个技能（例如飞书 `lark-doc`、`lark-im` 或量化研究技能）时，模型无需切走当前代码仓库工作区、也无需关心技能具体装在哪个平台的隐藏目录，直接调用 `view_file("@skill:lark-doc")` 或 `view_file("@skill:lark-doc/references/lark-doc-fetch.md")` 即可按需渐进读取（服务端仅对受信任技能目录开放 `for_write=False` 只读访问，任何写入、`..` 逃逸或越界符号链接均被严格拦截）。
3. **直接调用用户终端 CLI 工具（`execute_bash`）**：
   - **纯 Linux / macOS / 原生 Windows**：后台守护进程启动时 `enrich_service_path()` 会自动将 `~/.nvm/versions/node/<最新>/bin`、`~/.local/share/pnpm`、`~/.bun/bin`、`~/.volta/bin`、`~/.npm-global/bin`、`~/.local/bin`、`~/bin`、`~/.cargo/bin`、`~/go/bin`、`~/miniconda3/bin`、Homebrew 等目录加入 `PATH`，因此通过 `npm -g` / `uv tool` / `cargo` 安装的 `lark-cli`、`gh`、`claude`、`codex` 等工具可直接在 `execute_bash` 中调用并复用本机登录态。
   - **WSL2 + Windows 混合安装场景**：若 Harness 运行在 WSL2，而某个 CLI（如 `lark-cli`）安装在 Windows 侧并已完成 Windows 登录授权，`harness_init` 会自动将其标记为 `[bins: lark-cli@pwsh]`，模型调用 `execute_bash(command="lark-cli ...", shell="pwsh")` 即可走原生 Windows PowerShell + Windows 登录凭据毫秒级执行；也可在 WSL2 内执行 `npm install -g @larksuite/cli` 获得纯 Linux 原生调用体验。

## ⚠️ 安全边界（必读：带 `HARNESS_URL_SECRET` 的 URL 本身就是最高执行凭证）

**核心红线：在 HTTP / 隧道模式下，`http(s)://<host>/<HARNESS_URL_SECRET>/mcp` 这串带密钥的完整 URL 本身就是访问凭证（Bearer Capability URL）——把未脱敏 URL 粘贴进公开聊天、截图、工单或不可信网页，等同于直接把你本机当前用户的终端执行权限交出去！**

启用 `code_writer` / `full` 档位与 `execute_bash` 的 MCP 端点等同于**运行账户级别的远程命令执行入口**。任何持有完整 `HARNESS_URL_SECRET` 连接地址或 `HARNESS_AUTH_TOKEN` 的客户端均可：

- 在当前操作系统账户权限下执行任意终端命令、切换工作区目录（`harness_init(workspace=...)`），并读取该账户可访问的本地文件、SSH 私钥、Git/云凭据与环境变量；
- 若该本机账户具备免密 SSH 登录其他服务器（如存有敏感数据的生产 VPS）的权限，远程客户端亦可通过终端间接跳板访问。

**安全实践建议**：

1. **严禁提交、截图或向他人发送未脱敏连接 URL 与本机凭据**：`harness_ctl.py status` / `show-url` / `doctor` 默认自动隐藏密钥（仅在显式传入 `--reveal` 时向 `stderr` 输出安全警告并打印完整 URL）；`.env`、`remote-access/tunnel.json`、`remote-access/relay.json`、`remote-access/ngrok.yml`、`remote-access/current-url.txt` 默认强制 `0600` 权限并由 `doctor` 自动审计（详见 [`SECURITY.md`](SECURITY.md)）。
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

> **没有安装 `git` 或 Xcode Command Line Tools 的机器（如全新 macOS）怎么装？**
> 直接下载 GitHub 源码压缩包即可零额外工具链安装（完整体积约 `62MB`，其中 `.venv` 约 `60MB`）：
> ```bash
> mkdir -p ~/mcp && cd ~/mcp
> curl -fsSL https://github.com/Lixtt/local-coding-harness-mcp/archive/refs/heads/main.tar.gz | tar -xz
> mv local-coding-harness-mcp-main local-coding-harness-mcp && cd local-coding-harness-mcp
> uv sync --no-install-project --python 3.12
> ```
> - **国内网络加速提示**：首次 `uv sync` 下载依赖如遇网络超时，可先设置镜像或本地代理：
>   `export UV_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple`（或 `export HTTPS_PROXY=http://127.0.0.1:7897`）。
> - **移动安装目录必看**：Python `.venv/bin/*` 脚本头含有创建时的绝对路径；若将仓库从 `~/WorkBuddy/...` 移动到 `~/mcp/...`，**请务必执行 `rm -rf .venv && uv sync --no-install-project`（并重跑一次 `install-local-launcher`）**，否则旧路径残留会导致神秘启动失败（`harness_ctl.py doctor` 也会自动检测并告警）。
> - 未安装 `uv` 时可使用标准虚拟环境：`python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt`（Windows 为 `py -3.12 -m venv .venv; .venv\Scripts\python.exe -m pip install -r requirements.txt`）。

### 2. 本地启动方式（HTTP 或 stdio）

```bash
# 方式 A：受守护的本地 Streamable HTTP 服务（监听 127.0.0.1:8765，5MB 日志自动轮转 + PID 管理）
.venv/bin/python remote-access/server_runner.py          # Windows: .venv\Scripts\python.exe remote-access\server_runner.py

# 方式 B：前台快速启动脚本（自动复用 .env）
./scripts/start_harness.sh                               # Windows: .\scripts\start_harness.ps1

# 方式 C：stdio 模式（供 Gemini for macOS Task 模式 / WorkBuddy / Claude Desktop 本地沙盒应用直接拉起）
# 推荐一键生成 ~/.local/bin/local-coding-harness-mcp 启动器（--workspace auto 自动跟随客户端当前项目目录）：
.venv/bin/python remote-access/harness_ctl.py install-local-launcher
```

### 3. Gemini 全平台客户端接入指南（macOS Local MCP 免隧道直连 vs 网页/Windows/手机远程接入）

不同平台的 Gemini 客户端在底层连接架构上存在差异，按以下对照表选择最快方式即可：

| Gemini 客户端 | 接入模式 | 配置入口与关键步骤 |
| :--- | :--- | :--- |
| **Gemini for macOS**（Apple Silicon, macOS 15+） | **免隧道 Local MCP（`stdio` 直连）** | 1. 运行 `.venv/bin/python remote-access/harness_ctl.py install-local-launcher --write-gemini-config` 生成零参数 `~/.local/bin/local-coding-harness-mcp` 启动器，并自动修复/写入 `~/.gemini/config/mcp_config.json`（防止空文件触发 `4864` 解码报错）。2. 打开 **Customise → Connectors → + Custom → Local MCP**，`Command` 填入 `/Users/<你的用户名>/.local/bin/local-coding-harness-mcp`，**务必开启沙盒全文件访问权限（Allow full file access）**（否则空 Seatbelt 沙盒会拦截 Python 启动并报 `StdioMCPClientError code=3`）。推荐同时将 [`skills/local-coding-harness/SKILL.md`](skills/local-coding-harness/SKILL.md) 粘贴到 **Customise → Skills**。3. 新建对话后从 `Chat` 切换到 **`Task` 模式**（快捷键 `⌘.`）或在对话中 **`@` 提及服务器名**才会触发本地 MCP 工具（普通问答不调用属正常客户端机制）。 |
| **Gemini 网页版 / Windows 桌面版 / iOS & Android** | **远程 HTTPS MCP 连接器** | 网页端、移动端以及目前的 Windows 版桌面客户端（截至 2026 年 12 月其 `Task` 模式暂未开放 Local MCP）均由云端发起调用，不支持 `stdio` 或 `localhost`。先通过上方任一免 VPS 隧道（`cloudflare-quick` / `ngrok` / `tailscale`）或自有 `vps-ssh` 启动 HTTPS 端点并运行 `harness_ctl.py show-url --reveal`，再打开 `https://gemini.google.com/customize/connectors` 点击 **+ Custom** 粘贴 `https://.../<secret>/mcp`，并将 [`skills/local-coding-harness/SKILL.md`](skills/local-coding-harness/SKILL.md) 保存到云端 **Customise → Skills** 以实现免 `@` 首轮自动加载。 |

> **说明**：本机原生终端 Coding CLI 自带本地文件系统与 Shell 能力，**无需挂载本 MCP 或安装配套 Skill**；本项目的核心定位是赋予无法直接触达本机的 **网页端 / 手机端 / 沙盒桌面聊天应用** 完整的本机与 Remote-SSH IDE 能力。

## 正交 MCP 工具集（16 核心 IDE 工具 + `ToolAnnotations`）

所有工具均透明支持**本机工作区、多仓库父目录工作区与 `ssh://<host>/<path>` 远程 SSH 工作区**、可选 `session_id` 会话隔离与标准 MCP `ToolAnnotations`（默认 `HARNESS_ANNOTATION_PROFILE=standard` 下 9 个只读/会话元数据工具标记 `readOnlyHint=true`、7 个修改/命令控制工具按风险分级标注）：

| 工具名 | 功能说明 | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
| --- | --- | :---: | :---: | :---: | :---: |
| `harness_init` | 查看或切换本机 / `ssh://host/path` 远程工作区、权限档位、会话持久 `cwd`/`env`、写白名单与 `session_id`；自动发现多仓库子项目、恢复进行中的 Context & Mission 并发现 `AGENTS.md`、`@skill:<name>`、SSH 主机别名与目录树 | `true` | `false` | `true` | `false` |
| `context_manage` | 一等上下文管理与跨对话记忆：维护实时 `focus` 与 `steps` 清单、持久化架构 `decisions`/`findings`/`key_files`、读写 `.harness/notes/` 草稿工件、追踪已修改/外部变更文件，并一键生成抗压缩交接快照（`action="handoff"`） | `true` | `false` | `true` | `false` |
| `view_file` | 支持 1 次往返 `path@Symbol` 符号切片与 `path:~120` 居中上下文切片、`≤2.8s` 沙箱读取 `.pdf`/`.pptx`/`.docx`/`.xlsx`、零命令行只读解析 `.sqlite`/`.db` 表结构与 `.zip`/`.tar.*` 目录、`.ipynb` 单元格、图片视觉（`ImageContent`） | `true` | `false` | `true` | `false` |
| `read_files` | 单次批量读取最多 64 个文件（支持 `path@Symbol`、`path:~120`、`path:-80`、`skip_unchanged=True` 跳过未变文件节省 Token）并登记编辑安全锁 | `true` | `false` | `true` | `false` |
| `code_outline` | 提取文件/目录 AST 符号大纲（RepoMap，含 `.ipynb`），或传单/多符号 `symbol="SymA, ClassB.fn"` + `include_references=True` 跨全库直达定义行与调用引用点 | `true` | `false` | `true` | `false` |
| `code_diagnostics` | IDE 静态诊断面板：自动识别子项目 `.venv`/`node_modules`，聚合零依赖语法检查与 `ruff`/`pyright`/`mypy`/`tsc`/`cargo`/`go` 诊断 | `true` | `false` | `true` | `false` |
| `grep_search` | `ripgrep` / Python 回退代码检索，支持逗号分隔多 Glob（`*.py, *.ts`）、`word_match`、`offset` 分页与 `context_lines` | `true` | `false` | `true` | `false` |
| `find_files` | 智能多通配符检索（支持 `*.py, *.ts`、`**/ `、`{a, b}`、`.gitignore` 过滤、`exclude_pattern` 与 `sort_by="mtime"`） | `true` | `false` | `true` | `false` |
| `git_inspect` | 多仓库/子项目感知的只读 Git 审查（`status` / `diff` / `staged_diff` / `log` / `show` / `branches` / `blame` / `stash` / `tags` / `remotes` / `worktrees`） | `true` | `false` | `true` | `false` |
| `edit_file` | 空格/Tab 四级自适应匹配修改文件及 `.ipynb` 单元格增删插改（`cell_action`），内置智能引号/转义纠错提示、5 行语法错误切片与 Checkpoint 快照 | `false` | `false` | `false` | `false` |
| `apply_patch` | 多文件原子事务补丁（Codex V4A `*** Begin Patch` + Git Unified Diff + 结构化 `operations`），内置 5 行实时语法切片、失败回滚与自动 Checkpoint | `false` | `false` | `false` | `false` |
| `write_file` | 创建新文件或原子覆盖/追加已有文件，内置实时语法错误代码切片与自动 Checkpoint | `false` | `true` | `false` | `false` |
| `fs_manage` | 安全文件结构操作（`stat`/`tree`/`mkdir`/`copy`/`move`/`delete`）、跨机 SSH 同步（`upload`/`download`/双远端 `copy`）及 IDE 快照撤销（`checkpoints`/`undo`） | `false` | `true` | `false` | `false` |
| `execute_bash` | 自动注入项目 `.venv`/`node_modules/.bin`（防 macOS `path_helper` 覆盖），长日志截断自动聚光中间段报错，非零退出附带跨系统 `[RECOVERY HINT]` 自纠错指引 | `false` | `true` | `false` | `true` |
| `manage_task` | 管理后台终端任务：`list`、`status`、防 20s 超时的有界挂起 **`wait`（`≤12s` + `until_regex`）**、`send_input`、`kill`（整进程组/Windows Job）及 `prune` | `false` | `false` | `false` | `false` |
| `mission_control` | 长周期目标契约、纯 Python 无人值守多阶段流水线（**`run_pipeline` / `stop_pipeline`**）、`verify_cmd` 硬验收门禁、`add_dead_end` 账本与 `[MISSION HUD]` 看门狗定时器 | `false` | `false` | `true` | `false` |

## 三平台后台常驻自启与远程 HTTPS 接入

无论是**免 VPS 隧道**（`cloudflare-quick`、`ngrok`、`cloudflare-named`、`tailscale`）还是**自有 VPS SSH 隧道**，三平台后台守护脚本均统一通过 `tunnel_runner.py` 自动拉起、断线重连并将最新加密端点写入 `remote-access/current-url.txt`。详细分步指南请参阅 [`remote-access/README.md`](remote-access/README.md)。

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

> **注意**：`launchctl bootstrap gui/$UID` 必须在 **macOS 桌面已登录的图形终端（Terminal.app / iTerm2，存在 `SECURITYSESSIONID`）** 中运行；在无 GUI 的纯 SSH / 后台非登录会话中执行会触发 `Bootstrap failed: 5: Input/output error (EIO)`（脚本已内置自动检测与提示）。

```bash
./scripts/install_macos_launchagent.sh ~/projects/demo 8765 --with-relay
# 同时注册 com.local.coding-harness-mcp 与 com.local.harness-relay
# 卸载：./scripts/install_macos_launchagent.sh --uninstall
```

### 跨平台统一运维、一键切换工作区与六步体检（`harness_ctl.py`）

```bash
python3 remote-access/harness_ctl.py status
python3 remote-access/harness_ctl.py show-url [--reveal]
# 一键全局切换默认工作目录（自动同步 .env、~/.workbuddy/mcp.json、~/.gemini/config/mcp_config.json、启动器并热重载 launchd/systemd 服务！）
python3 remote-access/harness_ctl.py set-workspace ~/Desktop
# 一键安装 ~/.local/bin/local-coding-harness-mcp 启动器（加 --write-gemini-config 自动写入/修复 0 字节 mcp_config.json）
python3 remote-access/harness_ctl.py install-local-launcher [--workspace auto|env|/path] [--write-gemini-config]
# 一键打印 Web / Gemini for macOS / WorkBuddy / Cursor / Claude Desktop 配置（默认 --workspace env 统一跟随 .env）
python3 remote-access/harness_ctl.py client-config [--client all|web|gemini-macos|workbuddy|cursor|claude-desktop] [--reveal]
# 查看或控制本机纯 Python 多阶段无人值守流水线守护（零本机 LLM CLI 依赖）
python3 remote-access/harness_ctl.py autopilot [status|once|start|stop] [--background]
# 多机器共用同一台 VPS：自动分配免冲突回环端口、更新校验 VPS Caddyfile、加固 sshd 保活并写入本机隧道配置
python3 remote-access/harness_ctl.py provision-vps --ssh-target my-vps
# 一键查看同一台 VPS 上挂载的所有开发机（端口、Caddy 路由、在线状态、版本/commit、relay 端代码一致性）
python3 remote-access/harness_ctl.py fleet
# 一键升级本机到最新代码（Linux/macOS/Windows）：git pull --ff-only → uv lock/sync → 全量单测门禁 → 独立重载通道（Linux systemd-run 临时单元 / Windows 一次性计划任务 / macOS launchctl / 通用哨兵）重启监督进程与子进程并通过 doctor 验收
# 本机已有未提交改动时用 --no-pull；跨平台仅热重载子进程用 --via-sentinel；顺带更新 VPS relay 服务端加 --with-relay
python3 remote-access/harness_ctl.py update
python3 remote-access/harness_ctl.py update --no-pull
# 升级前遗留的历史孤儿进程：先预览，再加 --apply 执行清理（Linux/macOS 用进程组，Windows 用 taskkill /T 进程树；保护当前 harness 任务树）
python3 remote-access/harness_ctl.py cleanup-orphans
python3 remote-access/harness_ctl.py cleanup-orphans --apply
# 匹配自定义服务命令（如 Next.js/uvicorn/自定义 dev server）或显式指定 PID 列表：
python3 remote-access/harness_ctl.py cleanup-orphans --matching "next-server|uvicorn|runserver" --apply
python3 remote-access/harness_ctl.py cleanup-orphans --pids 12345,12346 --apply
# 随时切换免 VPS 隧道或自有 VPS（国内网络连 Cloudflare 需代理时直接加 --proxy，自动注入 NO_PROXY=127.0.0.1,localhost,::1）
python3 remote-access/harness_ctl.py use-tunnel --provider cloudflare-quick [--proxy http://127.0.0.1:7897]
python3 remote-access/harness_ctl.py configure --workspace /new/path --mode code_writer --node-name dev-box
# 可选：切换全部 15 个核心工具输出 readOnlyHint=true（网页端客户端请配合开启连接器“始终允许”）
python3 remote-access/harness_ctl.py configure --annotation-profile trusted
python3 remote-access/harness_ctl.py doctor
```

> **部署/升级提醒（跨机器必读）**：
> 1. **`git pull` 只改磁盘文件，不会自动替换常驻进程内存里的代码**。升级后请用 `harness_ctl.py update` 一键完成“拉代码 → 同步环境 → 全量单测门禁 → 独立定时器重启 → `doctor` 验收”；`status` 与 `doctor` 也会在运行代码与磁盘不一致时输出 `Code Drift WARN`。
> 2. **三平台新增孤儿治理（升级后新产生的任务）**：Linux 用 `pgid`/`killpg`；macOS 用 `killpg` + 启动时 `ps` 时间戳防复用校验；Windows 新增原生 **Job Object** 跟踪（`TerminateJobObject` 整组结束，shell 退出后也能杀净），跨重启通过持久化 PID + `GetProcessTimes` 创建时间戳精确校验终止。`manage_task(action='kill')` 在三种系统上都能在 shell 已退出后清理整棵任务树；`prune(kill_orphans=True)` 与 `execute_bash(cleanup_group_on_exit=True)` 同样跨平台可用。
> 3. **升级前遗留的历史孤儿进程**（老版本留下的残留 `vite preview`/`esbuild`/其他服务）：
>    - **Linux systemd 服务**：默认 `harness_ctl.py update`（完整重启 `local-harness-mcp.service`）会自动把服务 cgroup 里的历史孤儿一并清掉；`--via-sentinel` 热重载时加 `--clean-orphans` 可顺带清理。
>    - **Windows / macOS / 非 systemd Linux**：`cleanup-orphans` 会找出“父进程已退出或被 launchd/systemd 接管、且命令匹配 `vite preview` / `vite.js preview` / `esbuild --service`”的孤儿，**默认只预览不杀进程**，核对后加 `--apply` 执行（Windows 用 `taskkill /F /T` 杀进程树，POSIX 用 `killpg` 杀进程组）。自定义服务加 `--matching "<正则>"`（如 `--matching "next-server|uvicorn|runserver"`），指定进程加 `--pids 123,456`；`update --via-sentinel --clean-orphans` 同样跨平台生效。所有模式都保护当前 `server_runner`/MCP 子进程任务树、隧道进程树和调用者祖先链，绝不全局乱杀 `PPID=1` 进程。`status` 检测到历史孤儿时也会打印 `Orphan Leftovers` 提醒。
> 4. **多机部署**：其它开发机各自跑独立的本地仓库副本，需要在每台开发机上分别执行 `update`（并且远端 `origin/main` 已包含要升级的提交）。

`doctor` 六步端到端体检按序核验：
1. `.env` / 隧道密钥文件完整性、**POSIX `0600` 权限审计**及 `.venv` 目录迁移残留路径检测；
2. 本机 `127.0.0.1:<port>/healthz` 连通性（强制绕过代理）；
3. 隧道二进制（`cloudflared`/`ngrok`/`tailscale`/`ssh`）与**出站代理环境变量（`HTTPS_PROXY` + `NO_PROXY`）**核查；
4. 公网 `<public_base_url>/healthz` 真实可达性与指纹最小化（配置了隧道但未生成公网 URL 时严格判 **FAIL** 而非跳过）；
5. 公网无密钥访问 `/mcp` 是否严格返回 **HTTP `401`**；
6. **公网带密钥端到端 MCP `initialize` JSON-RPC 握手实测**（验证 `protocolVersion=2025-06-18` 全链路可用，全程脱敏绝不打印明文密钥）。

## macOS 与 Gemini.app 实战排障与大文档性能指南

针对 macOS 客户端沙盒、20 秒工具超时、SwiftData 配置存储与国内代理网络的高频踩坑，汇总排查指引如下：

1. **进程被拉起后立即退出 + 客户端报 `Spawned sandboxed MCP server` / `StdioMCPClientError code=3`**：
   - **根因**：优先排查**客户端沙盒权限**而非 server 日志。`Gemini.app` 使用 macOS Seatbelt 沙盒运行自定义 Local MCP，若条目的沙盒配置为空（SwiftData `ZSANDBOXCONFIGDATA` 为 `NULL` = 默认全 `deny`），连 `~/mcp/.../.venv/bin/python` 与 `src/harness_server.py` 都无法读取执行。
   - **修复**：在客户端连接器设置中开启全文件读写执行权限（`allowAllFileReads` / `allowAllFileWrites` / `allowAllFileExecutes: true`，即 UI 中的 **Allow full file access**）。
2. **Gemini.app 本地配置格式细节（备查）**：
   - `~/.gemini/config/mcp_config.json` 采用标准 `mcpServers` JSON 结构；若原文件为 **0 字节空文件**，客户端解码会报 `4864` 错误——运行 `python3 remote-access/harness_ctl.py install-local-launcher --write-gemini-config` 可自动修复并写入合法配置。
   - 若直接检查或脚本操作 `Gemini.app` 的 SwiftData 库（`Data/custom-local-mcp-servers.store`）：`ZARGUMENTS` 字段**必须是 `NSKeyedArchiver` 归档后的 `NSData`（内部为 args JSON 字节）**，直接写入普通 `NSString` 会导致 App 启动即崩溃；使用 `install-local-launcher` 生成的零参数单文件启动器（`~/.local/bin/local-coding-harness-mcp`）可避免手填复杂参数。
   - **触发机制**：`Gemini.app` 仅在 **`Task` 模式**（`⌘.`）或对话中显式 **`@` 提及该 MCP 服务器**时才会调用本地工具；普通 `Chat` 问答不触发调用并不代表配置损坏。
3. **大体积 PDF / PPTX / 日志耗时量级与 ~20 秒客户端硬超时（`MCPError code=4`）保护**：
   - 桌面/网页 MCP 客户端通常设有约 **20 秒单次调用硬超时**（超时会报 `Timed out calling` / `MCPError code=4` 并重启 server 进程）。
   - **升级后务必重启驻留的 `stdio` 进程并刷新云端连接器缓存**：`Gemini.app` / `WorkBuddy` 会长连接复用旧的 `harness_server.py` 子进程，覆盖代码后请执行 `pkill -f "harness_server.py.*stdio"`（或重启客户端）并调用 `harness_init` 确认版本号为 `v0.8.2`；Gemini Web 用户可在 `https://gemini.google.com/customize/connectors` 重新连接/刷新连接器（**注**：在网页端新添加机器连接器后，请**新开一个对话窗口**以使新连接器出现在该会话的可用工具路由中）。
   - `v0.7.3` 已升级为 **`os.stat()` 前置阈值 + 独立子进程 `2.8s` `SIGKILL` 硬超时沙箱 + `#page`/`#slide`/`#sheet` 定向分页**：
     - **`.pdf`**：优先调用原生 C++ `pdftotext`（毫秒级）；无 `pdftotext` 时，`>10MB` PDF 未传 `#page=` 直接 `<1ms` 秒返元数据与分页指引，传 `view_file("big.pdf#page=1-5")` 则在 `2.8s` 硬超时子进程内定向提取目标页（即使遇到单页数百万矢量路径的卡死流也会在 `2.8s` 被内核 `SIGKILL` 抢占并优雅返回）。
     - **`.pptx` / `.docx` / `.xlsx`**：走 ZIP Central Directory 寻址 + 按需行窗口早停 + 零几何子树遍历（超重矢量页自动切 C 正则快径，XLSX/DOCX 走 `iterparse` 流式即停），支持 `deck.pptx#slide=15-25` / `data.xlsx#sheet=Summary` 定向秒读。
     - **超大文档 / 精细页码提取推荐做法**：对百 MB 级 PDF 或超长 PPTX，推荐直接用 `execute_bash` 按页/按 Slide 定向提取，速度最快且零超时风险：
       ```bash
       # 按 Slide 编号秒提巨型 PPTX 文本（无需解压内嵌媒体）
       unzip -p deck.pptx ppt/slides/slide1.xml ppt/slides/slide2.xml | tr '<' '\n' | sed -n 's/^a:t>//p'
       # 按页码区间提取 100MB+ PDF 指定页（如第 20~25 页）
       .venv/bin/python -c "import pypdf; r=pypdf.PdfReader('big.pdf'); print('\n'.join(r.pages[i].extract_text() or '' for i in range(19,25)))"
       ```
4. **`cloudflare-quick` 隧道代理配置与动态域名说明**：
   - 若本机直连 Cloudflare 不通（需走 Clash / V2Ray 等本地代理，如 `http://127.0.0.1:7897`），必须同时为中继进程设置代理并绕过本地回环，否则 `cloudflared` 无法建连或会把回环流量误发给代理：
     `python3 remote-access/harness_ctl.py use-tunnel --provider cloudflare-quick --proxy http://127.0.0.1:7897`（`tunnel_runner.py` 会自动注入 `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` 与 `NO_PROXY=127.0.0.1,localhost,::1`）。
   - **`cloudflare-quick` 每次重启进程都会更换随机 `*.trycloudflare.com` 域名**，仅适合临时体验验证；长期稳定接入 Gemini 网页端请改用 **`ngrok` 免费静态域名**、**`cloudflare-named` 固定域名**、**`tailscale` Funnel** 或自有 **`vps-ssh`**。

## Windows 与 WSL2 工作空间协作指南

在装有 WSL2 的 Windows 开发机上，根据项目特征可选择以下两种模式：

1. **单实例跨界模式（直接从 Windows 服务切入 WSL 目录）**：
   - Windows 上的服务可直接调用 `harness_init(workspace="\\\\wsl.localhost\\Ubuntu\\home\\<user>\\<repo>")`（或 `\\wsl$\...`）。
   - v0.4.0 检测到工作区位于 `\\wsl.localhost\<Distro>\...` 时，`execute_bash`（`shell="auto"` 或 `shell="wsl"`）与 `git_inspect` 会自动通过 `wsl.exe -d <Distro> --cd /home/<user>/<repo>` 路由到对应发行版原生执行，避免 Windows `git.exe` 跨 9P 的 `dubious ownership` 报错与 `cmd.exe` UNC 目录限制。适合轻量跨系统读写。
2. **原生 WSL2 主力模式 / 双实例并存模式（重度 Linux / CUDA / 大型仓库强烈推荐）**：
   - Windows 进程通过 `\\wsl.localhost` 访问 ext4 走的是 9P 文件系统桥，遇到高频小文件读写与大型仓库扫描时，直接在 WSL2 内启动原生 Linux 实例（拥有原生 `posix-pty`、Linux `.venv`、`inotify` 与 5~20 倍 ext4 I/O 吞吐，同时仍可直接读写 `/mnt/c`、`/mnt/d` 并调用 `shell="pwsh"`）体验最佳。
   - **一键从 Windows 守护切换到 WSL2 原生守护**：在 WSL2 仓库装好 `install_systemd_user_service.sh --no-start` 后，在 Windows PowerShell 运行 `.\remote-access\switch-to-wsl.ps1`，即可自动停用并卸载 Windows 端计划任务、注册无窗口开机唤醒触发器 `LocalCodingHarnessWslBoot`，并在 WSL2 内启动双服务与 `doctor` 体检。
   - 若需 Windows 与 WSL2 **同时在线**，只需在 WSL2 内执行 `bootstrap.py --port 8766 --remote-port 18766 --node-name wsl2-ubuntu ...` 并用 `install_systemd_user_service.sh` 自启，即可按下方多机器方案与 Windows 宿主（`8765` / `18765`）同时接入客户端。

## 多机器同时接入同一客户端 / 复用同一台 VPS

多台开发机（如 **机器 A：WSL2 主力台式机** + **机器 B：Windows 笔记本** + **机器 C：实验室 Linux 工作站或 macOS**）可共用同一台公网 VPS 上的 Caddy，同时挂载为一个客户端里的多个 MCP Connector：

- **方式 A（强烈推荐）：零 SSH 最小权限 HTTPS/WSS 中继（`vps-ws`，开发机无需任何 VPS SSH 权限）**：
  ```bash
  # 1. 仅管理员在自己可控机器上执行一次：在 VPS 部署受限的 harness-relay 服务并配置 Caddy /_relay/* 与 /n/* 路由
  python3 remote-access/harness_ctl.py deploy-relay --ssh-target my-vps

  # 2. 管理员为每台开发机签发独立、可随时吊销的单节点 Token（VPS 仅存 SHA-256）
  python3 remote-access/harness_ctl.py relay-token issue --ssh-target my-vps --node win-laptop --reveal

  # 3. 在目标开发机上切换为 vps-ws（全程无需配置 SSH 密钥，Token 仅写入本机 0600 .env）
  python3 remote-access/harness_ctl.py use-tunnel --provider vps-ws \
    --relay-url wss://<your-domain>/_relay/connect --node-slug win-laptop --relay-token <hrly_...>
  # 随时吊销某台机器权限（~3s 内断开）：
  python3 remote-access/harness_ctl.py relay-token revoke --ssh-target my-vps --node win-laptop
  ```
- **方式 B（传统兼容）：`vps-ssh` 一键自动编排（保留兼容，可与 `vps-ws` 同机共存）**：
  在每台新机器克隆并 `uv sync --no-install-project` 后，直接执行：
  ```bash
  # Linux / WSL2（一条命令完成 .env 生成 + VPS 端口分配 + Caddyfile 校验重载 + sshd 保活加固 + linger + 双守护启动）：
  ./scripts/install_systemd_user_service.sh ~/workspace --node-name my-linux-box --provision-vps ubuntu@my-vps

  # Windows / macOS（先自动编排 VPS 路由与本机配置，再启动本机后台守护）：
  .venv\Scripts\python.exe remote-access\bootstrap.py --workspace D:\workspace --node-name my-win-laptop
  .venv\Scripts\python.exe remote-access\harness_ctl.py provision-vps --ssh-target ubuntu@my-vps --reveal
  .\remote-access\install-windows-tasks.ps1
  .\remote-access\gateway.ps1 -Action Restart
  ```
  随时在管理员节点运行 `python3 remote-access/harness_ctl.py fleet --ssh-target my-vps` 即可统一查看所有 `vps-ws` 与 `vps-ssh` 机器在线表。
- **端口规划**：机器 A 默认 `18765`，后续机器由 `provision-vps` 自动递增分配 `18766`、`18767`...（均仅绑定 VPS `127.0.0.1` 回环网卡）。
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
| `src/local_harness/` | 模块化核心包：`_version.py`（单源版本）、`config.py`（环境变量可覆盖配置）、`fs_utils.py`（原子 I/O）、`engine*`（本地 + `ssh://` 多会话引擎、磁盘 Checkpoints 与重启会话持久化）、`mission.py`（长周期目标契约、`run_pipeline` 纯 Python 多阶段流水线与 `[MISSION HUD]`）、`_remote_agent.py` + `ssh_remote.py`（免装端 OpenSSH `ControlMaster` 与跨机传输）、`diagnostics.py`、`skills.py`、`documents.py`、`patcher.py`、`outline.py`、`notebook.py`、`formatting.py`、`security.py`、`mcp_server.py` |
| `src/harness_server.py` | CLI 启动与公共 API 兼容入口（支持 `--workspace auto` 自动跟随客户端目录与 `--workspace env` 统一追踪 `.env`） |
| `skills/local-coding-harness/` | Web / 云端客户端专用配套 `SKILL.md`（粘贴或保存至 Gemini App `Customise → Skills` 以实现免 `@` 自动触发；切勿装入本机 CLI 技能目录） |
| `remote-access/bootstrap.py` | 机器初始化脚本（生成 `.env`、支持零 VPS 隧道选型、`--proxy`、`--node-name` 与多机 `--remote-port`） |
| `remote-access/harness_ctl.py` | 跨平台运维、零 SSH 中继部署与令牌管理（`deploy-relay` / `relay-token`）、多机 VPS 编排（`provision-vps` / `fleet`）、纯 Python `autopilot` 流水线控制、工作区同步、客户端配置生成与六步体检 CLI |
| `remote-access/vps_relay_server.py`、`ws_tunnel_client.py`、`ws_relay_proto.py` | 纯 Python 标准库零 SSH 多机 HTTPS/WSS 反向中继服务端/客户端及 RFC 6455 流式复用协议（支持单机 SHA-256 令牌吊销、0 秒断线接管、HTTP `CONNECT` 代理穿透与零缓冲 SSE 流） |
| `remote-access/autopilot_runner.py` | 纯 Python 标准库多阶段确定性流水线与零 Token 进程/文件/定时器哨兵（零本机 LLM CLI 依赖，内置失败重试、自动串联过关、`needs_attention` 停机汇报与四重硬熔断） |
| `remote-access/server_runner.py` | 本地 HTTP MCP 守护器（5 MB 日志轮转、`server.pid`、Windows 进程树完整清理、`.env` 配置全透传） |
| `remote-access/tunnel_runner.py` | 统一免 VPS 与自愈型自有 VPS 隧道守护器（内置半开僵尸 `sshd` 端口自动回收、端口冲突检测与 `StrictHostKeyChecking=accept-new`） |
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
