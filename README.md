# Muse Software Control

> Unified MCP plugin for **Meta Muse** on Windows: guarded desktop software automation (Win32 + UI Automation) **plus** extensible local software MCP bridges (**MATLAB / Simulink**, **Origin / OriginPro**, **draw.io**, and any stdio MCP server).

一个面向 **Meta Muse**（以及任何支持 Streamable HTTP 的 MCP 客户端）的统一 Windows 软件操控插件。在单个受 Bearer Token 与策略引擎保护的端点下，同时提供：

1. **专业软件 MCP 桥接（按需懒启动，JSON 热扩展）**：内置 **MATLAB / Simulink**、**Origin / OriginPro**、**draw.io** 适配模板，只需往 `config/adapters.json` 追加一条配置即可接入新的本地 stdio MCP。
2. **通用 Windows 桌面软件操控（Win32 + `CUIAutomation8`）**：窗口发现、应用启动、聚焦/缩放/关闭、UI Automation 控件树检查与结构化交互、中文 Unicode 输入、热键、窗口限定截图与剪贴板。
3. **平衡安全模型（默认内置）**：硬拦截名单（密码管理器、终端、注册表等）永远禁止；关闭窗口 / 高危热键 / 危险按钮文字 / MATLAB 敏感系统调用触发一次性二次确认；全量 JSONL 审计日志自动脱敏密钥。

---

## 架构概览

```mermaid
flowchart LR
    Muse["Meta Muse (Cloud VM)"] -->|"HTTPS / Tailscale Serve (tailnet only)"| Auth["BearerAuthMiddleware (pure ASGI) + Host Guard"]
    Auth --> Server["FastMCP 4.x Server (21 tools)"]
    Server --> Policy["PolicyEngine (hot-reload policy.json)"]
    Policy --> Approval["ApprovalStore (single-use TTL 180s)"]
    Policy --> Audit["AuditLogger (redacted JSONL)"]
    Server --> Desktop["DesktopController (Win32 + CUIAutomation8)"]
    Server --> Bridge["AdapterManager (lazy stdio MCP pool)"]
    Bridge --> MATLAB["MATLAB / Simulink MCP"]
    Bridge --> Origin["Origin / OriginPro MCP"]
    Bridge --> Drawio["draw.io MCP (dedicated :3002 / :3335)"]
    Bridge --> Custom["Any Custom stdio MCP"]
```

---

## 快速开始（3 步）

> 环境要求：Windows 10/11，Python 3.11+（推荐安装 `uv`），如需远程给 Meta Muse 使用，需安装并登录 [Tailscale](https://tailscale.com/download/windows)（严禁使用 Funnel 公网暴露）。

### 第 1 步：一键安装与生成本地密钥
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```
它会自动：
- 创建隔离 `.venv` 并安装依赖；
- 从模板生成本地 `config\policy.json` 与 `config\adapters.json`（均已在 `.gitignore` 中排除）；
- 生成 64 位随机 Bearer 密钥 `secrets\apps.key`（`icacls` 限制仅当前用户和 `SYSTEM` 可读，**绝不打印到终端**）。

### 第 2 步：启动本地服务并自检鉴权
双击 `start.bat`（或运行 `.\scripts\start.ps1`）。服务默认只监听 `127.0.0.1:18002/mcp`，并自动校验：
- 无密钥 → `401`
- 错误密钥 → `401`
- 正确密钥 → `200`

### 第 3 步：发布到私有 Tailscale 网络（可选：注册开机自启）
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-tailscale.ps1 -RegisterAutostart
```
脚本会自动识别你的 MagicDNS 域名、写入 `config\policy.json` 的 `allowed_hosts`，并通过 **Tailscale Serve**（仅 tailnet 内可访问，自动检查并拒绝 Funnel）暴露：
```text
https://<your-host>.<your-tailnet>.ts.net/apps/mcp
```

---

## 接入 Meta Muse（Custom Connector）

> ⚠️ **安全提醒**：切勿把 `secrets\apps.key` 的内容发在聊天里！请在 Muse 弹出的安全凭证录入框中手动填写。

在 Muse 中新建旁聊，发送以下配置说明（将域名替换为脚本输出的实际地址）：

```text
请帮我新增一个本机自定义远程 MCP 连接器（Custom Connector），挂接在我现有的 Tailscale 私有网络上：
- 名称：Software Control
- 传输协议：remote streamable HTTP（stateful）
- URL：https://<your-host>.<your-tailnet>.ts.net/apps/mcp
- 鉴权方式：Bearer Token（Authorization: Bearer <key>）

安全要求：不要让我把密钥发在聊天里；请弹出你的安全凭证录入框，让我手动填入本机 secrets\apps.key 中的 64 位密钥。

凭证录入完成后，请先调用只读工具 policy_get 和 software_list_adapters 验证连接。
```

---

## 工具清单（21 个）

### 桌面软件操控（9 个）
| 工具名 | 只读 | 说明 |
|---|---|---|
| `app_list_windows` | ✅ | 枚举窗口（默认可见；`include_hidden=true` 或指定 `filter_*` 可同时发现托盘隐藏窗口） |
| `app_list_whitelist` | ✅ | 查看当前白名单、硬拦截名单与模式配置 |
| `app_launch` | ❌ | 按别名或路径启动软件（强制 `shell=False`） |
| `app_window_action` | ❌ | 聚焦、最小化、最大化、还原、移动缩放、关闭（关闭需确认） |
| `app_inspect_ui` | ✅ | 读取窗口 UI Automation 控件树并缓存 `element_id` |
| `app_ui_act` | ❌ | 结构化控件操作（`invoke`/`click`/`set_value`/`toggle`/`select`/`expand`/`collapse`/`focus`），密码框脱敏 |
| `app_input` | ❌ | 窗口限定输入（`input_method=auto` 对中文/全角标点/多行/长文本自动走剪贴板防 IME 吞字，纯短 ASCII 走逐字间隔按键），支持热键、相对点击与滚轮 |
| `app_screenshot` | ✅ | 仅截取目标窗口 PNG（`PrintWindow`，不泄露全屏其他软件） |
| `app_clipboard` | ❌ | 读写 Windows 剪贴板（上限 64 KB） |

### 专业软件 MCP 桥接（8 个）
| 工具名 | 只读 | 说明 |
|---|---|---|
| `software_list_adapters` | ✅ | 查看已注册的软件 MCP 适配器与运行状态 |
| `software_list_tools` | ✅ | 查看适配器工具列表（支持缓存或实时探测） |
| `software_call_tool` | ❌ | 通用代理调用任意适配器工具（统一经策略与审计） |
| `software_adapter_control` | ❌ | 启动、停止、重启、后台预热（`warm`，支持 `adapter="all"`）、查状态（`status`），或打开内置编辑器（如 draw.io） |
| `matlab_eval` | ❌ | 在 MATLAB/Simulink 会话中执行代码（内置危险模式扫描） |
| `matlab_run_script` | ❌ | 静态检查、运行、测试 `.m` 脚本或探测工具箱 |
| `origin_run` | ❌ | 调用 Origin / OriginPro 建表、绘图、导出、保存工具 |
| `drawio_run` | ❌ | 调用 draw.io 30 个绘图工具（默认独立端口 `http://localhost:3002/` / WS `3335`） |

### 安全、审批与审计（4 个）
| 工具名 | 只读 | 说明 |
|---|---|---|
| `confirm_pending_action` | ❌ | 经用户同意后执行一次性 `approval_id`（默认 TTL 180s） |
| `cancel_pending_action` | ❌ | 取消并销毁待审批操作 |
| `policy_get` | ✅ | 查看当前实时生效的策略摘要与待审批队列 |
| `audit_recent` | ✅ | 查询最近审计日志（密钥自动脱敏） |

---

## 安全策略配置（热加载）

编辑 `config/policy.json` 保存即生效，无需重启服务：

- **`unlisted_app_policy`**：
  - `"allow"`（模板默认）：除 `blocked_apps` 外均可直接观测、启动与控制；关闭窗口及高危操作仍需确认；
  - `"confirm"`：白名单软件直通，未列软件控制动作需逐次确认；
  - `"deny"`：严格白名单，不在 `allowed_apps` 中直接拒绝。
- **`blocked_apps`**：硬拦截列表（无法通过审批绕过），默认包含密码管理器（KeePass/1Password/Bitwarden 等）、终端（`cmd`/`powershell`/`pwsh`/`wt`）、注册表、任务管理器、UAC 等。
- **`no_close_apps`**：禁止关闭的关键宿主/系统应用（含 `explorer.exe`、`muse.root.exe`、`tailscale-ipn.exe`）。
- **`blocked_hotkeys` / `confirm_hotkeys` / `high_risk_ui_keywords`**：自定义危险热键与高危按钮关键词。
- **`modules.matlab`**：默认硬拦截 `restoredefaultpath` 与磁盘格式化模式，并对 `system`/`dos`/`unix`/`delete`/`rmdir`/`movefile`/`!` 等触发二次确认。

---

## 扩展新的软件 MCP

在 `config/adapters.json` 的 `adapters` 对象下新增条目即可（详见 `config/adapters.example.json`）：

```json
"my_tool": {
  "enabled": true,
  "description": "My local stdio MCP server",
  "command": "C:\\path\\to\\python.exe",
  "args": ["C:\\path\\to\\server.py"],
  "cwd": "C:\\path\\to",
  "env": {},
  "startup_timeout_sec": 20,
  "call_timeout_sec": 120,
  "idle_timeout_sec": 1800,
  "editor_url": "",
  "managed_ports": [],
  "read_only_tools": ["list_items"],
  "cached_tools": []
}
```

适配器采用**懒启动 + 独立任务上下文 + 空闲回收 + 退出时 `taskkill /T /F` 整树清理**，避免 `drawio-mcp-server` 等服务残留占端口。同时支持重启自动恢复：运行过的适配器会记录在 `state/running_adapters.json`（仅在显式 `stop` 或空闲回收时移除），下次服务启动时在后台异步预热恢复（可通过 `adapters.json` 的 `restore_running_adapters_on_startup` 和单适配器 `auto_start` 控制）。

---

## 常用运维脚本

- `start.bat` / `scripts/start.ps1`：启动服务并校验 401/200 鉴权
- `stop.bat` / `scripts/stop.ps1`：停止服务及残留子进程端口
- `status.bat` / `scripts/status.ps1`：查看端口、密钥状态、Tailscale Serve 路由及最近 5 条审计

---

## 许可协议

[MIT License](LICENSE) © 2026 theprime200
