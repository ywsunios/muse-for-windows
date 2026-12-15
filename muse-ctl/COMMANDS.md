# Muse 侧控制指令说明（`muse_ctl.py` · 第一期）

供云端 Muse（Linux 环境）调用 Windows 本机操控代理的命令行工具与协议参考。

## 一、运行环境与依赖

- Python **3.10+**（脚本主体全部基于标准库 `socket` / `ssl` / `struct` / `hashlib` / `json`）
- 唯一第三方依赖：`cryptography`（用于 **HKDF-SHA256 + AES-256-GCM** 端到端加密）
  ```bash
  pip install -r requirements.txt
  # 或：pip install "cryptography>=41.0.0"
  ```

## 二、基本用法

从 Windows 客户端「设置」面板复制 **中转地址** 与 **配对令牌**（格式 `<relay_key>.<session_token>`）：

```bash
export MUSE_RELAY_URL="wss://muse-control-relay.<你的子域名>.workers.dev"
export MUSE_RELAY_TOKEN="<relay_key>.<session_token>"

# 示例 1：获取当前系统状态
python3 muse_ctl.py --op system_info

# 示例 2：截屏并保存到本地 PNG 文件
python3 muse_ctl.py --op screenshot --out /tmp/desktop.png

# 示例 3：最大化当前前台窗口
python3 muse_ctl.py --op window_maximize
```

也可直接通过 `--url` 与 `--token` 显式传参。脚本始终向 `stdout` 输出结构化 JSON，退出码：`0` = 指令成功（`ok: true`），`1` = Windows 代理执行返回业务错误（`ok: false`），`2` = 鉴权/连接/超时/参数格式错误。

---

## 三、统一外层信封与返回格式

- **中转 WebSocket 路径**：`<relay_url>/ws?role=client`
- **握手鉴权头**：`Authorization: Bearer <relay_key>:<sha256("muse-auth-v1:" + session_token)>`（原始 `session_token` 从不发给中转）
- **加密信封**：所有指令与返回均由 `session_token` 经 HKDF-SHA256 派生的 256-bit 密钥做 AES-256-GCM 加密（AAD = `id`）：
  ```json
  {"v": 1, "id": "<req_id>", "n": "<base64_12B_nonce>", "c": "<base64_ciphertext>"}
  ```
- **解密后请求格式**：
  ```json
  {"id": "<req_id>", "op": "<指令名>", "params": { ... }}
  ```
- **解密后成功返回格式**：
  ```json
  {"id": "<req_id>", "ok": true, "data": { ... }}
  ```
- **解密后失败返回格式**：
  ```json
  {"id": "<req_id>", "ok": false, "error": {"code": "<错误码>", "message": "<中文说明>"}}
  ```

---

## 四、第一期指令清单（共 19 条，仅支持以下指令）

### 1. 截屏（1 条）

| 指令 | 参数 JSON | 成功返回 `data` | 说明 |
| --- | --- | --- | --- |
| `screenshot` | `{"monitor": null}`（可选，整数索引 `0,1,...`；省略或 `null` 截全虚拟桌面） | `{"width":1920,"height":1080,"left":0,"top":0,"format":"png","monitors":[...],"image_base64":"..."}` | 配合 `--out desktop.png` 会写文件并将输出精简为 `saved_to` + `image_bytes`。Muse 外壳窗口已开启防截屏，图中表现为纯黑遮罩以保护对话隐私。 |

### 2. 窗口操作（6 条，均拒绝操作 Muse 自身进程窗口）

| 指令 | 参数 JSON | 成功返回 `data` |
| --- | --- | --- |
| `window_list` | `{}` | `{"windows":[{"hwnd":12345,"pid":678,"title":"...","maximized":false,"minimized":false,"rect":{"left":0,"top":0,"right":800,"bottom":600}}]}`（已自动过滤 Muse 自身窗口） |
| `window_activate` | `{"hwnd": 12345}`（必填） | `{"hwnd":12345,"activated":true}` |
| `window_maximize` | `{"hwnd": 12345}`（可选；**省略则最大化当前前台窗口**） | `{"hwnd":12345,"state":"maximized"}` |
| `window_minimize` | `{"hwnd": 12345}`（可选；省略则最小化当前前台窗口） | `{"hwnd":12345,"state":"minimized"}` |
| `window_restore` | `{"hwnd": 12345}`（可选；省略则还原当前前台窗口） | `{"hwnd":12345,"state":"restored"}` |
| `window_close` | `{"hwnd": 12345}`（必填，发送 `WM_CLOSE`） | `{"hwnd":12345,"closed":true}` |

### 3. 键鼠输入（6 条，用户手动动鼠标时自动暂停，停手 2 秒后恢复；禁止点按 Muse 自身窗口）

| 指令 | 参数 JSON | 成功返回 `data` |
| --- | --- | --- |
| `mouse_move` | `{"x": 500, "y": 400}`（必填，虚拟屏幕物理坐标） | `{"x":500,"y":400}` |
| `mouse_click` | `{"x": 500, "y": 400, "button": "left"}`（`x/y` 可选，省略在当前光标点击；`button` 支持 `left`/`right`/`middle`） | `{"x":500,"y":400,"button":"left"}` |
| `mouse_double_click` | `{"x": 500, "y": 400, "button": "left"}`（`x/y` 可选，默认左键双击） | `{"x":500,"y":400,"button":"left"}` |
| `mouse_scroll` | `{"delta": -3, "horizontal": false, "x": 500, "y": 400}`（`delta` 正数向上/右、负数向下/左，按格数或直接滚轮步进；`x/y` 可选） | `{"delta":-3,"horizontal":false}` |
| `keyboard_type` | `{"text": "hello world"}`（必填，最多 4096 字符，Unicode `SendInput` 逐字输入，审计日志仅记长度不记正文） | `{"typed_chars":11}` |
| `keyboard_hotkey` | `{"keys": ["ctrl", "c"]}`（必填，1..5 个按键名：支持 `ctrl`/`alt`/`shift`/`win`/`enter`/`tab`/`esc`/`space`/`backspace`/`delete`/`up`/`down`/`left`/`right`/`home`/`end`/`pageup`/`pagedown`/`f1..f12`/`a..z`/`0..9`） | `{"keys":["ctrl","c"]}` |

### 4. 程序与打开文件（2 条）

| 指令 | 参数 JSON | 成功返回 `data` | 安全限制 |
| --- | --- | --- | --- |
| `launch_app` | `{"target": "notepad.exe", "args": []}`（`args` 可选，最多 16 项） | `{"launched":"notepad.exe","pid":4321}` | **禁止** `powershell`/`pwsh`/`cmd`/`regedit`/`reg`/`mshta`/`wscript`/`cscript`/`rundll32`/`shutdown`/`bash`/`wsl`/`python` 等，禁止 `.bat`/`.ps1`/`.vbs` 等脚本扩展名与 shell 元字符。 |
| `open_path` | `{"path": "D:\\work\\report.pdf"}`（必填） | `{"opened":"D:\\work\\report.pdf"}` | 仅限 `%USERPROFILE%` 与 `D:\` 且经路径规范化校验；禁止直接打开 `.exe`/脚本/快捷方式（`.lnk`/`.url`）。 |

### 5. 文件操作（3 条，仅限用户目录 `%USERPROFILE%` 与 `D:\`，**不提供删除**）

| 指令 | 参数 JSON | 成功返回 `data` | 安全限制 |
| --- | --- | --- | --- |
| `fs_list_dir` | `{"path": "D:\\work"}`（必填） | `{"path":"D:\\work","truncated":false,"entries":[{"name":"a.txt","is_dir":false,"size":128}]}` | 最多返回 500 项。 |
| `fs_read_text` | `{"path": "D:\\work\\a.txt"}`（必填） | `{"path":"D:\\work\\a.txt","bytes":128,"content":"..."}` | 上限 **2 MiB** UTF-8 文本。 |
| `fs_write_text` | `{"path": "D:\\work\\a.txt", "content": "hello", "create_dirs": false}`（`create_dirs` 可选） | `{"path":"D:\\work\\a.txt","bytes_written":5}` | 上限 **2 MiB**；严格拒绝系统目录、浏览器数据（Edge/Chrome/Firefox 等）、凭据目录（`.ssh`/`.aws`/`Credentials`/`Protect`/`Vault`/`Crypto`）、Muse 自身目录、符号链接逃逸、`..`、UNC 与 ADS 流。 |

### 6. 系统信息（1 条）

| 指令 | 参数 JSON | 成功返回 `data` |
| --- | --- | --- |
| `system_info` | `{}` | `{"battery_present":true,"ac_online":true,"charging":true,"battery_percent":85,"battery_power_watts":42.5,"charging_watts":42.5,"discharging_watts":0.0,"cpu_percent":14.2,"memory_percent":48.6,"memory_total_mb":32768,"memory_used_mb":15925,"foreground_hwnd":12345,"foreground_title":"..."}`（若当前前台是 Muse 自身窗口，`foreground_title` 恒脱敏为 `"[Muse for Windows]"`，不泄漏聊天标题；若硬件电源未上报瞬时功率，瓦特字段为 `null`） |

---

## 五、错误码说明

| 错误码 | 含义 |
| --- | --- |
| `HTTP_401` / `INVALID_RELAY_KEY` | 中转秘钥 `RELAY_KEY` 不正确 |
| `HTTP_403` / `TOKEN_MISMATCH` | `session_token` 与 Windows 当前活跃令牌不匹配（可能刚在 Windows 端重置） |
| `HTTP_503` / `AGENT_OFFLINE` | Windows 代理未启动、已被托盘停用、或暂未连上中转 |
| `TOKEN_ROTATED` (`WS 4401`) | 运行期间 Windows 重置了令牌，连接已被踢出 |
| `AGENT_DISCONNECTED` (`WS 4503`) | 执行期间 Windows 代理主动停止或掉线 |
| `ERR_INVALID_REQUEST` / `ERR_INVALID_PARAMS` | 参数缺失、类型不对或 JSON 非法 |
| `ERR_UNSUPPORTED_OP` | 请求了第一期清单之外的指令（如 Shell、注册表、删除文件、关机等） |
| `ERR_SELF_WINDOW_BLOCKED` | 试图激活/关闭/最大化或点击输入到 Muse 自身进程窗口 |
| `ERR_USER_ACTIVE_TIMEOUT` | 用户持续手动移动鼠标，超过 15 秒未停手 2 秒，已安全放弃注入 |
| `ERR_PATH_FORBIDDEN` | 路径超出 `%USERPROFILE%` / `D:\`、命中系统/凭据/浏览器/Muse 目录、或含 `..`/UNC/符号链接逃逸 |
| `ERR_PATH_NOT_FOUND` | 目标文件或目录不存在 |
| `ERR_APP_FORBIDDEN` | `launch_app` / `open_path` 命中最受限系统工具或脚本文件 |
| `ERR_TOO_LARGE` | 读写文件超过 2 MiB 或返回帧超过 20 MiB |
| `ERR_EXEC_FAILED` | Win32 API 或系统调用返回失败（见 `message` 详情） |
