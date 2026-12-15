# 中转（Relay）部署说明 — Cloudflare Workers + Durable Objects（$0 免费额度）

## 一、方案选择理由

本中转服务采用 **Cloudflare Workers + SQLite-backed Durable Objects（WebSocket Hibernation API）**：

1. **无需买服务器 / 公网 IP / 端口映射**：由 Cloudflare 全球边缘节点托管，Windows 代理和云端 Muse 都以 **主动连出（outbound `wss://`）** 接入，直接穿透 NAT，完美兼容你现有的 Windows TUN 全局网络（不用 Tailscale）。
2. **$0 免费可用**：Cloudflare 2024 起已将 SQLite-backed Durable Objects 纳入 Workers Free 免费套餐；配合 WebSocket Hibernation API，连接空闲休眠时 **不计 Duration 时长费**，100,000 次/日请求额度远超单人操控需求。
3. **你完全自己掌控**：部署在你自己的 Cloudflare 账号下，域名归你，秘钥 `RELAY_KEY` 只存在你的 Worker Secret 里；中转只做密文路由，**从不写 `ctx.storage` 落盘，也不持有端到端解密密钥**。
4. **单帧可达 24 MiB**：Cloudflare DO WebSocket 单消息上限为 32 MiB，桌面高分屏 PNG 截图可单帧直接传输，无需复杂分片。

> 重要限制：免费版 DO 与国内直连可能受网络环境影响，但你的 Windows 本机走 TUN 全局网络连出 `*.workers.dev`，实操上非常稳定。

---

## 二、准备条件

1. 一个 Cloudflare 免费账号（无需绑定信用卡）。
2. 一台已安装 **Node.js 20+**（自带 `npm` 与 `npx`）的电脑（Windows 或 Linux 都可以）。

---

## 三、一步步部署步骤

### 第 1 步：开通 Cloudflare Workers 免费子域名（首次使用必做）
1. 打开浏览器访问 `https://dash.cloudflare.com/` 并登录（没有账号点 **Sign up** 注册并用邮箱验证）。
2. 左侧菜单点击 **Compute (Workers)** → **Workers & Pages**（中文界面为「计算 (Workers)」→「Workers 和 Pages」）。
3. 如果是第一次使用 Workers，右侧会出现设置 `workers.dev` 子域名的提示：
   - 填一个你喜欢的子域名前缀（例如 `my-muse-relay`），记下完整后缀 `<你的子域名>.workers.dev`，点击保存/继续。
   - 若系统询问套餐计划，选择 **Free（免费版，$0/月）**。

### 第 2 步：准备命令行环境
1. 在本机打开终端（Windows 打开 PowerShell，进入 `<项目目录>\relay`；或 Linux 进入对应 `relay/` 目录）。
2. 检查 Node 版本（需 >= 20）：
   ```bash
   node -v
   ```
3. 安装 Wrangler 部署工具：
   ```bash
   npm install
   ```

### 第 3 步：登录 Wrangler 到你的 Cloudflare 账号
在 `relay` 目录执行：
```bash
npx wrangler login
```
- 命令会自动打开浏览器弹出 Cloudflare 授权页（如果没弹出，复制终端里打印的 `https://dash.cloudflare.com/oauth2/auth?...` 链接手动粘贴进浏览器）。
- 在网页里点击 **Allow（允许）**，回到终端看到 `Successfully logged in.` 即可。

### 第 4 步：生成并写入中转秘钥（`RELAY_KEY`）
中转本身不做弱口令默认放行：**没有配置 `RELAY_KEY` 时所有 WebSocket 握手都会被 503 拒绝。**

1. 先生成一串随机秘钥（至少 16 位，建议 32 位以上，只能用字母、数字、`-`、`_`）：
   - **Windows PowerShell**：
     ```powershell
     -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object {[char]$_})
     ```
   - **Linux / macOS**：
     ```bash
     openssl rand -base64 24 | tr '+/' '-_' | tr -d '='
     ```
2. **复制并保存好这串秘钥**（等会要填进 Windows 客户端的「设置 → 中转秘钥」）。
3. 把它作为加密 Secret 上传到 Cloudflare（不要写进任何代码文件！）：
   ```bash
   npx wrangler secret put RELAY_KEY
   ```
   - 若提示 Worker 尚不存在需要先创建/确认，可先执行第 5 步 `npx wrangler deploy`，再回来执行一次 `npx wrangler secret put RELAY_KEY`。
   - 终端提示 `Enter a secret value:` 时粘贴刚生成的 `RELAY_KEY` 后回车（输入过程屏幕可能不回显，正常现象）。

### 第 5 步：部署 Worker 与 Durable Object
在 `relay` 目录执行：
```bash
npx wrangler deploy
```
部署成功后，终端最后几行会显示你的中转地址，例如：
```text
Published muse-control-relay
  https://muse-control-relay.<你的子域名>.workers.dev
```

### 第 6 步：验证中转是否在线
在浏览器或终端访问健康检查接口（注意**不要**泄漏任何秘钥，此接口只返回存活状态）：
```bash
curl https://muse-control-relay.<你的子域名>.workers.dev/health
```
返回如下 JSON 即部署成功：
```json
{"ok":true,"service":"muse-control-relay","version":"0.2.0"}
```

你的最终中转接入地址就是：
- **`wss://muse-control-relay.<你的子域名>.workers.dev`**（填 `https://` 也可以，客户端会自动转为 `wss://`）

---

## 四、接到 Windows 客户端与 Muse 侧

1. 打开 **Muse for Windows** → 顶栏点击 **设置**（或右键系统托盘图标 → **操控通道设置…**）。
2. 在 **中转地址** 填入 `wss://muse-control-relay.<你的子域名>.workers.dev`。
3. 在 **中转秘钥（RELAY_KEY）** 填入第 4 步保存的秘钥。
4. 点击 **保存并重连**。几秒内顶栏与托盘状态应变为 **已连接**。
5. 点击设置面板里的 **显示配对令牌** / **复制配对令牌**（格式为 `<relay_key>.<session_token>`），把它配到云端 Muse 调用环境里即可下发指令。

---

## 五、安全机制与日常重置

- **双层鉴权 + 端到端加密**：
  - Worker 边缘核对 `RELAY_KEY`，不对直接 `401` 拒绝；
  - Windows 与 Muse 客户端之间额外通过本机生成的 256-bit `session_token` 派生 `SHA-256(auth)` 与 **AES-256-GCM** 密钥；
  - Cloudflare Worker 与 DO 从未见过原始 `session_token`，更看不到指令明文、路径或截图图片。
- **重置令牌不用重新部署 Cloudflare**：
  - 在 Windows 设置界面点击 **重置令牌** 后，Windows 会生成新 `session_token` 并立刻重连中转；中转会当场踢掉所有持旧令牌的客户端（`4401 TOKEN_ROTATED`），旧令牌即刻失效。
- **只有泄露 `RELAY_KEY` 时才需更新 Cloudflare**：
  - 重新运行 `npx wrangler secret put RELAY_KEY` 覆盖即可，Windows 设置里同步更新一次即可生效。

---

## 六、常见报错排查

| 现象 / 状态码 | 原因 | 解决方法 |
| --- | --- | --- |
| `503 RELAY_NOT_CONFIGURED` | 还没设 `RELAY_KEY` | 在 `relay/` 目录运行 `npx wrangler secret put RELAY_KEY` |
| `401 INVALID_RELAY_KEY` | 中转秘钥填错 | 核对 Windows 设置里的 `RELAY_KEY` 与 Cloudflare Secret 是否一致 |
| `503 AGENT_OFFLINE` | Windows 客户端未启动、代理被停用、或刚断网 | 启动 Windows 客户端并在托盘开启代理 |
| `403 TOKEN_MISMATCH` | Windows 重置过令牌，但 Muse 侧还在用旧配对令牌 | 在 Windows 设置里重新复制最新配对令牌给 Muse |
| `npx wrangler deploy` 报错权限或绑定失败 | 未开通 `workers.dev` 子域名或账号未验证邮箱 | 进 Cloudflare 控制台 → `Workers & Pages` 完成邮箱验证和免费子域名创建 |
