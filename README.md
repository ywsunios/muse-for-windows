# Muse for Windows

**为中国大陆 Muse 用户而做：让 Muse 操控你自己 Windows 的本地浏览器，从中国访问中国网站。**

Muse 的内置浏览器从美国出口，访问淘宝、闲鱼、携程等国内网站又慢又容易触发风控，登录态也不是你自己的。

Muse for Windows 换一条路：它在你的 Windows 上运行一个本地客户端和操控代理，云端 Muse 通过你自托管的加密中转下达指令，直接操作你电脑上的 Edge / Chrome——页面在你的电脑上打开、走你的网络、用的就是你已经登录好的账号。查闲鱼价格、看淘宝订单、比携程机票，和你自己动手打开浏览器没有区别，只是动手的是 Muse。

为什么不用 Tailscale？手机（尤其 iOS / iPadOS）同一时间只能开一个 VPN，Tailscale 会和你日常用的其他 VPN 冲突，来回切换很不方便。本项目改走你自托管的 Cloudflare 中转：手机和电脑都不用开 Tailscale、不占 VPN 通道，配置一次就一直能用，更方便。

> 非官方项目：本项目与 Meta 无关，Muse 及相关商标归 Meta 所有。本项目不索取、不伪装时区与语言数据，不读取对话正文，不碰账号密码。

---

## 功能

- **本地浏览器操控**：Muse 可截屏、操作窗口、移动鼠标、点击、滚动、输入文字、启动程序，在你自己的 Windows 上完成查价、浏览等任务。
- **Muse 桌面客户端**：独立窗口加载 muse.ai，托盘常驻、开机自启，关窗缩入托盘后操控代理继续在线。
- **自托管中转，免费**：中转部署在你自己的 Cloudflare 账号（Workers + Durable Objects，免费额度可用），不需要买服务器、不需要公网 IP、不需要 Tailscale。
- **端到端加密**：指令与结果经 HKDF-SHA256 + AES-256-GCM 加密，中转只转发密文、不落盘；密钥在本机用 Windows DPAPI 加密保存。
- **19 条指令白名单与安全护栏**：只允许截屏、窗口操作、键鼠、启动程序、受限目录文件读写、系统信息。**没有** PowerShell / cmd、注册表、删除文件、关机重启；禁止操作 Muse 自身窗口；你一动鼠标，注入立即暂停，停手 2 秒后恢复；文件只限用户目录与 D 盘，系统目录、浏览器档案、凭据目录一律拒绝；每条指令写本地审计日志。
- **小巧**：安装包仅约 1.46 MB（Tauri + WebView2，不带 Chromium）。

## 安装与使用

1. **下载安装包**：到本仓库 [Releases](../../releases) 下载 `Muse for Windows_0.3.0_x64-setup.exe` 并安装。安装包未做代码签名，Windows SmartScreen 弹出「已保护你的电脑」时，点「更多信息」→「仍要运行」。
2. **部署中转**：按 [relay/DEPLOY.md](relay/DEPLOY.md) 在你自己的 Cloudflare 账号部署 `relay/`（几条命令，免费），生成并保存你的中转秘钥 `RELAY_KEY`。
3. **填入配置**：打开 Muse for Windows 的操控控制台，填入中转地址（`wss://muse-control-relay.<你的子域名>.workers.dev`）和 `RELAY_KEY`，点「保存并重连」，看到「已连接」。
4. **交给 Muse**：复制控制台里的完整配对令牌，在 Muse 对话里发给 Muse。之后你就可以说「用我的 Windows 打开闲鱼，搜一下……」，Muse 会通过 [muse-ctl](muse-ctl/COMMANDS.md) 的指令集操控你的电脑。随时可在托盘停止代理或重置令牌，立即切断连接。

## 架构

```
云端 Muse ──(muse-ctl, E2EE)──▶ 你自托管的 Cloudflare Workers 中转 ──(WSS, E2EE)──▶ 你的 Windows
                                                                                      ├─ muse 窗口（muse.ai，零本地 IPC 权限，防截屏）
                                                                                      ├─ control 操控控制台（唯一 IPC 权限）
                                                                                      ├─ 托盘（状态 / 启停代理 / 常驻 / 自启 / 退出）
                                                                                      └─ 操控代理（DPAPI 密钥 + 沙箱 + 鼠标护栏 + 原生 Win32 执行器）
```

- 客户端为稳定版 Tauri v2 双独立窗口设计（v0.3.0 起由双账号分栏改为单账号 + 操控控制台，聚焦 Windows 操控，并根治了旧版设置卡死问题）。
- 中转使用 WebSocket Hibernation API，只按内存附件转发密文信封，绝不调用 `ctx.storage` 落盘；重置令牌无需重部署中转。
- 代理走 Windows 已有网络主动连出 `wss://`，断线指数退避重连。

## 从源码构建

在 Windows 上克隆本仓库后双击 `build-local.bat`，脚本自动检测/安装 Visual Studio Build Tools、Windows SDK、Rust、Tauri CLI 并执行 `cargo tauri build --bundles nsis`；安装包输出到 `src-tauri\target\release\bundle\nsis\`。项目路径请使用纯 ASCII 路径。

## 目录结构

```
muse-for-windows/
├─ build-local.bat / build-local.ps1   Windows 一键本地构建脚本
├─ src/                                操控控制台静态界面（独立 control 窗口）
├─ src-tauri/
│  ├─ agent-core/                      纯 Rust 操控核心库（E2EE / 路径沙箱 / 鼠标护栏 / 审计日志 / WS 重连）
│  └─ src/                             双窗口、原生菜单栏、托盘、DPAPI 存储、Win32 执行器
├─ relay/                              Cloudflare Workers + Durable Objects 中转与部署指南
└─ muse-ctl/                           Muse 侧 Python 调用工具与指令说明
```

## 安全说明

配对令牌等同于你电脑的操控钥匙，只交给你的 Muse，不要发到公开场合；怀疑泄露时在控制台一键重置令牌，旧令牌立即失效。`RELAY_KEY` 只存在你的 Cloudflare Secret 与本机 DPAPI 中，不要提交到任何仓库。

## 许可证

[MIT](LICENSE)
