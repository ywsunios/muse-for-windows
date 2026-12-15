//! Muse for Windows v0.3.0 —— 单账号 Muse 客户端 + 操控代理（合一）。
//!
//! 架构（已移除 v0.2.0 的 unstable 多 webview，改用 Tauri v2 稳定双窗口）：
//!   1. "muse"    标准 WebviewWindow，直接加载 https://muse.ai（复用 v0.2.0 account1 登录目录）
//!                无任何本地 IPC 权限，附带原生菜单栏（操控控制台 / 刷新页面 / 启停代理 / 选项）
//!   2. "control" 独立 WebviewWindow，按需打开（未配置中转时首次启动自动打开），加载本地控制台
//!                唯一具备本地 IPC 权限的窗口
//! 线程与防死锁约定：
//! - 所有 Tauri IPC 命令均为 async fn；阻塞操作（agent 启停 / 配置保存 / 文件打开）在
//!   spawn_blocking 或后台线程执行，绝不阻塞 Windows 主消息循环。
//! - agent 后台线程的状态回调只通过非阻塞 `app.run_on_main_thread(...)` 刷新托盘与窗口菜单，
//!   彻底消除 v0.2.0 主线程 join() 与后台线程 run_on_main_thread_blocking() 互锁的 AB-BA 死锁。
//! - 不碰时区/语言：不设置任何 locale/timezone/代理/指纹参数，全部跟随系统。

mod agent;
mod settings;

use agent::{Agent, AgentConfigSummary, AgentStatus, PairingCredentials};
use settings::Settings;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::menu::{CheckMenuItemBuilder, Menu, MenuBuilder, MenuItemBuilder, SubmenuBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::{DownloadEvent, NewWindowResponse};
use tauri::{
    AppHandle, Emitter, LogicalPosition, Manager, RunEvent, State, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, WindowEvent,
};
use tauri_plugin_autostart::ManagerExt as AutostartManagerExt;
use tauri_plugin_opener::OpenerExt;

const MUSE_URL: &str = "https://muse.ai";
const GEOMETRY_DEBOUNCE: Duration = Duration::from_millis(400);

type MenuSignature = (String, bool, bool, bool);

struct AppState {
    settings: Mutex<Settings>,
    config_dir: PathBuf,
    data_dir: PathBuf,
    /// 窗口几何落盘防抖时间戳。
    last_geometry_save: Mutex<Option<Instant>>,
    /// 防止连点并发创建 "control" 窗口。
    creating_control: AtomicBool,
    /// 应用是否处于主动退出流程中。
    exiting: AtomicBool,
    /// 上一次渲染菜单时的签名，避免状态未变时反复重建 Win32 菜单栏导致闪烁。
    last_menu_signature: Mutex<Option<MenuSignature>>,
    agent: Agent,
}

impl AppState {
    fn save_settings(&self) {
        let s = self.settings.lock().unwrap().clone();
        settings::save(&self.config_dir, &s);
    }

    fn muse_data_dir(&self) -> PathBuf {
        // 复用 v0.2.0 的 account1 浏览器环境目录，升级后无需重新登录 muse.ai。
        self.data_dir.join("webview").join("account1")
    }
}

struct CreatingControlGuard(AppHandle);

impl Drop for CreatingControlGuard {
    fn drop(&mut self) {
        self.0
            .state::<AppState>()
            .creating_control
            .store(false, AtomicOrdering::SeqCst);
    }
}

fn ensure_control(webview: &tauri::Webview) -> Result<(), String> {
    if webview.label() == "control" {
        Ok(())
    } else {
        Err("forbidden: IPC only allowed from control window".into())
    }
}

// ---------------------------------------------------------------- 下载去重

fn unique_download_path(dir: &Path, file_name: &OsStr) -> PathBuf {
    let candidate = dir.join(file_name);
    if !candidate.exists() {
        return candidate;
    }
    let path = Path::new(file_name);
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "download".into());
    let ext = path.extension().map(|e| e.to_string_lossy().into_owned());

    for idx in 1..10_000 {
        let numbered = match &ext {
            Some(e) if !e.is_empty() => format!("{stem} ({idx}).{e}"),
            _ => format!("{stem} ({idx})"),
        };
        let next = dir.join(numbered);
        if !next.exists() {
            return next;
        }
    }
    let fallback = match &ext {
        Some(e) if !e.is_empty() => format!("{stem}-{}.{e}", uuid::Uuid::new_v4().simple()),
        _ => format!("{stem}-{}", uuid::Uuid::new_v4().simple()),
    };
    dir.join(fallback)
}

fn handle_download_event(download_dir: &Path, event: DownloadEvent<'_>) -> bool {
    if let DownloadEvent::Requested { destination, .. } = event {
        let _ = std::fs::create_dir_all(download_dir);
        if let Some(name) = destination.file_name().map(|n| n.to_os_string()) {
            *destination = unique_download_path(download_dir, &name);
        }
    }
    true
}

// ---------------------------------------------------------------- 弹出窗口分流

/// 是否属于「必须留在 Muse 浏览器环境内」的 HTTPS 地址：
/// muse.ai 本域与子域 + 常见 OAuth 登录授权域。
fn is_muse_internal(url: &tauri::Url) -> bool {
    if !url.scheme().eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    host == "muse.ai"
        || host.ends_with(".muse.ai")
        || matches!(
            host.as_str(),
            "accounts.google.com"
                | "appleid.apple.com"
                | "login.microsoftonline.com"
                | "login.live.com"
        )
}

fn handle_new_window(app: &AppHandle, url: tauri::Url) -> NewWindowResponse<tauri::Wry> {
    if url.as_str().eq_ignore_ascii_case("about:blank") || is_muse_internal(&url) {
        return NewWindowResponse::Allow;
    }
    if matches!(url.scheme(), "http" | "https") {
        let _ = app.opener().open_url(url.to_string(), None::<String>);
    } else {
        eprintln!("[popup] 已拦截非 http/https 外链协议: {}", url.scheme());
    }
    NewWindowResponse::Deny
}

// ---------------------------------------------------------------- 窗口管理与菜单动作

fn open_audit_log_file(state: &AppState) -> Result<(), String> {
    let log_path = state.agent.audit_log_path();
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if !log_path.exists() {
        let _ = std::fs::write(&log_path, "");
    }
    tauri_plugin_opener::open_path(&log_path, None::<String>)
        .map_err(|e| format!("无法打开日志文件: {e}"))
}

fn show_muse_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("muse") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn reload_muse_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("muse") {
        let _ = window.reload();
    }
}

fn create_control_window(app: &AppHandle) -> tauri::Result<WebviewWindow> {
    let win = WebviewWindowBuilder::new(app, "control", WebviewUrl::App("index.html".into()))
        .title("Muse for Windows — 操控控制台")
        .inner_size(680.0, 720.0)
        .min_inner_size(520.0, 560.0)
        .center()
        .content_protected(true)
        .build()?;
    let _ = win.set_focus();
    Ok(win)
}

/// 异步在后台线程触发 WebviewWindow 创建，避免在 WM_COMMAND / IPC 回调中重入 COM 建窗导致卡死。
fn open_control_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("control") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        return;
    }

    let state = app.state::<AppState>();
    if state
        .creating_control
        .compare_exchange(false, true, AtomicOrdering::SeqCst, AtomicOrdering::SeqCst)
        .is_err()
    {
        return;
    }

    let app2 = app.clone();
    std::thread::spawn(move || {
        let _guard = CreatingControlGuard(app2.clone());
        if let Some(win) = app2.get_webview_window("control") {
            let _ = win.show();
            let _ = win.unminimize();
            let _ = win.set_focus();
            return;
        }
        if let Err(e) = create_control_window(&app2) {
            eprintln!("[control] 创建操控控制台窗口失败: {e}");
        }
    });
}

fn shutdown_and_exit(app: &AppHandle) {
    let state = app.state::<AppState>();
    if state.exiting.swap(true, AtomicOrdering::SeqCst) {
        return;
    }
    if let Some(w) = app.get_webview_window("muse") {
        let _ = w.hide();
    }
    if let Some(w) = app.get_webview_window("control") {
        let _ = w.hide();
    }
    let app2 = app.clone();
    std::thread::spawn(move || {
        app2.state::<AppState>().agent.stop();
        app2.exit(0);
    });
}

fn handle_menu_action(app: &AppHandle, id: &str) {
    let state = app.state::<AppState>();
    match id {
        "show-muse" => show_muse_window(app),
        "open-control" => open_control_window(app),
        "reload-muse" => reload_muse_window(app),
        "toggle-agent" => {
            let app2 = app.clone();
            std::thread::spawn(move || {
                let state2 = app2.state::<AppState>();
                let status = if state2.agent.is_running() {
                    state2.agent.stop()
                } else {
                    state2.agent.start()
                };
                let _ = app2.emit_to("control", "agent-status", &status);
                let app_ui = app2.clone();
                let _ = app2.run_on_main_thread(move || refresh_ui_menus(&app_ui, true));
            });
        }
        "tray-resident" => {
            let now = {
                let mut s = state.settings.lock().unwrap();
                s.tray_resident = !s.tray_resident;
                s.tray_resident
            };
            state.save_settings();
            let _ = app.emit_to("control", "tray-resident-changed", now);
            refresh_ui_menus(app, true);
        }
        "autostart" => {
            let launcher = app.autolaunch();
            let now = if launcher.is_enabled().unwrap_or(false) {
                let _ = launcher.disable();
                false
            } else {
                let _ = launcher.enable();
                true
            };
            let _ = app.emit_to("control", "autostart-changed", now);
            refresh_ui_menus(app, true);
        }
        "open-audit-log" => {
            let app2 = app.clone();
            std::thread::spawn(move || {
                if let Err(e) = open_audit_log_file(&app2.state::<AppState>()) {
                    eprintln!("[audit] {e}");
                }
            });
        }
        "quit" => {
            persist_window_geometry(app, true);
            shutdown_and_exit(app);
        }
        _ => {}
    }
}

// ---------------------------------------------------------------- IPC 命令（仅 control 窗口可调，全 async）

#[derive(serde::Serialize)]
struct ControlState {
    tray_resident: bool,
    autostart: bool,
    agent: AgentStatus,
}

#[tauri::command]
async fn get_state(webview: tauri::Webview, app: AppHandle) -> Result<ControlState, String> {
    ensure_control(&webview)?;
    let app_bg = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_bg.state::<AppState>();
        let tray_resident = state.settings.lock().unwrap().tray_resident;
        let autostart = app_bg.autolaunch().is_enabled().unwrap_or(false);
        let agent = state.agent.status();
        ControlState {
            tray_resident,
            autostart,
            agent,
        }
    })
    .await
    .map_err(|e| format!("读取状态失败: {e}"))
}

#[tauri::command]
async fn set_tray_resident(
    webview: tauri::Webview,
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    ensure_control(&webview)?;
    let (config_dir, snapshot) = {
        let mut s = state.settings.lock().unwrap();
        s.tray_resident = enabled;
        (state.config_dir.clone(), s.clone())
    };
    tauri::async_runtime::spawn_blocking(move || {
        settings::save(&config_dir, &snapshot);
    })
    .await
    .map_err(|e| format!("保存设置失败: {e}"))?;

    let app_ui = app.clone();
    let _ = app.run_on_main_thread(move || refresh_ui_menus(&app_ui, true));
    Ok(())
}

#[tauri::command]
async fn set_autostart(
    webview: tauri::Webview,
    app: AppHandle,
    enabled: bool,
) -> Result<bool, String> {
    ensure_control(&webview)?;
    let launcher = app.autolaunch();
    if enabled {
        launcher.enable().map_err(|e| format!("启用开机自启失败: {e}"))?;
    } else {
        launcher.disable().map_err(|e| format!("关闭开机自启失败: {e}"))?;
    }
    let actual = launcher.is_enabled().unwrap_or(enabled);
    let app_ui = app.clone();
    let _ = app.run_on_main_thread(move || refresh_ui_menus(&app_ui, true));
    Ok(actual)
}

#[tauri::command]
async fn toggle_agent(webview: tauri::Webview, app: AppHandle) -> Result<AgentStatus, String> {
    ensure_control(&webview)?;
    let app_bg = app.clone();
    let status = tauri::async_runtime::spawn_blocking(move || {
        let state = app_bg.state::<AppState>();
        if state.agent.is_running() {
            state.agent.stop()
        } else {
            state.agent.start()
        }
    })
    .await
    .map_err(|e| format!("切换代理状态失败: {e}"))?;

    let _ = app.emit_to("control", "agent-status", &status);
    let app_ui = app.clone();
    let _ = app.run_on_main_thread(move || refresh_ui_menus(&app_ui, true));
    Ok(status)
}

#[tauri::command]
async fn rotate_token(
    webview: tauri::Webview,
    app: AppHandle,
) -> Result<AgentConfigSummary, String> {
    ensure_control(&webview)?;
    let app_bg = app.clone();
    let (status, summary) = tauri::async_runtime::spawn_blocking(move || {
        let state = app_bg.state::<AppState>();
        let (_hint, status) = state.agent.rotate_token()?;
        let summary = state.agent.config_summary();
        Ok::<(AgentStatus, AgentConfigSummary), String>((status, summary))
    })
    .await
    .map_err(|e| format!("重置令牌失败: {e}"))??;

    let _ = app.emit_to("control", "agent-status", &status);
    let app_ui = app.clone();
    let _ = app.run_on_main_thread(move || refresh_ui_menus(&app_ui, true));
    Ok(summary)
}

#[tauri::command]
async fn get_agent_config(
    webview: tauri::Webview,
    app: AppHandle,
) -> Result<AgentConfigSummary, String> {
    ensure_control(&webview)?;
    let app_bg = app.clone();
    tauri::async_runtime::spawn_blocking(move || app_bg.state::<AppState>().agent.config_summary())
        .await
        .map_err(|e| format!("读取配置失败: {e}"))
}

#[tauri::command]
async fn save_agent_config(
    webview: tauri::Webview,
    app: AppHandle,
    relay_url: String,
    relay_key: Option<String>,
) -> Result<AgentStatus, String> {
    ensure_control(&webview)?;
    let app_bg = app.clone();
    let status = tauri::async_runtime::spawn_blocking(move || {
        let state = app_bg.state::<AppState>();
        let (clean_url, status) = state
            .agent
            .update_relay_config(&relay_url, relay_key.as_deref())?;
        state.settings.lock().unwrap().relay_url = clean_url;
        state.save_settings();
        Ok::<AgentStatus, String>(status)
    })
    .await
    .map_err(|e| format!("保存配置失败: {e}"))??;

    let _ = app.emit_to("control", "agent-status", &status);
    let app_ui = app.clone();
    let _ = app.run_on_main_thread(move || refresh_ui_menus(&app_ui, true));
    Ok(status)
}

#[tauri::command]
async fn get_pairing_credentials(
    webview: tauri::Webview,
    app: AppHandle,
) -> Result<PairingCredentials, String> {
    ensure_control(&webview)?;
    let app_bg = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        app_bg.state::<AppState>().agent.pairing_credentials()
    })
    .await
    .map_err(|e| format!("读取配对凭证失败: {e}"))?
}

#[tauri::command]
async fn open_audit_log(webview: tauri::Webview, app: AppHandle) -> Result<(), String> {
    ensure_control(&webview)?;
    let app_bg = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        open_audit_log_file(&app_bg.state::<AppState>())
    })
    .await
    .map_err(|e| format!("打开日志文件失败: {e}"))?
}

#[tauri::command]
async fn open_muse_window(webview: tauri::Webview, app: AppHandle) -> Result<(), String> {
    ensure_control(&webview)?;
    let app_ui = app.clone();
    app.run_on_main_thread(move || show_muse_window(&app_ui))
        .map_err(|e| format!("显示 Muse 窗口失败: {e}"))
}

#[tauri::command]
async fn reload_muse(webview: tauri::Webview, app: AppHandle) -> Result<(), String> {
    ensure_control(&webview)?;
    let app_ui = app.clone();
    app.run_on_main_thread(move || reload_muse_window(&app_ui))
        .map_err(|e| format!("刷新 Muse 页面失败: {e}"))
}

// ---------------------------------------------------------------- 托盘与窗口菜单

fn tray_status_labels(status: &AgentStatus) -> (&'static str, &'static str) {
    if status.state != "running" {
        return ("操控通道：已停用", "Muse for Windows — 操控代理已停用");
    }
    match status.connection_state.as_str() {
        "connected" => ("操控通道：已连接", "Muse for Windows — 操控通道已连接"),
        "connecting" => ("操控通道：正在连接…", "Muse for Windows — 正在连接中转"),
        "unconfigured" => ("操控通道：未配置中转", "Muse for Windows — 请打开操控控制台配置中转"),
        "auth_error" => ("操控通道：鉴权失败", "Muse for Windows — 中转鉴权失败"),
        _ => ("操控通道：未连接", "Muse for Windows — 操控通道未连接"),
    }
}

fn build_muse_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let state = app.state::<AppState>();
    let tray_resident = state.settings.lock().unwrap().tray_resident;
    let status = state.agent.status();
    let agent_running = status.state == "running";
    let (status_label, _) = tray_status_labels(&status);
    let autostart = app.autolaunch().is_enabled().unwrap_or(false);

    let open_control = MenuItemBuilder::with_id("open-control", "操控控制台").build(app)?;
    let reload_muse = MenuItemBuilder::with_id("reload-muse", "刷新页面").build(app)?;
    let toggle_agent = MenuItemBuilder::with_id(
        "toggle-agent",
        if agent_running {
            "停止操控代理"
        } else {
            "启动操控代理"
        },
    )
    .build(app)?;

    let resident_item = CheckMenuItemBuilder::with_id("tray-resident", "托盘常驻（关窗口不退出）")
        .checked(tray_resident)
        .build(app)?;
    let autostart_item = CheckMenuItemBuilder::with_id("autostart", "开机自启")
        .checked(autostart)
        .build(app)?;
    let audit_item = MenuItemBuilder::with_id("open-audit-log", "打开审计日志").build(app)?;
    let quit_item = MenuItemBuilder::with_id("quit", "彻底退出").build(app)?;

    let options_submenu = SubmenuBuilder::new(app, "选项")
        .item(&resident_item)
        .item(&autostart_item)
        .separator()
        .item(&audit_item)
        .separator()
        .item(&quit_item)
        .build()?;

    let status_item = MenuItemBuilder::with_id("channel-status", status_label)
        .enabled(false)
        .build(app)?;

    MenuBuilder::new(app)
        .item(&open_control)
        .item(&reload_muse)
        .item(&toggle_agent)
        .item(&options_submenu)
        .item(&status_item)
        .build()
}

fn build_tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let state = app.state::<AppState>();
    let tray_resident = state.settings.lock().unwrap().tray_resident;
    let status = state.agent.status();
    let agent_running = status.state == "running";
    let (status_label, _) = tray_status_labels(&status);
    let autostart = app.autolaunch().is_enabled().unwrap_or(false);

    let status_item = MenuItemBuilder::with_id("channel-status", status_label)
        .enabled(false)
        .build(app)?;
    let open_control =
        MenuItemBuilder::with_id("open-control", "操控控制台（设置与令牌）…").build(app)?;
    let show_muse = MenuItemBuilder::with_id("show-muse", "显示 Muse 窗口").build(app)?;
    let reload_muse = MenuItemBuilder::with_id("reload-muse", "刷新 Muse 页面").build(app)?;
    let agent_item = MenuItemBuilder::with_id(
        "toggle-agent",
        if agent_running {
            "停止操控代理"
        } else {
            "启动操控代理"
        },
    )
    .build(app)?;
    let resident_item = CheckMenuItemBuilder::with_id("tray-resident", "托盘常驻（关窗口不退出）")
        .checked(tray_resident)
        .build(app)?;
    let autostart_item = CheckMenuItemBuilder::with_id("autostart", "开机自启")
        .checked(autostart)
        .build(app)?;
    let audit_item = MenuItemBuilder::with_id("open-audit-log", "打开审计日志").build(app)?;
    let quit = MenuItemBuilder::with_id("quit", "彻底退出").build(app)?;

    MenuBuilder::new(app)
        .item(&status_item)
        .separator()
        .item(&open_control)
        .item(&show_muse)
        .item(&reload_muse)
        .separator()
        .item(&agent_item)
        .item(&resident_item)
        .item(&autostart_item)
        .separator()
        .item(&audit_item)
        .separator()
        .item(&quit)
        .build()
}

/// 仅允许在主线程调用（主线程菜单回调 / setup / run_on_main_thread）。
fn refresh_ui_menus(app: &AppHandle, force: bool) {
    let state = app.state::<AppState>();
    let status = state.agent.status();
    let (status_label, tooltip) = tray_status_labels(&status);
    let agent_running = status.state == "running";
    let tray_resident = state.settings.lock().unwrap().tray_resident;
    let autostart = app.autolaunch().is_enabled().unwrap_or(false);
    let sig: MenuSignature = (
        status_label.to_string(),
        agent_running,
        tray_resident,
        autostart,
    );

    {
        let mut last = state.last_menu_signature.lock().unwrap();
        if !force && last.as_ref() == Some(&sig) {
            return;
        }
        *last = Some(sig);
    }

    if let Some(tray) = app.tray_by_id("main-tray") {
        let _ = tray.set_tooltip(Some(tooltip));
        if let Ok(menu) = build_tray_menu(app) {
            let _ = tray.set_menu(Some(menu));
        }
    }

    if let Some(muse) = app.get_webview_window("muse") {
        if let Ok(menu) = build_muse_menu(app) {
            let _ = muse.set_menu(menu);
        }
    }
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let menu = build_tray_menu(app)?;
    let icon = app
        .default_window_icon()
        .cloned()
        .expect("bundle 图标缺失：检查 src-tauri/icons/");
    TrayIconBuilder::with_id("main-tray")
        .icon(icon)
        .tooltip("Muse for Windows")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            handle_menu_action(app, event.id().as_ref());
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_muse_window(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

// ---------------------------------------------------------------- 启动与窗口几何记忆

fn is_position_on_any_monitor(
    window: &WebviewWindow,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
) -> bool {
    if !x.is_finite() || !y.is_finite() || !w.is_finite() || !h.is_finite() {
        return false;
    }
    let Ok(monitors) = window.available_monitors() else {
        return false;
    };
    monitors.into_iter().any(|m| {
        let s = m.scale_factor();
        let mx = m.position().x as f64 / s;
        let my = m.position().y as f64 / s;
        let mw = m.size().width as f64 / s;
        let mh = m.size().height as f64 / s;
        x + w > mx + 80.0 && x < mx + mw - 80.0 && y >= my - 20.0 && y < my + mh - 40.0
    })
}

pub fn run() {
    let mut builder = tauri::Builder::default();
    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            show_muse_window(app);
        }));
    }

    let app = builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .invoke_handler(tauri::generate_handler![
            get_state,
            set_tray_resident,
            set_autostart,
            toggle_agent,
            rotate_token,
            get_agent_config,
            save_agent_config,
            get_pairing_credentials,
            open_audit_log,
            open_muse_window,
            reload_muse
        ])
        .setup(|app| {
            let handle = app.handle().clone();
            let config_dir = handle.path().app_config_dir()?;
            let data_dir = handle.path().app_data_dir()?;
            let loaded = settings::load(&config_dir);
            let agent = Agent::new(data_dir.clone(), config_dir.clone(), loaded.relay_url.clone());

            app.manage(AppState {
                settings: Mutex::new(loaded.clone()),
                config_dir,
                data_dir: data_dir.clone(),
                last_geometry_save: Mutex::new(None),
                creating_control: AtomicBool::new(false),
                exiting: AtomicBool::new(false),
                last_menu_signature: Mutex::new(None),
                agent,
            });

            // 后台线程仅发送异步事件 + 非阻塞投递主线程菜单刷新，杜绝 AB-BA 死锁。
            let app_for_status = handle.clone();
            handle
                .state::<AppState>()
                .agent
                .set_on_status(Arc::new(move |status| {
                    let _ = app_for_status.emit_to("control", "agent-status", &status);
                    let app_ui = app_for_status.clone();
                    let _ = app_for_status.run_on_main_thread(move || {
                        refresh_ui_menus(&app_ui, false);
                    });
                }));

            let start_minimized = std::env::args().any(|a| a == "--minimized");
            let init_w = loaded
                .window_w
                .filter(|v| v.is_finite() && *v >= 640.0)
                .unwrap_or(1180.0);
            let init_h = loaded
                .window_h
                .filter(|v| v.is_finite() && *v >= 480.0)
                .unwrap_or(860.0);

            let url: tauri::Url = MUSE_URL.parse().expect("muse.ai URL 常量合法");
            let download_dir = handle
                .path()
                .download_dir()
                .unwrap_or_else(|_| data_dir.clone());
            let muse_data_dir = handle.state::<AppState>().muse_data_dir();
            let handle_nw = handle.clone();
            let muse_menu = build_muse_menu(&handle)?;

            let muse_win =
                WebviewWindowBuilder::new(app, "muse", WebviewUrl::External(url))
                    .title("Muse for Windows")
                    .inner_size(init_w, init_h)
                    .min_inner_size(640.0, 480.0)
                    .visible(false)
                    .content_protected(true)
                    .data_directory(muse_data_dir)
                    .menu(muse_menu)
                    .on_new_window(move |url, _features| handle_new_window(&handle_nw, url))
                    .on_download(move |_webview, event| handle_download_event(&download_dir, event))
                    .build()?;

            muse_win.on_menu_event(|window, event| {
                handle_menu_action(window.app_handle(), event.id().as_ref());
            });

            match (loaded.window_x, loaded.window_y) {
                (Some(x), Some(y))
                    if is_position_on_any_monitor(&muse_win, x, y, init_w, init_h) =>
                {
                    let _ = muse_win.set_position(LogicalPosition::new(x, y));
                }
                _ => {
                    let _ = muse_win.center();
                }
            }

            let app2 = handle.clone();
            muse_win.on_window_event(move |event| match event {
                WindowEvent::CloseRequested { api, .. } => {
                    persist_window_geometry(&app2, true);
                    api.prevent_close();
                    let resident = app2
                        .state::<AppState>()
                        .settings
                        .lock()
                        .unwrap()
                        .tray_resident;
                    if resident {
                        if let Some(w) = app2.get_webview_window("muse") {
                            let _ = w.hide();
                        }
                    } else {
                        shutdown_and_exit(&app2);
                    }
                }
                WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => {
                    persist_window_geometry(&app2, false);
                }
                WindowEvent::Moved(_) => persist_window_geometry(&app2, false),
                _ => {}
            });

            setup_tray(&handle)?;

            // 代理随应用启动：已配置中转时自动连出；未配置时自动弹出操控控制台引导填写。
            let status = handle.state::<AppState>().agent.start();
            refresh_ui_menus(&handle, true);

            if !start_minimized {
                let _ = muse_win.show();
                if !status.relay_configured {
                    if let Err(e) = create_control_window(&handle) {
                        eprintln!("[control] 首次打开操控控制台失败: {e}");
                    }
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Muse for Windows 初始化失败");

    app.run(|app_handle, event| {
        if let RunEvent::ExitRequested { code, api, .. } = event {
            if code.is_none() {
                let state = app_handle.state::<AppState>();
                if !state.exiting.load(AtomicOrdering::SeqCst)
                    && state.settings.lock().unwrap().tray_resident
                {
                    api.prevent_exit();
                }
            }
        }
    });
}

fn persist_window_geometry(app: &AppHandle, force: bool) {
    let Some(window) = app.get_webview_window("muse") else {
        return;
    };
    if window.is_minimized().unwrap_or(false) || !window.is_visible().unwrap_or(true) {
        return;
    }
    let (Ok(pos), Ok(size), Ok(scale)) = (
        window.outer_position(),
        window.inner_size(),
        window.scale_factor(),
    ) else {
        return;
    };
    if !scale.is_finite() || scale <= 0.0 {
        return;
    }

    let state = app.state::<AppState>();
    let snapshot = {
        let mut s = state.settings.lock().unwrap();
        s.window_x = Some(pos.x as f64 / scale);
        s.window_y = Some(pos.y as f64 / scale);
        s.window_w = Some(size.width as f64 / scale);
        s.window_h = Some(size.height as f64 / scale);
        s.clone()
    };

    let should_write = {
        let mut last = state.last_geometry_save.lock().unwrap();
        let now = Instant::now();
        if force
            || last
                .map(|prev| now.duration_since(prev) >= GEOMETRY_DEBOUNCE)
                .unwrap_or(true)
        {
            *last = Some(now);
            true
        } else {
            false
        }
    };
    if should_write {
        settings::save(&state.config_dir, &snapshot);
    }
}
