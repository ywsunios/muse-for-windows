//! Windows 原生操控执行器（严格第一期指令集，零 PowerShell/注册表/剪贴板/浏览器数据/删除/关机）。
//!
//! 安全护栏：
//! 1. 禁止向 Muse 自身进程（含 WebView2 子窗口）注入键鼠或执行窗口操作；
//! 2. 检测到用户手动移动鼠标时暂停键鼠注入，停手 2 秒后自动恢复；
//! 3. 文件/目录读写与打开受 PathSandboxPolicy 严格校验（仅限用户目录与 D 盘）；
//! 4. system_info 在当前前台为 Muse 自身窗口时自动脱敏标题，不泄漏聊天名。

#[cfg(windows)]
mod platform {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use muse_agent_core::channel::CommandExecutor;
    use muse_agent_core::mouse_guard::{MouseGuard, DEFAULT_WAIT_TIMEOUT};
    use muse_agent_core::protocol::{
        CommandRequest, CommandResponse, ERR_APP_FORBIDDEN, ERR_EXEC_FAILED, ERR_INVALID_REQUEST,
        ERR_PATH_FORBIDDEN, ERR_PATH_NOT_FOUND, ERR_SELF_WINDOW_BLOCKED, ERR_TOO_LARGE,
        ERR_UNSUPPORTED_OP, ERR_USER_ACTIVE_TIMEOUT, MAX_DIR_ENTRIES, MAX_TEXT_IO_BYTES,
        MAX_TYPE_CHARS,
    };
    use muse_agent_core::sandbox::{
        validate_launch_app, validate_open_path_target, PathSandboxPolicy, SandboxError,
    };
    use serde::Serialize;
    use serde_json::{json, Value};
    use std::ffi::c_void;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};
    use windows::core::{BOOL, PCWSTR};
    use windows::Win32::Foundation::{FILETIME, HWND, LPARAM, POINT, RECT, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
        EnumDisplayMonitors, GetDC, GetDIBits, GetMonitorInfoW, ReleaseDC, SelectObject,
        BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
        HMONITOR, MONITORINFO, MONITORINFOEXW, SRCCOPY,
    };
    use windows::Win32::System::Power::{
        CallNtPowerInformation, GetSystemPowerStatus, SystemBatteryState, SYSTEM_BATTERY_STATE,
        SYSTEM_POWER_STATUS,
    };
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows::Win32::System::Threading::GetSystemTimes;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEINPUT, MOUSE_EVENT_FLAGS, MOUSEEVENTF_HWHEEL,
        MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
        MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, VIRTUAL_KEY, VK_BACK,
        VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_INSERT, VK_LEFT, VK_LWIN,
        VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SNAPSHOT, VK_SPACE, VK_TAB,
        VK_UP,
    };
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetAncestor, GetCursorPos, GetForegroundWindow, GetSystemMetrics,
        GetWindowRect, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsIconic,
        IsWindow, IsWindowVisible, IsZoomed, PostMessageW, SetCursorPos, SetForegroundWindow,
        ShowWindow, GA_ROOT, GA_ROOTOWNER, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, SW_SHOWNORMAL,
        WHEEL_DELTA, WM_CLOSE,
    };

    const MONITORINFOF_PRIMARY: u32 = 1;
    const BATTERY_UNKNOWN_RATE: u32 = 0x8000_0000;

    pub struct Win32Executor {
        self_pid: u32,
        policy: PathSandboxPolicy,
        mouse_guard: MouseGuard,
        stop_flag: Arc<AtomicBool>,
        poll_thread: Option<JoinHandle<()>>,
    }

    impl Win32Executor {
        pub fn new(data_dir: PathBuf, config_dir: PathBuf) -> Self {
            let policy = PathSandboxPolicy::from_env(Some(&data_dir), Some(&config_dir));
            let mouse_guard = MouseGuard::default();
            let stop_flag = Arc::new(AtomicBool::new(false));

            let guard_bg = mouse_guard.clone();
            let stop_bg = Arc::clone(&stop_flag);
            let poll_thread = std::thread::spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    if let Some(pos) = current_cursor_pos() {
                        guard_bg.record_observed(pos, Instant::now());
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            });

            Self {
                self_pid: std::process::id(),
                policy,
                mouse_guard,
                stop_flag,
                poll_thread: Some(poll_thread),
            }
        }

        fn is_own_window(&self, hwnd: HWND) -> bool {
            if hwnd.0.is_null() {
                return false;
            }
            if window_pid(hwnd) == self.self_pid {
                return true;
            }
            let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
            if !root.0.is_null() && window_pid(root) == self.self_pid {
                return true;
            }
            let owner = unsafe { GetAncestor(hwnd, GA_ROOTOWNER) };
            if !owner.0.is_null() && window_pid(owner) == self.self_pid {
                return true;
            }
            false
        }

        fn ensure_point_not_own_window(&self, x: i32, y: i32) -> Result<(), (String, String)> {
            let hwnd = unsafe { windows::Win32::UI::WindowsAndMessaging::WindowFromPoint(POINT { x, y }) };
            if self.is_own_window(hwnd) {
                return Err((
                    ERR_SELF_WINDOW_BLOCKED.into(),
                    "安全策略禁止向 Muse 自身窗口注入鼠标操作".into(),
                ));
            }
            Ok(())
        }

        fn ensure_foreground_not_own_window(&self) -> Result<HWND, (String, String)> {
            let fg = unsafe { GetForegroundWindow() };
            if fg.0.is_null() {
                return Err((ERR_EXEC_FAILED.into(), "当前没有可用的前台窗口".into()));
            }
            if self.is_own_window(fg) {
                return Err((
                    ERR_SELF_WINDOW_BLOCKED.into(),
                    "安全策略禁止操控 Muse 自身窗口或向聊天框注入输入".into(),
                ));
            }
            Ok(fg)
        }

        fn resolve_target_window(&self, hwnd_opt: Option<u64>) -> Result<HWND, (String, String)> {
            match hwnd_opt {
                Some(raw) => {
                    let hwnd = HWND(raw as usize as *mut c_void);
                    if hwnd.0.is_null() || !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
                        return Err((
                            ERR_INVALID_REQUEST.into(),
                            format!("指定窗口句柄无效或已关闭: {raw}"),
                        ));
                    }
                    if self.is_own_window(hwnd) {
                        return Err((
                            ERR_SELF_WINDOW_BLOCKED.into(),
                            "安全策略禁止操控 Muse 自身窗口".into(),
                        ));
                    }
                    Ok(hwnd)
                }
                None => self.ensure_foreground_not_own_window(),
            }
        }

        fn wait_human_idle(&self) -> Result<(), (String, String)> {
            let stop = Arc::clone(&self.stop_flag);
            self.mouse_guard
                .wait_until_idle(
                    current_cursor_pos,
                    || stop.load(Ordering::Relaxed),
                    DEFAULT_WAIT_TIMEOUT,
                )
                .map_err(|code| {
                    if code == "USER_ACTIVE_TIMEOUT" {
                        (
                            ERR_USER_ACTIVE_TIMEOUT.into(),
                            "检测到用户正在手动移动鼠标（等待停手 2 秒超时），已暂停键鼠注入".into(),
                        )
                    } else {
                        (ERR_EXEC_FAILED.into(), "代理已停止".into())
                    }
                })
        }

        fn exec_screenshot(&self, params: &Value) -> Result<Value, (String, String)> {
            let monitors = enum_monitors();
            let monitor_opt = params.get("monitor").and_then(|v| {
                if v.is_null() {
                    None
                } else {
                    Some(v.as_i64())
                }
            });

            let (left, top, width, height) = match monitor_opt {
                Some(Some(idx)) if idx >= 0 => {
                    let i = idx as usize;
                    let Some(mon) = monitors.get(i) else {
                        return Err((
                            ERR_INVALID_REQUEST.into(),
                            format!("显示器索引 {idx} 不存在（共 {} 台显示器）", monitors.len()),
                        ));
                    };
                    (mon.left, mon.top, mon.width, mon.height)
                }
                Some(_) => {
                    return Err((ERR_INVALID_REQUEST.into(), "monitor 参数必须是非负整数或 null".into()));
                }
                None => {
                    let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
                    let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
                    let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) };
                    let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) };
                    if vw <= 0 || vh <= 0 {
                        return Err((ERR_EXEC_FAILED.into(), "无法获取虚拟屏幕尺寸".into()));
                    }
                    (vx, vy, vw, vh)
                }
            };

            let png_bytes = capture_screen_png(left, top, width, height)
                .map_err(|e| (ERR_EXEC_FAILED.into(), e))?;

            Ok(json!({
                "width": width,
                "height": height,
                "left": left,
                "top": top,
                "format": "png",
                "monitors": monitors,
                "image_base64": B64.encode(&png_bytes),
            }))
        }

        fn exec_window_list(&self) -> Result<Value, (String, String)> {
            #[derive(Serialize)]
            struct WinItem {
                hwnd: usize,
                pid: u32,
                title: String,
                maximized: bool,
                minimized: bool,
                rect: WinRect,
            }
            #[derive(Serialize)]
            struct WinRect {
                left: i32,
                top: i32,
                right: i32,
                bottom: i32,
            }

            struct EnumCtx<'a> {
                exec: &'a Win32Executor,
                list: Vec<WinItem>,
            }

            unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
                let ctx = &mut *(lparam.0 as *mut EnumCtx<'_>);
                if !IsWindowVisible(hwnd).as_bool() || ctx.exec.is_own_window(hwnd) {
                    return BOOL(1);
                }
                let title = read_window_title(hwnd);
                if title.is_empty() {
                    return BOOL(1);
                }
                let mut rect = RECT::default();
                if GetWindowRect(hwnd, &mut rect).is_err() {
                    return BOOL(1);
                }
                if rect.right - rect.left <= 0 || rect.bottom - rect.top <= 0 {
                    return BOOL(1);
                }
                let pid = window_pid(hwnd);
                let maximized = IsZoomed(hwnd).as_bool();
                let minimized = IsIconic(hwnd).as_bool();
                ctx.list.push(WinItem {
                    hwnd: hwnd.0 as usize,
                    pid,
                    title,
                    maximized,
                    minimized,
                    rect: WinRect {
                        left: rect.left,
                        top: rect.top,
                        right: rect.right,
                        bottom: rect.bottom,
                    },
                });
                BOOL(1)
            }

            let mut ctx = EnumCtx {
                exec: self,
                list: Vec::new(),
            };
            let _ = unsafe { EnumWindows(Some(enum_cb), LPARAM(&mut ctx as *mut _ as isize)) };
            Ok(json!({ "windows": ctx.list }))
        }

        fn exec_window_show(&self, hwnd_opt: Option<u64>, cmd: &str) -> Result<Value, (String, String)> {
            let hwnd = self.resolve_target_window(hwnd_opt)?;
            match cmd {
                "activate" => {
                    if unsafe { IsIconic(hwnd) }.as_bool() {
                        unsafe {
                            let _ = ShowWindow(hwnd, SW_RESTORE);
                        }
                    }
                    let ok = unsafe { SetForegroundWindow(hwnd) }.as_bool();
                    Ok(json!({ "hwnd": hwnd.0 as usize, "activated": ok }))
                }
                "maximize" => {
                    unsafe {
                        let _ = ShowWindow(hwnd, SW_MAXIMIZE);
                    }
                    Ok(json!({ "hwnd": hwnd.0 as usize, "state": "maximized" }))
                }
                "minimize" => {
                    unsafe {
                        let _ = ShowWindow(hwnd, SW_MINIMIZE);
                    }
                    Ok(json!({ "hwnd": hwnd.0 as usize, "state": "minimized" }))
                }
                "restore" => {
                    unsafe {
                        let _ = ShowWindow(hwnd, SW_RESTORE);
                    }
                    Ok(json!({ "hwnd": hwnd.0 as usize, "state": "restored" }))
                }
                "close" => {
                    unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }
                        .map_err(|e| (ERR_EXEC_FAILED.into(), format!("发送 WM_CLOSE 失败: {e}")))?;
                    Ok(json!({ "hwnd": hwnd.0 as usize, "closed": true }))
                }
                _ => Err((ERR_UNSUPPORTED_OP.into(), "未知窗口操作".into())),
            }
        }

        fn move_cursor_guarded(&self, x: i32, y: i32) -> Result<(), (String, String)> {
            self.wait_human_idle()?;
            self.ensure_point_not_own_window(x, y)?;
            self.mouse_guard.mark_agent_move((x, y), Instant::now());
            unsafe { SetCursorPos(x, y) }
                .map_err(|e| (ERR_EXEC_FAILED.into(), format!("SetCursorPos 失败: {e}")))?;
            std::thread::sleep(Duration::from_millis(10));
            Ok(())
        }

        fn exec_mouse_click(
            &self,
            params: &Value,
            double_click: bool,
        ) -> Result<Value, (String, String)> {
            let button = params
                .get("button")
                .and_then(|v| v.as_str())
                .unwrap_or("left");
            let (down_flag, up_flag) = match button {
                "left" => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
                "right" => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
                "middle" => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
                other => {
                    return Err((
                        ERR_INVALID_REQUEST.into(),
                        format!("不支持的鼠标按键: {other}（仅 left/right/middle）"),
                    ));
                }
            };

            let (tx, ty) = match (
                params.get("x").and_then(|v| v.as_i64()),
                params.get("y").and_then(|v| v.as_i64()),
            ) {
                (Some(x), Some(y)) => {
                    let xi = i32::try_from(x).map_err(|_| (ERR_INVALID_REQUEST.into(), "x 越界".into()))?;
                    let yi = i32::try_from(y).map_err(|_| (ERR_INVALID_REQUEST.into(), "y 越界".into()))?;
                    self.move_cursor_guarded(xi, yi)?;
                    (xi, yi)
                }
                (None, None) => {
                    self.wait_human_idle()?;
                    let (cx, cy) = current_cursor_pos()
                        .ok_or_else(|| (ERR_EXEC_FAILED.into(), "无法读取当前鼠标坐标".into()))?;
                    self.ensure_point_not_own_window(cx, cy)?;
                    (cx, cy)
                }
                _ => {
                    return Err((
                        ERR_INVALID_REQUEST.into(),
                        "x 与 y 需同时提供或同时省略".into(),
                    ));
                }
            };

            send_mouse_flags(down_flag, 0)?;
            send_mouse_flags(up_flag, 0)?;
            if double_click {
                std::thread::sleep(Duration::from_millis(40));
                self.wait_human_idle()?;
                self.ensure_point_not_own_window(tx, ty)?;
                send_mouse_flags(down_flag, 0)?;
                send_mouse_flags(up_flag, 0)?;
            }

            Ok(json!({ "x": tx, "y": ty, "button": button }))
        }

        fn exec_mouse_scroll(&self, params: &Value) -> Result<Value, (String, String)> {
            let delta = params
                .get("delta")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少整数参数 delta".into()))?;
            let clamped = delta.clamp(-50, 50) as i32;
            let horizontal = params
                .get("horizontal")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            if let (Some(x), Some(y)) = (
                params.get("x").and_then(|v| v.as_i64()),
                params.get("y").and_then(|v| v.as_i64()),
            ) {
                let xi = i32::try_from(x).map_err(|_| (ERR_INVALID_REQUEST.into(), "x 越界".into()))?;
                let yi = i32::try_from(y).map_err(|_| (ERR_INVALID_REQUEST.into(), "y 越界".into()))?;
                self.move_cursor_guarded(xi, yi)?;
            } else {
                self.wait_human_idle()?;
                if let Some((cx, cy)) = current_cursor_pos() {
                    self.ensure_point_not_own_window(cx, cy)?;
                }
            }

            let flag = if horizontal {
                MOUSEEVENTF_HWHEEL
            } else {
                MOUSEEVENTF_WHEEL
            };
            let wheel_amount = (clamped * WHEEL_DELTA as i32) as u32;
            send_mouse_flags(flag, wheel_amount)?;
            Ok(json!({ "delta": clamped, "horizontal": horizontal }))
        }

        fn exec_keyboard_type(&self, params: &Value) -> Result<Value, (String, String)> {
            let text = params
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少字符串参数 text".into()))?;
            let char_count = text.chars().count();
            if char_count > MAX_TYPE_CHARS {
                return Err((
                    ERR_TOO_LARGE.into(),
                    format!("输入文本过长（{char_count} > {MAX_TYPE_CHARS} 字符）"),
                ));
            }
            if text.is_empty() {
                return Ok(json!({ "typed_chars": 0 }));
            }

            let units: Vec<u16> = text.encode_utf16().collect();
            for chunk in units.chunks(16) {
                self.wait_human_idle()?;
                self.ensure_foreground_not_own_window()?;

                let mut batch: Vec<INPUT> = Vec::with_capacity(chunk.len() * 2);
                for &u in chunk {
                    if u == b'\n' as u16 {
                        batch.push(key_vk_input(VK_RETURN, false));
                        batch.push(key_vk_input(VK_RETURN, true));
                    } else if u == b'\r' as u16 {
                        continue;
                    } else {
                        batch.push(key_unicode_input(u, false));
                        batch.push(key_unicode_input(u, true));
                    }
                }
                if !batch.is_empty() {
                    let sent = unsafe { SendInput(&batch, size_of::<INPUT>() as i32) };
                    if sent != batch.len() as u32 {
                        return Err((
                            ERR_EXEC_FAILED.into(),
                            format!("SendInput 仅发送 {sent}/{} 事件（可能遇到管理员权限窗口 UIPI 拦截）", batch.len()),
                        ));
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }

            Ok(json!({ "typed_chars": char_count }))
        }

        fn exec_keyboard_hotkey(&self, params: &Value) -> Result<Value, (String, String)> {
            let arr = params
                .get("keys")
                .and_then(|v| v.as_array())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少字符串数组参数 keys".into()))?;
            if arr.is_empty() || arr.len() > 5 {
                return Err((ERR_INVALID_REQUEST.into(), "keys 长度必须在 1..=5 之间".into()));
            }

            let mut vks: Vec<VIRTUAL_KEY> = Vec::with_capacity(arr.len());
            let mut key_names: Vec<String> = Vec::with_capacity(arr.len());
            for item in arr {
                let name = item
                    .as_str()
                    .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "keys 元素必须是字符串".into()))?;
                let vk = map_key_name(name).ok_or_else(|| {
                    (ERR_INVALID_REQUEST.into(), format!("不支持的按键名: {name}"))
                })?;
                vks.push(vk);
                key_names.push(name.to_ascii_lowercase());
            }

            self.wait_human_idle()?;
            self.ensure_foreground_not_own_window()?;

            let mut batch: Vec<INPUT> = Vec::with_capacity(vks.len() * 2);
            for &vk in &vks {
                batch.push(key_vk_input(vk, false));
            }
            for &vk in vks.iter().rev() {
                batch.push(key_vk_input(vk, true));
            }

            let sent = unsafe { SendInput(&batch, size_of::<INPUT>() as i32) };
            if sent != batch.len() as u32 {
                return Err((
                    ERR_EXEC_FAILED.into(),
                    format!("SendInput 仅发送 {sent}/{} 热键事件（可能被 UIPI 拦截）", batch.len()),
                ));
            }
            Ok(json!({ "keys": key_names }))
        }

        fn exec_launch_app(&self, params: &Value) -> Result<Value, (String, String)> {
            let target = params
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少字符串参数 target".into()))?;
            let args: Vec<String> = match params.get("args") {
                None => Vec::new(),
                Some(v) => {
                    let arr = v
                        .as_array()
                        .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "args 必须是字符串数组".into()))?;
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item.as_str().ok_or_else(|| {
                            (ERR_INVALID_REQUEST.into(), "args 元素必须是字符串".into())
                        })?;
                        out.push(s.to_string());
                    }
                    out
                }
            };

            validate_launch_app(target, &args).map_err(|e| (ERR_APP_FORBIDDEN.into(), e))?;

            let child = std::process::Command::new(target.trim())
                .args(&args)
                .spawn()
                .map_err(|e| (ERR_EXEC_FAILED.into(), format!("启动程序失败: {e}")))?;

            Ok(json!({
                "launched": target.trim(),
                "pid": child.id(),
            }))
        }

        fn exec_open_path(&self, params: &Value) -> Result<Value, (String, String)> {
            let raw = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少字符串参数 path".into()))?;

            let resolved = self.resolve_existing(raw)?;
            validate_open_path_target(&resolved).map_err(|e| (ERR_APP_FORBIDDEN.into(), e))?;

            let op_w: Vec<u16> = "open\0".encode_utf16().collect();
            let path_w: Vec<u16> = resolved
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let hinst = unsafe {
                ShellExecuteW(
                    None,
                    PCWSTR(op_w.as_ptr()),
                    PCWSTR(path_w.as_ptr()),
                    None,
                    None,
                    SW_SHOWNORMAL,
                )
            };
            if (hinst.0 as isize) <= 32 {
                return Err((
                    ERR_EXEC_FAILED.into(),
                    format!("ShellExecuteW 打开失败，返回码 {}", hinst.0 as isize),
                ));
            }
            Ok(json!({ "opened": resolved.to_string_lossy() }))
        }

        fn resolve_existing(&self, raw: &str) -> Result<PathBuf, (String, String)> {
            self.policy
                .resolve_existing_windows_path(raw)
                .map_err(|e| match e {
                    SandboxError::NotFound(m) => (ERR_PATH_NOT_FOUND.into(), m),
                    SandboxError::Forbidden(m) => (ERR_PATH_FORBIDDEN.into(), m),
                })
        }

        fn exec_fs_list_dir(&self, params: &Value) -> Result<Value, (String, String)> {
            let raw = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少字符串参数 path".into()))?;
            let resolved = self.resolve_existing(raw)?;
            if !resolved.is_dir() {
                return Err((ERR_INVALID_REQUEST.into(), "目标路径不是目录".into()));
            }

            let read_dir = fs::read_dir(&resolved)
                .map_err(|e| (ERR_EXEC_FAILED.into(), format!("读取目录失败: {e}")))?;

            #[derive(Serialize)]
            struct Entry {
                name: String,
                is_dir: bool,
                size: u64,
            }

            let mut entries = Vec::new();
            let mut truncated = false;
            for item in read_dir {
                let Ok(ent) = item else { continue };
                if entries.len() >= MAX_DIR_ENTRIES {
                    truncated = true;
                    break;
                }
                let meta = ent.metadata().ok();
                entries.push(Entry {
                    name: ent.file_name().to_string_lossy().into_owned(),
                    is_dir: meta.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                    size: meta.as_ref().map(|m| if m.is_file() { m.len() } else { 0 }).unwrap_or(0),
                });
            }
            entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));

            Ok(json!({
                "path": resolved.to_string_lossy(),
                "truncated": truncated,
                "entries": entries,
            }))
        }

        fn exec_fs_read_text(&self, params: &Value) -> Result<Value, (String, String)> {
            let raw = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少字符串参数 path".into()))?;
            let resolved = self.resolve_existing(raw)?;
            let meta = fs::symlink_metadata(&resolved)
                .map_err(|e| (ERR_EXEC_FAILED.into(), format!("读取文件信息失败: {e}")))?;
            if meta.is_dir() {
                return Err((ERR_PATH_FORBIDDEN.into(), "不能直接把目录当文本读取".into()));
            }
            if meta.len() > MAX_TEXT_IO_BYTES as u64 {
                return Err((
                    ERR_TOO_LARGE.into(),
                    format!("文件过大（{} 字节），第一期限制 2 MiB 以内文本文件", meta.len()),
                ));
            }
            let content = fs::read_to_string(&resolved)
                .map_err(|e| (ERR_EXEC_FAILED.into(), format!("读取 UTF-8 文本失败: {e}")))?;
            Ok(json!({
                "path": resolved.to_string_lossy(),
                "bytes": content.len(),
                "content": content,
            }))
        }

        fn exec_fs_write_text(&self, params: &Value) -> Result<Value, (String, String)> {
            let raw = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少字符串参数 path".into()))?;
            let content = params
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| (ERR_INVALID_REQUEST.into(), "缺少字符串参数 content".into()))?;
            if content.len() > MAX_TEXT_IO_BYTES {
                return Err((
                    ERR_TOO_LARGE.into(),
                    format!("写入内容过大（{} 字节），限制 2 MiB 以内", content.len()),
                ));
            }
            let create_dirs = params
                .get("create_dirs")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let resolved = self
                .policy
                .resolve_write_windows_path(raw)
                .map_err(|e| (ERR_PATH_FORBIDDEN.into(), e.into_message()))?;

            if let Some(parent) = resolved.parent() {
                if !parent.exists() {
                    if create_dirs {
                        fs::create_dir_all(parent)
                            .map_err(|e| (ERR_EXEC_FAILED.into(), format!("创建父目录失败: {e}")))?;
                    } else {
                        return Err((
                            ERR_PATH_NOT_FOUND.into(),
                            format!("父目录不存在（如需自动创建请设 create_dirs=true）: {}", parent.display()),
                        ));
                    }
                }
                // Re-verify canonicalized parent immediately before writing to eliminate symlink TOCTOU.
                let parent_raw = parent.to_string_lossy().into_owned();
                let _ = self.resolve_existing(&parent_raw)?;
            }

            if let Ok(meta) = fs::symlink_metadata(&resolved) {
                if meta.file_type().is_symlink() {
                    return Err((ERR_PATH_FORBIDDEN.into(), "拒绝覆盖符号链接文件".into()));
                }
            }

            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&resolved)
                .map_err(|e| (ERR_EXEC_FAILED.into(), format!("打开写入文件失败: {e}")))?;
            file.write_all(content.as_bytes())
                .map_err(|e| (ERR_EXEC_FAILED.into(), format!("写入文件失败: {e}")))?;

            Ok(json!({
                "path": resolved.to_string_lossy(),
                "bytes_written": content.len(),
            }))
        }

        fn exec_system_info(&self) -> Result<Value, (String, String)> {
            let mut power_status = SYSTEM_POWER_STATUS::default();
            let _ = unsafe { GetSystemPowerStatus(&mut power_status) };

            let mut battery_state = SYSTEM_BATTERY_STATE::default();
            let nt_ok = unsafe {
                CallNtPowerInformation(
                    SystemBatteryState,
                    None,
                    0,
                    Some(&mut battery_state as *mut _ as *mut c_void),
                    size_of::<SYSTEM_BATTERY_STATE>() as u32,
                )
            }
            .0 == 0;

            let battery_present = if nt_ok {
                battery_state.BatteryPresent
            } else {
                (power_status.BatteryFlag & 128) == 0 && power_status.BatteryFlag != 255
            };
            let ac_online = if nt_ok {
                battery_state.AcOnLine
            } else {
                power_status.ACLineStatus == 1
            };
            let charging = if nt_ok {
                battery_state.Charging
            } else {
                (power_status.BatteryFlag & 8) != 0
            };

            let battery_percent = if power_status.BatteryLifePercent <= 100 {
                Some(power_status.BatteryLifePercent)
            } else if nt_ok && battery_state.MaxCapacity > 0 {
                let pct = ((battery_state.RemainingCapacity as u64 * 100)
                    / battery_state.MaxCapacity as u64)
                    .min(100) as u8;
                Some(pct)
            } else {
                None
            };

            let (battery_power_watts, charging_watts, discharging_watts) =
                if nt_ok && battery_state.BatteryPresent && battery_state.Rate != BATTERY_UNKNOWN_RATE {
                    let rate_mw = battery_state.Rate as i32;
                    let watts = ((rate_mw.abs() as f64) / 10.0).round() / 100.0;
                    if battery_state.Charging {
                        (Some(watts), Some(watts), Some(0.0))
                    } else if battery_state.Discharging {
                        (Some(watts), Some(0.0), Some(watts))
                    } else {
                        (Some(0.0), Some(0.0), Some(0.0))
                    }
                } else {
                    (None, None, None)
                };

            let cpu_percent = sample_cpu_percent();

            let mut mem = MEMORYSTATUSEX {
                dwLength: size_of::<MEMORYSTATUSEX>() as u32,
                ..Default::default()
            };
            let mem_ok = unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok();
            let memory_total_mb = if mem_ok { mem.ullTotalPhys / (1024 * 1024) } else { 0 };
            let memory_used_mb = if mem_ok {
                mem.ullTotalPhys.saturating_sub(mem.ullAvailPhys) / (1024 * 1024)
            } else {
                0
            };
            let memory_percent = if mem_ok { mem.dwMemoryLoad as f64 } else { 0.0 };

            let fg = unsafe { GetForegroundWindow() };
            let (foreground_hwnd, foreground_title) = if fg.0.is_null() {
                (0usize, String::new())
            } else if self.is_own_window(fg) {
                // 不读取也不回传 Muse 聊天标题，只返回脱敏占位。
                (fg.0 as usize, "[Muse for Windows]".to_string())
            } else {
                (fg.0 as usize, read_window_title(fg))
            };

            Ok(json!({
                "battery_present": battery_present,
                "ac_online": ac_online,
                "charging": charging,
                "battery_percent": battery_percent,
                "battery_power_watts": battery_power_watts,
                "charging_watts": charging_watts,
                "discharging_watts": discharging_watts,
                "cpu_percent": cpu_percent,
                "memory_percent": memory_percent,
                "memory_total_mb": memory_total_mb,
                "memory_used_mb": memory_used_mb,
                "foreground_hwnd": foreground_hwnd,
                "foreground_title": foreground_title,
            }))
        }
    }

    impl Drop for Win32Executor {
        fn drop(&mut self) {
            self.stop_flag.store(true, Ordering::SeqCst);
            if let Some(h) = self.poll_thread.take() {
                let _ = h.join();
            }
        }
    }

    impl CommandExecutor for Win32Executor {
        fn execute(&self, req: CommandRequest) -> CommandResponse {
            let id = req.id.clone();
            let res = match req.op.as_str() {
                "screenshot" => self.exec_screenshot(&req.params),
                "window_list" => self.exec_window_list(),
                "window_activate" => {
                    let hwnd = req.params.get("hwnd").and_then(|v| v.as_u64());
                    if hwnd.is_none() {
                        Err((ERR_INVALID_REQUEST.into(), "window_activate 需要参数 hwnd".into()))
                    } else {
                        self.exec_window_show(hwnd, "activate")
                    }
                }
                "window_maximize" => {
                    let hwnd = req.params.get("hwnd").and_then(|v| v.as_u64());
                    self.exec_window_show(hwnd, "maximize")
                }
                "window_minimize" => {
                    let hwnd = req.params.get("hwnd").and_then(|v| v.as_u64());
                    self.exec_window_show(hwnd, "minimize")
                }
                "window_restore" => {
                    let hwnd = req.params.get("hwnd").and_then(|v| v.as_u64());
                    self.exec_window_show(hwnd, "restore")
                }
                "window_close" => {
                    let hwnd = req.params.get("hwnd").and_then(|v| v.as_u64());
                    if hwnd.is_none() {
                        Err((ERR_INVALID_REQUEST.into(), "window_close 需要参数 hwnd".into()))
                    } else {
                        self.exec_window_show(hwnd, "close")
                    }
                }
                "mouse_move" => {
                    let x = req.params.get("x").and_then(|v| v.as_i64());
                    let y = req.params.get("y").and_then(|v| v.as_i64());
                    match (x, y) {
                        (Some(x), Some(y)) => {
                            let (Ok(xi), Ok(yi)) = (i32::try_from(x), i32::try_from(y)) else {
                                return CommandResponse::err(id, ERR_INVALID_REQUEST, "x/y 坐标越界");
                            };
                            self.move_cursor_guarded(xi, yi).map(|()| json!({ "x": xi, "y": yi }))
                        }
                        _ => Err((ERR_INVALID_REQUEST.into(), "mouse_move 需要整数参数 x 和 y".into())),
                    }
                }
                "mouse_click" => self.exec_mouse_click(&req.params, false),
                "mouse_double_click" => self.exec_mouse_click(&req.params, true),
                "mouse_scroll" => self.exec_mouse_scroll(&req.params),
                "keyboard_type" => self.exec_keyboard_type(&req.params),
                "keyboard_hotkey" => self.exec_keyboard_hotkey(&req.params),
                "launch_app" => self.exec_launch_app(&req.params),
                "open_path" => self.exec_open_path(&req.params),
                "fs_list_dir" => self.exec_fs_list_dir(&req.params),
                "fs_read_text" => self.exec_fs_read_text(&req.params),
                "fs_write_text" => self.exec_fs_write_text(&req.params),
                "system_info" => self.exec_system_info(),
                other => Err((ERR_UNSUPPORTED_OP.into(), format!("不支持的指令: {other}"))),
            };

            match res {
                Ok(data) => CommandResponse::ok(id, data),
                Err((code, message)) => CommandResponse::err(id, code, message),
            }
        }
    }

    fn current_cursor_pos() -> Option<(i32, i32)> {
        let mut pt = POINT::default();
        if unsafe { GetCursorPos(&mut pt) }.is_ok() {
            Some((pt.x, pt.y))
        } else {
            None
        }
    }

    fn window_pid(hwnd: HWND) -> u32 {
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
        pid
    }

    fn read_window_title(hwnd: HWND) -> String {
        let len = unsafe { GetWindowTextLengthW(hwnd) };
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let copied = unsafe { GetWindowTextW(hwnd, &mut buf) };
        if copied <= 0 {
            String::new()
        } else {
            String::from_utf16_lossy(&buf[..copied as usize])
        }
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    fn sample_cpu_percent() -> f64 {
        let (mut i1, mut k1, mut u1) = (FILETIME::default(), FILETIME::default(), FILETIME::default());
        let (mut i2, mut k2, mut u2) = (FILETIME::default(), FILETIME::default(), FILETIME::default());
        if unsafe { GetSystemTimes(Some(&mut i1), Some(&mut k1), Some(&mut u1)) }.is_err() {
            return 0.0;
        }
        std::thread::sleep(Duration::from_millis(200));
        if unsafe { GetSystemTimes(Some(&mut i2), Some(&mut k2), Some(&mut u2)) }.is_err() {
            return 0.0;
        }
        let idle = filetime_to_u64(i2).saturating_sub(filetime_to_u64(i1));
        let kernel = filetime_to_u64(k2).saturating_sub(filetime_to_u64(k1));
        let user = filetime_to_u64(u2).saturating_sub(filetime_to_u64(u1));
        let total = kernel.saturating_add(user);
        if total == 0 {
            return 0.0;
        }
        let busy = total.saturating_sub(idle);
        ((busy as f64 * 100.0 / total as f64) * 10.0).round() / 10.0
    }

    fn send_mouse_flags(flags: MOUSE_EVENT_FLAGS, mouse_data: u32) -> Result<(), (String, String)> {
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: mouse_data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let sent = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
        if sent != 1 {
            return Err((
                ERR_EXEC_FAILED.into(),
                "SendInput 发送鼠标事件失败（可能目标为提权窗口）".into(),
            ));
        }
        Ok(())
    }

    fn key_unicode_input(scan: u16, key_up: bool) -> INPUT {
        let mut flags = KEYEVENTF_UNICODE;
        if key_up {
            flags |= KEYEVENTF_KEYUP;
        }
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn key_vk_input(vk: VIRTUAL_KEY, key_up: bool) -> INPUT {
        let flags = if key_up {
            KEYEVENTF_KEYUP
        } else {
            KEYBD_EVENT_FLAGS(0)
        };
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn map_key_name(raw: &str) -> Option<VIRTUAL_KEY> {
        let k = raw.trim().to_ascii_lowercase();
        match k.as_str() {
            "ctrl" | "control" => Some(VK_CONTROL),
            "alt" | "menu" => Some(VK_MENU),
            "shift" => Some(VK_SHIFT),
            "win" | "lwin" | "super" | "meta" => Some(VK_LWIN),
            "enter" | "return" => Some(VK_RETURN),
            "tab" => Some(VK_TAB),
            "esc" | "escape" => Some(VK_ESCAPE),
            "space" => Some(VK_SPACE),
            "backspace" | "bs" => Some(VK_BACK),
            "delete" | "del" => Some(VK_DELETE),
            "insert" | "ins" => Some(VK_INSERT),
            "home" => Some(VK_HOME),
            "end" => Some(VK_END),
            "pageup" | "pgup" => Some(VK_PRIOR),
            "pagedown" | "pgdn" => Some(VK_NEXT),
            "up" => Some(VK_UP),
            "down" => Some(VK_DOWN),
            "left" => Some(VK_LEFT),
            "right" => Some(VK_RIGHT),
            "printscreen" | "prtsc" => Some(VK_SNAPSHOT),
            "-" | "minus" => Some(VIRTUAL_KEY(0xBD)),
            "=" | "equal" => Some(VIRTUAL_KEY(0xBB)),
            "[" => Some(VIRTUAL_KEY(0xDB)),
            "]" => Some(VIRTUAL_KEY(0xDD)),
            ";" => Some(VIRTUAL_KEY(0xBA)),
            "'" => Some(VIRTUAL_KEY(0xDE)),
            "," => Some(VIRTUAL_KEY(0xBC)),
            "." => Some(VIRTUAL_KEY(0xBE)),
            "/" => Some(VIRTUAL_KEY(0xBF)),
            "\\" => Some(VIRTUAL_KEY(0xDC)),
            "`" => Some(VIRTUAL_KEY(0xC0)),
            s if s.len() == 1 => {
                let b = s.as_bytes()[0];
                if b.is_ascii_lowercase() {
                    Some(VIRTUAL_KEY((b - b'a' + 0x41) as u16))
                } else if b.is_ascii_digit() {
                    Some(VIRTUAL_KEY(b as u16))
                } else {
                    None
                }
            }
            s if s.starts_with('f') => {
                let n: u16 = s[1..].parse().ok()?;
                if (1..=24).contains(&n) {
                    Some(VIRTUAL_KEY(0x70 + n - 1))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    #[derive(Serialize)]
    struct MonitorInfoItem {
        index: usize,
        name: String,
        left: i32,
        top: i32,
        width: i32,
        height: i32,
        primary: bool,
    }

    fn enum_monitors() -> Vec<MonitorInfoItem> {
        unsafe extern "system" fn mon_cb(
            hmon: HMONITOR,
            _hdc: HDC,
            _lprc: *mut RECT,
            lparam: LPARAM,
        ) -> BOOL {
            let list = &mut *(lparam.0 as *mut Vec<MonitorInfoItem>);
            let mut info = MONITORINFOEXW::default();
            info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
            if GetMonitorInfoW(hmon, &mut info as *mut MONITORINFOEXW as *mut MONITORINFO).as_bool() {
                let r = info.monitorInfo.rcMonitor;
                let end = info.szDevice.iter().position(|&c| c == 0).unwrap_or(info.szDevice.len());
                let name = String::from_utf16_lossy(&info.szDevice[..end]);
                list.push(MonitorInfoItem {
                    index: list.len(),
                    name,
                    left: r.left,
                    top: r.top,
                    width: r.right - r.left,
                    height: r.bottom - r.top,
                    primary: (info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0,
                });
            }
            BOOL(1)
        }

        let mut list: Vec<MonitorInfoItem> = Vec::new();
        let _ = unsafe { EnumDisplayMonitors(None, None, Some(mon_cb), LPARAM(&mut list as *mut _ as isize)) };
        list
    }

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                unsafe {
                    ReleaseDC(None, self.0);
                }
            }
        }
    }

    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                unsafe {
                    let _ = DeleteDC(self.0);
                }
            }
        }
    }

    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(self.0.0));
                }
            }
        }
    }

    struct SelectedGuard(HDC, HGDIOBJ);
    impl Drop for SelectedGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() && !self.1.0.is_null() {
                unsafe {
                    SelectObject(self.0, self.1);
                }
            }
        }
    }

    fn capture_screen_png(left: i32, top: i32, width: i32, height: i32) -> Result<Vec<u8>, String> {
        if width <= 0 || height <= 0 || width > 16384 || height > 16384 {
            return Err(format!("无效截屏尺寸: {width}x{height}"));
        }
        let byte_len = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| "截屏缓冲区尺寸溢出".to_string())?;
        if byte_len > 128 * 1024 * 1024 {
            return Err("截屏原始像素超过 128 MiB 上限".into());
        }

        let screen_dc = ScreenDcGuard(unsafe { GetDC(None) });
        if screen_dc.0.0.is_null() {
            return Err("GetDC(桌面) 失败".into());
        }
        let mem_dc = MemDcGuard(unsafe { CreateCompatibleDC(Some(screen_dc.0)) });
        if mem_dc.0.0.is_null() {
            return Err("CreateCompatibleDC 失败".into());
        }
        let hbitmap = BitmapGuard(unsafe { CreateCompatibleBitmap(screen_dc.0, width, height) });
        if hbitmap.0.0.is_null() {
            return Err("CreateCompatibleBitmap 失败".into());
        }
        let prev_obj = unsafe { SelectObject(mem_dc.0, HGDIOBJ(hbitmap.0.0)) };
        let _sel_guard = SelectedGuard(mem_dc.0, prev_obj);

        unsafe {
            BitBlt(
                mem_dc.0,
                0,
                0,
                width,
                height,
                Some(screen_dc.0),
                left,
                top,
                SRCCOPY | CAPTUREBLT,
            )
        }
        .map_err(|e| format!("BitBlt 截屏失败: {e}"))?;

        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        };

        let mut pixels = vec![0u8; byte_len];
        let scanlines = unsafe {
            GetDIBits(
                mem_dc.0,
                hbitmap.0,
                0,
                height as u32,
                Some(pixels.as_mut_ptr() as *mut c_void),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };
        if scanlines == 0 {
            return Err("GetDIBits 读取像素失败".into());
        }

        // Convert BGRA -> opaque RGBA
        for px in pixels.chunks_exact_mut(4) {
            px.swap(0, 2);
            px[3] = 255;
        }

        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, width as u32, height as u32);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            encoder.set_compression(png::Compression::Fast);
            let mut writer = encoder
                .write_header()
                .map_err(|e| format!("PNG 编码头写入失败: {e}"))?;
            writer
                .write_image_data(&pixels)
                .map_err(|e| format!("PNG 图像编码失败: {e}"))?;
        }
        Ok(out)
    }
}

#[cfg(not(windows))]
mod platform {
    use muse_agent_core::channel::CommandExecutor;
    use muse_agent_core::protocol::{CommandRequest, CommandResponse, ERR_EXEC_FAILED};
    use std::path::PathBuf;

    pub struct Win32Executor;

    impl Win32Executor {
        pub fn new(_data_dir: PathBuf, _config_dir: PathBuf) -> Self {
            Self
        }
    }

    impl CommandExecutor for Win32Executor {
        fn execute(&self, req: CommandRequest) -> CommandResponse {
            CommandResponse::err(
                req.id,
                ERR_EXEC_FAILED,
                "Win32 操控执行器仅支持在 Windows 上运行",
            )
        }
    }
}

pub use platform::Win32Executor;
