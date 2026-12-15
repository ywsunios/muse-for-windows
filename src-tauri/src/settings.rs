//! 本地设置：托盘常驻开关、窗口位置/大小、中转地址。
//! 只存这几项 UI 状态。不索取、不上报时区/语言，全部跟随系统。
//! 不启用 deny_unknown_fields，保证 v0.2.0 遗留的 `ratio` 等字段仍可平滑反序列化。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

fn default_tray_resident() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// 托盘常驻：true = 关窗口缩到托盘（代理继续）；false = 关窗口彻底退出。
    #[serde(default = "default_tray_resident")]
    pub tray_resident: bool,
    /// Muse 主窗口位置与大小（逻辑像素），None = 首次启动用默认值。
    #[serde(default)]
    pub window_x: Option<f64>,
    #[serde(default)]
    pub window_y: Option<f64>,
    #[serde(default)]
    pub window_w: Option<f64>,
    #[serde(default)]
    pub window_h: Option<f64>,
    /// 云端中转地址（如 wss://muse-control-relay.xxx.workers.dev）。
    /// 不存令牌/秘钥（令牌与 RELAY_KEY 使用 DPAPI 单独加密存放在用户数据目录）。
    #[serde(default)]
    pub relay_url: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            tray_resident: true, // 默认开：随手关窗口不失联
            window_x: None,
            window_y: None,
            window_w: None,
            window_h: None,
            relay_url: String::new(),
        }
    }
}

pub fn settings_path(config_dir: &Path) -> PathBuf {
    config_dir.join("settings.json")
}

pub fn load(config_dir: &Path) -> Settings {
    let path = settings_path(config_dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => Settings::default(),
    }
}

/// 原子写 settings.json（先写临时文件再 rename），防止崩溃或断电截断配置。
pub fn save(config_dir: &Path, settings: &Settings) {
    if let Err(e) = std::fs::create_dir_all(config_dir) {
        eprintln!("[settings] 创建配置目录失败: {e}");
        return;
    }
    let text = match serde_json::to_string_pretty(settings) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[settings] 序列化失败: {e}");
            return;
        }
    };
    let final_path = settings_path(config_dir);
    let tmp_path = config_dir.join("settings.json.tmp");
    if let Err(e) = std::fs::write(&tmp_path, text) {
        eprintln!("[settings] 写入临时文件失败: {e}");
        return;
    }
    if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
        eprintln!("[settings] 原子替换配置失败: {e}");
        let _ = std::fs::remove_file(&tmp_path);
    }
}
