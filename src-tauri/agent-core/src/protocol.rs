use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_PAYLOAD_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_TEXT_IO_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DIR_ENTRIES: usize = 500;
pub const MAX_TYPE_CHARS: usize = 4096;

pub const ERR_INVALID_REQUEST: &str = "ERR_INVALID_REQUEST";
pub const ERR_UNSUPPORTED_OP: &str = "ERR_UNSUPPORTED_OP";
pub const ERR_SELF_WINDOW_BLOCKED: &str = "ERR_SELF_WINDOW_BLOCKED";
pub const ERR_USER_ACTIVE_TIMEOUT: &str = "ERR_USER_ACTIVE_TIMEOUT";
pub const ERR_PATH_FORBIDDEN: &str = "ERR_PATH_FORBIDDEN";
pub const ERR_PATH_NOT_FOUND: &str = "ERR_PATH_NOT_FOUND";
pub const ERR_APP_FORBIDDEN: &str = "ERR_APP_FORBIDDEN";
pub const ERR_EXEC_FAILED: &str = "ERR_EXEC_FAILED";
pub const ERR_TOO_LARGE: &str = "ERR_TOO_LARGE";

/// Strict Phase 1 command allowlist. Everything else (shell, PowerShell,
/// Registry, clipboard history, browser data, file delete, shutdown/reboot)
/// is intentionally unsupported and rejected.
pub const ALLOWED_OPS: &[&str] = &[
    "screenshot",
    "window_list",
    "window_activate",
    "window_maximize",
    "window_minimize",
    "window_restore",
    "window_close",
    "mouse_move",
    "mouse_click",
    "mouse_double_click",
    "mouse_scroll",
    "keyboard_type",
    "keyboard_hotkey",
    "launch_app",
    "open_path",
    "fs_list_dir",
    "fs_read_text",
    "fs_write_text",
    "system_info",
];

pub fn is_allowed_op(op: &str) -> bool {
    ALLOWED_OPS.contains(&op)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub id: String,
    pub n: String,
    pub c: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRequest {
    pub id: String,
    pub op: String,
    #[serde(default = "empty_object")]
    pub params: Value,
}

fn empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandResponse {
    pub id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<CommandError>,
}

impl CommandResponse {
    pub fn ok(id: impl Into<String>, data: Value) -> Self {
        Self {
            id: id.into(),
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(
        id: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            ok: false,
            data: None,
            error: Some(CommandError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

/// Produce a strictly redacted summary of the command target for the local
/// audit log. Never logs typed text, written file contents, chat text, or tokens.
pub fn sanitize_target_for_audit(op: &str, params: &Value) -> Option<String> {
    let truncate = |s: &str, max: usize| -> String {
        let mut out: String = s.chars().take(max).collect();
        if s.chars().count() > max {
            out.push('…');
        }
        out
    };

    match op {
        "screenshot" => {
            let mon = params
                .get("monitor")
                .and_then(|v| v.as_i64())
                .map(|m| m.to_string())
                .unwrap_or_else(|| "all".to_string());
            Some(format!("monitor={mon}"))
        }
        "window_list" | "system_info" => None,
        "window_activate" | "window_maximize" | "window_minimize" | "window_restore"
        | "window_close" => Some(match params.get("hwnd").and_then(|v| v.as_u64()) {
            Some(hwnd) => format!("hwnd={hwnd}"),
            None => "foreground".to_string(),
        }),
        "mouse_move" | "mouse_click" | "mouse_double_click" => {
            let x = params.get("x").and_then(|v| v.as_i64());
            let y = params.get("y").and_then(|v| v.as_i64());
            let btn = params
                .get("button")
                .and_then(|v| v.as_str())
                .unwrap_or("left");
            match (x, y) {
                (Some(x), Some(y)) => Some(format!("({x},{y}) btn={btn}")),
                _ => Some(format!("current btn={btn}")),
            }
        }
        "mouse_scroll" => {
            let delta = params.get("delta").and_then(|v| v.as_i64()).unwrap_or(0);
            Some(format!("delta={delta}"))
        }
        "keyboard_type" => {
            let len = params
                .get("text")
                .and_then(|v| v.as_str())
                .map(|s| s.chars().count())
                .unwrap_or(0);
            Some(format!("len={len} (redacted)"))
        }
        "keyboard_hotkey" => {
            let count = params
                .get("keys")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let joined = params
                .get("keys")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .take(5)
                        .collect::<Vec<_>>()
                        .join("+")
                })
                .unwrap_or_default();
            if joined.is_empty() {
                Some(format!("keys={count}"))
            } else {
                Some(truncate(&joined, 64))
            }
        }
        "launch_app" => params
            .get("target")
            .and_then(|v| v.as_str())
            .map(|t| truncate(t, 128)),
        "open_path" | "fs_list_dir" | "fs_read_text" => params
            .get("path")
            .and_then(|v| v.as_str())
            .map(|p| truncate(p, 160)),
        "fs_write_text" => {
            let p = params
                .get("path")
                .and_then(|v| v.as_str())
                .map(|s| truncate(s, 128))
                .unwrap_or_else(|| "?".into());
            let bytes = params
                .get("content")
                .and_then(|v| v.as_str())
                .map(|s| s.len())
                .unwrap_or(0);
            Some(format!("{p} bytes={bytes}"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn allowlist_excludes_forbidden_categories() {
        assert!(is_allowed_op("screenshot"));
        assert!(is_allowed_op("window_maximize"));
        assert!(is_allowed_op("fs_write_text"));
        assert!(!is_allowed_op("powershell"));
        assert!(!is_allowed_op("exec_shell"));
        assert!(!is_allowed_op("reg_read"));
        assert!(!is_allowed_op("clipboard_read"));
        assert!(!is_allowed_op("fs_delete"));
        assert!(!is_allowed_op("shutdown"));
    }

    #[test]
    fn audit_sanitization_redacts_secrets() {
        let target = sanitize_target_for_audit("keyboard_type", &json!({"text": "SuperSecretPw!"}));
        assert_eq!(target.as_deref(), Some("len=14 (redacted)"));

        let fs_target = sanitize_target_for_audit(
            "fs_write_text",
            &json!({"path": "D:\\notes\\a.txt", "content": "private message"}),
        )
        .unwrap();
        assert!(fs_target.contains("bytes=15"));
        assert!(!fs_target.contains("private message"));
    }
}
