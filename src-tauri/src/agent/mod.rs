//! 操控代理生命周期、设置接口与安全边界。
//!
//! 职责边界（不可偏离）：
//! - 与外壳同一进程启停，走系统默认路由（用户的 Windows TUN 全局网络）主动连出到自管 Cloudflare 中转。
//! - 不设置或收集时区/语言/代理池；不读对话、不碰账号密码与浏览器登录状态。
//! - 凭证（`session_token`、`RELAY_KEY`）使用 Windows DPAPI 存放在本机用户数据目录，从不进安装目录。

mod secret_store;
mod win32;

pub use muse_agent_core::crypto::mask_token;

use muse_agent_core::audit::AuditLog;
use muse_agent_core::channel::{build_relay_ws_url, run_relay_loop, ConnectionState};
use muse_agent_core::crypto::{format_pairing_token, validate_relay_key};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::watch;
use win32::Win32Executor;

pub type StatusCallback = Arc<dyn Fn(AgentStatus) + Send + Sync>;

#[derive(Debug, Clone, Serialize)]
pub struct AgentStatus {
    /// "stopped" | "running"
    pub state: String,
    /// "stopped" | "unconfigured" | "connecting" | "connected" | "disconnected" | "auth_error"
    pub connection_state: String,
    pub channel_connected: bool,
    pub relay_configured: bool,
    pub detail: String,
    /// 会话令牌末 4 位，仅供界面核对。
    pub token_hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentConfigSummary {
    pub relay_url: String,
    pub relay_key_configured: bool,
    pub relay_key_hint: String,
    pub session_token_hint: String,
    pub pairing_ready: bool,
    pub audit_log_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairingCredentials {
    pub relay_url: String,
    pub pairing_token: String,
    pub relay_key_configured: bool,
}

struct AgentInner {
    running: bool,
    session_id: u64,
    connection_state: String,
    channel_connected: bool,
    relay_configured: bool,
    detail: String,
    token_hint: String,
    stop_tx: Option<watch::Sender<bool>>,
    handle: Option<JoinHandle<()>>,
    on_status: Option<StatusCallback>,
}

impl AgentInner {
    fn snapshot(&self) -> AgentStatus {
        AgentStatus {
            state: if self.running { "running" } else { "stopped" }.into(),
            connection_state: self.connection_state.clone(),
            channel_connected: self.channel_connected,
            relay_configured: self.relay_configured,
            detail: self.detail.clone(),
            token_hint: self.token_hint.clone(),
        }
    }
}

pub struct Agent {
    data_dir: PathBuf,
    config_dir: PathBuf,
    relay_url: Mutex<String>,
    audit: AuditLog,
    lifecycle: Mutex<()>,
    inner: Arc<Mutex<AgentInner>>,
}

impl Agent {
    pub fn new(data_dir: PathBuf, config_dir: PathBuf, initial_relay_url: String) -> Self {
        let initial_hint = match secret_store::load_or_create_session_token(&data_dir) {
            Ok(t) => mask_token(&t),
            Err(_) => "（读取失败）".into(),
        };
        let relay_key_ok = secret_store::load_relay_key(&data_dir).is_some();
        let relay_configured = !initial_relay_url.trim().is_empty() && relay_key_ok;
        let audit = AuditLog::new(&data_dir);

        Self {
            data_dir,
            config_dir,
            relay_url: Mutex::new(initial_relay_url),
            audit,
            lifecycle: Mutex::new(()),
            inner: Arc::new(Mutex::new(AgentInner {
                running: false,
                session_id: 0,
                connection_state: "stopped".into(),
                channel_connected: false,
                relay_configured,
                detail: "代理未启动".into(),
                token_hint: initial_hint,
                stop_tx: None,
                handle: None,
                on_status: None,
            })),
        }
    }

    pub fn set_on_status(&self, cb: StatusCallback) {
        self.inner.lock().unwrap().on_status = Some(cb);
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.audit.path().to_path_buf()
    }

    pub fn status(&self) -> AgentStatus {
        self.inner.lock().unwrap().snapshot()
    }

    pub fn is_running(&self) -> bool {
        self.inner.lock().unwrap().running
    }

    pub fn config_summary(&self) -> AgentConfigSummary {
        let relay_url = self.relay_url.lock().unwrap().clone();
        let relay_key = secret_store::load_relay_key(&self.data_dir);
        let session_hint = secret_store::load_or_create_session_token(&self.data_dir)
            .map(|t| mask_token(&t))
            .unwrap_or_else(|_| "（读取失败）".into());
        AgentConfigSummary {
            relay_url: relay_url.clone(),
            relay_key_configured: relay_key.is_some(),
            relay_key_hint: relay_key
                .as_deref()
                .map(mask_token)
                .unwrap_or_else(|| "未设置".into()),
            session_token_hint: session_hint,
            pairing_ready: !relay_url.trim().is_empty() && relay_key.is_some(),
            audit_log_path: self.audit.path().to_string_lossy().into_owned(),
        }
    }

    pub fn pairing_credentials(&self) -> Result<PairingCredentials, String> {
        let relay_url = self.relay_url.lock().unwrap().trim().to_string();
        let session_token = secret_store::load_or_create_session_token(&self.data_dir)
            .map_err(|e| format!("读取会话令牌失败: {e}"))?;
        let relay_key = secret_store::load_relay_key(&self.data_dir);
        let (pairing_token, relay_key_configured) = match relay_key {
            Some(rk) => (format_pairing_token(&rk, &session_token), true),
            None => (session_token, false),
        };
        Ok(PairingCredentials {
            relay_url,
            pairing_token,
            relay_key_configured,
        })
    }

    pub fn update_relay_config(
        &self,
        relay_url: &str,
        relay_key_input: Option<&str>,
    ) -> Result<(String, AgentStatus), String> {
        let trimmed_url = relay_url.trim().to_string();
        if !trimmed_url.is_empty() {
            // 校验地址合法性（强制 wss/https，仅允许回环 ws）
            let _ = build_relay_ws_url(&trimmed_url, "agent")?;
        }

        if let Some(new_key_raw) = relay_key_input {
            let trimmed_key = new_key_raw.trim();
            if !trimmed_key.is_empty() {
                validate_relay_key(trimmed_key)?;
                secret_store::save_relay_key(&self.data_dir, trimmed_key)?;
            }
        }

        let _guard = self.lifecycle.lock().unwrap();
        *self.relay_url.lock().unwrap() = trimmed_url.clone();
        let relay_configured =
            !trimmed_url.is_empty() && secret_store::load_relay_key(&self.data_dir).is_some();

        let was_running = {
            let mut inner = self.inner.lock().unwrap();
            inner.relay_configured = relay_configured;
            inner.running
        };

        let status = if was_running {
            let _ = self.stop_locked();
            self.start_locked()
        } else {
            self.inner.lock().unwrap().snapshot()
        };

        Ok((trimmed_url, status))
    }

    /// 轮换本机 session_token；若代理正在运行，立即断开旧连接并以新令牌重连，
    /// Cloudflare Durable Object 会当场踢出持有旧令牌的所有客户端。
    pub fn rotate_token(&self) -> Result<(String, AgentStatus), String> {
        let _guard = self.lifecycle.lock().unwrap();
        let was_running = self.inner.lock().unwrap().running;
        let token = secret_store::write_new_session_token(&self.data_dir)
            .map_err(|e| format!("生成新令牌失败: {e}"))?;
        let hint = mask_token(&token);
        {
            let mut inner = self.inner.lock().unwrap();
            inner.token_hint = hint.clone();
        }
        let status = if was_running {
            let _ = self.stop_locked();
            self.start_locked()
        } else {
            self.inner.lock().unwrap().snapshot()
        };
        Ok((hint, status))
    }

    pub fn start(&self) -> AgentStatus {
        let _guard = self.lifecycle.lock().unwrap();
        self.start_locked()
    }

    fn start_locked(&self) -> AgentStatus {
        {
            let inner = self.inner.lock().unwrap();
            if inner.running {
                return inner.snapshot();
            }
        }

        let session_token = match secret_store::load_or_create_session_token(&self.data_dir) {
            Ok(t) => t,
            Err(e) => {
                let mut inner = self.inner.lock().unwrap();
                inner.detail = format!("令牌初始化失败: {e}");
                inner.connection_state = "auth_error".into();
                return inner.snapshot();
            }
        };

        let relay_url = self.relay_url.lock().unwrap().clone();
        let relay_key = secret_store::load_relay_key(&self.data_dir).unwrap_or_default();
        let relay_configured = !relay_url.trim().is_empty() && !relay_key.trim().is_empty();

        let (stop_tx, stop_rx) = watch::channel(false);
        let (session_id, snapshot) = {
            let mut inner = self.inner.lock().unwrap();
            inner.session_id = inner.session_id.wrapping_add(1);
            let sid = inner.session_id;
            inner.token_hint = mask_token(&session_token);
            inner.relay_configured = relay_configured;
            inner.running = true;
            inner.channel_connected = false;
            inner.connection_state = if relay_configured {
                "connecting".into()
            } else {
                "unconfigured".into()
            };
            inner.detail = if relay_configured {
                "正在连接中转服务器…".into()
            } else {
                "未配置中转地址或秘钥（打开「操控控制台」填写）".into()
            };
            inner.stop_tx = Some(stop_tx);
            (sid, inner.snapshot())
        };

        let inner_ref = Arc::clone(&self.inner);
        let data_dir = self.data_dir.clone();
        let config_dir = self.config_dir.clone();
        let audit = self.audit.clone();

        let handle = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            else {
                let (updated, cb) = {
                    let mut guard = inner_ref.lock().unwrap();
                    if guard.running && guard.session_id == session_id {
                        guard.running = false;
                        guard.connection_state = "disconnected".into();
                        guard.detail = "异步运行时启动失败".into();
                        (Some(guard.snapshot()), guard.on_status.clone())
                    } else {
                        (None, None)
                    }
                };
                if let (Some(st), Some(callback)) = (updated, cb) {
                    callback(st);
                }
                return;
            };

            let executor = Arc::new(Win32Executor::new(data_dir, config_dir));
            let inner_cb = Arc::clone(&inner_ref);
            let on_state = Arc::new(move |conn_state: ConnectionState| {
                let (updated, cb) = {
                    let mut guard = inner_cb.lock().unwrap();
                    if guard.session_id != session_id {
                        return;
                    }
                    match conn_state {
                        ConnectionState::Stopped => {
                            guard.channel_connected = false;
                            guard.connection_state = "stopped".into();
                            if !guard.running {
                                guard.detail = "代理已停止，通道已彻底断开".into();
                            }
                        }
                        ConnectionState::Unconfigured => {
                            guard.channel_connected = false;
                            guard.connection_state = "unconfigured".into();
                            guard.detail = "尚未配置中转地址或秘钥（打开「操控控制台」填写）".into();
                        }
                        ConnectionState::Connecting => {
                            guard.channel_connected = false;
                            guard.connection_state = "connecting".into();
                            guard.detail = "正在连出到 Cloudflare 中转…".into();
                        }
                        ConnectionState::Connected => {
                            guard.channel_connected = true;
                            guard.connection_state = "connected".into();
                            guard.detail = "已连通中转（E2EE 就绪，待命执行）".into();
                        }
                        ConnectionState::Disconnected { detail } => {
                            guard.channel_connected = false;
                            guard.connection_state = "disconnected".into();
                            guard.detail = detail;
                        }
                        ConnectionState::AuthError { detail } => {
                            guard.channel_connected = false;
                            guard.connection_state = "auth_error".into();
                            guard.detail = detail;
                        }
                    }
                    (Some(guard.snapshot()), guard.on_status.clone())
                };
                if let (Some(st), Some(callback)) = (updated, cb) {
                    callback(st);
                }
            });

            rt.block_on(run_relay_loop(
                relay_url,
                relay_key,
                session_token,
                executor,
                audit,
                stop_rx,
                on_state,
            ));
            rt.shutdown_timeout(std::time::Duration::from_secs(2));
        });

        self.inner.lock().unwrap().handle = Some(handle);
        snapshot
    }

    /// 彻底停止代理并发送停止信号断开 WebSocket 通道。
    pub fn stop(&self) -> AgentStatus {
        let _guard = self.lifecycle.lock().unwrap();
        self.stop_locked()
    }

    fn stop_locked(&self) -> AgentStatus {
        let (stop_tx, handle, snapshot) = {
            let mut inner = self.inner.lock().unwrap();
            if !inner.running {
                return inner.snapshot();
            }
            inner.running = false;
            inner.channel_connected = false;
            inner.connection_state = "stopped".into();
            inner.detail = "代理已停止，通道已彻底断开".into();
            (inner.stop_tx.take(), inner.handle.take(), inner.snapshot())
        };
        if let Some(tx) = stop_tx {
            let _ = tx.send(true);
        }
        if let Some(h) = handle {
            let _ = h.join();
        }
        snapshot
    }
}
