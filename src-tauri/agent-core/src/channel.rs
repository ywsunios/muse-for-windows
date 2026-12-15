use crate::audit::{utc_timestamp_now, AuditLog, AuditRecord};
use crate::backoff::Backoff;
use crate::crypto::{
    decrypt_envelope, derive_auth_hash, encrypt_envelope, validate_relay_key,
    validate_session_token,
};
use crate::protocol::{
    is_allowed_op, sanitize_target_for_audit, CommandRequest, CommandResponse, EncryptedEnvelope,
    ERR_EXEC_FAILED, ERR_INVALID_REQUEST, ERR_TOO_LARGE, ERR_UNSUPPORTED_OP, MAX_PAYLOAD_BYTES,
};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use url::Url;

const MAX_WS_FRAME_BYTES: usize = 24 * 1024 * 1024;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
const STABLE_CONNECTION_THRESHOLD: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Stopped,
    Unconfigured,
    Connecting,
    Connected,
    Disconnected { detail: String },
    AuthError { detail: String },
}

pub trait CommandExecutor: Send + Sync + 'static {
    fn execute(&self, req: CommandRequest) -> CommandResponse;
}

/// Validates and converts the user-entered relay URL to a WebSocket endpoint URL.
/// Enforces `wss://` (or `https://` -> `wss://`), allowing `ws://`/`http://` ONLY for loopback tests.
pub fn build_relay_ws_url(base_url: &str, role: &str) -> Result<String, String> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return Err("尚未配置中转地址".into());
    }
    if role != "agent" && role != "client" {
        return Err("role 必须为 agent 或 client".into());
    }

    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("wss://{trimmed}")
    };

    let mut url = Url::parse(&with_scheme).map_err(|e| format!("中转地址格式无效: {e}"))?;
    let host_lower = url
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .ok_or_else(|| "中转地址缺少主机名".to_string())?;
    let is_loopback = host_lower == "127.0.0.1" || host_lower == "localhost" || host_lower == "::1" || host_lower == "[::1]";

    match url.scheme() {
        "https" | "wss" => {
            url.set_scheme("wss").map_err(|_| "无法转换为 wss 协议")?;
        }
        "http" | "ws" => {
            if !is_loopback {
                return Err("出于安全要求，远程中转地址必须使用 wss:// 或 https://".into());
            }
            url.set_scheme("ws").map_err(|_| "无法转换为 ws 协议")?;
        }
        other => {
            return Err(format!("不支持的协议头: {other}"));
        }
    }

    let cur_path = url.path().trim_end_matches('/');
    let next_path = if cur_path.ends_with("/ws") {
        cur_path.to_string()
    } else if cur_path.is_empty() {
        "/ws".to_string()
    } else {
        format!("{cur_path}/ws")
    };
    url.set_path(&next_path);
    url.set_query(Some(&format!("role={role}")));
    url.set_fragment(None);
    Ok(url.to_string())
}

pub async fn run_relay_loop(
    relay_url: String,
    relay_key: String,
    session_token: String,
    executor: Arc<dyn CommandExecutor>,
    audit: AuditLog,
    mut stop_rx: watch::Receiver<bool>,
    on_state: Arc<dyn Fn(ConnectionState) + Send + Sync>,
) {
    if *stop_rx.borrow() {
        on_state(ConnectionState::Stopped);
        return;
    }

    if relay_url.trim().is_empty() || relay_key.trim().is_empty() {
        on_state(ConnectionState::Unconfigured);
        while !*stop_rx.borrow() {
            if stop_rx.changed().await.is_err() {
                break;
            }
        }
        on_state(ConnectionState::Stopped);
        return;
    }

    let ws_url = match build_relay_ws_url(&relay_url, "agent") {
        Ok(u) => u,
        Err(e) => {
            on_state(ConnectionState::AuthError { detail: e });
            while !*stop_rx.borrow() {
                if stop_rx.changed().await.is_err() {
                    break;
                }
            }
            on_state(ConnectionState::Stopped);
            return;
        }
    };

    if let Err(e) = validate_relay_key(relay_key.trim()) {
        on_state(ConnectionState::AuthError { detail: e });
        while !*stop_rx.borrow() {
            if stop_rx.changed().await.is_err() {
                break;
            }
        }
        on_state(ConnectionState::Stopped);
        return;
    }

    if let Err(e) = validate_session_token(session_token.trim()) {
        on_state(ConnectionState::AuthError { detail: e });
        while !*stop_rx.borrow() {
            if stop_rx.changed().await.is_err() {
                break;
            }
        }
        on_state(ConnectionState::Stopped);
        return;
    }

    let auth_hash = derive_auth_hash(session_token.trim());
    let bearer = format!("Bearer {}:{auth_hash}", relay_key.trim());

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(MAX_WS_FRAME_BYTES);
    ws_config.max_frame_size = Some(MAX_WS_FRAME_BYTES);

    let concurrency = Arc::new(Semaphore::new(4));
    let mut backoff = Backoff::default();

    loop {
        if *stop_rx.borrow() {
            break;
        }

        on_state(ConnectionState::Connecting);

        let mut req = match ws_url.as_str().into_client_request() {
            Ok(r) => r,
            Err(e) => {
                on_state(ConnectionState::AuthError {
                    detail: format!("构造 WebSocket 请求失败: {e}"),
                });
                break;
            }
        };
        let Ok(auth_val) = bearer.parse() else {
            on_state(ConnectionState::AuthError {
                detail: "认证头包含非法字符".into(),
            });
            break;
        };
        req.headers_mut().insert(http::header::AUTHORIZATION, auth_val);

        let connect_fut = connect_async_with_config(req, Some(ws_config), false);
        let connect_res = tokio::select! {
            biased;
            _ = wait_for_stop(&mut stop_rx) => break,
            res = connect_fut => res,
        };

        let (ws_stream, _) = match connect_res {
            Ok(pair) => pair,
            Err(err) => {
                let (is_auth_err, msg) = classify_connect_error(&err);
                if is_auth_err {
                    on_state(ConnectionState::AuthError { detail: msg });
                } else {
                    on_state(ConnectionState::Disconnected { detail: msg });
                }
                let delay = backoff.next_delay();
                tokio::select! {
                    biased;
                    _ = wait_for_stop(&mut stop_rx) => break,
                    _ = tokio::time::sleep(delay) => continue,
                }
            }
        };

        let connected_at = Instant::now();
        on_state(ConnectionState::Connected);

        let (mut write, mut read) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::channel::<Message>(64);
        let mut ping_interval = tokio::time::interval(HEARTBEAT_INTERVAL);
        ping_interval.tick().await; // skip immediate initial tick

        let disconnect_reason: String;

        loop {
            tokio::select! {
                biased;
                _ = wait_for_stop(&mut stop_rx) => {
                    let _ = tokio::time::timeout(Duration::from_millis(800), async {
                        let _ = write.send(Message::Close(None)).await;
                        let _ = write.close().await;
                    })
                    .await;
                    on_state(ConnectionState::Stopped);
                    return;
                }
                Some(out_msg) = out_rx.recv() => {
                    if let Err(e) = write.send(out_msg).await {
                        disconnect_reason = format!("发送帧失败: {e}");
                        break;
                    }
                }
                _ = ping_interval.tick() => {
                    if let Err(e) = write.send(Message::Text("ping".into())).await {
                        disconnect_reason = format!("心跳发送失败: {e}");
                        break;
                    }
                }
                incoming = read.next() => {
                    match incoming {
                        None => {
                            disconnect_reason = "中转主动关闭连接".into();
                            break;
                        }
                        Some(Err(e)) => {
                            disconnect_reason = format!("通道读取异常: {e}");
                            break;
                        }
                        Some(Ok(Message::Close(frame))) => {
                            disconnect_reason = match frame {
                                Some(f) => format!("中转关闭连接 ({}: {})", f.code, f.reason),
                                None => "中转关闭连接".into(),
                            };
                            break;
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            let _ = out_tx.try_send(Message::Pong(payload));
                        }
                        Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                        Some(Ok(Message::Binary(_))) => {
                            // Protocol only uses encrypted JSON text frames.
                        }
                        Some(Ok(Message::Text(text))) => {
                            let s = text.as_str();
                            if s == "pong" || s == "ping" {
                                continue;
                            }
                            let Ok(env) = serde_json::from_str::<EncryptedEnvelope>(s) else {
                                continue;
                            };
                            let token_clone = session_token.trim().to_string();
                            let exec_clone = Arc::clone(&executor);
                            let audit_clone = audit.clone();
                            let tx_clone = out_tx.clone();
                            let sem_clone = Arc::clone(&concurrency);
                            tokio::spawn(async move {
                                let Ok(_permit) = sem_clone.acquire_owned().await else {
                                    return;
                                };
                                handle_encrypted_command(
                                    &token_clone,
                                    env,
                                    exec_clone,
                                    audit_clone,
                                    tx_clone,
                                )
                                .await;
                            });
                        }
                    }
                }
            }
        }

        if connected_at.elapsed() >= STABLE_CONNECTION_THRESHOLD {
            backoff.reset();
        }
        if *stop_rx.borrow() {
            break;
        }
        on_state(ConnectionState::Disconnected {
            detail: disconnect_reason,
        });
        let delay = backoff.next_delay();
        tokio::select! {
            biased;
            _ = wait_for_stop(&mut stop_rx) => break,
            _ = tokio::time::sleep(delay) => {}
        }
    }

    on_state(ConnectionState::Stopped);
}

async fn wait_for_stop(stop_rx: &mut watch::Receiver<bool>) {
    while !*stop_rx.borrow() {
        if stop_rx.changed().await.is_err() {
            break;
        }
    }
}

fn classify_connect_error(err: &WsError) -> (bool, String) {
    if let WsError::Http(resp) = err {
        let code = resp.status().as_u16();
        return match code {
            401 => (
                true,
                "中转秘钥 RELAY_KEY 被拒绝（401），请核对设置与 Cloudflare Secret".into(),
            ),
            403 => (true, "中转鉴权被拒绝（403）".into()),
            503 => (
                false,
                "中转尚未配置 RELAY_KEY 或暂不可用（503），请检查 DEPLOY.md".into(),
            ),
            other => (false, format!("中转握手返回 HTTP {other}")),
        };
    }
    (false, format!("无法连接中转: {err}"))
}

async fn handle_encrypted_command(
    session_token: &str,
    env: EncryptedEnvelope,
    executor: Arc<dyn CommandExecutor>,
    audit: AuditLog,
    out_tx: mpsc::Sender<Message>,
) {
    let cid = env.cid.clone();
    let req_id = env.id.clone();

    let plain = match decrypt_envelope(session_token, &env) {
        Ok(p) => p,
        Err(_) => {
            audit.record(AuditRecord {
                ts: utc_timestamp_now(),
                id: req_id,
                op: "decrypt".into(),
                target: None,
                ok: false,
                error_code: Some("ERR_DECRYPT_FAILED".into()),
                ms: 0,
            });
            return;
        }
    };

    let req: CommandRequest = match serde_json::from_slice(&plain) {
        Ok(r) => r,
        Err(e) => {
            let resp = CommandResponse::err(req_id.clone(), ERR_INVALID_REQUEST, format!("指令 JSON 格式无效: {e}"));
            audit.record(AuditRecord {
                ts: utc_timestamp_now(),
                id: req_id,
                op: "invalid".into(),
                target: None,
                ok: false,
                error_code: Some(ERR_INVALID_REQUEST.into()),
                ms: 0,
            });
            send_encrypted_response(session_token, &resp, cid, &out_tx).await;
            return;
        }
    };

    if req.id != req_id {
        let resp = CommandResponse::err(
            req_id.clone(),
            ERR_INVALID_REQUEST,
            "信封 id 与解密后指令 id 不一致",
        );
        send_encrypted_response(session_token, &resp, cid, &out_tx).await;
        return;
    }

    let op_name = req.op.clone();
    let target_summary = sanitize_target_for_audit(&op_name, &req.params);
    let started = Instant::now();

    let resp = if !is_allowed_op(&op_name) {
        CommandResponse::err(
            req.id.clone(),
            ERR_UNSUPPORTED_OP,
            format!("安全策略禁止或未实现该指令: {op_name}"),
        )
    } else {
        let op_for_err = op_name.clone();
        let req_id_clone = req.id.clone();
        match tokio::task::spawn_blocking(move || executor.execute(req)).await {
            Ok(r) => r,
            Err(e) => CommandResponse::err(
                req_id_clone,
                ERR_EXEC_FAILED,
                format!("执行指令 {op_for_err} 线程异常: {e}"),
            ),
        }
    };

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let err_code = resp.error.as_ref().map(|e| e.code.clone());
    audit.record(AuditRecord {
        ts: utc_timestamp_now(),
        id: resp.id.clone(),
        op: op_name,
        target: target_summary,
        ok: resp.ok,
        error_code: err_code,
        ms: elapsed_ms,
    });

    send_encrypted_response(session_token, &resp, cid, &out_tx).await;
}

async fn send_encrypted_response(
    session_token: &str,
    resp: &CommandResponse,
    cid: Option<String>,
    out_tx: &mpsc::Sender<Message>,
) {
    let Ok(mut payload_bytes) = serde_json::to_vec(resp) else {
        return;
    };
    if payload_bytes.len() > MAX_PAYLOAD_BYTES {
        let err_resp = CommandResponse::err(
            resp.id.clone(),
            ERR_TOO_LARGE,
            format!("返回结果过大（{} 字节），超过 20 MiB 上限", payload_bytes.len()),
        );
        let Ok(err_bytes) = serde_json::to_vec(&err_resp) else {
            return;
        };
        payload_bytes = err_bytes;
    }

    let Ok(mut out_env) = encrypt_envelope(session_token, &resp.id, &payload_bytes) else {
        return;
    };
    out_env.cid = cid;
    if let Ok(json_text) = serde_json::to_string(&out_env) {
        let _ = out_tx.send(Message::Text(json_text.into())).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_ws_url_normalization_enforces_tls_except_loopback() {
        assert_eq!(
            build_relay_ws_url("https://relay.example.workers.dev", "agent").unwrap(),
            "wss://relay.example.workers.dev/ws?role=agent"
        );
        assert_eq!(
            build_relay_ws_url("relay.example.workers.dev/", "client").unwrap(),
            "wss://relay.example.workers.dev/ws?role=client"
        );
        assert_eq!(
            build_relay_ws_url("ws://127.0.0.1:8787", "agent").unwrap(),
            "ws://127.0.0.1:8787/ws?role=agent"
        );
        assert!(build_relay_ws_url("ws://remote.example.com", "agent").is_err());
        assert!(build_relay_ws_url("http://remote.example.com", "agent").is_err());
    }
}
