//! Linux E2E test harness binary connecting real Rust E2EE WebSocket agent logic
//! (`run_relay_loop`, `PathSandboxPolicy`, `AuditLog`) to a local test relay.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use muse_agent_core::audit::AuditLog;
use muse_agent_core::channel::{run_relay_loop, CommandExecutor, ConnectionState};
use muse_agent_core::protocol::{
    CommandRequest, CommandResponse, ERR_APP_FORBIDDEN, ERR_PATH_FORBIDDEN, ERR_PATH_NOT_FOUND,
};
use muse_agent_core::sandbox::{validate_launch_app, PathSandboxPolicy};
use serde_json::json;
use std::io::BufRead;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;

// Valid 1x1 red PNG (69 bytes)
const TINY_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
    0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
    0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
    0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
    0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

struct MockWin32Harness {
    policy: PathSandboxPolicy,
}

impl CommandExecutor for MockWin32Harness {
    fn execute(&self, req: CommandRequest) -> CommandResponse {
        match req.op.as_str() {
            "window_maximize" => CommandResponse::ok(
                req.id,
                json!({ "hwnd": 1001, "state": "maximized", "harness": true }),
            ),
            "screenshot" => CommandResponse::ok(
                req.id,
                json!({
                    "width": 1,
                    "height": 1,
                    "format": "png",
                    "image_base64": B64.encode(TINY_PNG),
                }),
            ),
            "keyboard_type" => {
                let text = req.params.get("text").and_then(|v| v.as_str()).unwrap_or("");
                CommandResponse::ok(req.id, json!({ "typed_chars": text.chars().count() }))
            }
            "launch_app" => {
                let target = req.params.get("target").and_then(|v| v.as_str()).unwrap_or("");
                match validate_launch_app(target, &[]) {
                    Ok(()) => CommandResponse::ok(req.id, json!({ "launched": target })),
                    Err(e) => CommandResponse::err(req.id, ERR_APP_FORBIDDEN, e),
                }
            }
            "fs_write_text" | "fs_read_text" | "fs_list_dir" => {
                let path = req.params.get("path").and_then(|v| v.as_str()).unwrap_or("");
                match self.policy.validate_raw_windows_path(path) {
                    Ok(clean) => {
                        if req.op == "fs_read_text" {
                            CommandResponse::err(req.id, ERR_PATH_NOT_FOUND, format!("mock not found: {clean}"))
                        } else {
                            CommandResponse::ok(req.id, json!({ "validated_path": clean }))
                        }
                    }
                    Err(e) => CommandResponse::err(req.id, ERR_PATH_FORBIDDEN, e),
                }
            }
            "system_info" => CommandResponse::ok(
                req.id,
                json!({
                    "battery_percent": 95,
                    "charging_watts": 0.0,
                    "cpu_percent": 12.5,
                    "memory_percent": 40.0,
                    "foreground_title": "[Harness]"
                }),
            ),
            other => CommandResponse::ok(req.id, json!({ "op": other, "mock": true })),
        }
    }
}

fn spawn_session(
    rt: &tokio::runtime::Runtime,
    relay_url: String,
    relay_key: String,
    session_token: String,
    audit: AuditLog,
    executor: Arc<dyn CommandExecutor>,
) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = rt.spawn(async move {
        run_relay_loop(
            relay_url,
            relay_key,
            session_token,
            executor,
            audit,
            stop_rx,
            Arc::new(|state| {
                if let ConnectionState::Connected = state {
                    println!("STATE:CONNECTED");
                } else if let ConnectionState::Stopped = state {
                    println!("STATE:STOPPED");
                } else if let ConnectionState::AuthError { detail } = state {
                    println!("STATE:AUTH_ERROR:{detail}");
                }
            }),
        )
        .await;
    });
    (stop_tx, handle)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: e2e_agent <relay_url> <relay_key> <session_token> <audit_dir>");
        std::process::exit(2);
    }
    let relay_url = args[1].clone();
    let relay_key = args[2].clone();
    let mut session_token = args[3].clone();
    let audit_dir = PathBuf::from(&args[4]);

    let policy = PathSandboxPolicy::new(
        "C:\\Users\\Alice",
        Some(&PathBuf::from("C:\\Users\\Alice\\AppData\\Roaming\\ai.muse.forwindows")),
        Some(&PathBuf::from("C:\\Users\\Alice\\AppData\\Roaming\\ai.muse.forwindows")),
    );
    let executor: Arc<dyn CommandExecutor> = Arc::new(MockWin32Harness { policy });
    let audit = AuditLog::new(&audit_dir);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (mut stop_tx, mut task) = spawn_session(
        &rt,
        relay_url.clone(),
        relay_key.clone(),
        session_token.clone(),
        audit.clone(),
        Arc::clone(&executor),
    );
    let mut running = true;

    let stdin = std::io::stdin();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let cmd = line.trim();
        if cmd == "stop" {
            if running {
                let _ = stop_tx.send(true);
                let _ = rt.block_on(&mut task);
                running = false;
                println!("ACK:STOPPED");
            }
        } else if cmd == "start" {
            if !running {
                let pair = spawn_session(
                    &rt,
                    relay_url.clone(),
                    relay_key.clone(),
                    session_token.clone(),
                    audit.clone(),
                    Arc::clone(&executor),
                );
                stop_tx = pair.0;
                task = pair.1;
                running = true;
                println!("ACK:STARTED");
            }
        } else if let Some(new_tok) = cmd.strip_prefix("rotate ") {
            if running {
                let _ = stop_tx.send(true);
                let _ = rt.block_on(&mut task);
            }
            session_token = new_tok.trim().to_string();
            let pair = spawn_session(
                &rt,
                relay_url.clone(),
                relay_key.clone(),
                session_token.clone(),
                audit.clone(),
                Arc::clone(&executor),
            );
            stop_tx = pair.0;
            task = pair.1;
            running = true;
            println!("ACK:ROTATED");
        } else if cmd == "quit" {
            if running {
                let _ = stop_tx.send(true);
                let _ = rt.block_on(&mut task);
            }
            break;
        }
    }
}
