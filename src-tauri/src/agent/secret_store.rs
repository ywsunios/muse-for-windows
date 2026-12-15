//! 本机凭据安全存储（仅在用户数据目录，不进安装目录）。
//!
//! Windows 上使用 DPAPI (`CryptProtectData` / `CryptUnprotectData`) 按当前 Windows 用户加密：
//! - `agent-token.dpapi`：256-bit 随机 `session_token`
//! - `relay-key.dpapi`：中转共享秘钥 `RELAY_KEY`
//! 并自动把早期 v0.1.1 遗留的明文 `agent-token.txt` 迁移为 DPAPI 加密后删除原明文文件。

use muse_agent_core::crypto::{generate_session_token, validate_relay_key, validate_session_token};
use std::fs;
use std::path::{Path, PathBuf};

const LEGACY_TOKEN_FILE: &str = "agent-token.txt";
const DPAPI_TOKEN_FILE: &str = "agent-token.dpapi";
const DPAPI_RELAY_KEY_FILE: &str = "relay-key.dpapi";

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("dpapi.tmp");
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(windows)]
mod platform {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    struct LocalMemGuard(*mut u8);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0 as *mut core::ffi::c_void)));
                }
            }
        }
    }

    pub fn protect(plain: &[u8]) -> std::io::Result<Vec<u8>> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plain.len() as u32,
            pbData: plain.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptProtectData(
                &in_blob,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, format!("DPAPI 加密失败: {e}")))?;

        let _guard = LocalMemGuard(out_blob.pbData);
        let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        Ok(slice.to_vec())
    }

    pub fn unprotect(cipher: &[u8]) -> std::io::Result<Vec<u8>> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: cipher.len() as u32,
            pbData: cipher.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, format!("DPAPI 解密失败: {e}")))?;

        let _guard = LocalMemGuard(out_blob.pbData);
        let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
        Ok(slice.to_vec())
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn protect(plain: &[u8]) -> std::io::Result<Vec<u8>> {
        Ok(plain.to_vec())
    }

    pub fn unprotect(cipher: &[u8]) -> std::io::Result<Vec<u8>> {
        Ok(cipher.to_vec())
    }
}

fn save_protected_string(path: &Path, secret: &str) -> std::io::Result<()> {
    let cipher = platform::protect(secret.as_bytes())?;
    atomic_write(path, &cipher)
}

fn load_protected_string(path: &Path) -> std::io::Result<Option<String>> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let plain = platform::unprotect(&bytes)?;
    let s = String::from_utf8(plain)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(s.trim().to_string()))
}

fn dpapi_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DPAPI_TOKEN_FILE)
}

fn legacy_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LEGACY_TOKEN_FILE)
}

fn relay_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DPAPI_RELAY_KEY_FILE)
}

pub fn load_or_create_session_token(data_dir: &Path) -> std::io::Result<String> {
    let dpapi_path = dpapi_token_path(data_dir);
    let legacy_path = legacy_token_path(data_dir);

    if let Ok(Some(existing)) = load_protected_string(&dpapi_path) {
        if validate_session_token(&existing).is_ok() {
            if legacy_path.exists() {
                let _ = fs::remove_file(&legacy_path);
            }
            return Ok(existing);
        }
    }

    if let Ok(legacy_raw) = fs::read_to_string(&legacy_path) {
        let trimmed = legacy_raw.trim().to_string();
        if validate_session_token(&trimmed).is_ok() {
            save_protected_string(&dpapi_path, &trimmed)?;
            let _ = fs::remove_file(&legacy_path);
            return Ok(trimmed);
        }
    }

    write_new_session_token(data_dir)
}

pub fn write_new_session_token(data_dir: &Path) -> std::io::Result<String> {
    let token = generate_session_token()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    save_protected_string(&dpapi_token_path(data_dir), &token)?;
    let legacy = legacy_token_path(data_dir);
    if legacy.exists() {
        let _ = fs::remove_file(&legacy);
    }
    Ok(token)
}

pub fn load_relay_key(data_dir: &Path) -> Option<String> {
    let key = load_protected_string(&relay_key_path(data_dir)).ok()??;
    if validate_relay_key(&key).is_ok() {
        Some(key)
    } else {
        None
    }
}

pub fn save_relay_key(data_dir: &Path, key: &str) -> Result<(), String> {
    let trimmed = key.trim();
    let path = relay_key_path(data_dir);
    if trimmed.is_empty() {
        if path.exists() {
            fs::remove_file(&path).map_err(|e| format!("清除中转秘钥失败: {e}"))?;
        }
        return Ok(());
    }
    validate_relay_key(trimmed)?;
    save_protected_string(&path, trimmed).map_err(|e| format!("保存中转秘钥失败: {e}"))
}
