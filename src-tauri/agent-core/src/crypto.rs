use crate::protocol::EncryptedEnvelope;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const AUTH_HASH_PREFIX: &[u8] = b"muse-auth-v1:";
const E2EE_SALT: &[u8] = b"muse-e2ee-salt-v1";
const E2EE_INFO: &[u8] = b"muse-e2ee-aes256gcm-v1";

/// Generate a fresh 256-bit random session token (64 lowercase hex chars).
pub fn generate_session_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    Ok(hex_encode(&bytes))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn validate_session_token(token: &str) -> Result<(), String> {
    if token.len() < 32 || token.len() > 256 {
        return Err("会话令牌长度无效（需 32..=256 个字符）".into());
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("会话令牌包含非法字符".into());
    }
    Ok(())
}

pub fn validate_relay_key(key: &str) -> Result<(), String> {
    if key.len() < 16 || key.len() > 128 {
        return Err("中转秘钥 RELAY_KEY 长度需在 16..=128 个字符之间".into());
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("中转秘钥 RELAY_KEY 仅允许字母、数字、'-' 和 '_'".into());
    }
    Ok(())
}

pub fn format_pairing_token(relay_key: &str, session_token: &str) -> String {
    format!("{relay_key}.{session_token}")
}

pub fn parse_pairing_token(pairing: &str) -> Result<(String, String), String> {
    let trimmed = pairing.trim();
    let Some((relay_key, session_token)) = trimmed.split_once('.') else {
        return Err("配对令牌格式应为 <relay_key>.<session_token>".into());
    };
    if session_token.contains('.') {
        return Err("配对令牌包含多余的点号".into());
    }
    validate_relay_key(relay_key)?;
    validate_session_token(session_token)?;
    Ok((relay_key.to_string(), session_token.to_string()))
}

/// Derives the SHA-256 authentication hash sent to the relay.
/// Neither the Worker nor the Durable Object ever receives the raw session_token.
pub fn derive_auth_hash(session_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(AUTH_HASH_PREFIX);
    hasher.update(session_token.as_bytes());
    hex_encode(&hasher.finalize())
}

/// Derives the 32-byte AES-256-GCM encryption key via HKDF-SHA256.
pub fn derive_aes_key(session_token: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(E2EE_SALT), session_token.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(E2EE_INFO, &mut okm)
        .expect("HKDF output length 32 is valid for SHA-256");
    okm
}

pub fn encrypt_envelope(
    session_token: &str,
    req_id: &str,
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, String> {
    if req_id.is_empty() || req_id.len() > 128 {
        return Err("invalid req_id for envelope".into());
    }
    let key_bytes = derive_aes_key(session_token);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key_bytes));

    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: req_id.as_bytes(),
            },
        )
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    Ok(EncryptedEnvelope {
        v: 1,
        id: req_id.to_string(),
        n: B64.encode(nonce_bytes),
        c: B64.encode(ciphertext),
        cid: None,
    })
}

pub fn decrypt_envelope(session_token: &str, env: &EncryptedEnvelope) -> Result<Vec<u8>, String> {
    if env.v != 1 {
        return Err(format!("unsupported envelope version: {}", env.v));
    }
    if env.id.is_empty() || env.id.len() > 128 {
        return Err("invalid envelope id".into());
    }
    let nonce_vec = B64
        .decode(env.n.as_bytes())
        .map_err(|_| "invalid base64 nonce".to_string())?;
    if nonce_vec.len() != 12 {
        return Err("invalid nonce length".into());
    }
    let ciphertext = B64
        .decode(env.c.as_bytes())
        .map_err(|_| "invalid base64 ciphertext".to_string())?;

    let key_bytes = derive_aes_key(session_token);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key_bytes));
    let nonce = Nonce::from_slice(&nonce_vec);

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad: env.id.as_bytes(),
            },
        )
        .map_err(|_| "decryption or authentication tag verification failed".to_string())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Mask a token safely by Unicode characters (never slice UTF-8 bytes blindly).
pub fn mask_token(token: &str) -> String {
    let tail: String = token
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if tail.is_empty() {
        "（未生成）".into()
    } else {
        format!("…{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_token_generation_and_auth_hash() {
        let t1 = generate_session_token().unwrap();
        let t2 = generate_session_token().unwrap();
        assert_eq!(t1.len(), 64);
        assert_ne!(t1, t2);
        assert!(validate_session_token(&t1).is_ok());
        assert_eq!(derive_auth_hash(&t1).len(), 64);
        assert_ne!(derive_auth_hash(&t1), derive_auth_hash(&t2));
    }

    #[test]
    fn e2ee_roundtrip_and_tamper_detection() {
        let token = generate_session_token().unwrap();
        let other = generate_session_token().unwrap();
        let plain = br#"{"id":"req-1","op":"window_maximize","params":{}}"#;
        let mut env = encrypt_envelope(&token, "req-1", plain).unwrap();

        let dec = decrypt_envelope(&token, &env).unwrap();
        assert_eq!(dec, plain);

        // Wrong token fails
        assert!(decrypt_envelope(&other, &env).is_err());

        // Tampered AAD (req_id mismatch) fails
        let mut wrong_id = env.clone();
        wrong_id.id = "req-2".into();
        assert!(decrypt_envelope(&token, &wrong_id).is_err());

        // Tampered ciphertext fails
        let mut raw_c = B64.decode(&env.c).unwrap();
        raw_c[0] ^= 0xff;
        env.c = B64.encode(raw_c);
        assert!(decrypt_envelope(&token, &env).is_err());
    }

    #[test]
    fn relay_key_and_pairing_validation() {
        assert!(validate_relay_key("short").is_err());
        assert!(validate_relay_key("bad:colon_key_123456").is_err());
        let rk = "RelayKey_0123456789_abcd";
        let st = generate_session_token().unwrap();
        let paired = format_pairing_token(rk, &st);
        let (parsed_rk, parsed_st) = parse_pairing_token(&paired).unwrap();
        assert_eq!(parsed_rk, rk);
        assert_eq!(parsed_st, st);
    }

    #[test]
    fn mask_token_is_utf8_safe() {
        assert_eq!(mask_token("abcdef1234"), "…1234");
        assert_eq!(mask_token("ab"), "…ab");
        assert_eq!(mask_token(""), "（未生成）");
        assert_eq!(mask_token("密钥测试"), "…密钥测试");
    }
}
