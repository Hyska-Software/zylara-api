//! RFC 6238 TOTP (SHA-1, 6 digits, 30-second steps) and RFC 4648 base32.
//!
//! The secret is stored encrypted by `Crypto`; this module only handles the
//! short-lived verification code and replay protection via the previous step.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

pub const TOTP_DIGITS: u32 = 6;
pub const TOTP_PERIOD_SECS: i64 = 30;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            let index = ((buffer >> (bits - 5)) & 31) as usize;
            out.push(BASE32_ALPHABET[index] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 31) as usize;
        out.push(BASE32_ALPHABET[index] as char);
    }
    out
}

pub fn base32_decode(raw: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in raw.chars() {
        if ch == '=' || ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        let value = match ch.to_ascii_uppercase() {
            'A'..='Z' => ch.to_ascii_uppercase() as u32 - 'A' as u32,
            '2'..='7' => ch.to_ascii_uppercase() as u32 - '2' as u32 + 26,
            _ => return Err("segredo TOTP não é base32 válido".into()),
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            out.push(((buffer >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    if bits > 0 && (buffer & ((1 << bits) - 1)) != 0 {
        return Err("segredo TOTP com bits de preenchimento inválidos".into());
    }
    if out.is_empty() {
        return Err("segredo TOTP vazio".into());
    }
    Ok(out)
}

/// 20 random bytes (160 bits), the RFC 4226 recommended key length.
pub fn generate_totp_secret() -> Result<String, String> {
    let mut bytes = [0_u8; 20];
    getrandom::getrandom(&mut bytes).map_err(|error| format!("entropia: {error}"))?;
    Ok(base32_encode(&bytes))
}

pub fn current_step(now: DateTime<Utc>) -> i64 {
    now.timestamp().div_euclid(TOTP_PERIOD_SECS)
}

pub fn totp_at(secret: &str, step: i64) -> Result<String, String> {
    let key = base32_decode(secret)?;
    let counter = (step.max(0) as u64).to_be_bytes();
    let mut mac = <HmacSha1 as Mac>::new_from_slice(&key).map_err(|_| "chave TOTP inválida")?;
    mac.update(&counter);
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10_u32.pow(TOTP_DIGITS);
    Ok(format!(
        "{:0width$}",
        binary % modulo,
        width = TOTP_DIGITS as usize
    ))
}

/// Returns the accepted step when `code` matches TOTP at `now` within ±1 step
/// and is strictly newer than `last_step`. Accepting only a newer step blocks
/// replay even when two logins race with the same code.
pub fn verify_totp(secret: &str, code: &str, now: DateTime<Utc>, last_step: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let now_step = current_step(now);
    let mut accepted: Option<i64> = None;
    for delta in [-1_i64, 0, 1] {
        let step = now_step.saturating_add(delta);
        if step <= last_step || step < 0 {
            continue;
        }
        let Ok(expected) = totp_at(secret, step) else {
            continue;
        };
        if crate::auth::constant_time_eq(&expected, code) {
            accepted = Some(accepted.map_or(step, |previous| previous.max(step)));
        }
    }
    accepted
}

pub fn otpauth_uri(label: &str, secret: &str) -> String {
    let encoded_label =
        percent_encoding::utf8_percent_encode(label.trim(), percent_encoding::NON_ALPHANUMERIC);
    format!(
        "otpauth://totp/ZylaraAI:{encoded_label}?secret={secret}&issuer=ZylaraAI&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    // RFC 6238 Appendix B uses the ASCII secret "12345678901234567890".
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn base32_round_trips_and_rejects_invalid_input() {
        let secret = "12345678901234567890".as_bytes();
        let encoded = base32_encode(secret);
        assert_eq!(encoded, RFC_SECRET);
        assert_eq!(base32_decode(&encoded).unwrap(), secret);
        assert_eq!(
            base32_decode("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(),
            secret
        );
        assert!(base32_decode("not-base32-1!").is_err());
        assert!(base32_decode("").is_err());
    }

    #[test]
    fn matches_rfc_6238_sha1_vectors_truncated_to_six_digits() {
        let vectors = [
            (59_i64, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ];
        for (unix_secs, expected) in vectors {
            let step = unix_secs.div_euclid(TOTP_PERIOD_SECS);
            assert_eq!(
                totp_at(RFC_SECRET, step).unwrap(),
                expected,
                "t={unix_secs}"
            );
        }
    }

    #[test]
    fn verify_accepts_window_but_rejects_replayed_or_older_steps() {
        let now = Utc.timestamp_opt(1_111_111_109, 0).single().unwrap();
        let step = current_step(now);
        let current = totp_at(RFC_SECRET, step).unwrap();
        assert_eq!(verify_totp(RFC_SECRET, &current, now, 0), Some(step));
        assert_eq!(verify_totp(RFC_SECRET, &current, now, step), None);
        let next = totp_at(RFC_SECRET, step + 1).unwrap();
        assert_eq!(verify_totp(RFC_SECRET, &next, now, step), Some(step + 1));
        let previous = totp_at(RFC_SECRET, step - 1).unwrap();
        assert_eq!(verify_totp(RFC_SECRET, &previous, now, 0), Some(step - 1));
        assert_eq!(verify_totp(RFC_SECRET, "12345", now, 0), None);
        assert_eq!(verify_totp(RFC_SECRET, "abcdef", now, 0), None);
    }

    #[test]
    fn generated_secret_is_base32_and_uri_encodes_label() {
        let secret = generate_totp_secret().unwrap();
        assert_eq!(secret.len(), 32);
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);
        let uri = otpauth_uri("Owner & Ops", &secret);
        assert!(uri.starts_with("otpauth://totp/ZylaraAI:Owner%20%26%20Ops?secret="));
        assert!(uri.contains("issuer=ZylaraAI"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
    }
}
