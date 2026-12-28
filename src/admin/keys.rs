//! Admin access-key generation/parsing and TOTP enrollment bundles.
//!
//! K1 (`zyl_adm_<8 hex>_<32 random bytes base64url>`) is shown once and
//! stored only as an Argon2id hash. K2 is the TOTP secret, encrypted by the
//! caller with `Crypto::encrypt_admin_totp` before touching the database.

use anyhow::{anyhow, Result};
use uuid::Uuid;

use crate::admin::totp;
use crate::auth::password::{hash_password, verify_password};
use crate::auth::tokens::random_token;

const ACCESS_KEY_PREFIX: &str = "zyl_adm_";
const ACCESS_KEY_SECRET_BYTES: usize = 32;
const MAX_ACCESS_KEY_LEN: usize = 256;

#[derive(Debug, Clone)]
pub struct GeneratedAdminBundle {
    pub admin_id: Uuid,
    pub prefix: String,
    pub access_key: String,
    pub access_key_hash: String,
    pub totp_secret: String,
    pub otpauth_uri: String,
}

/// Parses `zyl_adm_<prefix>_<secret>` and returns `(prefix, full_key)`.
pub fn parse_access_key(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_ACCESS_KEY_LEN {
        return None;
    }
    let rest = trimmed.strip_prefix(ACCESS_KEY_PREFIX)?;
    let (prefix, secret) = rest.split_once('_')?;
    if !(8..=16).contains(&prefix.len())
        || !prefix.bytes().all(|byte| byte.is_ascii_hexdigit())
        || secret.len() < 32
        || secret.len() > 200
    {
        return None;
    }
    Some((prefix.to_ascii_lowercase(), trimmed.to_string()))
}

pub fn hash_access_key(access_key: &str) -> Result<String> {
    hash_password(access_key)
}

pub fn verify_access_key(hash: &str, access_key: &str) -> bool {
    if access_key.len() > MAX_ACCESS_KEY_LEN {
        return false;
    }
    verify_password(hash, access_key)
}

/// Generates a complete enrollment bundle. Callers persist only the prefix,
/// hash and encrypted TOTP secret; the plaintext bundle is returned once.
pub fn generate_admin_bundle(label: &str) -> Result<GeneratedAdminBundle> {
    let admin_id = Uuid::new_v4();
    let mut prefix_bytes = [0_u8; 4];
    getrandom::getrandom(&mut prefix_bytes).map_err(|error| anyhow!("entropia: {error}"))?;
    let prefix = hex::encode(prefix_bytes);
    let secret = random_token("", ACCESS_KEY_SECRET_BYTES)?;
    let access_key = format!("{ACCESS_KEY_PREFIX}{prefix}_{secret}");
    let access_key_hash = hash_access_key(&access_key)?;
    let totp_secret =
        totp::generate_totp_secret().map_err(|error| anyhow!("segredo TOTP: {error}"))?;
    let otpauth_uri = totp::otpauth_uri(label, &totp_secret);
    Ok(GeneratedAdminBundle {
        admin_id,
        prefix,
        access_key,
        access_key_hash,
        totp_secret,
        otpauth_uri,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_key_round_trips_and_rejects_malformed_values() {
        let bundle = generate_admin_bundle("Owner").unwrap();
        assert_eq!(bundle.prefix.len(), 8);
        assert!(bundle.access_key.starts_with("zyl_adm_"));
        assert!(bundle
            .access_key
            .starts_with(&format!("zyl_adm_{}_", bundle.prefix)));
        let (prefix, full) = parse_access_key(&bundle.access_key).unwrap();
        assert_eq!(prefix, bundle.prefix);
        assert_eq!(full, bundle.access_key);
        assert!(verify_access_key(
            &bundle.access_key_hash,
            &bundle.access_key
        ));
        assert!(!verify_access_key(
            &bundle.access_key_hash,
            "zyl_adm_00000000_wrongwrongwrongwrongwrongwrongwrongwrong"
        ));
        assert!(
            parse_access_key("zyl_sk_00000000_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_none()
        );
        assert!(parse_access_key("zyl_adm_xyz_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_none());
        assert!(parse_access_key("zyl_adm_00000000_short").is_none());
        assert!(bundle
            .otpauth_uri
            .starts_with("otpauth://totp/ZylaraAI:Owner?"));
    }

    #[test]
    fn generated_bundles_are_unique_and_totp_secret_decodes() {
        let first = generate_admin_bundle("Owner").unwrap();
        let second = generate_admin_bundle("Owner").unwrap();
        assert_ne!(first.admin_id, second.admin_id);
        assert_ne!(first.prefix, second.prefix);
        assert_ne!(first.access_key, second.access_key);
        assert_ne!(first.totp_secret, second.totp_secret);
        assert_eq!(totp::base32_decode(&first.totp_secret).unwrap().len(), 20);
    }
}
