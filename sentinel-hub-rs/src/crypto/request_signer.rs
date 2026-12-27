use crate::crypto::ed25519;
use crate::crypto::sha256_hex;
use axum::http::HeaderMap;
use ring::signature::Ed25519KeyPair;
use std::collections::HashMap;

pub const REQUEST_DOMAIN: &str = "YUNQISENTINEL-REQ-V1";

pub const HEADER_KEY_ID: &str = "X-YS-KeyId";
pub const HEADER_TIMESTAMP: &str = "X-YS-Timestamp";
pub const HEADER_NONCE: &str = "X-YS-Nonce";
pub const HEADER_BODY_SHA256: &str = "X-YS-Body-SHA256";
pub const HEADER_SIGNATURE: &str = "X-YS-Signature";

#[derive(Debug, Clone)]
pub struct SignedHeaders {
    pub key_id: String,
    pub timestamp_sec: i64,
    pub nonce: String,
    pub body_sha256_hex: String,
    pub signature: String,
}

impl SignedHeaders {
    pub fn from_header_map(headers: &HeaderMap) -> Option<Self> {
        let get = |name: &str| -> Option<String> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let key_id = get(HEADER_KEY_ID)?;
        let ts_raw = get(HEADER_TIMESTAMP)?;
        let nonce = get(HEADER_NONCE)?;
        let body_sha = get(HEADER_BODY_SHA256)?;
        let signature = get(HEADER_SIGNATURE)?;
        let timestamp_sec = ts_raw.parse::<i64>().ok()?;
        Some(Self {
            key_id,
            timestamp_sec,
            nonce,
            body_sha256_hex: body_sha.to_ascii_lowercase(),
            signature,
        })
    }

    pub fn to_map(&self) -> HashMap<String, String> {
        let mut m = HashMap::with_capacity(5);
        m.insert(HEADER_KEY_ID.to_string(), self.key_id.clone());
        m.insert(HEADER_TIMESTAMP.to_string(), self.timestamp_sec.to_string());
        m.insert(HEADER_NONCE.to_string(), self.nonce.clone());
        m.insert(HEADER_BODY_SHA256.to_string(), self.body_sha256_hex.clone());
        m.insert(HEADER_SIGNATURE.to_string(), self.signature.clone());
        m
    }
}

pub fn build_canonical_request(
    method: &str,
    path: &str,
    key_id: &str,
    timestamp_sec: i64,
    nonce: &str,
    body_sha256_hex: &str,
) -> Result<String, String> {
    let norm_method = require_single_line(method, "method")?.to_ascii_uppercase();
    let norm_path = require_single_line(path, "path")?;
    let norm_key_id = require_single_line(key_id, "keyId")?;
    let norm_nonce = require_single_line(nonce, "nonce")?;
    let norm_body_sha = require_single_line(body_sha256_hex, "bodySha256Hex")?.to_ascii_lowercase();

    Ok(format!(
        "{REQUEST_DOMAIN}\n{norm_method}\n{norm_path}\n{norm_key_id}\n{timestamp_sec}\n{norm_nonce}\n{norm_body_sha}"
    ))
}

pub fn sign_request(
    key_pair: &Ed25519KeyPair,
    key_id: &str,
    method: &str,
    path: &str,
    body: &[u8],
    timestamp_sec: i64,
    nonce: String,
) -> Result<SignedHeaders, String> {
    let body_sha256_hex = sha256_hex(body);
    let canonical =
        build_canonical_request(method, path, key_id, timestamp_sec, &nonce, &body_sha256_hex)?;
    let signature = ed25519::sign(key_pair, REQUEST_DOMAIN, canonical.as_bytes())?;
    Ok(SignedHeaders {
        key_id: key_id.to_string(),
        timestamp_sec,
        nonce,
        body_sha256_hex,
        signature,
    })
}

fn require_single_line<'a>(val: &'a str, field: &str) -> Result<&'a str, String> {
    if val.is_empty() {
        return Err(format!("{field} must not be null or empty"));
    }
    if val.contains(['\n', '\r', '\0']) {
        return Err(format!("{field} must not contain CR, LF, or NUL"));
    }
    Ok(val)
}
