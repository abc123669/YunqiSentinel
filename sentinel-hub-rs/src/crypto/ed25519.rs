use crate::config::set_owner_only_permissions;
use crate::crypto::sha256_hex;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2::{derive as pbkdf2_derive, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::fs;
use std::num::NonZeroU32;
use std::path::Path;
use zeroize::Zeroize;

pub const ALGORITHM: &str = "Ed25519";
const KDF_ALGORITHM: &str = "PBKDF2WithHmacSHA256";
const CIPHER_ALGORITHM: &str = "AES/GCM/NoPadding";
const KEYFILE_VERSION: i32 = 1;
const DEFAULT_KDF_ITERATIONS: u32 = 210_000;
const MIN_KDF_ITERATIONS: u32 = 10_000;
pub const MAX_KDF_ITERATIONS: u32 = 2_000_000;
const SALT_BYTES: usize = 16;
const GCM_IV_BYTES: usize = 12;
const ED25519_SIG_BYTES: usize = 64;
const ED25519_RAW_PUB_BYTES: usize = 32;

/// RFC 8410 X.509 SubjectPublicKeyInfo ASN.1 DER header for OID 1.3.101.112 (id-Ed25519).
const X509_ED25519_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const X509_ED25519_LEN: usize = 44;

/// RFC 8410 PKCS#8 v1 ASN.1 DER header for OID 1.3.101.112 (id-Ed25519) + 32-byte seed.
const PKCS8_V1_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
    0x20,
];

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedKeyFile {
    version: i32,
    algorithm: String,
    kdf: String,
    kdf_iterations: u32,
    cipher: String,
    salt_base64_url: String,
    iv_base64_url: String,
    public_key_base64: String,
    encrypted_private_key_base64_url: String,
}

pub struct LoadedKeyPair {
    pub key_id: String,
    pub key_pair: Ed25519KeyPair,
    pub raw_public_key: [u8; 32],
    pub public_key_base64: String,
    pub newly_generated: bool,
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; len];
    rng.fill(&mut buf).expect("CSPRNG failure");
    buf
}

pub fn random_nonce_b64url(byte_len: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(byte_len))
}

pub fn encode_public_key_base64(raw_pub: &[u8; 32]) -> String {
    let mut x509 = [0u8; X509_ED25519_LEN];
    x509[..12].copy_from_slice(&X509_ED25519_PREFIX);
    x509[12..].copy_from_slice(raw_pub);
    URL_SAFE_NO_PAD.encode(x509)
}

pub fn decode_public_key_base64(encoded: &str) -> Result<[u8; 32], String> {
    let cleaned = encoded.trim();
    if cleaned.is_empty() {
        return Err("Encoded public key must not be blank".to_string());
    }
    let bytes = if cleaned.contains('+') || cleaned.contains('/') {
        STANDARD
            .decode(cleaned)
            .map_err(|_| "Invalid Base64 public key encoding".to_string())?
    } else if cleaned.contains('=') {
        URL_SAFE
            .decode(cleaned)
            .map_err(|_| "Invalid Base64URL public key encoding".to_string())?
    } else {
        URL_SAFE_NO_PAD
            .decode(cleaned)
            .map_err(|_| "Invalid Base64URL public key encoding".to_string())?
    };

    if bytes.len() == X509_ED25519_LEN {
        if bytes[..12] != X509_ED25519_PREFIX {
            return Err("Invalid Ed25519 X.509 DER header".to_string());
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&bytes[12..]);
        Ok(raw)
    } else if bytes.len() == ED25519_RAW_PUB_BYTES {
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&bytes);
        Ok(raw)
    } else {
        Err(format!("Unexpected Ed25519 public key length: {}", bytes.len()))
    }
}

pub fn derive_key_id(raw_pub: &[u8; 32], prefix: &str) -> Result<String, String> {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return Err("Key ID prefix must not be blank".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(format!("Invalid character in key ID prefix: {trimmed}"));
    }
    let hex_hash = sha256_hex(raw_pub);
    Ok(format!("{trimmed}_{}", &hex_hash[..16]))
}

pub fn sign(key_pair: &Ed25519KeyPair, domain: &str, payload: &[u8]) -> Result<String, String> {
    if domain.is_empty() || domain.contains('\0') {
        return Err("Signature domain must not be empty or contain NUL".to_string());
    }
    let mut msg = Vec::with_capacity(domain.len() + 1 + payload.len());
    msg.extend_from_slice(domain.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload);
    let sig = key_pair.sign(&msg);
    Ok(URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

pub fn verify(raw_pub: &[u8; 32], domain: &str, payload: &[u8], sig_b64url: &str) -> bool {
    if domain.is_empty() || domain.contains('\0') || sig_b64url.trim().is_empty() {
        return false;
    }
    let trimmed = sig_b64url.trim();
    let sig_bytes = match if trimmed.contains('=') {
        URL_SAFE.decode(trimmed)
    } else {
        URL_SAFE_NO_PAD.decode(trimmed)
    } {
        Ok(b) => b,
        Err(_) => return false,
    };
    if sig_bytes.len() != ED25519_SIG_BYTES {
        return false;
    }
    let mut msg = Vec::with_capacity(domain.len() + 1 + payload.len());
    msg.extend_from_slice(domain.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload);
    let verifier = UnparsedPublicKey::new(&ED25519, raw_pub);
    verifier.verify(&msg, &sig_bytes).is_ok()
}

pub fn generate_seed_and_keypair() -> Result<([u8; 32], Ed25519KeyPair, [u8; 32]), String> {
    let rng = SystemRandom::new();
    let mut seed = [0u8; 32];
    rng.fill(&mut seed)
        .map_err(|_| "Failed to generate Ed25519 seed".to_string())?;
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| "Failed to construct Ed25519 key pair".to_string())?;
    let mut raw_pub = [0u8; 32];
    raw_pub.copy_from_slice(kp.public_key().as_ref());
    Ok((seed, kp, raw_pub))
}

pub fn save_encrypted_seed(
    file: &Path,
    seed: &[u8; 32],
    raw_pub: &[u8; 32],
    passphrase: &str,
) -> Result<(), String> {
    if passphrase.is_empty() {
        return Err("Passphrase must not be empty".to_string());
    }
    let public_key_base64 = encode_public_key_base64(raw_pub);

    // Exact Java-compatible RFC 8410 PKCS#8 v1 DER encoding (48 bytes)
    let mut pkcs8 = [0u8; 48];
    pkcs8[..16].copy_from_slice(&PKCS8_V1_ED25519_PREFIX);
    pkcs8[16..].copy_from_slice(seed);

    let salt = random_bytes(SALT_BYTES);
    let iv = random_bytes(GCM_IV_BYTES);
    let mut aes_key = derive_aes_key(passphrase.as_bytes(), &salt, DEFAULT_KDF_ITERATIONS);

    let aad_str = build_keyfile_aad(
        KEYFILE_VERSION,
        ALGORITHM,
        KDF_ALGORITHM,
        DEFAULT_KDF_ITERATIONS,
        &public_key_base64,
    );

    let mut in_out = pkcs8.to_vec();
    pkcs8.zeroize();

    let unbound = UnboundKey::new(&AES_256_GCM, &aes_key)
        .map_err(|_| "Failed to initialize AES-256-GCM key".to_string())?;
    aes_key.zeroize();

    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&iv)
        .map_err(|_| "Invalid GCM nonce length".to_string())?;
    key.seal_in_place_append_tag(nonce, Aad::from(aad_str.as_bytes()), &mut in_out)
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    let record = EncryptedKeyFile {
        version: KEYFILE_VERSION,
        algorithm: ALGORITHM.to_string(),
        kdf: KDF_ALGORITHM.to_string(),
        kdf_iterations: DEFAULT_KDF_ITERATIONS,
        cipher: CIPHER_ALGORITHM.to_string(),
        salt_base64_url: URL_SAFE_NO_PAD.encode(&salt),
        iv_base64_url: URL_SAFE_NO_PAD.encode(&iv),
        public_key_base64,
        encrypted_private_key_base64_url: URL_SAFE_NO_PAD.encode(&in_out),
    };
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&record)
            .map_err(|e| format!("Failed serializing keyfile: {e}"))?
    );

    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating keyfile dir: {e}"))?;
    }
    let tmp_name = format!(".ys-key-{}.tmp", random_nonce_b64url(8));
    let tmp = file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);
    fs::write(&tmp, &json).map_err(|e| format!("Failed writing temp keyfile: {e}"))?;
    set_owner_only_permissions(&tmp);
    fs::rename(&tmp, file).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed renaming temp keyfile: {e}")
    })?;
    set_owner_only_permissions(file);
    Ok(())
}

pub fn load_encrypted_keypair(
    file: &Path,
    passphrase: &str,
) -> Result<(Ed25519KeyPair, [u8; 32], String), String> {
    if passphrase.is_empty() {
        return Err("Passphrase must not be empty".to_string());
    }
    let json = fs::read_to_string(file)
        .map_err(|e| format!("Failed reading encrypted key file {}: {e}", file.display()))?;
    let record: EncryptedKeyFile = serde_json::from_str(&json)
        .map_err(|e| format!("Failed parsing encrypted key file {}: {e}", file.display()))?;

    if record.version != KEYFILE_VERSION
        || record.algorithm != ALGORITHM
        || record.kdf != KDF_ALGORITHM
        || record.cipher != CIPHER_ALGORITHM
    {
        return Err(format!(
            "Unsupported encrypted key file header in {}",
            file.display()
        ));
    }
    if record.kdf_iterations < MIN_KDF_ITERATIONS || record.kdf_iterations > MAX_KDF_ITERATIONS {
        return Err(format!(
            "Refusing out-of-bounds KDF iteration count: {}",
            record.kdf_iterations
        ));
    }

    let salt = decode_b64url_flexible(&record.salt_base64_url)?;
    let iv = decode_b64url_flexible(&record.iv_base64_url)?;
    let mut ciphertext = decode_b64url_flexible(&record.encrypted_private_key_base64_url)?;
    if salt.len() != SALT_BYTES || iv.len() != GCM_IV_BYTES {
        return Err(format!(
            "Invalid salt or GCM IV length in {}",
            file.display()
        ));
    }

    let raw_pub = decode_public_key_base64(&record.public_key_base64)?;
    let mut aes_key = derive_aes_key(passphrase.as_bytes(), &salt, record.kdf_iterations);
    let aad_str = build_keyfile_aad(
        record.version,
        &record.algorithm,
        &record.kdf,
        record.kdf_iterations,
        &record.public_key_base64,
    );

    let unbound = UnboundKey::new(&AES_256_GCM, &aes_key)
        .map_err(|_| "Failed initializing AES-256-GCM key".to_string())?;
    aes_key.zeroize();

    let key = LessSafeKey::new(unbound);
    let nonce =
        Nonce::try_assume_unique_for_key(&iv).map_err(|_| "Invalid GCM IV".to_string())?;
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad_str.as_bytes()), &mut ciphertext)
        .map_err(|_| {
            format!(
                "Failed to decrypt Ed25519 key pair from {} (wrong passphrase or corrupted file)",
                file.display()
            )
        })?;

    // Parse RFC 8410 PKCS#8 v1 or v2
    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(plaintext).map_err(|_| {
        "Failed to decode PKCS#8 Ed25519 private key".to_string()
    })?;
    ciphertext.zeroize();

    // Self-check consistency with stored public key (identical to Java Ed25519KeyManager)
    let challenge = random_bytes(32);
    let sig = sign(&kp, "YS-KEYFILE-SELFCHECK", &challenge)?;
    if !verify(&raw_pub, "YS-KEYFILE-SELFCHECK", &challenge, &sig) {
        return Err("Decrypted private key does not match stored public key".to_string());
    }

    let canonical_pub = encode_public_key_base64(&raw_pub);
    Ok((kp, raw_pub, canonical_pub))
}

pub fn load_or_generate(
    file: &Path,
    prefix: &str,
    passphrase: &str,
) -> Result<LoadedKeyPair, String> {
    if file.exists() {
        let (kp, raw_pub, pub_b64) = load_encrypted_keypair(file, passphrase)?;
        let key_id = derive_key_id(&raw_pub, prefix)?;
        return Ok(LoadedKeyPair {
            key_id,
            key_pair: kp,
            raw_public_key: raw_pub,
            public_key_base64: pub_b64,
            newly_generated: false,
        });
    }
    let (mut seed, kp, raw_pub) = generate_seed_and_keypair()?;
    let res = save_encrypted_seed(file, &seed, &raw_pub, passphrase);
    seed.zeroize();
    res?;
    let key_id = derive_key_id(&raw_pub, prefix)?;
    let pub_b64 = encode_public_key_base64(&raw_pub);
    Ok(LoadedKeyPair {
        key_id,
        key_pair: kp,
        raw_public_key: raw_pub,
        public_key_base64: pub_b64,
        newly_generated: true,
    })
}

fn derive_aes_key(passphrase: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2_derive(
        PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).expect("iterations > 0"),
        salt,
        passphrase,
        &mut out,
    );
    out
}

fn build_keyfile_aad(
    version: i32,
    algorithm: &str,
    kdf: &str,
    iterations: u32,
    public_key_base64: &str,
) -> String {
    format!("YS-KEYFILE-V{version}|{algorithm}|{kdf}|{iterations}|{public_key_base64}")
}

fn decode_b64url_flexible(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    if t.contains('=') {
        URL_SAFE.decode(t)
    } else {
        URL_SAFE_NO_PAD.decode(t)
    }
    .map_err(|_| "Invalid Base64URL encoding".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypted_keypair_and_sign_verify() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hub-identity.key.json");
        let loaded1 = load_or_generate(&path, "hub", "super-secret-pass").unwrap();
        assert!(loaded1.newly_generated);
        assert!(loaded1.key_id.starts_with("hub_"));
        assert_eq!(loaded1.key_id.len(), 4 + 16);

        let loaded2 = load_or_generate(&path, "hub", "super-secret-pass").unwrap();
        assert!(!loaded2.newly_generated);
        assert_eq!(loaded1.key_id, loaded2.key_id);
        assert_eq!(loaded1.public_key_base64, loaded2.public_key_base64);

        let sig = sign(&loaded2.key_pair, "YS-TEST-V1", b"hello").unwrap();
        assert!(verify(&loaded1.raw_public_key, "YS-TEST-V1", b"hello", &sig));
        assert!(!verify(&loaded1.raw_public_key, "YS-OTHER-V1", b"hello", &sig));

        // Wrong passphrase must fail
        assert!(load_encrypted_keypair(&path, "wrong-pass").is_err());
    }
}
