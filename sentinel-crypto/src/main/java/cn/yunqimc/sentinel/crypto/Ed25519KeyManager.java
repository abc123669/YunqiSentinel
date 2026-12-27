package cn.yunqimc.sentinel.crypto;

import cn.yunqimc.sentinel.api.json.SentinelGson;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Set;

/**
 * Pure Java 21 Ed25519 key generation, key-ID derivation, domain-separated signing/verification,
 * and PBKDF2-HMAC-SHA256 + AES-256-GCM encrypted keypair persistence at rest.
 */
public final class Ed25519KeyManager {
    public static final String ALGORITHM = "Ed25519";
    private static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";
    private static final int KEYFILE_VERSION = 1;
    private static final int DEFAULT_KDF_ITERATIONS = 210_000;
    private static final int MIN_KDF_ITERATIONS = 10_000;
    public static final int MAX_KDF_ITERATIONS = 2_000_000;
    private static final int SALT_BYTES = 16;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int AES_KEY_BITS = 256;
    private static final int ED25519_SIG_BYTES = 64;
    private static final int ED25519_RAW_PUB_BYTES = 32;

    /**
     * RFC 8410 X.509 SubjectPublicKeyInfo ASN.1 DER header for OID 1.3.101.112 (id-Ed25519).
     */
    private static final byte[] X509_ED25519_PREFIX = new byte[] {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private static final int X509_ED25519_LEN = X509_ED25519_PREFIX.length + ED25519_RAW_PUB_BYTES; // 44 bytes

    private Ed25519KeyManager() {}

    /**
     * Loaded or newly generated Ed25519 identity bundle.
     */
    public record LoadedKeyPair(
            String keyId,
            KeyPair keyPair,
            String publicKeyBase64,
            boolean newlyGenerated
    ) {
        public PublicKey publicKey() {
            return keyPair.getPublic();
        }

        public PrivateKey privateKey() {
            return keyPair.getPrivate();
        }
    }

    private record EncryptedKeyFile(
            int version,
            String algorithm,
            String kdf,
            int kdfIterations,
            String cipher,
            String saltBase64Url,
            String ivBase64Url,
            String publicKeyBase64,
            String encryptedPrivateKeyBase64Url
    ) {}

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(ALGORITHM);
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Failed to generate Ed25519 key pair", e);
        }
    }

    /**
     * Extracts the raw 32-byte Ed25519 public key from a JDK X.509-encoded {@link PublicKey}.
     */
    public static byte[] extractRawPublicKey(PublicKey publicKey) {
        Objects.requireNonNull(publicKey, "publicKey");
        byte[] encoded = publicKey.getEncoded();
        if (encoded == null || encoded.length != X509_ED25519_LEN) {
            throw new IllegalArgumentException("Expected 44-byte X.509 Ed25519 public key");
        }
        for (int i = 0; i < X509_ED25519_PREFIX.length; i++) {
            if (encoded[i] != X509_ED25519_PREFIX[i]) {
                throw new IllegalArgumentException("Public key does not have valid Ed25519 X.509 DER prefix");
            }
        }
        return Arrays.copyOfRange(encoded, X509_ED25519_PREFIX.length, X509_ED25519_LEN);
    }

    /**
     * Derives a stable key identifier: {@code prefix + "_" + sha256Hex(raw32PubKey).substring(0, 16)}.
     */
    public static String deriveKeyId(PublicKey publicKey, String prefix) {
        Objects.requireNonNull(publicKey, "publicKey");
        if (prefix == null || prefix.isBlank()) {
            throw new IllegalArgumentException("Key ID prefix must not be blank");
        }
        String trimmed = prefix.trim();
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            boolean valid = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '-';
            if (!valid) {
                throw new IllegalArgumentException("Invalid character in key ID prefix: " + trimmed);
            }
        }
        byte[] raw32 = extractRawPublicKey(publicKey);
        return trimmed + "_" + CryptoUtils.sha256Hex(raw32).substring(0, 16);
    }

    /**
     * Encodes an Ed25519 public key (X.509 DER) as unpadded Base64URL.
     */
    public static String encodePublicKeyBase64(PublicKey publicKey) {
        // Validate it really is a 44-byte Ed25519 X.509 key.
        extractRawPublicKey(publicKey);
        return CryptoUtils.base64UrlEncode(publicKey.getEncoded());
    }

    /**
     * Decodes an Ed25519 public key from either Base64URL or standard Base64
     * (supporting 44-byte X.509 DER as well as 32-byte raw Ed25519 keys).
     */
    public static PublicKey decodePublicKeyBase64(String encoded) {
        if (encoded == null || encoded.isBlank()) {
            throw new IllegalArgumentException("Encoded public key must not be blank");
        }
        String cleaned = encoded.trim();
        byte[] bytes;
        try {
            if (cleaned.indexOf('+') >= 0 || cleaned.indexOf('/') >= 0) {
                bytes = Base64.getDecoder().decode(cleaned);
            } else {
                bytes = Base64.getUrlDecoder().decode(cleaned);
            }
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 public key encoding", e);
        }

        byte[] x509;
        if (bytes.length == X509_ED25519_LEN) {
            for (int i = 0; i < X509_ED25519_PREFIX.length; i++) {
                if (bytes[i] != X509_ED25519_PREFIX[i]) {
                    throw new IllegalArgumentException("Invalid Ed25519 X.509 DER header");
                }
            }
            x509 = bytes;
        } else if (bytes.length == ED25519_RAW_PUB_BYTES) {
            x509 = new byte[X509_ED25519_LEN];
            System.arraycopy(X509_ED25519_PREFIX, 0, x509, 0, X509_ED25519_PREFIX.length);
            System.arraycopy(bytes, 0, x509, X509_ED25519_PREFIX.length, ED25519_RAW_PUB_BYTES);
        } else {
            throw new IllegalArgumentException("Unexpected Ed25519 public key length: " + bytes.length);
        }

        try {
            KeyFactory kf = KeyFactory.getInstance(ALGORITHM);
            return kf.generatePublic(new X509EncodedKeySpec(x509));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Failed to decode Ed25519 public key", e);
        }
    }

    /**
     * Produces a domain-separated Ed25519 signature over {@code domain || 0x00 || payload},
     * encoded as unpadded Base64URL.
     */
    public static String sign(PrivateKey privateKey, String domain, byte[] payload) {
        Objects.requireNonNull(privateKey, "privateKey");
        validateDomain(domain);
        Objects.requireNonNull(payload, "payload");
        try {
            Signature sig = Signature.getInstance(ALGORITHM);
            sig.initSign(privateKey);
            sig.update(domain.getBytes(StandardCharsets.UTF_8));
            sig.update((byte) 0x00);
            sig.update(payload);
            return CryptoUtils.base64UrlEncode(sig.sign());
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Failed to sign payload with Ed25519", e);
        }
    }

    /**
     * Convenience overload signing a UTF-8 string payload with domain separation.
     */
    public static String sign(PrivateKey privateKey, String domain, String payloadUtf8) {
        Objects.requireNonNull(payloadUtf8, "payloadUtf8");
        return sign(privateKey, domain, payloadUtf8.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Verifies a domain-separated Ed25519 signature over {@code domain || 0x00 || payload}.
     * Returns {@code false} for malformed or invalid signatures without throwing.
     */
    public static boolean verify(PublicKey publicKey, String domain, byte[] payload, String sigBase64Url) {
        if (publicKey == null || domain == null || domain.isEmpty() || domain.indexOf('\0') >= 0
                || payload == null || sigBase64Url == null || sigBase64Url.isBlank()) {
            return false;
        }
        byte[] sigBytes;
        try {
            sigBytes = CryptoUtils.base64UrlDecode(sigBase64Url.trim());
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (sigBytes.length != ED25519_SIG_BYTES) {
            return false;
        }
        try {
            Signature sig = Signature.getInstance(ALGORITHM);
            sig.initVerify(publicKey);
            sig.update(domain.getBytes(StandardCharsets.UTF_8));
            sig.update((byte) 0x00);
            sig.update(payload);
            return sig.verify(sigBytes);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * Convenience overload verifying a UTF-8 string payload with domain separation.
     */
    public static boolean verify(PublicKey publicKey, String domain, String payloadUtf8, String sigBase64Url) {
        if (payloadUtf8 == null) {
            return false;
        }
        return verify(publicKey, domain, payloadUtf8.getBytes(StandardCharsets.UTF_8), sigBase64Url);
    }

    /**
     * Encrypts and atomically saves an Ed25519 {@link KeyPair} using PBKDF2-HMAC-SHA256 + AES-256-GCM.
     * The caller's {@code passphrase} array is NOT mutated.
     */
    public static void saveEncryptedKeyPair(Path file, KeyPair kp, char[] passphrase) {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(kp, "kp");
        validatePassphrase(passphrase);

        String publicKeyBase64 = encodePublicKeyBase64(kp.getPublic());
        byte[] pkcs8 = kp.getPrivate().getEncoded();
        if (pkcs8 == null || pkcs8.length == 0) {
            throw new IllegalArgumentException("Private key does not support PKCS#8 encoding");
        }

        byte[] salt = CryptoUtils.randomBytes(SALT_BYTES);
        byte[] iv = CryptoUtils.randomBytes(GCM_IV_BYTES);
        byte[] aesKey = null;
        try {
            aesKey = deriveAesKey(passphrase, salt, DEFAULT_KDF_ITERATIONS);
            byte[] aad = buildKeyFileAad(KEYFILE_VERSION, ALGORITHM, KDF_ALGORITHM, DEFAULT_KDF_ITERATIONS, publicKeyBase64);

            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad);
            byte[] ciphertext = cipher.doFinal(pkcs8);

            EncryptedKeyFile record = new EncryptedKeyFile(
                    KEYFILE_VERSION,
                    ALGORITHM,
                    KDF_ALGORITHM,
                    DEFAULT_KDF_ITERATIONS,
                    CIPHER_ALGORITHM,
                    CryptoUtils.base64UrlEncode(salt),
                    CryptoUtils.base64UrlEncode(iv),
                    publicKeyBase64,
                    CryptoUtils.base64UrlEncode(ciphertext)
            );
            String json = SentinelGson.pretty().toJson(record) + "\n";

            Path parent = file.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Path tmp = Files.createTempFile(parent, ".ys-key-", ".tmp");
            try {
                setOwnerOnlyPermissions(tmp);
                Files.writeString(tmp, json, StandardCharsets.UTF_8);
                setOwnerOnlyPermissions(tmp);
                try {
                    Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException ignored) {
                    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
                }
                setOwnerOnlyPermissions(file);
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException | GeneralSecurityException e) {
            throw new CryptoException("Failed to save encrypted Ed25519 key pair to " + file, e);
        } finally {
            CryptoUtils.zeroize(pkcs8);
            CryptoUtils.zeroize(aesKey);
        }
    }

    /**
     * Loads and decrypts an Ed25519 {@link KeyPair} previously written by {@link #saveEncryptedKeyPair}.
     * The caller's {@code passphrase} array is NOT mutated.
     */
    public static KeyPair loadEncryptedKeyPair(Path file, char[] passphrase) {
        Objects.requireNonNull(file, "file");
        validatePassphrase(passphrase);

        byte[] aesKey = null;
        byte[] pkcs8 = null;
        try {
            String json = Files.readString(file, StandardCharsets.UTF_8);
            EncryptedKeyFile record = SentinelGson.compact().fromJson(json, EncryptedKeyFile.class);
            if (record == null) {
                throw new CryptoException("Empty or unreadable encrypted key file: " + file);
            }
            if (record.version() != KEYFILE_VERSION
                    || !ALGORITHM.equals(record.algorithm())
                    || !KDF_ALGORITHM.equals(record.kdf())
                    || !CIPHER_ALGORITHM.equals(record.cipher())) {
                throw new CryptoException("Unsupported encrypted key file header in " + file);
            }
            if (record.kdfIterations() < MIN_KDF_ITERATIONS || record.kdfIterations() > MAX_KDF_ITERATIONS) {
                throw new CryptoException("Refusing out-of-bounds KDF iteration count: " + record.kdfIterations()
                        + " (allowed range: [" + MIN_KDF_ITERATIONS + ", " + MAX_KDF_ITERATIONS + "])");
            }
            if (record.saltBase64Url() == null || record.ivBase64Url() == null
                    || record.publicKeyBase64() == null || record.encryptedPrivateKeyBase64Url() == null) {
                throw new CryptoException("Incomplete encrypted key file fields in " + file);
            }

            byte[] salt = CryptoUtils.base64UrlDecode(record.saltBase64Url());
            byte[] iv = CryptoUtils.base64UrlDecode(record.ivBase64Url());
            byte[] ciphertext = CryptoUtils.base64UrlDecode(record.encryptedPrivateKeyBase64Url());
            if (salt.length != SALT_BYTES || iv.length != GCM_IV_BYTES) {
                throw new CryptoException("Invalid salt or GCM IV length in " + file);
            }

            PublicKey publicKey = decodePublicKeyBase64(record.publicKeyBase64());
            aesKey = deriveAesKey(passphrase, salt, record.kdfIterations());
            byte[] aad = buildKeyFileAad(record.version(), record.algorithm(), record.kdf(),
                    record.kdfIterations(), record.publicKeyBase64());

            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad);
            pkcs8 = cipher.doFinal(ciphertext);

            KeyFactory kf = KeyFactory.getInstance(ALGORITHM);
            PrivateKey privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));

            // Self-verify loaded key pair consistency so corrupted or mismatched key files fail fast.
            byte[] challenge = CryptoUtils.randomBytes(32);
            String testSig = sign(privateKey, "YS-KEYFILE-SELFCHECK", challenge);
            if (!verify(publicKey, "YS-KEYFILE-SELFCHECK", challenge, testSig)) {
                throw new CryptoException("Decrypted private key does not match stored public key");
            }
            return new KeyPair(publicKey, privateKey);
        } catch (CryptoException e) {
            throw e;
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw new CryptoException("Failed to decrypt Ed25519 key pair from " + file, e);
        } finally {
            CryptoUtils.zeroize(pkcs8);
            CryptoUtils.zeroize(aesKey);
        }
    }

    /**
     * Loads an encrypted Ed25519 key pair from {@code file} if it exists, or generates a fresh key pair,
     * encrypts and saves it to {@code file}, and returns the derived identity bundle.
     */
    public static LoadedKeyPair loadOrGenerate(Path file, String prefix, char[] passphrase) {
        Objects.requireNonNull(file, "file");
        validatePassphrase(passphrase);
        if (Files.exists(file)) {
            KeyPair kp = loadEncryptedKeyPair(file, passphrase);
            String keyId = deriveKeyId(kp.getPublic(), prefix);
            return new LoadedKeyPair(keyId, kp, encodePublicKeyBase64(kp.getPublic()), false);
        }
        KeyPair kp = generateKeyPair();
        String keyId = deriveKeyId(kp.getPublic(), prefix);
        saveEncryptedKeyPair(file, kp, passphrase);
        return new LoadedKeyPair(keyId, kp, encodePublicKeyBase64(kp.getPublic()), true);
    }

    private static byte[] deriveAesKey(char[] passphrase, byte[] salt, int iterations)
            throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, iterations, AES_KEY_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(KDF_ALGORITHM);
            return skf.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    private static byte[] buildKeyFileAad(
            int version,
            String algorithm,
            String kdf,
            int iterations,
            String publicKeyBase64
    ) {
        String aad = "YS-KEYFILE-V" + version + "|" + algorithm + "|" + kdf + "|" + iterations + "|" + publicKeyBase64;
        return aad.getBytes(StandardCharsets.UTF_8);
    }

    private static void validateDomain(String domain) {
        if (domain == null || domain.isEmpty()) {
            throw new IllegalArgumentException("Signature domain must not be null or empty");
        }
        if (domain.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Signature domain must not contain NUL byte");
        }
    }

    private static void validatePassphrase(char[] passphrase) {
        if (passphrase == null || passphrase.length == 0) {
            throw new IllegalArgumentException("Passphrase must not be null or empty");
        }
    }

    private static void setOwnerOnlyPermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            ));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows / non-POSIX filesystems do not support POSIX permissions.
        }
    }
}
