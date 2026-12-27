package cn.yunqimc.sentinel.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class Ed25519KeyManagerTest {

    @Test
    void keyIdDerivationAndPublicKeyEncodingFormats() {
        KeyPair kp = Ed25519KeyManager.generateKeyPair();
        byte[] raw32 = Ed25519KeyManager.extractRawPublicKey(kp.getPublic());
        assertEquals(32, raw32.length);

        String srvId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "srv");
        String hubId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "hub");
        String stwId = Ed25519KeyManager.deriveKeyId(kp.getPublic(), "stw");
        String expectedSuffix = CryptoUtils.sha256Hex(raw32).substring(0, 16);

        assertEquals("srv_" + expectedSuffix, srvId);
        assertEquals("hub_" + expectedSuffix, hubId);
        assertEquals("stw_" + expectedSuffix, stwId);

        // Base64URL X.509 round-trip
        String b64Url = Ed25519KeyManager.encodePublicKeyBase64(kp.getPublic());
        PublicKey decodedUrl = Ed25519KeyManager.decodePublicKeyBase64(b64Url);
        assertArrayEquals(kp.getPublic().getEncoded(), decodedUrl.getEncoded());

        // Standard Base64 X.509 interoperability
        String stdB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        PublicKey decodedStd = Ed25519KeyManager.decodePublicKeyBase64(stdB64);
        assertArrayEquals(kp.getPublic().getEncoded(), decodedStd.getEncoded());

        // Raw 32-byte key decoding interoperability
        String rawB64Url = CryptoUtils.base64UrlEncode(raw32);
        PublicKey decodedRaw = Ed25519KeyManager.decodePublicKeyBase64(rawB64Url);
        assertArrayEquals(kp.getPublic().getEncoded(), decodedRaw.getEncoded());
    }

    @Test
    void domainSeparatedSignAndVerifyRejectsCrossDomainAndTampering() {
        KeyPair kp1 = Ed25519KeyManager.generateKeyPair();
        KeyPair kp2 = Ed25519KeyManager.generateKeyPair();
        byte[] payload = "critical-evidence-payload".getBytes(StandardCharsets.UTF_8);

        String sig = Ed25519KeyManager.sign(kp1.getPrivate(), "YS-EVIDENCE-V1", payload);
        assertTrue(Ed25519KeyManager.verify(kp1.getPublic(), "YS-EVIDENCE-V1", payload, sig));

        // Cross-domain must fail
        assertFalse(Ed25519KeyManager.verify(kp1.getPublic(), "YS-STH-V1", payload, sig));
        // Wrong key must fail
        assertFalse(Ed25519KeyManager.verify(kp2.getPublic(), "YS-EVIDENCE-V1", payload, sig));
        // Tampered payload must fail
        assertFalse(Ed25519KeyManager.verify(kp1.getPublic(), "YS-EVIDENCE-V1", "tampered".getBytes(StandardCharsets.UTF_8), sig));
        // Malformed signatures must return false cleanly
        assertFalse(Ed25519KeyManager.verify(kp1.getPublic(), "YS-EVIDENCE-V1", payload, "not-valid-b64!!!"));
        assertFalse(Ed25519KeyManager.verify(kp1.getPublic(), "YS-EVIDENCE-V1", payload, ""));
        assertFalse(Ed25519KeyManager.verify(kp1.getPublic(), "YS-EVIDENCE-V1", payload, null));
        // NUL in domain rejected to prevent domain/payload boundary smuggling
        assertThrows(IllegalArgumentException.class, () -> Ed25519KeyManager.sign(kp1.getPrivate(), "A\0B", payload));
    }

    @Test
    void encryptedKeyPairSaveReloadAndTamperDetection(@TempDir Path tempDir) throws Exception {
        Path keyFile = tempDir.resolve("keys").resolve("server-identity.key.json");
        char[] passphrase = "Correct-Horse-Battery-Staple-2026!".toCharArray();
        char[] passphraseCopy = passphrase.clone();

        // 1. First loadOrGenerate creates encrypted file
        Ed25519KeyManager.LoadedKeyPair created = Ed25519KeyManager.loadOrGenerate(keyFile, "srv", passphrase);
        assertTrue(created.newlyGenerated());
        assertTrue(Files.exists(keyFile));
        assertTrue(created.keyId().startsWith("srv_"));
        assertArrayEquals(passphraseCopy, passphrase, "Caller passphrase array must not be mutated");

        // Ensure raw private key bytes do NOT appear in plaintext on disk
        String fileText = Files.readString(keyFile, StandardCharsets.UTF_8);
        String rawPrivB64 = Base64.getEncoder().encodeToString(created.privateKey().getEncoded());
        assertFalse(fileText.contains(rawPrivB64));
        assertTrue(fileText.contains("PBKDF2WithHmacSHA256"));
        assertTrue(fileText.contains("AES/GCM/NoPadding"));

        // 2. Second loadOrGenerate reloads exact same identity
        Ed25519KeyManager.LoadedKeyPair reloaded = Ed25519KeyManager.loadOrGenerate(keyFile, "srv", passphrase);
        assertFalse(reloaded.newlyGenerated());
        assertEquals(created.keyId(), reloaded.keyId());
        assertEquals(created.publicKeyBase64(), reloaded.publicKeyBase64());
        assertArrayEquals(created.publicKey().getEncoded(), reloaded.publicKey().getEncoded());

        // Cross-verify signing with reloaded key against original public key
        String sig = Ed25519KeyManager.sign(reloaded.privateKey(), "YS-TEST", "hello-sentinel");
        assertTrue(Ed25519KeyManager.verify(created.publicKey(), "YS-TEST", "hello-sentinel", sig));

        // 3. Wrong passphrase must fail AES-GCM auth tag
        assertThrows(CryptoException.class,
                () -> Ed25519KeyManager.loadEncryptedKeyPair(keyFile, "wrong-passphrase".toCharArray()));

        // 4. Tampering with publicKeyBase64 must fail GCM AAD verification
        KeyPair attackerKp = Ed25519KeyManager.generateKeyPair();
        String swappedPubJson = fileText.replace(
                created.publicKeyBase64(),
                Ed25519KeyManager.encodePublicKeyBase64(attackerKp.getPublic())
        );
        Path tamperedAadFile = tempDir.resolve("tampered-aad.key.json");
        Files.writeString(tamperedAadFile, swappedPubJson, StandardCharsets.UTF_8);
        assertThrows(CryptoException.class,
                () -> Ed25519KeyManager.loadEncryptedKeyPair(tamperedAadFile, passphrase));

        // 5. Downgrading kdfIterations must be rejected
        String weakKdfJson = fileText.replace("210000", "10");
        Path weakFile = tempDir.resolve("weak-kdf.key.json");
        Files.writeString(weakFile, weakKdfJson, StandardCharsets.UTF_8);
        assertThrows(CryptoException.class,
                () -> Ed25519KeyManager.loadEncryptedKeyPair(weakFile, passphrase));

        // 5b. Excessive kdfIterations (> 2_000_000) must be rejected immediately to prevent CPU DoS
        for (int excessive : new int[] {Ed25519KeyManager.MAX_KDF_ITERATIONS + 1, Integer.MAX_VALUE}) {
            String dosKdfJson = fileText.replace("210000", Integer.toString(excessive));
            Path dosFile = tempDir.resolve("dos-kdf-" + excessive + ".key.json");
            Files.writeString(dosFile, dosKdfJson, StandardCharsets.UTF_8);
            long startNs = System.nanoTime();
            assertThrows(CryptoException.class,
                    () -> Ed25519KeyManager.loadEncryptedKeyPair(dosFile, passphrase));
            long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
            assertTrue(elapsedMs < 1_000L,
                    "Excessive kdfIterations=" + excessive + " must be rejected before PBKDF2 runs (took " + elapsedMs + "ms)");
        }

        // 6. Flipping a character in encryptedPrivateKeyBase64Url must fail GCM auth tag
        int ctField = fileText.indexOf("\"encryptedPrivateKeyBase64Url\": \"");
        assertTrue(ctField > 0);
        int valStart = ctField + "\"encryptedPrivateKeyBase64Url\": \"".length();
        char orig = fileText.charAt(valStart);
        char flipped = (orig == 'A') ? 'B' : 'A';
        String tamperedCtJson = fileText.substring(0, valStart) + flipped + fileText.substring(valStart + 1);
        Path tamperedCtFile = tempDir.resolve("tampered-ct.key.json");
        Files.writeString(tamperedCtFile, tamperedCtJson, StandardCharsets.UTF_8);
        assertThrows(CryptoException.class,
                () -> Ed25519KeyManager.loadEncryptedKeyPair(tamperedCtFile, passphrase));
    }
}
