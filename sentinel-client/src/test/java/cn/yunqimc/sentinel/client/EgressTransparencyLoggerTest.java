package cn.yunqimc.sentinel.client;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.crypto.CryptoUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class EgressTransparencyLoggerTest {

    @Test
    void disabledLoggerWritesNothing(@TempDir Path tempDir) {
        EgressTransparencyLogger logger = new EgressTransparencyLogger(tempDir, false);
        logger.log("POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                "{\"hello\":\"world\"}".getBytes(StandardCharsets.UTF_8), 200);

        assertFalse(Files.exists(logger.auditFilePath()));
        assertTrue(logger.readRecent(10).isEmpty());
    }

    @Test
    void recordsStructuredJsonlAndScrubsAllSecrets(@TempDir Path tempDir) throws Exception {
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-27T12:30:00Z"), ZoneOffset.UTC);
        EgressTransparencyLogger logger = new EgressTransparencyLogger(tempDir, true, 1024 * 1024, 1024, fixedClock);

        String secretPayload = """
                {
                  "serverName": "YunqiSurvival",
                  "enrollmentToken": "enroll_super_secret_999",
                  "nested": {
                    "privateKey": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBg\\n-----END PRIVATE KEY-----",
                    "passphrase": "my-vault-password",
                    "appealToken": "appeal_secret_xyz",
                    "safeField": "visible-value",
                    "authNote": "Bearer eyJhbGciOiJFZERTQSJ9.supersecret"
                  }
                }
                """;
        byte[] bodyBytes = secretPayload.getBytes(StandardCharsets.UTF_8);

        logger.log("post", "/api/v1/servers/register?token=leak123&mode=strict",
                ConsentTier.TIER_2_VERIFIED_EVIDENCE, bodyBytes, 201);

        assertTrue(Files.exists(logger.auditFilePath()));
        String rawFileContent = Files.readString(logger.auditFilePath(), StandardCharsets.UTF_8);

        // Secrets must NEVER appear anywhere on disk
        assertFalse(rawFileContent.contains("enroll_super_secret_999"));
        assertFalse(rawFileContent.contains("MIIEvQIBADANBg"));
        assertFalse(rawFileContent.contains("my-vault-password"));
        assertFalse(rawFileContent.contains("appeal_secret_xyz"));
        assertFalse(rawFileContent.contains("eyJhbGciOiJFZERTQSJ9"));
        assertFalse(rawFileContent.contains("leak123"));

        List<EgressTransparencyLogger.EgressRecord> records = logger.readRecent(10);
        assertEquals(1, records.size());
        EgressTransparencyLogger.EgressRecord rec = records.get(0);
        assertEquals("2026-12-27T12:30:00Z", rec.timestampUtc());
        assertEquals("POST", rec.method());
        assertEquals("/api/v1/servers/register?token=[REDACTED]&mode=strict", rec.path());
        assertEquals("TIER_2_VERIFIED_EVIDENCE", rec.consentTier());
        assertEquals(CryptoUtils.sha256Hex(bodyBytes), rec.bodySha256());
        assertEquals(bodyBytes.length, rec.bodyBytes());
        assertEquals(201, rec.httpStatus());
        assertTrue(rec.payloadPreview().contains("\"serverName\":\"YunqiSurvival\""));
        assertTrue(rec.payloadPreview().contains("\"safeField\":\"visible-value\""));
        assertTrue(rec.payloadPreview().contains("\"[REDACTED]\""));
    }

    @Test
    void rotatesAuditFileWhenSizeLimitExceeded(@TempDir Path tempDir) throws Exception {
        // Tiny maxFileBytes (450 bytes) to trigger deterministic rotation after 1-2 lines
        EgressTransparencyLogger logger = new EgressTransparencyLogger(tempDir, true, 450L, 256);

        for (int i = 0; i < 6; i++) {
            String body = "{\"index\":" + i + ",\"payload\":\"" + "x".repeat(80) + "\"}";
            logger.log("POST", "/api/v1/reports", ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                    body.getBytes(StandardCharsets.UTF_8), 200);
        }

        assertTrue(Files.exists(logger.auditFilePath()), "Active audit file must exist");
        assertTrue(Files.exists(logger.rotatedFilePath()), "Rotated .1 audit file must exist");
        assertTrue(Files.size(logger.auditFilePath()) <= 450L, "Active audit file must stay bounded under maxFileBytes");
        assertTrue(Files.size(logger.rotatedFilePath()) > 0L, "Rotated .1 file must contain previous records");

        List<EgressTransparencyLogger.EgressRecord> latest = logger.readRecent(20);
        assertFalse(latest.isEmpty());
        assertTrue(latest.get(latest.size() - 1).payloadPreview().contains("\"index\":5"));
    }

    @Test
    void truncatesPayloadPreviewSafelyWithoutSplittingSurrogates(@TempDir Path tempDir) {
        EgressTransparencyLogger logger = new EgressTransparencyLogger(tempDir, true, 1024 * 1024, 15);
        // Emoji U+1F6E1 (shield) is a 2-char UTF-16 surrogate pair
        String payload = "1234567890\uD83D\uDEE1\uD83D\uDEE1\uD83D\uDEE1extra";
        logger.log("POST", "/api/v1/test", ConsentTier.TIER_2_VERIFIED_EVIDENCE,
                payload.getBytes(StandardCharsets.UTF_8), 200);

        List<EgressTransparencyLogger.EgressRecord> records = logger.readRecent(5);
        assertEquals(1, records.size());
        String preview = records.get(0).payloadPreview();
        assertTrue(preview.endsWith("..."));
        assertTrue(preview.length() <= 15);
        // Ensure no dangling high surrogate before "..."
        int beforeDots = preview.length() - 4;
        assertFalse(Character.isHighSurrogate(preview.charAt(beforeDots)));
    }
}
