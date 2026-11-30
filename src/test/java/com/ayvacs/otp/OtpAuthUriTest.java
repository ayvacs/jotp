package com.ayvacs.otp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for Base32 encoding/decoding and otpauth:// URI support.
 */
class OtpAuthUriTest {

    // RFC 4648 Base32 test vector: "Hello!" → "JBSWY3DPEE======"
    // Unpadded: "JBSWY3DPEE"
    private static final byte[] HELLO_BYTES = "Hello!".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final String HELLO_BASE32 = "JBSWY3DPEE";

    // ── Secret Base32 round-trip ──────────────────────────────────────────────

    @Test
    void testBase32Encode() {
        Secret s = new Secret(HELLO_BYTES);
        assertEquals(HELLO_BASE32, s.toBase32(),
                "Base32 encoding of 'Hello!' should match known vector");
    }

    @Test
    void testBase32DecodeUnpadded() {
        Secret s = Secret.fromBase32(HELLO_BASE32);
        assertArrayEquals(HELLO_BYTES, s.getSecret(),
                "Decoded bytes should match original 'Hello!' bytes");
    }

    @Test
    void testBase32DecodePadded() {
        // Authenticator apps often include '=' padding; "JBSWY3DPEE" padded to nearest 8-char boundary
        Secret s = Secret.fromBase32(HELLO_BASE32 + "======");
        assertArrayEquals(HELLO_BYTES, s.getSecret(),
                "Padded Base32 should decode identically to unpadded");
    }

    @Test
    void testBase32DecodeCaseInsensitive() {
        Secret s = Secret.fromBase32(HELLO_BASE32.toLowerCase());
        assertArrayEquals(HELLO_BYTES, s.getSecret(),
                "Base32 decode should be case-insensitive");
    }

    @Test
    void testBase32RoundTrip_Random() {
        Secret original = Secret.generateSecret();
        String encoded  = original.toBase32();
        Secret decoded  = Secret.fromBase32(encoded);
        assertArrayEquals(original.getSecret(), decoded.getSecret(),
                "Random secret should survive a Base32 round-trip");
    }

    @Test
    void testBase32InvalidCharThrows() {
        assertThrows(IllegalArgumentException.class,
                () -> Secret.fromBase32("JBSWY3D1"),   // '1' is not in alphabet
                "Invalid Base32 character should throw IllegalArgumentException");
    }

    // ── toOtpAuthUri ─────────────────────────────────────────────────────────

    @Test
    void testToOtpAuthUri_containsRequiredParts() {
        Secret secret = Secret.fromBase32(HELLO_BASE32);
        TotpGenerator gen = new TotpGenerator(secret);

        String uri = gen.toOtpAuthUri("alice@example.com", "MyApp");

        assertTrue(uri.startsWith("otpauth://totp/"),        "URI must use otpauth://totp/ scheme");
        assertTrue(uri.contains("secret=" + HELLO_BASE32),  "URI must contain Base32 secret");
        assertTrue(uri.contains("algorithm=SHA1"),           "URI must contain algorithm");
        assertTrue(uri.contains("digits=6"),                 "URI must contain digit count");
        assertTrue(uri.contains("period=30"),                "URI must contain period");
        assertTrue(uri.contains("issuer=MyApp"),             "URI must contain issuer");
    }

    @Test
    void testToOtpAuthUri_nullIssuerOmitted() {
        Secret secret = Secret.fromBase32(HELLO_BASE32);
        TotpGenerator gen = new TotpGenerator(secret);
        String uri = gen.toOtpAuthUri("alice@example.com", null);
        assertFalse(uri.contains("issuer="), "Null issuer should be omitted from URI");
    }

    @Test
    void testToOtpAuthUri_nullLabelThrows() {
        Secret secret = Secret.fromBase32(HELLO_BASE32);
        TotpGenerator gen = new TotpGenerator(secret);
        assertThrows(IllegalArgumentException.class,
                () -> gen.toOtpAuthUri(null, "MyApp"),
                "Null label should throw");
    }

    @Test
    void testToOtpAuthUri_labelEncoded() {
        Secret secret = Secret.fromBase32(HELLO_BASE32);
        TotpGenerator gen = new TotpGenerator(secret);
        String uri = gen.toOtpAuthUri("alice smith", "MyApp");
        assertTrue(uri.contains("alice%20smith"), "Spaces in label must be percent-encoded");
    }

    // ── fromOtpAuthUri ───────────────────────────────────────────────────────

    @Test
    void testFromOtpAuthUri_roundTrip() {
        Secret secret = Secret.fromBase32(HELLO_BASE32);
        TotpGenerator original = new TotpGenerator(secret, 30, 6, HashAlgorithm.SHA1);

        String uri = original.toOtpAuthUri("test@example.com", "TestApp");
        TotpGenerator restored = TotpGenerator.fromOtpAuthUri(uri);

        // Both generators should produce the same code for the same instant
        java.time.Instant now = java.time.Instant.now();
        assertEquals(original.generate(now), restored.generate(now),
                "Round-tripped generator must produce identical OTP codes");
    }

    @Test
    void testFromOtpAuthUri_sha256() {
        String uri = "otpauth://totp/Test?secret=" + HELLO_BASE32
                + "&algorithm=SHA256&digits=8&period=60";
        TotpGenerator gen = TotpGenerator.fromOtpAuthUri(uri);

        // Validate it generates an 8-digit code
        String code = gen.generate();
        assertEquals(8, code.length(), "Generator from URI with digits=8 must produce 8-digit codes");
    }

    @Test
    void testFromOtpAuthUri_missingSecretThrows() {
        assertThrows(IllegalArgumentException.class,
                () -> TotpGenerator.fromOtpAuthUri("otpauth://totp/Test?digits=6"),
                "Missing secret parameter must throw");
    }

    @Test
    void testFromOtpAuthUri_wrongSchemeThrows() {
        assertThrows(IllegalArgumentException.class,
                () -> TotpGenerator.fromOtpAuthUri("http://example.com"),
                "Non-otpauth URI must throw");
    }

    @Test
    void testFromOtpAuthUri_hotpThrows() {
        assertThrows(IllegalArgumentException.class,
                () -> TotpGenerator.fromOtpAuthUri("otpauth://hotp/Test?secret=" + HELLO_BASE32),
                "HOTP URI must throw (only TOTP is supported)");
    }

    // ── generateSecret with algorithm hint ───────────────────────────────────

    @Test
    void testGenerateSecretSHA256Length() {
        Secret s = Secret.generateSecret(HashAlgorithm.SHA256);
        assertEquals(32, s.getSecret().length,
                "SHA-256 generated secret must be 32 bytes");
    }

    @Test
    void testGenerateSecretSHA512Length() {
        Secret s = Secret.generateSecret(HashAlgorithm.SHA512);
        assertEquals(64, s.getSecret().length,
                "SHA-512 generated secret must be 64 bytes");
    }
}
