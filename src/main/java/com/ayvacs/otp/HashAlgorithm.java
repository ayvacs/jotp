package com.ayvacs.otp;

/**
 * Enum for HMAC hash algorithms supported for TOTP and HOTP generation.
 *
 * <p>TOTP (<a href="https://datatracker.ietf.org/doc/html/rfc6238">RFC 6238</a>) and HOTP
 * (<a href="https://datatracker.ietf.org/doc/html/rfc4226">RFC 4226</a>) use an
 * HMAC-based construction to derive one-time passwords from a shared secret.
 * This enum enumerates the three algorithms defined in those RFCs and carries
 * the metadata each algorithm requires at runtime.
 *
 * <p><b>Choosing an algorithm</b>
 * <ul>
 *   <li>{@link #SHA1} - universally supported by authenticator apps (Google
 *       Authenticator, Authy, Microsoft Authenticator, etc.) and is the
 *       {@code otpauth://} default.  Use this unless you have a specific
 *       reason to prefer a stronger algorithm.</li>
 *   <li>{@link #SHA256} - a reasonable upgrade that is supported by most
 *       modern authenticators.</li>
 *   <li>{@link #SHA512} - the strongest option; support in third-party apps
 *       is less universal.</li>
 * </ul>
 *
 * <p><b>Example</b>
 * <pre>{@code
 * TotpGenerator gen = TotpGenerator.builder()
 *         .secret(secret)
 *         .algorithm(HashAlgorithm.SHA256)
 *         .build();
 * }</pre>
 *
 * @see TotpGenerator
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6238">RFC 6238 - TOTP</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4226">RFC 4226 - HOTP</a>
 */
public enum HashAlgorithm
{

    /**
     * HMAC-SHA-1 - the default algorithm defined by RFC 4226.
     *
     * <p>Produces a 160-bit (20-byte) digest.  The recommended shared secret
     * length is 20 bytes (160 bits).  This is the algorithm assumed by
     * {@code otpauth://} URIs that omit an explicit {@code algorithm} parameter,
     * and it is the only algorithm guaranteed to be supported by all major
     * authenticator apps.
     */
    SHA1("HmacSHA1", "SHA1", 20),

    /**
     * HMAC-SHA-256 - a stronger alternative to {@link #SHA1}.
     *
     * <p>Produces a 256-bit (32-byte) digest.  The recommended shared secret
     * length is 32 bytes (256 bits).  Supported by most modern authenticator
     * apps when the {@code algorithm=SHA256} parameter is present in the
     * {@code otpauth://} URI.
     */
    SHA256("HmacSHA256", "SHA256", 32),

    /**
     * HMAC-SHA-512 - the strongest option.
     *
     * <p>Produces a 512-bit (64-byte) digest.  The recommended shared secret
     * length is 64 bytes (512 bits).  Third-party authenticator support for
     * this algorithm is less universal; verify compatibility with your target
     * app before using it in production.
     */
    SHA512("HmacSHA512", "SHA512", 64);

    /**
     * The JCA (Java Cryptography Architecture) provider algorithm name.
     *
     * <p>This value is passed directly to {@link javax.crypto.Mac#getInstance(String)}
     * when initialising the HMAC computation.  It is a standard name recognised
     * by the {@code SunJCE} provider bundled with every JDK distribution.
     *
     * <p>Examples: {@code "HmacSHA1"}, {@code "HmacSHA256"}, {@code "HmacSHA512"}.
     */
    public final String icaName;

    /**
     * The algorithm name used in {@code otpauth://} URIs.
     *
     * <p>When generating a QR-code URI for provisioning an authenticator app,
     * this value is written to the {@code algorithm} query parameter
     * (e.g. {@code otpauth://totp/label?secret=XXX&algorithm=SHA256}).
     * Authenticator apps parse this value case-insensitively, but the RFC
     * examples use upper-case; this library follows that convention.
     *
     * <p>Examples: {@code "SHA1"}, {@code "SHA256"}, {@code "SHA512"}.
     */
    public final String uriName;

    /**
     * The recommended shared-secret length in bytes for this algorithm.
     *
     * <p>RFC 4226 §4 recommends that the shared secret be at least as long as
     * the HMAC output.  Using a shorter secret weakens the security of the OTP
     * scheme.  Call {@link #getSecretLength()} to retrieve this value via a
     * conventional getter.
     */
    public final int secretLength;

    /**
     * Constructs a {@code HashAlgorithm} constant with its associated metadata.
     *
     * @param icaName      JCA provider algorithm name passed to
     *                     {@link javax.crypto.Mac#getInstance(String)}
     * @param uriName      algorithm label written to the {@code otpauth://}
     *                     URI {@code algorithm} query parameter
     * @param secretLength recommended shared-secret length in bytes; should be
     *                     at least as long as the HMAC output (RFC 4226 §4)
     */
    HashAlgorithm(String icaName, String uriName, int secretLength)
    {
        this.icaName = icaName;
        this.uriName = uriName;
        this.secretLength = secretLength;
    }

    /**
     * Returns the recommended shared-secret length in bytes for this algorithm.
     *
     * <p>This is a convenience getter for {@link #secretLength}.
     *
     * @return recommended secret length in bytes ({@code 20}, {@code 32},
     *         or {@code 64} for {@code SHA1}, {@code SHA256}, and
     *         {@code SHA512} respectively)
     */
    public int getSecretLength()
    {
        return secretLength;
    }
}
