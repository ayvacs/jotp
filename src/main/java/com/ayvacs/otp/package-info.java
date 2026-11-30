/**
 * JOTP — a lightweight Java library for Time-based One-Time Password (TOTP)
 * generation and validation, as defined by
 * <a href="https://datatracker.ietf.org/doc/html/rfc6238">RFC 6238</a>.
 *
 * <h2>Examples</h2>
 * Generate a new secret and produce a code:
 * <pre>{@code
 * Secret secret = Secret.generateSecret();
 * TotpGenerator gen = new TotpGenerator(secret);
 * String code = gen.generate();                    // e.g. "482031"
 * }</pre>
 * Validate with a one-step clock-skew window:
 * <pre>{@code
 * boolean valid = gen.validate(code, Instant.now(), 1);
 * }</pre>
 * Share via a standard otpauth:// URI (e.g. for a QR code):
 * <pre>{@code
 * String uri = gen.toOtpAuthUri("alice@example.com", "MyApp");
 * }</pre>
 * Restore from a URI:
 * <pre>{@code
 * TotpGenerator restored = TotpGenerator.fromOtpAuthUri(uri);
 * }</pre>
 * Persist to / restore from JSON:
 * <pre>{@code
 * String json = gen.toJson();
 * TotpGenerator fromJson = TotpGenerator.fromJson(json);
 * }</pre>
 */
package com.ayvacs.otp;
