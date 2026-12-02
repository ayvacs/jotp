package com.ayvacs.otp;

import com.google.gson.FormattingStyle;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;

/**
 * Generates and validates Time-based One-Time Passwords (TOTP) as defined by
 * <a href="https://datatracker.ietf.org/doc/html/rfc6238">RFC 6238</a>.
 *
 * <p>A {@code TotpGenerator} is constructed with a {@link Secret} and optional
 * parameters (time step, digit count, hash algorithm).  The defaults -
 * 30-second period, 6 digits, SHA-1 - match the most common authenticator
 * app configuration.
 *
 * <pre>{@code
 * Secret secret = Secret.generateSecret();
 * TotpGenerator gen = new TotpGenerator(secret);
 * String code = gen.generate();              // e.g. "482031"
 * boolean ok = gen.validate(code, Instant.now(), 1);
 * }</pre>
 */
public class TotpGenerator
{

    // STATIC CONSTANTS
    private static final int DEFAULT_TIME_STEP = 30;
    private static final int DEFAULT_DIGITS = 6;
    private static final HashAlgorithm DEFAULT_ALGORITHM = HashAlgorithm.SHA1;
    private static final Gson GSON = new GsonBuilder()
        .setFormattingStyle(FormattingStyle.COMPACT)
        .create();

    // INSTANCE CONSTANTS
    private final Secret secret;
    private final int timeStep;
    private final int digits;
    private final HashAlgorithm algorithm;



    /**
     * Creates a {@code TotpGenerator} with the default parameters:
     * 30-second time step, 6 digits, and SHA-1 - the standard configuration
     * used by Google Authenticator and most other authenticator apps.
     *
     * @param secret the shared secret; must not be {@code null}
     * @throws IllegalArgumentException if {@code secret} is {@code null}
     */
    public TotpGenerator(Secret secret)
    {
        this(secret, DEFAULT_TIME_STEP,
                     DEFAULT_DIGITS,
                     DEFAULT_ALGORITHM);
    }


    /**
     * Creates a fully configured {@code TotpGenerator}.
     *
     * @param secret    the shared secret; must not be {@code null}
     * @param timeStep  validity window of each code in seconds; must be &gt; 0
     * @param digits    number of digits in each OTP code; must be 6, 7, or 8
     * @param algorithm HMAC hash algorithm to use; must not be {@code null}
     * @throws IllegalArgumentException if any parameter fails its validation
     */
    public TotpGenerator(Secret secret,
                         int timeStep,
                         int digits,
                         HashAlgorithm algorithm)
            throws IllegalArgumentException
    {
        if (secret == null)
            throw new IllegalArgumentException("Invalid secret.");

        if (timeStep <= 0)
            throw new IllegalArgumentException("Invalid time step");

        if (digits < 6 || digits > 8)
            throw new IllegalArgumentException("Digits must be 6-8");

        if (algorithm == null)
            throw new IllegalArgumentException("Invalid algorithm");

        this.secret = secret;
        this.timeStep = timeStep;
        this.digits = digits;
        this.algorithm = algorithm;
    }


    /**
     * Generates a TOTP code for the given point in time.
     *
     * <p>The counter value is derived by dividing the Unix epoch-second of
     * {@code instant} by the configured time step (default 30 s), matching
     * the RFC 6238 T-step algorithm.
     *
     * @param instant the point in time for which to generate the code
     * @return zero-padded OTP string of length equal to the configured digit count
     * @throws IllegalStateException if the underlying HMAC operation fails
     */
    public String generate(Instant instant)
            throws IllegalStateException
    {
        long unixTimeSeconds = instant.getEpochSecond();

        // turn time into a counter;
        // every second within the same X-second window
        // yields the same counter.
        long counter = unixTimeSeconds / timeStep;

        try
        {
            // encode the counter as 8 bytes (big-endian)
            byte[] counterBytes = ByteBuffer.allocate(8)
                .putLong(counter)
                .array();

            // HMAC the counter with the shared secret
            Mac mac = Mac.getInstance(algorithm.icaName);
            mac.init(
                new SecretKeySpec(
                    secret.getSecret(),
                    algorithm.icaName));
            byte[] hash = mac.doFinal(counterBytes);

            // dynamic truncation;
            // turn a 20-byte hash into a X-digit number
            // choose where to start; lowest 4 bits of the byte
            // gives us a number from 0-15 incl.
            int offset = hash[hash.length-1] & 0x0F;

            // read 4 bytes & merge into one int
            // byte at offset   0: shifted left 24 bits: occupies the top 8 bits
            // byte at offset + 1: shifted left 16 bits: next 8 bits
            // byte at offset + 2: shifted left  8 bits: next 8 bits
            // byte at offset + 3: no shift            : bottom 8 bits
            int binary = ((hash[offset]     & 0x7F) << 24)
                       | ((hash[offset + 1] & 0xFF) << 16)
                       | ((hash[offset + 2] & 0xFF) << 8)
                       |  (hash[offset + 3] & 0xFF);

            // reduce to X digits and pad
            int otp = (int)(binary % Math.pow(10, digits));
            return String.format("%0" + digits + "d", otp);
        }
        catch (Exception e)
        {
            throw new IllegalStateException("TOTP generation failed", e);
        }
    }


    /**
     * Generates a TOTP code for the current wall-clock time.
     *
     * <p>Equivalent to {@code generate(Instant.now())}.
     *
     * @return zero-padded OTP string of length equal to the configured digit count
     * @throws IllegalStateException if the underlying HMAC operation fails
     */
    public String generate()
            throws IllegalStateException
    {
        return generate(Instant.now());
    }


    /**
     * Validates a TOTP code at a certain timestamp.
     * 
     * @param otp  the OTP string to validate
     * @param time the reference point in time
     * @return {@code true} if the code is valid, {@code false} otherwise (including
     *         if {@code otp} is {@code null}, not the right digit length, or
     *         {@code time} is negative)
     */
    private boolean validateAtTimestamp(String otp,
                                        long time)
    {
        if (otp == null
         || !otp.matches("\\d{"+digits+"}"))
            return false;

        // times before 1970 would produce a negative timestamp
        if (time < 0)
            return false;

        // generate and compare
        Instant instant = Instant.ofEpochSecond(time);
        return generate(instant).equals(otp);
    }


    /**
     * Validates a TOTP code against a reference instant, allowing for clock skew
     * between the client and server.
     *
     * <p>The check is performed over the range
     * {@code [instant − allowedWindow × timeStep, instant + allowedWindow × timeStep]},
     * one time-step per iteration.  An {@code allowedWindow} of {@code 1} is
     * typically sufficient to handle minor clock drift.
     *
     * @param otp           the OTP string to validate
     * @param instant       the reference point in time (normally {@code Instant.now()})
     * @param allowedWindow number of time steps to check on either side of
     *                      {@code instant}; use {@code 0} for strict validation
     * @return {@code true} if the code matches any allowed time step,
     *         {@code false} otherwise (including if {@code otp} is {@code null},
     *         not the right digit length, or {@code allowedWindow} is negative)
     */
    public boolean validate(String otp,
                            Instant instant,
                            int allowedWindow)
    {
        if (otp == null
         || !otp.matches("\\d{"+digits+"}")
         || allowedWindow < 0)
            return false;

        // validate current step -> this step -> previous step
        for (int i = -allowedWindow; i <= allowedWindow; i++)
        {
            // shift the reference time by i whole steps
            long adjustedTime = instant.getEpochSecond()
                                + (long)(i * timeStep);
            
            boolean valid = validateAtTimestamp(otp, adjustedTime);
            if (valid)
                return true;
        }

        return false;
    }

    /**
     * Serialises this generator to a compact JSON string using Gson.
     *
     * <p>The resulting string can be stored and later restored via
     * {@link #fromJson(String)}.
     *
     * @return a compact JSON representation of this generator
     */
    public String toJson()
    {
        return GSON.toJson(this);
    }

    /**
     * Deserialises a {@code TotpGenerator} from a JSON string previously
     * produced by {@link #toJson()}.
     *
     * @param json the JSON string to parse
     * @return the reconstructed {@link TotpGenerator}
     */
    public static TotpGenerator fromJson(String json)
    {
        return GSON.fromJson(json, TotpGenerator.class);
    }


    /**
     * Generates a standard {@code otpauth://totp/} URI for this generator.
     * The URI encodes all parameters needed to reconstruct the generator and
     * can be rendered as a QR code for import into authenticator apps.
     *
     * <p>Format: {@code otpauth://totp/<label>?secret=<base32>&issuer=<issuer>
     * &algorithm=<alg>&digits=<digits>&period=<step>}
     *
     * @param label  human-readable account name shown in the authenticator app
     *               (e.g. {@code "user@example.com"})
     * @param issuer service or organisation name shown in the authenticator app
     *               (e.g. {@code "MyApp"}); may be {@code null} to omit
     * @return a valid {@code otpauth://} URI string
     * @throws IllegalArgumentException if label is null or blank
     */
    public String toOtpAuthUri(String label, String issuer)
    {
        if (label == null || label.isBlank())
            throw new IllegalArgumentException("Label must not be null or blank.");

        String encodedLabel = URLEncoder
            .encode(label, StandardCharsets.UTF_8)
            .replace("+", "%20");

        StringBuilder sb = new StringBuilder("otpauth://totp/");
        sb.append(encodedLabel);
        sb.append("?secret=")
          .append(secret.toBase32());
        sb.append("&algorithm=")
          .append(algorithm.uriName);
        sb.append("&digits=")
          .append(digits);
        sb.append("&period=")
          .append(timeStep);

        if (issuer != null && !issuer.isBlank())
        {
            String encoded = URLEncoder
                .encode(issuer, StandardCharsets.UTF_8)
                .replace("+", "%20");

            sb.append("&issuer=")
              .append(encoded);
        }

        return sb.toString();
    }


    /**
     * Parses an {@code otpauth://totp/} URI and returns a configured
     * {@link TotpGenerator}.  All parameters ({@code algorithm}, {@code digits},
     * {@code period}) default to RFC/Google-spec values when absent.
     *
     * @param uri the {@code otpauth://} URI string to parse
     * @return a {@link TotpGenerator} configured from the URI
     * @throws IllegalArgumentException if the URI is malformed, not a TOTP URI,
     *                                  or the {@code secret} parameter is missing
     */
    public static TotpGenerator fromOtpAuthUri(String uri)
    {
        if (uri == null)
            throw new IllegalArgumentException("URI must not be null.");

        URI parsed;
        try
        {
            parsed = URI.create(uri.trim());
        }
        catch (IllegalArgumentException e)
        {
            throw new IllegalArgumentException("Malformed URI: " + e.getMessage(), e);
        }

        if (!"otpauth".equalsIgnoreCase(parsed.getScheme()))
            throw new IllegalArgumentException("URI scheme must be 'otpauth'.");

        if (!"totp".equalsIgnoreCase(parsed.getHost()))
            throw new IllegalArgumentException("URI host must be 'totp'.");

        String query = parsed.getRawQuery();
        if (query == null || query.isBlank())
            throw new IllegalArgumentException("URI has no query parameters.");

        String secretParam = null;
        String algorithmParam = null;
        int digitsParam = DEFAULT_DIGITS;
        int periodParam = DEFAULT_TIME_STEP;

        // split uri
        for (String part : query.split("&"))
        {
            String[] kv = part.split("=", 2);
            if (kv.length != 2)
                continue;

            String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8).toLowerCase();
            String value = URLDecoder.decode(kv[1], StandardCharsets.UTF_8);

            switch (key)
            {
                case "secret"    -> secretParam    = value;
                case "algorithm" -> algorithmParam = value.toUpperCase();
                case "digits"    -> digitsParam    = Integer.parseInt(value);
                case "period"    -> periodParam    = Integer.parseInt(value);
                default          -> { /* ignore unknown params */ }
            }
        }

        if (secretParam == null || secretParam.isBlank())
            throw new IllegalArgumentException("URI is missing required 'secret' parameter.");

        Secret secret = Secret.fromBase32(secretParam);

        // determine the algo to use
        HashAlgorithm algorithm = DEFAULT_ALGORITHM;
        if (algorithmParam != null)
        {
            algorithm = switch (algorithmParam)
            {
                case "SHA256" -> HashAlgorithm.SHA256;
                case "SHA512" -> HashAlgorithm.SHA512;
                default       -> HashAlgorithm.SHA1;
            };
        }

        return new TotpGenerator(secret, periodParam, digitsParam, algorithm);
    }

}