package com.ayvacs.otp;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Holds a raw TOTP/HOTP secret and provides Base32 encoding/decoding
 * so secrets can be exchanged with standard authenticator applications.
 */
public class Secret
{

    // RFC 4648 Base32 alphabet (upper-case, no padding required for decode)
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private final byte[] secret;


    /**
     * Creates a {@code Secret} from raw bytes.
     *
     * @param secret the raw secret bytes; must not be {@code null} or empty
     * @throws IllegalArgumentException if {@code secret} is {@code null} or empty
     */
    public Secret(byte[] secret)
            throws IllegalArgumentException
    {
        if (secret == null || secret.length == 0)
            throw new IllegalArgumentException("Invalid secret.");

        this.secret = secret;
    }


    /**
     * Returns the raw secret bytes.
     *
     * @return the secret bytes; never {@code null}
     */
    public byte[] getSecret()
    {
        return secret;
    }


    /**
     * Encodes this secret as an unpadded, upper-case Base32 string compatible
     * with Google Authenticator, Authy, and other TOTP applications.
     *
     * @return Base32-encoded secret string
     */
    public String toBase32()
    {
        byte[] data = secret;
        StringBuilder sb = new StringBuilder();
        int buffer = 0;
        int bitsLeft = 0;

        for (byte b : data)
        {
            // for each byte, slide the buffer left 8 places and drop the new byte into the bottom
            // & 0xFF again prevents the range (-128 to 127) issue
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;

            // while at least 5 bits are available, peel off the oldest 5.
            // shifting right by the new bitsLeft moves those 5 bits to the bottom,
            // and & 0x1F (binary 11111) masks everything else away.
            // the result (0-31) indexes into the alphabet
            while (bitsLeft >= 5)
            {
                bitsLeft -= 5;
                sb.append(BASE32_ALPHABET.charAt((buffer >> bitsLeft) & 0x1F));
            }
        }

        // flush any remaining bits (pad to next 5-bit boundary)
        if (bitsLeft > 0)
        {
            sb.append(BASE32_ALPHABET.charAt((buffer << (5 - bitsLeft)) & 0x1F));
        }

        return sb.toString();
    }


    /**
     * Decodes a Base32 string (case-insensitive, padding optional) into a
     * {@link Secret}.  Whitespace and {@code '='} padding characters are
     * silently ignored.
     *
     * @param base32 Base32-encoded secret (e.g. from an authenticator app)
     * @return decoded {@link Secret}
     * @throws IllegalArgumentException if the string contains invalid Base32
     *                                  characters or is empty after sanitisation
     */
    public static Secret fromBase32(String base32)
            throws IllegalArgumentException
    {
        if (base32 == null)
            throw new IllegalArgumentException("Base32 string must not be null.");

        // Normalise: upper-case, strip whitespace and '=' padding
        String clean = base32
            .toUpperCase()
            .replaceAll("[\\s=]", "");
        if (clean.isEmpty())
            throw new IllegalArgumentException("Base32 string is empty.");

        // Decode
        int buffer = 0;
        int bitsLeft = 0;
        byte[] output = new byte[clean.length() * 5 / 8];
        int index = 0;

        for (char c : clean.toCharArray())
        {
            // convert each character to its 5-bit value
            int val = BASE32_ALPHABET.indexOf(c);
            if (val < 0)
                throw new IllegalArgumentException(
                        "Invalid Base32 character: '" + c + "'");

            // slide the buffer left 5 places and drop the new 5-bit value into the bottom
            buffer = (buffer << 5) | val;
            bitsLeft += 5;

            // whenever 8 bits are available, emit a byte
            // same idea as before: shifting right by the new bitsLeft
            // moves the oldest 8 unused bits to the bottom,
            // & 0xFF masks away everything above them,
            // and the cast to byte stores them.
            // Older bits that were already used
            // stay higher up and get ignored by the mask.
            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                output[index++] = (byte)((buffer >> bitsLeft) & 0xFF);
            }
        }

        return new Secret(Arrays.copyOf(output, index));
    }


    /**
     * Generates a cryptographically random secret of the recommended length
     * for the given {@link HashAlgorithm}.
     *
     * @param algorithm the hash algorithm that will be used with this secret
     * @return a new random {@link Secret}
     */
    public static Secret generateSecret(HashAlgorithm algorithm)
    {
        byte[] secret = new byte[algorithm.getSecretLength()];
        new SecureRandom().nextBytes(secret);

        return new Secret(secret);
    }


    /**
     * Generates a 20-byte (SHA-1 length) random secret.
     *
     * @return a new random {@link Secret}
     */
    public static Secret generateSecret()
    {
        return generateSecret(HashAlgorithm.SHA1);
    }
}
