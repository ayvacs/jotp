package com.ayvacs.otp;

import com.google.gson.FormattingStyle;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Instant;

public class TotpGenerator {

    private static final int DEFAULT_TIME_STEP = 30;
    private static final int DEFAULT_DIGITS = 6;
    private static final HashAlgorithm DEFAULT_ALGORITHM = HashAlgorithm.SHA1;
    private static final Gson GSON = new GsonBuilder()
            .setFormattingStyle(FormattingStyle.COMPACT)
            .create();

    private final Secret secret;
    private final int timeStep;
    private final int digits;
    private final HashAlgorithm algorithm;



    public TotpGenerator(Secret secret) {
        this(secret, DEFAULT_TIME_STEP,
                DEFAULT_DIGITS, DEFAULT_ALGORITHM);
    }


    public TotpGenerator(Secret secret,
                         int timeStep,
                         int digits,
                         HashAlgorithm algorithm)
            throws IllegalArgumentException {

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


    public String generate(Instant instant)
            throws IllegalStateException {

        long unixTimeSeconds = instant.getEpochSecond();
        long counter = unixTimeSeconds / timeStep;

        try {
            byte[] counterBytes = ByteBuffer.allocate(8)
                    .putLong(counter)
                    .array();

            Mac mac = Mac.getInstance(algorithm.icaName);
            mac.init(new SecretKeySpec(secret.getSecret(), algorithm.icaName));

            byte[] hash = mac.doFinal(counterBytes);
            int offset = hash[hash.length-1] & 0x0F;

            int binary = ((hash[offset] & 0x7F) << 24)
                            | ((hash[offset + 1] & 0xFF) << 16)
                            | ((hash[offset + 2] & 0xFF) << 8)
                            | (hash[offset + 3] & 0xFF);

            int otp = (int) (binary % Math.pow(10, digits));
            return String.format("%0" + digits + "d", otp);
        } catch (Exception e) {
            throw new IllegalStateException("TOTP generation failed", e);
        }
    }


    public String generate()
            throws IllegalStateException {
        return generate(Instant.now());
    }


    public boolean validate(String otp,
                            Instant instant,
                            int allowedWindow) {
        if (otp == null || !otp.matches("\\d{"+digits+"}"))
            return false;

        if (allowedWindow < 0)
            return false;

        for (int i = -allowedWindow; i <= allowedWindow; i++) {
            long adjustedTime = instant.getEpochSecond() + (long)i*timeStep;
            if (adjustedTime < 0) continue;
            Instant adjustedInstant = Instant.ofEpochSecond(adjustedTime);

            if (generate(adjustedInstant).equals(otp))
                return true;
        }

        return false;
    }

    public String toJson() {
        return GSON.toJson(this);
    }

    public static TotpGenerator fromJson(String json) {
        return GSON.fromJson(json, TotpGenerator.class);
    }

}