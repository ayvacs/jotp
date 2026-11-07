package com.ayvacs.otp;

import java.security.SecureRandom;

public class Secret {
    private final byte[] secret;


    public Secret(byte[] secret)
            throws IllegalArgumentException {

        if (secret == null || secret.length == 0)
            throw new IllegalArgumentException("Invalid secret.");
        this.secret = secret;
    }


    public byte[] getSecret() { return secret; }


    public static Secret generateSecret() {
        byte[] secret = new byte[20];
        new SecureRandom().nextBytes(secret);
        return new Secret(secret);
    }
}
