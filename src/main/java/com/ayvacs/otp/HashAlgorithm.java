package com.ayvacs.otp;

public enum HashAlgorithm {
    SHA1("HmacSHA1", "SHA1", 20),
    SHA256("HmacSHA256", "SHA256", 32),
    SHA512("HmacSHA512", "SHA512", 64);

    public final String icaName;
    public final String uriName;
    public final int secretLength;

    HashAlgorithm(String icaName,
              String uriName,
              int secretLength) {
        this.icaName = icaName;
        this.uriName = uriName;
        this.secretLength = secretLength;
    }

    public int getSecretLength() { return secretLength; }
}
