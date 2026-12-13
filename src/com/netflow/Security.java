package com.netflow;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.regex.Pattern;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import com.netflow.AccountServices.*;
import com.netflow.Database.*;
import com.netflow.Enums.*;
import com.netflow.MetricsServices.*;
import com.netflow.Models.*;
import com.netflow.NetworkServices.*;
import com.netflow.ResourceServices.*;
import com.netflow.Security.*;

final class Security {
    private static final SecureRandom RNG = new SecureRandom();

    private Security() { }

    static String newSalt() {
        byte[] b = new byte[16];
        RNG.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    static String hash(String salt, String password) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), HexFormat.of().parseHex(salt), 65_000, 256);
            byte[] out = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return HexFormat.of().formatHex(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Password hashing unavailable", e);
        }
    }

    static boolean matches(String salt, String password, String expectedHash) {
        return MessageDigest.isEqual(
                hash(salt, password).getBytes(StandardCharsets.UTF_8),
                expectedHash.getBytes(StandardCharsets.UTF_8));
    }

    // ===== Validate (was Validate.java) =====
    static final class Validate {
        private static final Pattern EMAIL = Pattern.compile("^[\\w.+-]+@[\\w-]+(\\.[\\w-]+)+$");
        private static final Pattern IPV4 =
                Pattern.compile("^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$");

        private Validate() { }

        static String text(String value, String field, int max) {
            if (value == null || value.isBlank()) throw new IllegalArgumentException(field + " cannot be empty");
            String v = value.strip();
            if (v.length() > max) throw new IllegalArgumentException(field + " must be at most " + max + " characters");
            return v;
        }

        static String email(String value) {
            String v = text(value, "Email", 120).toLowerCase();
            if (!EMAIL.matcher(v).matches()) throw new IllegalArgumentException("Invalid email address");
            return v;
        }

        static String ip(String value) {
            String v = text(value, "IP address", 15);
            if (!IPV4.matcher(v).matches()) throw new IllegalArgumentException("Invalid IPv4 address: " + v);
            return v;
        }
    }
}
