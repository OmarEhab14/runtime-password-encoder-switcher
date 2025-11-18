package com.example.security.springsecuritypractice1.config;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

public class DynamicDelegatingPasswordEncoder implements PasswordEncoder {
    private static volatile DynamicDelegatingPasswordEncoder instance;

    private static final String NO_PASSWORD_ENCODER_MAPPED = "There is no password encoder mapped for the id '%s'. "
            + "Check your configuration to ensure it matches one of the registered encoders.";

    private static final String NO_PASSWORD_ENCODER_PREFIX = "Given that there is no default password encoder configured, each password must have a password encoding prefix. "
            + "Please either prefix this password with '{noop}' or set a default password encoder in `DynamicDelegatingPasswordEncoder`.";

    private static final String MALFORMED_PASSWORD_ENCODER_PREFIX = "The name of the password encoder is improperly "
            + "formatted or incomplete. The format should be '%sENCODER%spassword'.";

    private final String ID_PREFIX = "{";

    private final String ID_SUFFIX = "}";

    private volatile String idForEncode;

    private volatile PasswordEncoder passwordEncoderForEncode;

    private final Map<String, PasswordEncoder> idToPasswordEncoder;

    private PasswordEncoder defaultPasswordEncoderForMatches = new DynamicDelegatingPasswordEncoder.UnmappedIdPasswordEncoder();

    private DynamicDelegatingPasswordEncoder() {
        super();
        this.idForEncode = "bcrypt"; // Default value
        Map<String, PasswordEncoder> encoders = setupEncoders();
        this.idToPasswordEncoder = Collections.unmodifiableMap(encoders);
        this.passwordEncoderForEncode = idToPasswordEncoder.get(idForEncode);
    }

    public static DynamicDelegatingPasswordEncoder getInstance() {
        if (instance == null) {
            synchronized (DynamicDelegatingPasswordEncoder.class) {
                if (instance == null) {
                    instance = new DynamicDelegatingPasswordEncoder();
                }
            }
        }
        return instance;
    }

    private Map<String, PasswordEncoder> setupEncoders() {
        Map<String, PasswordEncoder> encoders = new HashMap<>();
        encoders.put("bcrypt", new BCryptPasswordEncoder());
        encoders.put("ldap", new org.springframework.security.crypto.password.LdapShaPasswordEncoder());
        encoders.put("MD4", new org.springframework.security.crypto.password.Md4PasswordEncoder());
        encoders.put("MD5", new org.springframework.security.crypto.password.MessageDigestPasswordEncoder("MD5"));
        encoders.put("noop", org.springframework.security.crypto.password.NoOpPasswordEncoder.getInstance());
        encoders.put("pbkdf2", Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_5());
        encoders.put("pbkdf2@SpringSecurity_v5_8", Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8());
        encoders.put("scrypt", SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1());
        encoders.put("scrypt@SpringSecurity_v5_8", SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8());
        encoders.put("SHA-1", new org.springframework.security.crypto.password.MessageDigestPasswordEncoder("SHA-1"));
        encoders.put("SHA-256",
                new org.springframework.security.crypto.password.MessageDigestPasswordEncoder("SHA-256"));
        encoders.put("sha256", new org.springframework.security.crypto.password.StandardPasswordEncoder());
        encoders.put("argon2", Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2());
        encoders.put("argon2@SpringSecurity_v5_8", Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8());
        return encoders;
    }

    public void setIdForEncode(String idForEncode) {
        if (idToPasswordEncoder.containsKey(idForEncode)) {
            this.idForEncode = idForEncode;
            this.passwordEncoderForEncode = idToPasswordEncoder.get(idForEncode);
            System.out.println("setIdForEncode called: " + idForEncode + ", current: " + this.idForEncode);
        } else {
            System.out.println("Encoder not found: " + idForEncode + ", available: " + idToPasswordEncoder.keySet());
        }
    }

    public String getIdForEncode() {
        return idForEncode;
    }

    public void setDefaultPasswordEncoderForMatches(PasswordEncoder defaultPasswordEncoderForMatches) {
        if (defaultPasswordEncoderForMatches == null) {
            throw new IllegalArgumentException("defaultPasswordEncoderForMatches cannot be null");
        }
        this.defaultPasswordEncoderForMatches = defaultPasswordEncoderForMatches;
    }

    @Override
    public String encode(CharSequence rawPassword) {
        System.out.println("Encoding with: " + this.idForEncode);
        return this.ID_PREFIX + this.idForEncode + this.ID_SUFFIX + this.passwordEncoderForEncode.encode(rawPassword);
    }

    @Override
    public boolean matches(CharSequence rawPassword, String prefixEncodedPassword) {
        if (rawPassword == null && prefixEncodedPassword == null) {
            return true;
        }
        String id = extractId(prefixEncodedPassword);
        PasswordEncoder delegate = this.idToPasswordEncoder.get(id);
        if (delegate == null) {
            return this.defaultPasswordEncoderForMatches.matches(rawPassword, prefixEncodedPassword);
        }
        String encodedPassword = extractEncodedPassword(prefixEncodedPassword);
        return delegate.matches(rawPassword, encodedPassword);
    }

    private String extractId(String prefixEncodedPassword) {
        if (prefixEncodedPassword == null) {
            return null;
        }
        int start = prefixEncodedPassword.indexOf(this.ID_PREFIX);
        if (start != 0) {
            return null;
        }
        int end = prefixEncodedPassword.indexOf(this.ID_SUFFIX, start);
        if (end < 0) {
            return null;
        }
        return prefixEncodedPassword.substring(start + this.ID_PREFIX.length(), end);
    }

    @Override
    public boolean upgradeEncoding(String prefixEncodedPassword) {
        String id = extractId(prefixEncodedPassword);
        if (!this.idForEncode.equalsIgnoreCase(id)) {
            return true;
        }
        else {
            String encodedPassword = extractEncodedPassword(prefixEncodedPassword);
            return this.idToPasswordEncoder.get(id).upgradeEncoding(encodedPassword);
        }
    }

    private String extractEncodedPassword(String prefixEncodedPassword) {
        int start = prefixEncodedPassword.indexOf(this.ID_SUFFIX);
        return prefixEncodedPassword.substring(start + this.ID_SUFFIX.length());
    }

    private class UnmappedIdPasswordEncoder implements PasswordEncoder {

        @Override
        public String encode(CharSequence rawPassword) {
            throw new UnsupportedOperationException("encode is not supported");
        }

        @Override
        public boolean matches(CharSequence rawPassword, String prefixEncodedPassword) {
            String id = extractId(prefixEncodedPassword);
            if (id != null && !id.isBlank()) {
                throw new IllegalArgumentException(String.format(NO_PASSWORD_ENCODER_MAPPED, id));
            }
            if (prefixEncodedPassword != null && !prefixEncodedPassword.isBlank()) {
                int start = prefixEncodedPassword.indexOf(DynamicDelegatingPasswordEncoder.this.ID_PREFIX);
                int end = prefixEncodedPassword.indexOf(DynamicDelegatingPasswordEncoder.this.ID_SUFFIX, start);
                if (start < 0 && end < 0) {
                    throw new IllegalArgumentException(NO_PASSWORD_ENCODER_PREFIX);
                }
            }
            throw new IllegalArgumentException(String.format(MALFORMED_PASSWORD_ENCODER_PREFIX,
                    DynamicDelegatingPasswordEncoder.this.ID_PREFIX, DynamicDelegatingPasswordEncoder.this.ID_SUFFIX));
        }

    }
}