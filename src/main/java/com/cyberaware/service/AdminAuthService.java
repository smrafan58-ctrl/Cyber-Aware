package com.cyberaware.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Manages Admin Portal credential verification and short-lived bearer tokens.
 */
@Service
public class AdminAuthService {

    private static final long SESSION_TTL_HOURS = 8;

    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, AdminSession> activeSessions = new ConcurrentHashMap<>();

    private final String configuredUsername;
    private final String configuredPassword;

    public AdminAuthService(
            @Value("${admin.username:admin}") String configuredUsername,
            @Value("${admin.password:admin123}") String configuredPassword) {
        this.configuredUsername = configuredUsername;
        this.configuredPassword = configuredPassword;
    }

    /**
     * Authenticates admin credentials using constant-time comparison and returns
     * a newly issued session token if valid.
     */
    public Optional<AdminSession> authenticate(String username, String password) {
        if (username == null || password == null) {
            return Optional.empty();
        }
        boolean userMatches = constantTimeEquals(configuredUsername, username.trim());
        boolean passMatches = constantTimeEquals(configuredPassword, password);
        if (!userMatches || !passMatches) {
            return Optional.empty();
        }

        byte[] tokenBytes = new byte[32];
        secureRandom.nextBytes(tokenBytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
        Instant expiresAt = Instant.now().plus(SESSION_TTL_HOURS, ChronoUnit.HOURS);

        AdminSession session = new AdminSession(token, configuredUsername, expiresAt);
        activeSessions.put(token, session);
        cleanupExpiredSessions();
        return Optional.of(session);
    }

    public Optional<AdminSession> validateToken(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        String trimmed = token.trim();
        AdminSession session = activeSessions.get(trimmed);
        if (session == null) {
            return Optional.empty();
        }
        if (Instant.now().isAfter(session.expiresAt())) {
            activeSessions.remove(trimmed);
            return Optional.empty();
        }
        return Optional.of(session);
    }

    public void revokeToken(String token) {
        if (token != null && !token.isBlank()) {
            activeSessions.remove(token.trim());
        }
    }

    private boolean constantTimeEquals(String expected, String actual) {
        byte[] a = expected.getBytes(StandardCharsets.UTF_8);
        byte[] b = actual.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(a, b);
    }

    private void cleanupExpiredSessions() {
        Instant now = Instant.now();
        activeSessions.entrySet().removeIf(entry -> now.isAfter(entry.getValue().expiresAt()));
    }

    public record AdminSession(String token, String username, Instant expiresAt) {
    }
}
