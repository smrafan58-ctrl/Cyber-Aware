package com.cyberaware.service;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.cyberaware.dto.BlacklistCheckResult;
import com.cyberaware.dto.BlacklistEntryRequest;
import com.cyberaware.model.BlacklistedUrl;
import com.cyberaware.repository.BlacklistedUrlRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

/**
 * Integrates Google Safe Browsing API v4 and the BlacklistedUrl database table
 * to verify URLs, with graceful fallback when the API key is missing or
 * external requests fail.
 */
@Service
public class CloudBlacklistService {

    private static final Logger logger = LoggerFactory.getLogger(CloudBlacklistService.class);

    private static final List<String> THREAT_TYPES = List.of(
            "MALWARE",
            "SOCIAL_ENGINEERING",
            "UNWANTED_SOFTWARE"
    );

    private static final Pattern HOST_FALLBACK_PATTERN = Pattern.compile(
            "^(?:https?://)?(?:[^/@\\s]+@)?([^/:?\\s#]+)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern DOMAIN_VALIDATION_PATTERN = Pattern.compile(
            "^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,63}|xn--[a-z0-9]{2,59})$"
                    + "|^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    private final BlacklistedUrlRepository blacklistedUrlRepository;
    private final RestTemplate restTemplate;
    private final String safeBrowsingApiKey;
    private final String safeBrowsingApiUrl;

    public CloudBlacklistService(
            BlacklistedUrlRepository blacklistedUrlRepository,
            RestTemplate restTemplate,
            @Value("${google.safebrowsing.api.key:}") String safeBrowsingApiKey,
            @Value("${google.safebrowsing.api.url:https://safebrowsing.googleapis.com/v4/threatMatches:find}") String safeBrowsingApiUrl) {
        this.blacklistedUrlRepository = blacklistedUrlRepository;
        this.restTemplate = restTemplate;
        this.safeBrowsingApiKey = safeBrowsingApiKey == null ? "" : safeBrowsingApiKey.trim();
        this.safeBrowsingApiUrl = safeBrowsingApiUrl;
        if (this.safeBrowsingApiKey.isEmpty()) {
            logger.info("CloudBlacklistService initialized in local mode (Custom Blacklist DB + URL Heuristics). Set GOOGLE_SAFEBROWSING_API_KEY to enable Google Safe Browsing API v4.");
        } else {
            logger.info("CloudBlacklistService initialized with Google Safe Browsing API v4 enabled.");
        }
    }

    /**
     * Checks a single URL against the custom BlacklistedUrl DB table and
     * Google Safe Browsing API v4.
     */
    public BlacklistCheckResult checkUrl(String url) {
        List<String> matchReasons = new ArrayList<>();
        Set<String> matchedCategories = new LinkedHashSet<>();

        String host = normalizeDomain(url);
        if (!host.isEmpty()) {
            Optional<BlacklistedUrl> dbMatch = findMatchingBlacklistEntry(host);
            if (dbMatch.isPresent()) {
                BlacklistedUrl entry = dbMatch.get();
                String category = entry.getThreatCategory() != null ? entry.getThreatCategory() : "Phishing";
                matchedCategories.add(category);
                String note = (entry.getReason() != null && !entry.getReason().isBlank())
                        ? " — " + entry.getReason()
                        : "";
                matchReasons.add(String.format(
                        "Cloud Blacklist Match (+80): Domain '%s' matches custom blacklist entry '%s' (%s%s).",
                        host, entry.getDomain(), category, note));
            }
        }

        if (safeBrowsingApiKey.isEmpty()) {
            if (!matchReasons.isEmpty()) {
                return new BlacklistCheckResult(
                        true,
                        BlacklistCheckResult.STATUS_FLAGGED,
                        "Flagged by Custom Blacklist DB.",
                        matchReasons,
                        new ArrayList<>(matchedCategories));
            }
            return new BlacklistCheckResult(
                    false,
                    BlacklistCheckResult.STATUS_LOCAL_VERIFIED,
                    "Verified against Custom Blacklist DB & URL Heuristic Engine.",
                    matchReasons,
                    new ArrayList<>(matchedCategories));
        }

        try {
            List<Map<String, Object>> apiMatches = queryGoogleSafeBrowsing(url);
            for (Map<String, Object> match : apiMatches) {
                String threatType = String.valueOf(match.getOrDefault("threatType", "MALWARE"));
                String matchedUrl = extractMatchedUrl(match);
                String category = mapThreatTypeToCategory(threatType);
                matchedCategories.add(category);
                matchReasons.add(String.format(
                        "Cloud Blacklist Match (+80): Google Safe Browsing flagged '%s' as %s.",
                        matchedUrl, threatType));
            }

            if (!matchReasons.isEmpty()) {
                return new BlacklistCheckResult(
                        true,
                        BlacklistCheckResult.STATUS_FLAGGED,
                        "Flagged by Cloud Blacklist verification.",
                        matchReasons,
                        new ArrayList<>(matchedCategories));
            }

            return new BlacklistCheckResult(
                    false,
                    BlacklistCheckResult.STATUS_CHECKED,
                    "Verified against Google Safe Browsing API v4 and Custom Blacklist DB — no threat matches.",
                    matchReasons,
                    new ArrayList<>(matchedCategories));
        } catch (Exception ex) {
            logger.warn("Google Safe Browsing API request failed; continuing with local URL heuristics & custom DB: {}", ex.getMessage());
            if (!matchReasons.isEmpty()) {
                return new BlacklistCheckResult(
                        true,
                        BlacklistCheckResult.STATUS_FLAGGED,
                        "Flagged by Custom Blacklist DB (Google Safe Browsing unreachable — local fallback active).",
                        matchReasons,
                        new ArrayList<>(matchedCategories));
            }
            return new BlacklistCheckResult(
                    false,
                    BlacklistCheckResult.STATUS_LOCAL_FALLBACK,
                    "Google Safe Browsing API unreachable — evaluated using local URL heuristics & custom blacklist DB.",
                    matchReasons,
                    new ArrayList<>(matchedCategories));
        }
    }

    public List<BlacklistedUrl> getAllBlacklistedUrls() {
        return blacklistedUrlRepository.findAllByOrderByReportedAtDesc();
    }

    /**
     * Validates, normalizes, and saves a new domain to the BlacklistedUrl table.
     */
    public BlacklistedUrl addBlacklistEntry(BlacklistEntryRequest request) {
        if (request == null || request.getDomain() == null || request.getDomain().isBlank()) {
            throw new IllegalArgumentException("Domain or URL must not be empty.");
        }
        String normalized = normalizeDomain(request.getDomain());
        if (normalized.isEmpty() || !DOMAIN_VALIDATION_PATTERN.matcher(normalized).matches()) {
            throw new IllegalArgumentException("Please enter a valid domain or IPv4 address (e.g. evil-site.com).");
        }
        if (blacklistedUrlRepository.existsByDomainIgnoreCase(normalized)) {
            throw new IllegalStateException("Domain '" + normalized + "' is already in the blacklist.");
        }

        String category = normalizeAdminCategory(request.getThreatCategory());
        String reason = (request.getReason() != null && !request.getReason().isBlank())
                ? request.getReason().trim()
                : "Added by administrator via CyberAware Admin Portal";

        BlacklistedUrl entry = new BlacklistedUrl(normalized, category, reason, "ADMIN_PORTAL");
        return blacklistedUrlRepository.save(entry);
    }

    /**
     * Removes a blacklisted domain entry by ID.
     */
    public void deleteBlacklistEntry(Long id) {
        if (id == null || !blacklistedUrlRepository.existsById(id)) {
            throw new IllegalArgumentException("Blacklist entry not found with ID: " + id);
        }
        blacklistedUrlRepository.deleteById(id);
    }

    private String normalizeAdminCategory(String category) {
        if (category == null || category.isBlank()) {
            return "Phishing";
        }
        String trimmed = category.trim();
        if (trimmed.equalsIgnoreCase("Malware") || trimmed.equalsIgnoreCase("Malicious Application")) {
            return "Malware";
        }
        if (trimmed.equalsIgnoreCase("Unwanted Software")) {
            return "Unwanted Software";
        }
        return "Phishing";
    }

    /**
     * Normalizes a URL or bare domain into its lowercase canonical host without "www.".
     */
    public String normalizeDomain(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        String trimmed = rawUrl.trim();
        String candidate = trimmed.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*")
                ? trimmed
                : "http://" + trimmed;

        String host = null;
        try {
            URI uri = URI.create(candidate);
            host = uri.getHost();
        } catch (IllegalArgumentException ignored) {
            // Fall through to regex extraction for malformed URLs
        }

        if (host == null || host.isBlank()) {
            Matcher matcher = HOST_FALLBACK_PATTERN.matcher(trimmed);
            if (matcher.find()) {
                host = matcher.group(1);
            }
        }

        if (host == null) {
            return "";
        }

        String normalized = host.toLowerCase(Locale.ROOT).trim();
        while (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if (normalized.startsWith("www.") && normalized.length() > 4) {
            normalized = normalized.substring(4);
        }
        return normalized;
    }

    private Optional<BlacklistedUrl> findMatchingBlacklistEntry(String host) {
        String current = host;
        while (current != null && !current.isEmpty()) {
            Optional<BlacklistedUrl> match = blacklistedUrlRepository.findByDomainIgnoreCase(current);
            if (match.isPresent()) {
                return match;
            }
            int dotIndex = current.indexOf('.');
            if (dotIndex < 0) {
                break;
            }
            String parent = current.substring(dotIndex + 1);
            if (!parent.contains(".")) {
                break;
            }
            current = parent;
        }
        return Optional.empty();
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> queryGoogleSafeBrowsing(String url) {
        if (url == null || url.isBlank()) {
            return List.of();
        }
        String formatted = url.matches("(?i)^https?://.*") ? url : "https://" + url;

        Map<String, Object> client = Map.of(
                "clientId", "cyberaware-url-scanner",
                "clientVersion", "1.0.0"
        );

        Map<String, Object> threatInfo = new LinkedHashMap<>();
        threatInfo.put("threatTypes", THREAT_TYPES);
        threatInfo.put("platformTypes", List.of("ANY_PLATFORM"));
        threatInfo.put("threatEntryTypes", List.of("URL"));
        threatInfo.put("threatEntries", List.of(Map.of("url", formatted)));

        Map<String, Object> requestBody = new LinkedHashMap<>();
        requestBody.put("client", client);
        requestBody.put("threatInfo", threatInfo);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<Map<String, Object>> entity = new HttpEntity<>(requestBody, headers);

        String endpoint = safeBrowsingApiUrl + "?key=" + safeBrowsingApiKey;
        ResponseEntity<Map> response = restTemplate.postForEntity(endpoint, entity, Map.class);
        Map<String, Object> body = response.getBody();
        if (body == null || !body.containsKey("matches")) {
            return List.of();
        }

        Object matchesObj = body.get("matches");
        if (matchesObj instanceof List<?> list) {
            List<Map<String, Object>> matches = new ArrayList<>();
            for (Object item : list) {
                if (item instanceof Map<?, ?> map) {
                    matches.add((Map<String, Object>) map);
                }
            }
            return matches;
        }
        return List.of();
    }

    @SuppressWarnings("unchecked")
    private String extractMatchedUrl(Map<String, Object> match) {
        Object threatObj = match.get("threat");
        if (threatObj instanceof Map<?, ?> threatMap) {
            Object url = ((Map<String, Object>) threatMap).get("url");
            if (url != null) {
                return String.valueOf(url);
            }
        }
        return "unknown-url";
    }

    private String mapThreatTypeToCategory(String threatType) {
        if ("MALWARE".equalsIgnoreCase(threatType)) {
            return "Malware";
        }
        if ("UNWANTED_SOFTWARE".equalsIgnoreCase(threatType)) {
            return "Unwanted Software";
        }
        return "Phishing";
    }
}
