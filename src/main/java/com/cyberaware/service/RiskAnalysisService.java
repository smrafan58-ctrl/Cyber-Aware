package com.cyberaware.service;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.cyberaware.dto.BlacklistCheckResult;
import com.cyberaware.dto.ScanResult;
import com.cyberaware.dto.UrlIntelligence;
import com.cyberaware.model.ScanHistory;
import com.cyberaware.repository.ScanHistoryRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * URL-only security risk scoring engine combining Google Safe Browsing API v4,
 * the custom BlacklistedUrl table, and URL structural/heuristic inspection.
 */
@Service
public class RiskAnalysisService {

    public static final String CATEGORY_PHISHING = "Phishing";
    public static final String CATEGORY_MALWARE = "Malware";
    public static final String CATEGORY_UNWANTED = "Unwanted Software";
    public static final String CATEGORY_SAFE = "Safe";

    private static final Pattern WHITESPACE_PATTERN = Pattern.compile("\\s");
    private static final Pattern EXPLICIT_SCHEME_PATTERN = Pattern.compile("^([a-zA-Z][a-zA-Z0-9+.-]*)://.*");

    private static final Pattern VALID_DOMAIN_PATTERN = Pattern.compile(
            "^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,63}|xn--[a-z0-9]{2,59})$"
    );

    private static final Pattern VALID_IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    private static final Pattern URL_AUTHORITY_AT_PATTERN = Pattern.compile(
            "^https?://[^/?#\\s]*@[^/?#\\s]+",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern EXECUTABLE_PATH_PATTERN = Pattern.compile(
            "(?:\\.(?:apk|exe|msi|bat|cmd|scr|vbs|ps1|dmg)(?:[?#&/]|$)|/download-apk(?:[/?#]|$)|[?&]apk=)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern OPEN_REDIRECT_QUERY_PATTERN = Pattern.compile(
            "[?&](?:redirect|next|url|goto|return|returnUrl|dest|target)=https?(?::|%3a)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern PERCENT_ENCODED_PATTERN = Pattern.compile("%[0-9a-fA-F]{2}");

    private static final Set<String> URL_SHORTENERS = Set.of(
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
            "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly", "tiny.cc", "bit.do",
            "v.gd", "s.id", "bl.ink", "t.ly"
    );

    private static final Set<String> SUSPICIOUS_TLDS = Set.of(
            ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".click", ".work", ".zip"
    );

    private static final Set<String> TRUSTED_OFFICIAL_DOMAINS = Set.of(
            "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com",
            "kotak.com", "bankofbaroda.in", "pnbindia.in", "canarabank.com",
            "paytm.com", "phonepe.com", "npci.org.in", "rbi.org.in",
            "uidai.gov.in", "incometax.gov.in", "cybercrime.gov.in", "parivahan.gov.in",
            "passportindia.gov.in", "epfindia.gov.in", "trai.gov.in", "cbi.gov.in",
            "amazon.in", "amazon.com", "flipkart.com", "paypal.com", "google.com",
            "microsoft.com", "apple.com", "whatsapp.com", "github.com", "wikipedia.org",
            "indiapost.gov.in", "delhivery.com", "bluedart.com"
    );

    private static final List<String> SENSITIVE_URL_KEYWORDS = List.of(
            "login", "log-in", "signin", "sign-in", "password", "passcode", "pin", "otp",
            "cvv", "bank", "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "upi", "paytm",
            "phonepe", "gpay", "kyc", "verify", "verification", "account", "wallet", "pan",
            "aadhaar", "aadhar", "claim", "refund", "reward", "update", "download", "apk"
    );

    private static final List<String> LOOKALIKE_KEYWORDS = List.of(
            "sbi", "onlinesbi", "yono", "hdfc", "icici", "axis", "kotak", "pnb", "canara",
            "idfc", "indusind", "paytm", "phonepe", "gpay", "googlepay", "bhim", "npci",
            "upi", "rbi", "uidai", "aadhaar", "aadhar", "epfo", "incometax", "income-tax",
            "gst", "passport", "parivahan", "echallan", "vahan", "cybercrime", "trai",
            "cbi", "mumbaipolice", "delhipolice", "indiapost", "delhivery", "bluedart",
            "fedex", "amazon", "flipkart", "myntra", "whatsapp", "paypal", "netflix",
            "microsoft", "apple", "google", "kyc", "verify", "secure-login", "account-update",
            "paypa1", "arnazon", "g00gle", "micros0ft", "sb1", "hdfcbnk", "icic1", "whatsap"
    );

    private static final List<String> MULTI_PART_TLDS = List.of(
            ".co.in", ".gov.in", ".nic.in", ".org.in", ".ac.in", ".co.uk", ".org.uk"
    );

    private final CloudBlacklistService cloudBlacklistService;
    private final ScanHistoryRepository scanHistoryRepository;
    private final UrlIntelligenceService urlIntelligenceService;

    @Autowired
    public RiskAnalysisService(
            CloudBlacklistService cloudBlacklistService,
            ScanHistoryRepository scanHistoryRepository,
            UrlIntelligenceService urlIntelligenceService) {
        this.cloudBlacklistService = cloudBlacklistService;
        this.scanHistoryRepository = scanHistoryRepository;
        this.urlIntelligenceService = urlIntelligenceService;
    }

    public RiskAnalysisService(
            CloudBlacklistService cloudBlacklistService,
            ScanHistoryRepository scanHistoryRepository) {
        this(cloudBlacklistService, scanHistoryRepository, new UrlIntelligenceService(false));
    }

    /**
     * Validates a single URL, evaluates cloud blacklist + URL heuristics,
     * persists a summary to ScanHistory, and returns ScanResult.
     */
    public ScanResult analyzeAndSave(String rawUrl) {
        ScanResult result = analyzeUrl(rawUrl);

        String reasonsSummary = result.getReasons().isEmpty()
                ? "No suspicious URL indicators or blacklist matches detected."
                : truncate(String.join(" | ", result.getReasons()), 1950);

        ScanHistory history = new ScanHistory(
                truncate(result.getAnalyzedUrl(), 2048),
                truncate(result.getDomain(), 255),
                result.getRiskScore(),
                result.getRiskLevel(),
                result.getThreatCategory(),
                result.getBlacklistStatus(),
                reasonsSummary
        );

        ScanHistory saved = scanHistoryRepository.save(history);
        result.setScanId(saved.getId());
        result.setScannedAt(saved.getScannedAt());
        return result;
    }

    /**
     * Validates and analyzes a single URL without persistence side effects.
     */
    public ScanResult analyzeUrl(String rawUrl) {
        ValidatedUrl validated = validateAndNormalizeUrl(rawUrl);
        BlacklistCheckResult blacklistResult = cloudBlacklistService.checkUrl(validated.normalizedUrl);
        UrlIntelligence intelligence = urlIntelligenceService.inspect(validated.normalizedUrl, validated.host);

        int rawScore = 0;
        int phishingScore = 0;
        int malwareScore = 0;
        int unwantedScore = 0;
        int blacklistPoints = 0;
        int infrastructurePoints = 0;
        int heuristicPoints = 0;
        List<String> reasons = new ArrayList<>();
        List<ScanResult.RuleHit> ruleHits = new ArrayList<>();

        int hyphenCount = (int) validated.host.chars().filter(ch -> ch == '-').count();
        int subdomainCount = countSubdomains(validated.host);

        // 1. Cloud Blacklist Match (+80)
        if (blacklistResult.isMatched()) {
            rawScore += 80;
            blacklistPoints += 80;
            reasons.addAll(blacklistResult.getMatchReasons());
            String primaryBlacklistCat = blacklistResult.getMatchedCategories().isEmpty()
                    ? CATEGORY_PHISHING
                    : blacklistResult.getMatchedCategories().get(0);
            ruleHits.add(new ScanResult.RuleHit(
                    "Cloud Blacklist Match",
                    80,
                    primaryBlacklistCat,
                    String.join(" ", blacklistResult.getMatchReasons())));
            for (String matchedCategory : blacklistResult.getMatchedCategories()) {
                if (CATEGORY_MALWARE.equals(matchedCategory)) {
                    malwareScore += 80;
                } else if (CATEGORY_UNWANTED.equals(matchedCategory)) {
                    unwantedScore += 80;
                } else {
                    phishingScore += 80;
                }
            }
        }

        // 2. Direct Executable / APK Payload in URL (+40)
        boolean isExecutablePayload = EXECUTABLE_PATH_PATTERN.matcher(validated.normalizedUrl).find();
        if (isExecutablePayload) {
            rawScore += 40;
            malwareScore += 40;
            heuristicPoints += 40;
            String detail = "URL points directly to an installable/executable payload (.apk / executable).";
            reasons.add("Malicious File Link (+40): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Malicious File Link", 40, CATEGORY_MALWARE, detail));
        }

        // 3. Raw IP Address Host (+35)
        if (VALID_IPV4_PATTERN.matcher(validated.host).matches()) {
            rawScore += 35;
            heuristicPoints += 35;
            String cat = isExecutablePayload ? CATEGORY_MALWARE : CATEGORY_PHISHING;
            if (isExecutablePayload) {
                malwareScore += 35;
            } else {
                phishingScore += 35;
            }
            String detail = "URL uses a raw IP address (" + validated.host + ") instead of a registered domain.";
            reasons.add("Raw IP Host (+35): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Raw IP Host", 35, cat, detail));
        }

        // 4. Lookalike / Spoofed / Typosquatted Brand Domain (+30)
        if (isLookalikeBrandDomain(validated.host)) {
            rawScore += 30;
            phishingScore += 30;
            heuristicPoints += 30;
            String detail = "Domain '" + validated.host + "' mimics a trusted bank, government, or well-known service.";
            reasons.add("Lookalike Brand/KYC Domain (+30): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Lookalike Brand Domain", 30, CATEGORY_PHISHING, detail));
        } else {
            String impersonatedBrand = findTyposquattedBrand(validated.host, intelligence);
            if (impersonatedBrand != null) {
                rawScore += 30;
                phishingScore += 30;
                heuristicPoints += 30;
                String detail = "Domain '" + validated.host + "' closely resembles official brand '"
                        + impersonatedBrand + "' (possible typosquatting).";
                reasons.add("Typosquatted Brand Domain (+30): " + detail);
                ruleHits.add(new ScanResult.RuleHit("Typosquatted Domain", 30, CATEGORY_PHISHING, detail));
            }
        }

        // 5. Deceptive URL Structure (+25)
        if (hasDeceptiveStructure(validated.normalizedUrl, validated.host, hyphenCount, subdomainCount)) {
            rawScore += 25;
            phishingScore += 25;
            heuristicPoints += 25;
            String detail = "Contains '@' credential obfuscation, punycode/non-ASCII homograph, or excessive hyphens/subdomains.";
            reasons.add("Deceptive URL Structure (+25): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Deceptive URL Structure", 25, CATEGORY_PHISHING, detail));
        }

        // 6. URL Shortener (+20)
        if (URL_SHORTENERS.contains(validated.host)) {
            rawScore += 20;
            phishingScore += 20;
            heuristicPoints += 20;
            String detail = "Uses '" + validated.host + "' to mask the real destination URL.";
            reasons.add("Obfuscated URL Shortener (+20): " + detail);
            ruleHits.add(new ScanResult.RuleHit("URL Shortener", 20, CATEGORY_PHISHING, detail));
        }

        // 7. High-Abuse Suspicious TLD (+15)
        String matchedTld = findSuspiciousTld(validated.host);
        if (matchedTld != null && !isTrustedOfficialDomain(validated.host)) {
            rawScore += 15;
            heuristicPoints += 15;
            String cat = isExecutablePayload ? CATEGORY_MALWARE : CATEGORY_PHISHING;
            if (isExecutablePayload) {
                malwareScore += 15;
            } else {
                phishingScore += 15;
            }
            String detail = "Domain uses '" + matchedTld + "', an extension commonly abused in phishing and malware campaigns.";
            reasons.add("High-Risk TLD (+15): " + detail);
            ruleHits.add(new ScanResult.RuleHit("High-Risk TLD", 15, cat, detail));
        }

        // 8. Unencrypted http:// with Sensitive Keywords (+15)
        if (validated.explicitHttp && containsAnyKeyword(validated.normalizedUrl.toLowerCase(Locale.ROOT), SENSITIVE_URL_KEYWORDS)) {
            rawScore += 15;
            infrastructurePoints += 15;
            String cat = isExecutablePayload ? CATEGORY_MALWARE : CATEGORY_PHISHING;
            if (isExecutablePayload) {
                malwareScore += 15;
            } else {
                phishingScore += 15;
            }
            String detail = "Uses insecure 'http://' alongside sensitive login, banking, or download keywords.";
            reasons.add("Unencrypted HTTP Link (+15): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Unencrypted HTTP", 15, cat, detail));
        }

        // 9. Open-Redirect / Encoded Query Obfuscation (+15)
        if (hasSuspiciousQueryObfuscation(validated.normalizedUrl)) {
            rawScore += 15;
            phishingScore += 15;
            heuristicPoints += 15;
            String detail = "Contains open-redirect query parameters or heavy percent-encoding used to disguise destination links.";
            reasons.add("Query / Redirect Obfuscation (+15): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Query Obfuscation", 15, CATEGORY_PHISHING, detail));
        }

        // 10. High-Entropy Algorithmic Domain (DGA Pattern) (+15)
        if (isAlgorithmicDgaDomain(validated.host, intelligence)) {
            rawScore += 15;
            phishingScore += 15;
            heuristicPoints += 15;
            String detail = "Primary domain label exhibits high alphanumeric randomness (entropy "
                    + intelligence.getDomainEntropy() + "), typical of auto-generated phishing domains.";
            reasons.add("High-Entropy Algorithmic Domain (+15): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Algorithmic Domain Entropy", 15, CATEGORY_PHISHING, detail));
        }

        // 11. Live Untrusted / Self-Signed / Expired TLS Certificate (+15)
        if (intelligence != null && intelligence.isTlsChecked() && !intelligence.isTlsValid()
                && (intelligence.isTlsSelfSigned()
                || (intelligence.getTlsDaysRemaining() != null && intelligence.getTlsDaysRemaining() < 0))) {
            rawScore += 15;
            phishingScore += 15;
            infrastructurePoints += 15;
            String detail = "HTTPS server presented an expired or self-signed TLS certificate ("
                    + intelligence.getTlsStatus() + ").";
            reasons.add("Untrusted TLS Certificate (+15): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Untrusted TLS Certificate", 15, CATEGORY_PHISHING, detail));
        }

        // 12. Newly Registered Domain (< 30 days via RDAP) (+20)
        if (intelligence != null && intelligence.getDomainAgeDays() != null
                && intelligence.getDomainAgeDays() < 30
                && !isTrustedOfficialDomain(validated.host)) {
            rawScore += 20;
            phishingScore += 20;
            heuristicPoints += 20;
            String detail = "Domain was registered " + intelligence.getDomainAgeDays()
                    + " days ago (< 30 days), which is common in disposable phishing campaigns.";
            reasons.add("Newly Registered Domain (+20): " + detail);
            ruleHits.add(new ScanResult.RuleHit("Newly Registered Domain", 20, CATEGORY_PHISHING, detail));
        }

        // 13. Deprecated TLS Protocol (+15) or Short-Lived Certificate Expiry (+10)
        if (intelligence != null && intelligence.isTlsChecked()) {
            String proto = intelligence.getTlsProtocol();
            if ("TLSv1".equalsIgnoreCase(proto) || "TLSv1.1".equalsIgnoreCase(proto)) {
                rawScore += 15;
                phishingScore += 15;
                infrastructurePoints += 15;
                String detail = "Server negotiated deprecated transport protocol (" + proto + ").";
                reasons.add("Legacy TLS Protocol (+15): " + detail);
                ruleHits.add(new ScanResult.RuleHit("Legacy TLS Protocol", 15, CATEGORY_PHISHING, detail));
            } else if (intelligence.isTlsValid() && intelligence.getTlsDaysRemaining() != null
                    && intelligence.getTlsDaysRemaining() >= 0 && intelligence.getTlsDaysRemaining() < 14) {
                rawScore += 10;
                phishingScore += 10;
                infrastructurePoints += 10;
                String detail = "TLS certificate expires within " + intelligence.getTlsDaysRemaining() + " days.";
                reasons.add("TLS Certificate Expiring Soon (+10): " + detail);
                ruleHits.add(new ScanResult.RuleHit("TLS Expiring Soon", 10, CATEGORY_PHISHING, detail));
            }
        }

        int finalScore = Math.min(100, rawScore);
        String riskLevel = determineRiskLevel(finalScore);
        String securityGrade = determineSecurityGrade(finalScore, intelligence);
        String threatCategory = determinePrimaryCategory(
                finalScore, blacklistResult.isMatched(), phishingScore, malwareScore, unwantedScore);
        String recommendation = buildRecommendation(threatCategory, riskLevel);
        String defangedUrl = defangUrl(validated.normalizedUrl, validated.host);

        return new ScanResult(
                null,
                validated.normalizedUrl,
                defangedUrl,
                validated.host,
                validated.explicitHttp ? "http" : "https",
                !validated.explicitHttp,
                hyphenCount,
                subdomainCount,
                finalScore,
                riskLevel,
                securityGrade,
                threatCategory,
                blacklistResult.getStatus(),
                blacklistResult.getDetail(),
                new ScanResult.ScoreBreakdown(blacklistPoints, infrastructurePoints, heuristicPoints),
                reasons,
                ruleHits,
                intelligence,
                recommendation,
                null
        );
    }

    /**
     * Enforces strict single-URL input rules and rejects general text or non-HTTP(S) URIs.
     */
    public ValidatedUrl validateAndNormalizeUrl(String rawInput) {
        if (rawInput == null || rawInput.isBlank()) {
            throw new IllegalArgumentException("URL must not be empty.");
        }

        String trimmed = rawInput.trim();
        if (WHITESPACE_PATTERN.matcher(trimmed).find()) {
            throw new IllegalArgumentException(
                    "Please enter a single valid URL only (no spaces or message text).");
        }

        Matcher schemeMatcher = EXPLICIT_SCHEME_PATTERN.matcher(trimmed);
        boolean explicitHttp = false;
        String candidateUrl;
        if (schemeMatcher.matches()) {
            String scheme = schemeMatcher.group(1).toLowerCase(Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                throw new IllegalArgumentException(
                        "Unsupported URL scheme '" + scheme + "://'. Only http:// and https:// URLs are allowed.");
            }
            explicitHttp = "http".equals(scheme);
            candidateUrl = trimmed;
        } else if (trimmed.contains(":")) {
            // Check for bare schemes like javascript:alert(1) or mailto:user@example.com without //
            String beforeColon = trimmed.substring(0, trimmed.indexOf(':')).toLowerCase(Locale.ROOT);
            if (beforeColon.matches("^[a-z][a-z0-9+.-]*$") && !trimmed.matches("^[^/]+:\\d{1,5}(/.*)?$")) {
                throw new IllegalArgumentException(
                        "Invalid URL scheme. Please enter an http:// or https:// URL.");
            }
            candidateUrl = "https://" + trimmed;
        } else {
            candidateUrl = "https://" + trimmed;
        }

        URI parsedUri;
        try {
            parsedUri = URI.create(candidateUrl);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid URL syntax. Example: https://example.com");
        }

        String host = cloudBlacklistService.normalizeDomain(candidateUrl);
        if (host.isEmpty() || (!VALID_DOMAIN_PATTERN.matcher(host).matches() && !VALID_IPV4_PATTERN.matcher(host).matches())) {
            throw new IllegalArgumentException(
                    "Invalid URL or domain name. Please enter a valid URL (e.g., https://example.com).");
        }

        if (parsedUri.getPort() > 65535) {
            throw new IllegalArgumentException("Invalid port number in URL.");
        }

        return new ValidatedUrl(candidateUrl, host, explicitHttp);
    }

    private boolean hasDeceptiveStructure(String url, String host, int hyphenCount, int subdomainCount) {
        if (URL_AUTHORITY_AT_PATTERN.matcher(url).find()) {
            return true;
        }
        try {
            String userInfo = URI.create(url).getUserInfo();
            if (userInfo != null && !userInfo.isBlank()) {
                return true;
            }
        } catch (IllegalArgumentException ignored) {
            // Checked via regex above
        }

        if (host.contains("xn--") || !host.chars().allMatch(c -> c < 128)) {
            return true;
        }

        if (hyphenCount >= 3) {
            return true;
        }

        return subdomainCount >= 3;
    }

    private int countSubdomains(String host) {
        String base = host;
        for (String multiTld : MULTI_PART_TLDS) {
            if (base.endsWith(multiTld)) {
                String prefix = base.substring(0, base.length() - multiTld.length());
                if (prefix.isEmpty()) {
                    return 0;
                }
                String[] parts = prefix.split("\\.");
                return Math.max(0, parts.length - 1);
            }
        }
        String[] parts = base.split("\\.");
        return Math.max(0, parts.length - 2);
    }

    private boolean isLookalikeBrandDomain(String host) {
        if (VALID_IPV4_PATTERN.matcher(host).matches() || URL_SHORTENERS.contains(host)) {
            return false;
        }
        if (isTrustedOfficialDomain(host)) {
            return false;
        }
        for (String keyword : LOOKALIKE_KEYWORDS) {
            if (host.contains(keyword)) {
                return true;
            }
        }
        return false;
    }

    private String findTyposquattedBrand(String host, UrlIntelligence intelligence) {
        if (VALID_IPV4_PATTERN.matcher(host).matches() || URL_SHORTENERS.contains(host) || isTrustedOfficialDomain(host)) {
            return null;
        }
        if (intelligence == null || intelligence.getAnatomy() == null) {
            return null;
        }
        String candidateLabel = extractPrimaryLabel(intelligence.getAnatomy().domain());
        if (candidateLabel.length() < 5) {
            return null;
        }
        for (String trusted : TRUSTED_OFFICIAL_DOMAINS) {
            String trustedLabel = extractPrimaryLabel(trusted);
            if (trustedLabel.length() < 5) {
                continue;
            }
            if (Math.abs(candidateLabel.length() - trustedLabel.length()) > 2) {
                continue;
            }
            int maxDist = trustedLabel.length() >= 8 ? 2 : 1;
            int dist = levenshteinDistance(candidateLabel, trustedLabel);
            if (dist >= 1 && dist <= maxDist) {
                return trusted;
            }
        }
        return null;
    }

    private String extractPrimaryLabel(String domain) {
        if (domain == null || domain.isBlank()) {
            return "";
        }
        int dotIdx = domain.indexOf('.');
        return (dotIdx > 0 ? domain.substring(0, dotIdx) : domain).toLowerCase(Locale.ROOT);
    }

    private int levenshteinDistance(String a, String b) {
        int[] prev = new int[b.length() + 1];
        int[] curr = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            prev[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            curr[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                curr[j] = Math.min(Math.min(curr[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] tmp = prev;
            prev = curr;
            curr = tmp;
        }
        return prev[b.length()];
    }

    private boolean isTrustedOfficialDomain(String host) {
        for (String trusted : TRUSTED_OFFICIAL_DOMAINS) {
            if (host.equals(trusted) || host.endsWith("." + trusted)) {
                return true;
            }
        }
        return false;
    }

    private String findSuspiciousTld(String host) {
        for (String tld : SUSPICIOUS_TLDS) {
            if (host.endsWith(tld)) {
                return tld;
            }
        }
        return null;
    }

    private boolean hasSuspiciousQueryObfuscation(String url) {
        if (OPEN_REDIRECT_QUERY_PATTERN.matcher(url).find()) {
            return true;
        }
        Matcher encodedMatcher = PERCENT_ENCODED_PATTERN.matcher(url);
        int count = 0;
        while (encodedMatcher.find()) {
            count++;
            if (count >= 4) {
                return true;
            }
        }
        return false;
    }

    private boolean isAlgorithmicDgaDomain(String host, UrlIntelligence intelligence) {
        if (VALID_IPV4_PATTERN.matcher(host).matches() || isTrustedOfficialDomain(host)) {
            return false;
        }
        if (intelligence == null || intelligence.getAnatomy() == null) {
            return false;
        }
        String root = intelligence.getAnatomy().domain();
        int dotIdx = root.indexOf('.');
        String label = dotIdx > 0 ? root.substring(0, dotIdx) : root;
        if (label.contains("-") || label.length() < 14) {
            return false;
        }
        boolean hasLetter = label.chars().anyMatch(Character::isLetter);
        boolean hasDigit = label.chars().anyMatch(Character::isDigit);
        return hasLetter && hasDigit && intelligence.getDomainEntropy() >= 3.85;
    }

    private boolean containsAnyKeyword(String lowerText, List<String> keywords) {
        for (String keyword : keywords) {
            if (lowerText.contains(keyword)) {
                return true;
            }
        }
        return false;
    }

    private String determineRiskLevel(int score) {
        if (score <= 30) {
            return "LOW";
        }
        if (score <= 65) {
            return "MEDIUM";
        }
        return "HIGH";
    }

    private String determineSecurityGrade(int score, UrlIntelligence intelligence) {
        if (score == 0) {
            if (intelligence != null && intelligence.isTlsChecked() && intelligence.isTlsValid()
                    && intelligence.getSecurityHeaders() != null) {
                long presentCount = intelligence.getSecurityHeaders().stream()
                        .filter(UrlIntelligence.SecurityHeaderCheck::present)
                        .count();
                if (presentCount >= 3) {
                    return "A+";
                }
            }
            return "A";
        }
        if (score <= 30) {
            return "B";
        }
        if (score <= 50) {
            return "C";
        }
        if (score <= 65) {
            return "D";
        }
        return "F";
    }

    /**
     * Converts a URL into cybersecurity-standard defanged notation (hxxp://...[.]...)
     * so shared audit reports cannot accidentally auto-link malicious targets.
     */
    public String defangUrl(String normalizedUrl, String host) {
        if (normalizedUrl == null || normalizedUrl.isBlank()) {
            return "";
        }
        String result = normalizedUrl
                .replaceFirst("(?i)^https://", "hxxps://")
                .replaceFirst("(?i)^http://", "hxxp://");
        if (host != null && !host.isBlank()) {
            String defangedHost = host.replace(".", "[.]");
            result = Pattern.compile(Pattern.quote(host), Pattern.CASE_INSENSITIVE)
                    .matcher(result)
                    .replaceFirst(Matcher.quoteReplacement(defangedHost));
        }
        return result;
    }

    private String determinePrimaryCategory(
            int totalScore,
            boolean blacklistMatched,
            int phishingScore,
            int malwareScore,
            int unwantedScore) {
        if (totalScore <= 30 && !blacklistMatched) {
            return CATEGORY_SAFE;
        }
        if (malwareScore >= phishingScore && malwareScore >= unwantedScore && malwareScore > 0) {
            return CATEGORY_MALWARE;
        }
        if (unwantedScore > phishingScore && unwantedScore > 0) {
            return CATEGORY_UNWANTED;
        }
        if (phishingScore > 0) {
            return CATEGORY_PHISHING;
        }
        return CATEGORY_SAFE;
    }

    private String buildRecommendation(String category, String riskLevel) {
        return switch (category) {
            case CATEGORY_MALWARE ->
                    "Do NOT open this URL or download any file from it. Direct APK/executable links from unverified hosts can compromise your device and steal credentials.";
            case CATEGORY_UNWANTED ->
                    "Avoid visiting this URL. It exhibits traits associated with deceptive downloads or unwanted remote-access software.";
            case CATEGORY_PHISHING ->
                    "Do NOT open this link or enter passwords, banking credentials, or OTPs. Navigate directly to the official website by typing its verified domain manually.";
            default -> {
                if ("LOW".equals(riskLevel)) {
                    yield "No high-risk URL indicators detected. Always confirm HTTPS and domain spelling before entering sensitive information.";
                }
                yield "Proceed with caution and verify the destination domain independently before clicking.";
            }
        };
    }

    private String truncate(String text, int maxLength) {
        if (text == null || text.length() <= maxLength) {
            return text;
        }
        return text.substring(0, maxLength - 3) + "...";
    }

    public record ValidatedUrl(String normalizedUrl, String host, boolean explicitHttp) {
    }
}
