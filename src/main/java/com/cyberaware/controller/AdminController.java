package com.cyberaware.controller;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.cyberaware.dto.AdminLoginRequest;
import com.cyberaware.dto.BlacklistEntryRequest;
import com.cyberaware.model.BlacklistedUrl;
import com.cyberaware.model.ScanHistory;
import com.cyberaware.repository.BlacklistedUrlRepository;
import com.cyberaware.repository.ScanHistoryRepository;
import com.cyberaware.service.AdminAuthService;
import com.cyberaware.service.CloudBlacklistService;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Protected Admin Portal REST API for viewing URL scan entries, exporting logs,
 * and managing the custom blacklist repository.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final AdminAuthService adminAuthService;
    private final ScanHistoryRepository scanHistoryRepository;
    private final BlacklistedUrlRepository blacklistedUrlRepository;
    private final CloudBlacklistService cloudBlacklistService;

    public AdminController(
            AdminAuthService adminAuthService,
            ScanHistoryRepository scanHistoryRepository,
            BlacklistedUrlRepository blacklistedUrlRepository,
            CloudBlacklistService cloudBlacklistService) {
        this.adminAuthService = adminAuthService;
        this.scanHistoryRepository = scanHistoryRepository;
        this.blacklistedUrlRepository = blacklistedUrlRepository;
        this.cloudBlacklistService = cloudBlacklistService;
    }

    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@Valid @RequestBody AdminLoginRequest request) {
        AdminAuthService.AdminSession session = adminAuthService
                .authenticate(request.getUsername(), request.getPassword())
                .orElseThrow(() -> new SecurityException("Invalid administrator username or password."));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", session.token());
        body.put("username", session.username());
        body.put("expiresAt", session.expiresAt().toString());
        return ResponseEntity.ok(body);
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, Object>> logout(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader) {
        String resolvedToken = resolveToken(adminToken, authHeader);
        adminAuthService.revokeToken(resolvedToken);
        return ResponseEntity.ok(Map.of("message", "Signed out successfully."));
    }

    @GetMapping("/session")
    public ResponseEntity<Map<String, Object>> verifySession(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader) {
        AdminAuthService.AdminSession session = requireValidSession(adminToken, authHeader);
        return ResponseEntity.ok(Map.of(
                "authenticated", true,
                "username", session.username(),
                "expiresAt", session.expiresAt().toString()
        ));
    }

    @GetMapping("/overview")
    public ResponseEntity<Map<String, Object>> getOverview(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader) {
        requireValidSession(adminToken, authHeader);

        Map<String, Object> overview = new LinkedHashMap<>();
        overview.put("totalScans", scanHistoryRepository.count());
        overview.put("highRiskScans", scanHistoryRepository.countByRiskLevel("HIGH"));
        overview.put("mediumRiskScans", scanHistoryRepository.countByRiskLevel("MEDIUM"));
        overview.put("lowRiskScans", scanHistoryRepository.countByRiskLevel("LOW"));
        overview.put("blacklistedDomains", blacklistedUrlRepository.count());
        overview.put("flaggedScans", scanHistoryRepository.countByBlacklistStatus("FLAGGED"));
        overview.put("phishingCount", scanHistoryRepository.countByThreatCategory("Phishing"));
        overview.put("malwareCount", scanHistoryRepository.countByThreatCategory("Malware"));
        overview.put("unwantedCount", scanHistoryRepository.countByThreatCategory("Unwanted Software"));
        overview.put("safeCount", scanHistoryRepository.countByThreatCategory("Safe"));
        return ResponseEntity.ok(overview);
    }

    @GetMapping("/scans")
    public ResponseEntity<List<ScanHistory>> listScans(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @RequestParam(value = "riskLevel", required = false) String riskLevel,
            @RequestParam(value = "category", required = false) String category,
            @RequestParam(value = "q", required = false) String query) {
        requireValidSession(adminToken, authHeader);

        List<ScanHistory> all = scanHistoryRepository.findAllByOrderByScannedAtDescIdDesc();
        String riskFilter = normalizeFilter(riskLevel);
        String catFilter = normalizeFilter(category);
        String search = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);

        List<ScanHistory> filtered = all.stream()
                .filter(entry -> riskFilter.isEmpty() || riskFilter.equalsIgnoreCase(entry.getRiskLevel()))
                .filter(entry -> catFilter.isEmpty() || catFilter.equalsIgnoreCase(entry.getThreatCategory()))
                .filter(entry -> search.isEmpty() || matchesSearch(entry, search))
                .toList();

        return ResponseEntity.ok(filtered);
    }

    @DeleteMapping("/scans/{id}")
    public ResponseEntity<Map<String, Object>> deleteScanEntry(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @PathVariable Long id) {
        requireValidSession(adminToken, authHeader);
        if (!scanHistoryRepository.existsById(id)) {
            throw new IllegalArgumentException("Scan entry not found with ID: " + id);
        }
        scanHistoryRepository.deleteById(id);
        return ResponseEntity.ok(Map.of("deletedId", id));
    }

    @DeleteMapping("/scans")
    public ResponseEntity<Map<String, Object>> clearAllScans(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader) {
        requireValidSession(adminToken, authHeader);
        long removed = scanHistoryRepository.count();
        scanHistoryRepository.deleteAll();
        return ResponseEntity.ok(Map.of("deletedCount", removed));
    }

    @GetMapping("/scans/export")
    public ResponseEntity<byte[]> exportScansCsv(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader) {
        requireValidSession(adminToken, authHeader);

        List<ScanHistory> entries = scanHistoryRepository.findAllByOrderByScannedAtDescIdDesc();
        StringBuilder csv = new StringBuilder();
        csv.append("ID,ScannedAt,URL,Domain,RiskScore,RiskLevel,ThreatCategory,BlacklistStatus,FindingsSummary\n");
        for (ScanHistory entry : entries) {
            csv.append(escapeCsv(entry.getId())).append(',')
                    .append(escapeCsv(entry.getScannedAt())).append(',')
                    .append(escapeCsv(entry.getScannedUrl())).append(',')
                    .append(escapeCsv(entry.getDomain())).append(',')
                    .append(escapeCsv(entry.getRiskScore())).append(',')
                    .append(escapeCsv(entry.getRiskLevel())).append(',')
                    .append(escapeCsv(entry.getThreatCategory())).append(',')
                    .append(escapeCsv(entry.getBlacklistStatus())).append(',')
                    .append(escapeCsv(entry.getReasonsSummary())).append('\n');
        }

        byte[] bytes = csv.toString().getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"cyberaware-scan-entries.csv\"")
                .contentType(MediaType.parseMediaType("text/csv; charset=utf-8"))
                .body(bytes);
    }

    @GetMapping("/blacklist")
    public ResponseEntity<List<BlacklistedUrl>> listBlacklist(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader) {
        requireValidSession(adminToken, authHeader);
        return ResponseEntity.ok(cloudBlacklistService.getAllBlacklistedUrls());
    }

    @PostMapping("/blacklist")
    public ResponseEntity<BlacklistedUrl> addBlacklistDomain(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @Valid @RequestBody BlacklistEntryRequest request) {
        requireValidSession(adminToken, authHeader);
        BlacklistedUrl saved = cloudBlacklistService.addBlacklistEntry(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(saved);
    }

    @DeleteMapping("/blacklist/{id}")
    public ResponseEntity<Map<String, Object>> deleteBlacklistDomain(
            @RequestHeader(value = "X-Admin-Token", required = false) String adminToken,
            @RequestHeader(value = "Authorization", required = false) String authHeader,
            @PathVariable Long id) {
        requireValidSession(adminToken, authHeader);
        cloudBlacklistService.deleteBlacklistEntry(id);
        return ResponseEntity.ok(Map.of("deletedId", id));
    }

    private AdminAuthService.AdminSession requireValidSession(String adminToken, String authHeader) {
        String token = resolveToken(adminToken, authHeader);
        return adminAuthService.validateToken(token)
                .orElseThrow(() -> new SecurityException("Administrator authentication required."));
    }

    private String resolveToken(String adminToken, String authHeader) {
        if (adminToken != null && !adminToken.isBlank()) {
            return adminToken.trim();
        }
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return authHeader.substring(7).trim();
        }
        return "";
    }

    private String normalizeFilter(String raw) {
        if (raw == null || raw.isBlank() || "ALL".equalsIgnoreCase(raw.trim())) {
            return "";
        }
        return raw.trim();
    }

    private boolean matchesSearch(ScanHistory entry, String search) {
        return containsIgnoreCase(entry.getScannedUrl(), search)
                || containsIgnoreCase(entry.getDomain(), search)
                || containsIgnoreCase(entry.getReasonsSummary(), search)
                || containsIgnoreCase(entry.getThreatCategory(), search);
    }

    private boolean containsIgnoreCase(String value, String needleLower) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(needleLower);
    }

    private String escapeCsv(Object value) {
        String str = value == null ? "" : String.valueOf(value);
        // Guard against spreadsheet formula injection
        if (!str.isEmpty() && (str.charAt(0) == '=' || str.charAt(0) == '+'
                || str.charAt(0) == '-' || str.charAt(0) == '@')) {
            str = "'" + str;
        }
        return "\"" + str.replace("\"", "\"\"") + "\"";
    }
}
