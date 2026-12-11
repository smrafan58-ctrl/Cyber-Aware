package com.cyberaware.controller;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.cyberaware.dto.ScanRequest;
import com.cyberaware.dto.ScanResult;
import com.cyberaware.model.ScanHistory;
import com.cyberaware.repository.BlacklistedUrlRepository;
import com.cyberaware.repository.ScanHistoryRepository;
import com.cyberaware.service.RiskAnalysisService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST API controller for the URL-only security scanner.
 */
@RestController
@RequestMapping("/api")
public class ScanController {

    private final RiskAnalysisService riskAnalysisService;
    private final ScanHistoryRepository scanHistoryRepository;
    private final BlacklistedUrlRepository blacklistedUrlRepository;

    public ScanController(
            RiskAnalysisService riskAnalysisService,
            ScanHistoryRepository scanHistoryRepository,
            BlacklistedUrlRepository blacklistedUrlRepository) {
        this.riskAnalysisService = riskAnalysisService;
        this.scanHistoryRepository = scanHistoryRepository;
        this.blacklistedUrlRepository = blacklistedUrlRepository;
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> payload = new LinkedHashMap<>();
        payload.put("status", "UP");
        payload.put("service", "cyberaware-backend");
        return ResponseEntity.ok(payload);
    }

    /**
     * Validates and scans a single URL, persists summary metadata in ScanHistory,
     * and returns the detailed ScanResult JSON.
     */
    @PostMapping("/scan")
    public ResponseEntity<ScanResult> scanUrl(@Valid @RequestBody ScanRequest request) {
        ScanResult result = riskAnalysisService.analyzeAndSave(request.getUrl());
        return ResponseEntity.ok(result);
    }

    /**
     * Returns up to 5 most recent URL scans for quick re-inspection in the scanner bar.
     */
    @GetMapping("/recent-urls")
    public ResponseEntity<List<ScanHistory>> getRecentUrls() {
        return ResponseEntity.ok(scanHistoryRepository.findTop5ByOrderByScannedAtDescIdDesc());
    }

    /**
     * Returns aggregate threat telemetry counts for the live header dashboard strip.
     */
    @GetMapping("/stats")
    public ResponseEntity<Map<String, Long>> getScannerStats() {
        Map<String, Long> stats = new LinkedHashMap<>();
        stats.put("totalScans", scanHistoryRepository.count());
        stats.put("highRiskScans", scanHistoryRepository.countByRiskLevel("HIGH"));
        stats.put("mediumRiskScans", scanHistoryRepository.countByRiskLevel("MEDIUM"));
        stats.put("lowRiskScans", scanHistoryRepository.countByRiskLevel("LOW"));
        stats.put("blacklistedDomains", blacklistedUrlRepository.count());
        return ResponseEntity.ok(stats);
    }
}
