package com.cyberaware.model;

import java.time.LocalDateTime;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

/**
 * Persists a summary of each URL scan executed by the platform.
 */
@Entity
@Table(name = "scan_history")
public class ScanHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 2048)
    private String scannedUrl;

    @Column(nullable = false, length = 255)
    private String domain;

    @Column(nullable = false)
    private int riskScore;

    @Column(nullable = false, length = 20)
    private String riskLevel;

    @Column(nullable = false, length = 60)
    private String threatCategory;

    @Column(nullable = false, length = 30)
    private String blacklistStatus;

    @Column(length = 2000)
    private String reasonsSummary;

    @Column(nullable = false)
    private LocalDateTime scannedAt;

    public ScanHistory() {
    }

    public ScanHistory(
            String scannedUrl,
            String domain,
            int riskScore,
            String riskLevel,
            String threatCategory,
            String blacklistStatus,
            String reasonsSummary) {
        this.scannedUrl = scannedUrl;
        this.domain = domain;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;
        this.threatCategory = threatCategory;
        this.blacklistStatus = blacklistStatus;
        this.reasonsSummary = reasonsSummary;
        this.scannedAt = LocalDateTime.now();
    }

    @PrePersist
    protected void onCreate() {
        if (this.scannedAt == null) {
            this.scannedAt = LocalDateTime.now();
        }
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getScannedUrl() {
        return scannedUrl;
    }

    public void setScannedUrl(String scannedUrl) {
        this.scannedUrl = scannedUrl;
    }

    public String getDomain() {
        return domain;
    }

    public void setDomain(String domain) {
        this.domain = domain;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(int riskScore) {
        this.riskScore = riskScore;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }

    public String getThreatCategory() {
        return threatCategory;
    }

    public void setThreatCategory(String threatCategory) {
        this.threatCategory = threatCategory;
    }

    public String getBlacklistStatus() {
        return blacklistStatus;
    }

    public void setBlacklistStatus(String blacklistStatus) {
        this.blacklistStatus = blacklistStatus;
    }

    public String getReasonsSummary() {
        return reasonsSummary;
    }

    public void setReasonsSummary(String reasonsSummary) {
        this.reasonsSummary = reasonsSummary;
    }

    public LocalDateTime getScannedAt() {
        return scannedAt;
    }

    public void setScannedAt(LocalDateTime scannedAt) {
        this.scannedAt = scannedAt;
    }
}
