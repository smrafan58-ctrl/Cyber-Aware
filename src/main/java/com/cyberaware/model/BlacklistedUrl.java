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
 * Represents a known malicious or scam domain stored in the application's
 * custom blacklist table (H2 in-memory or cloud PostgreSQL).
 */
@Entity
@Table(name = "blacklisted_urls")
public class BlacklistedUrl {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 255)
    private String domain;

    @Column(nullable = false, length = 100)
    private String threatCategory;

    @Column(length = 500)
    private String reason;

    @Column(nullable = false, length = 50)
    private String source;

    @Column(nullable = false)
    private LocalDateTime reportedAt;

    public BlacklistedUrl() {
    }

    public BlacklistedUrl(String domain, String threatCategory, String reason, String source) {
        this.domain = domain;
        this.threatCategory = threatCategory;
        this.reason = reason;
        this.source = source;
        this.reportedAt = LocalDateTime.now();
    }

    @PrePersist
    protected void onCreate() {
        if (this.reportedAt == null) {
            this.reportedAt = LocalDateTime.now();
        }
        if (this.threatCategory == null || this.threatCategory.isBlank()) {
            this.threatCategory = "Phishing";
        }
        if (this.source == null || this.source.isBlank()) {
            this.source = "USER_REPORT";
        }
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getDomain() {
        return domain;
    }

    public void setDomain(String domain) {
        this.domain = domain;
    }

    public String getThreatCategory() {
        return threatCategory;
    }

    public void setThreatCategory(String threatCategory) {
        this.threatCategory = threatCategory;
    }

    public String getReason() {
        return reason;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }

    public String getSource() {
        return source;
    }

    public void setSource(String source) {
        this.source = source;
    }

    public LocalDateTime getReportedAt() {
        return reportedAt;
    }

    public void setReportedAt(LocalDateTime reportedAt) {
        this.reportedAt = reportedAt;
    }
}
