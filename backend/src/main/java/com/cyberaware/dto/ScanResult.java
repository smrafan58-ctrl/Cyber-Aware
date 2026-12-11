package com.cyberaware.dto;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Response payload returned by POST /api/scan containing the URL risk score,
 * security grade, defanged URL, score breakdown, live DNS/TLS/headers
 * intelligence, cloud blacklist status, and triggered rules.
 */
public class ScanResult {

    private Long scanId;
    private String analyzedUrl;
    private String defangedUrl;
    private String domain;
    private String scheme;
    private boolean https;
    private int hyphenCount;
    private int subdomainCount;
    private int riskScore;
    private String riskLevel;
    private String securityGrade;
    private String threatCategory;
    private String blacklistStatus;
    private String blacklistDetail;
    private ScoreBreakdown scoreBreakdown;
    private List<String> reasons;
    private List<RuleHit> ruleHits;
    private UrlIntelligence intelligence;
    private String recommendation;
    private LocalDateTime scannedAt;

    public ScanResult() {
    }

    public ScanResult(
            Long scanId,
            String analyzedUrl,
            String defangedUrl,
            String domain,
            String scheme,
            boolean https,
            int hyphenCount,
            int subdomainCount,
            int riskScore,
            String riskLevel,
            String securityGrade,
            String threatCategory,
            String blacklistStatus,
            String blacklistDetail,
            ScoreBreakdown scoreBreakdown,
            List<String> reasons,
            List<RuleHit> ruleHits,
            UrlIntelligence intelligence,
            String recommendation,
            LocalDateTime scannedAt) {
        this.scanId = scanId;
        this.analyzedUrl = analyzedUrl;
        this.defangedUrl = defangedUrl;
        this.domain = domain;
        this.scheme = scheme;
        this.https = https;
        this.hyphenCount = hyphenCount;
        this.subdomainCount = subdomainCount;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;
        this.securityGrade = securityGrade;
        this.threatCategory = threatCategory;
        this.blacklistStatus = blacklistStatus;
        this.blacklistDetail = blacklistDetail;
        this.scoreBreakdown = scoreBreakdown;
        this.reasons = reasons;
        this.ruleHits = ruleHits;
        this.intelligence = intelligence;
        this.recommendation = recommendation;
        this.scannedAt = scannedAt;
    }

    public Long getScanId() {
        return scanId;
    }

    public void setScanId(Long scanId) {
        this.scanId = scanId;
    }

    public String getAnalyzedUrl() {
        return analyzedUrl;
    }

    public void setAnalyzedUrl(String analyzedUrl) {
        this.analyzedUrl = analyzedUrl;
    }

    public String getDefangedUrl() {
        return defangedUrl;
    }

    public void setDefangedUrl(String defangedUrl) {
        this.defangedUrl = defangedUrl;
    }

    public String getDomain() {
        return domain;
    }

    public void setDomain(String domain) {
        this.domain = domain;
    }

    public String getScheme() {
        return scheme;
    }

    public void setScheme(String scheme) {
        this.scheme = scheme;
    }

    public boolean isHttps() {
        return https;
    }

    public void setHttps(boolean https) {
        this.https = https;
    }

    public int getHyphenCount() {
        return hyphenCount;
    }

    public void setHyphenCount(int hyphenCount) {
        this.hyphenCount = hyphenCount;
    }

    public int getSubdomainCount() {
        return subdomainCount;
    }

    public void setSubdomainCount(int subdomainCount) {
        this.subdomainCount = subdomainCount;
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

    public String getSecurityGrade() {
        return securityGrade;
    }

    public void setSecurityGrade(String securityGrade) {
        this.securityGrade = securityGrade;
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

    public String getBlacklistDetail() {
        return blacklistDetail;
    }

    public void setBlacklistDetail(String blacklistDetail) {
        this.blacklistDetail = blacklistDetail;
    }

    public ScoreBreakdown getScoreBreakdown() {
        return scoreBreakdown;
    }

    public void setScoreBreakdown(ScoreBreakdown scoreBreakdown) {
        this.scoreBreakdown = scoreBreakdown;
    }

    public List<String> getReasons() {
        return reasons;
    }

    public void setReasons(List<String> reasons) {
        this.reasons = reasons;
    }

    public List<RuleHit> getRuleHits() {
        return ruleHits;
    }

    public void setRuleHits(List<RuleHit> ruleHits) {
        this.ruleHits = ruleHits;
    }

    public UrlIntelligence getIntelligence() {
        return intelligence;
    }

    public void setIntelligence(UrlIntelligence intelligence) {
        this.intelligence = intelligence;
    }

    public String getRecommendation() {
        return recommendation;
    }

    public void setRecommendation(String recommendation) {
        this.recommendation = recommendation;
    }

    public LocalDateTime getScannedAt() {
        return scannedAt;
    }

    public void setScannedAt(LocalDateTime scannedAt) {
        this.scannedAt = scannedAt;
    }

    public record RuleHit(String rule, int points, String category, String detail) {
    }

    public record ScoreBreakdown(int blacklistPoints, int infrastructurePoints, int heuristicPoints) {
    }
}
