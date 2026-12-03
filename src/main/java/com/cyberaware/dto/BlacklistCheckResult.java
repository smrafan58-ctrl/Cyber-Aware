package com.cyberaware.dto;

import java.util.List;

/**
 * Internal result produced by CloudBlacklistService summarizing matches against
 * the custom BlacklistedUrl database and Google Safe Browsing API v4.
 */
public class BlacklistCheckResult {

    public static final String STATUS_CHECKED = "CHECKED";
    public static final String STATUS_FLAGGED = "FLAGGED";
    public static final String STATUS_LOCAL_VERIFIED = "LOCAL_VERIFIED";
    public static final String STATUS_LOCAL_FALLBACK = "LOCAL_FALLBACK";

    private boolean matched;
    private String status;
    private String detail;
    private List<String> matchReasons;
    private List<String> matchedCategories;

    public BlacklistCheckResult() {
    }

    public BlacklistCheckResult(
            boolean matched,
            String status,
            String detail,
            List<String> matchReasons,
            List<String> matchedCategories) {
        this.matched = matched;
        this.status = status;
        this.detail = detail;
        this.matchReasons = matchReasons;
        this.matchedCategories = matchedCategories;
    }

    public boolean isMatched() {
        return matched;
    }

    public void setMatched(boolean matched) {
        this.matched = matched;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getDetail() {
        return detail;
    }

    public void setDetail(String detail) {
        this.detail = detail;
    }

    public List<String> getMatchReasons() {
        return matchReasons;
    }

    public void setMatchReasons(List<String> matchReasons) {
        this.matchReasons = matchReasons;
    }

    public List<String> getMatchedCategories() {
        return matchedCategories;
    }

    public void setMatchedCategories(List<String> matchedCategories) {
        this.matchedCategories = matchedCategories;
    }
}
