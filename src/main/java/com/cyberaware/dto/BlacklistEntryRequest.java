package com.cyberaware.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request payload for adding a new domain to the BlacklistedUrl repository
 * from the Admin Portal.
 */
public class BlacklistEntryRequest {

    @NotBlank(message = "Domain or URL must not be empty.")
    @Size(max = 500, message = "Domain or URL must not exceed 500 characters.")
    private String domain;

    @Size(max = 100, message = "Threat category must not exceed 100 characters.")
    private String threatCategory;

    @Size(max = 500, message = "Reason must not exceed 500 characters.")
    private String reason;

    public BlacklistEntryRequest() {
    }

    public BlacklistEntryRequest(String domain, String threatCategory, String reason) {
        this.domain = domain;
        this.threatCategory = threatCategory;
        this.reason = reason;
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
}
