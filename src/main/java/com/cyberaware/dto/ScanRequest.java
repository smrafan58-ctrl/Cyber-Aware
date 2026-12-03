package com.cyberaware.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request payload for POST /api/scan accepting a single URL to inspect.
 */
public class ScanRequest {

    @NotBlank(message = "URL must not be empty.")
    @Size(max = 2048, message = "URL length must not exceed 2,048 characters.")
    private String url;

    public ScanRequest() {
    }

    public ScanRequest(String url) {
        this.url = url;
    }

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }
}
