package com.cyberaware.dto;

import java.util.List;

/**
 * Live network/structural intelligence collected for a scanned URL
 * (DNS resolution, TLS certificate metadata, redirects, and entropy).
 */
public class UrlIntelligence {

    private boolean dnsResolved;
    private String resolvedIp;
    private String dnsStatus;

    private boolean tlsChecked;
    private boolean tlsValid;
    private String tlsIssuer;
    private Long tlsDaysRemaining;
    private String tlsStatus;

    private int httpStatusCode;
    private List<String> redirectChain;
    private double domainEntropy;
    private UrlAnatomy anatomy;

    public UrlIntelligence() {
    }

    public boolean isDnsResolved() {
        return dnsResolved;
    }

    public void setDnsResolved(boolean dnsResolved) {
        this.dnsResolved = dnsResolved;
    }

    public String getResolvedIp() {
        return resolvedIp;
    }

    public void setResolvedIp(String resolvedIp) {
        this.resolvedIp = resolvedIp;
    }

    public String getDnsStatus() {
        return dnsStatus;
    }

    public void setDnsStatus(String dnsStatus) {
        this.dnsStatus = dnsStatus;
    }

    public boolean isTlsChecked() {
        return tlsChecked;
    }

    public void setTlsChecked(boolean tlsChecked) {
        this.tlsChecked = tlsChecked;
    }

    public boolean isTlsValid() {
        return tlsValid;
    }

    public void setTlsValid(boolean tlsValid) {
        this.tlsValid = tlsValid;
    }

    public String getTlsIssuer() {
        return tlsIssuer;
    }

    public void setTlsIssuer(String tlsIssuer) {
        this.tlsIssuer = tlsIssuer;
    }

    public Long getTlsDaysRemaining() {
        return tlsDaysRemaining;
    }

    public void setTlsDaysRemaining(Long tlsDaysRemaining) {
        this.tlsDaysRemaining = tlsDaysRemaining;
    }

    public String getTlsStatus() {
        return tlsStatus;
    }

    public void setTlsStatus(String tlsStatus) {
        this.tlsStatus = tlsStatus;
    }

    public int getHttpStatusCode() {
        return httpStatusCode;
    }

    public void setHttpStatusCode(int httpStatusCode) {
        this.httpStatusCode = httpStatusCode;
    }

    public List<String> getRedirectChain() {
        return redirectChain;
    }

    public void setRedirectChain(List<String> redirectChain) {
        this.redirectChain = redirectChain;
    }

    public double getDomainEntropy() {
        return domainEntropy;
    }

    public void setDomainEntropy(double domainEntropy) {
        this.domainEntropy = domainEntropy;
    }

    public UrlAnatomy getAnatomy() {
        return anatomy;
    }

    public void setAnatomy(UrlAnatomy anatomy) {
        this.anatomy = anatomy;
    }

    public record UrlAnatomy(
            String scheme,
            String userInfo,
            String subdomain,
            String domain,
            String port,
            String path,
            String query) {
    }
}
