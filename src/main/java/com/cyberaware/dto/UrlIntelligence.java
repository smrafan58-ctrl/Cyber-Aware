package com.cyberaware.dto;

import java.util.List;

/**
 * Live network and structural intelligence collected for a scanned URL:
 * multi-record DNS, reverse DNS, TLS certificate & cipher details, HTTP
 * security headers audit, redirect trace, entropy, and URL anatomy.
 */
public class UrlIntelligence {

    private boolean dnsResolved;
    private String resolvedIp;
    private List<String> resolvedIps;
    private String reverseDns;
    private String dnsStatus;

    private boolean tlsChecked;
    private boolean tlsValid;
    private boolean tlsSelfSigned;
    private String tlsIssuer;
    private String tlsSubject;
    private String tlsProtocol;
    private String tlsCipherSuite;
    private Long tlsDaysRemaining;
    private String tlsStatus;

    private int httpStatusCode;
    private String serverHeader;
    private List<SecurityHeaderCheck> securityHeaders;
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

    public List<String> getResolvedIps() {
        return resolvedIps;
    }

    public void setResolvedIps(List<String> resolvedIps) {
        this.resolvedIps = resolvedIps;
    }

    public String getReverseDns() {
        return reverseDns;
    }

    public void setReverseDns(String reverseDns) {
        this.reverseDns = reverseDns;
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

    public boolean isTlsSelfSigned() {
        return tlsSelfSigned;
    }

    public void setTlsSelfSigned(boolean tlsSelfSigned) {
        this.tlsSelfSigned = tlsSelfSigned;
    }

    public String getTlsIssuer() {
        return tlsIssuer;
    }

    public void setTlsIssuer(String tlsIssuer) {
        this.tlsIssuer = tlsIssuer;
    }

    public String getTlsSubject() {
        return tlsSubject;
    }

    public void setTlsSubject(String tlsSubject) {
        this.tlsSubject = tlsSubject;
    }

    public String getTlsProtocol() {
        return tlsProtocol;
    }

    public void setTlsProtocol(String tlsProtocol) {
        this.tlsProtocol = tlsProtocol;
    }

    public String getTlsCipherSuite() {
        return tlsCipherSuite;
    }

    public void setTlsCipherSuite(String tlsCipherSuite) {
        this.tlsCipherSuite = tlsCipherSuite;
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

    public String getServerHeader() {
        return serverHeader;
    }

    public void setServerHeader(String serverHeader) {
        this.serverHeader = serverHeader;
    }

    public List<SecurityHeaderCheck> getSecurityHeaders() {
        return securityHeaders;
    }

    public void setSecurityHeaders(List<SecurityHeaderCheck> securityHeaders) {
        this.securityHeaders = securityHeaders;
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

    public record SecurityHeaderCheck(
            String header,
            boolean present,
            String value,
            String purpose) {
    }
}
