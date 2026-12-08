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
    private List<String> ipv4Addresses;
    private List<String> ipv6Addresses;
    private String reverseDns;
    private Long dnsLatencyMs;
    private String cnameTarget;
    private List<String> nameservers;
    private List<String> mxRecords;
    private String spfRecord;
    private String dmarcRecord;
    private String domainCreatedDate;
    private Long domainAgeDays;
    private String registrarName;
    private String domainAgeStatus;
    private String dnsStatus;

    private boolean tlsChecked;
    private boolean tlsValid;
    private boolean tlsSelfSigned;
    private String tlsIssuer;
    private String tlsSubject;
    private String tlsProtocol;
    private String tlsCipherSuite;
    private String tlsKeyAlgorithm;
    private String tlsValidFrom;
    private String tlsValidUntil;
    private String tlsSerialNumber;
    private List<String> tlsSans;
    private int tlsSanCount;
    private Long tlsDaysRemaining;
    private String tlsStatus;

    private int httpStatusCode;
    private String httpProtocol;
    private Long probeLatencyMs;
    private String contentType;
    private String serverHeader;
    private String finalUrl;
    private boolean crossOriginRedirect;
    private List<SecurityHeaderCheck> securityHeaders;
    private List<String> redirectChain;
    private double domainEntropy;
    private int urlLength;
    private int pathDepth;
    private int queryParamCount;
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

    public List<String> getIpv4Addresses() {
        return ipv4Addresses;
    }

    public void setIpv4Addresses(List<String> ipv4Addresses) {
        this.ipv4Addresses = ipv4Addresses;
    }

    public List<String> getIpv6Addresses() {
        return ipv6Addresses;
    }

    public void setIpv6Addresses(List<String> ipv6Addresses) {
        this.ipv6Addresses = ipv6Addresses;
    }

    public Long getDnsLatencyMs() {
        return dnsLatencyMs;
    }

    public void setDnsLatencyMs(Long dnsLatencyMs) {
        this.dnsLatencyMs = dnsLatencyMs;
    }

    public String getCnameTarget() {
        return cnameTarget;
    }

    public void setCnameTarget(String cnameTarget) {
        this.cnameTarget = cnameTarget;
    }

    public List<String> getNameservers() {
        return nameservers;
    }

    public void setNameservers(List<String> nameservers) {
        this.nameservers = nameservers;
    }

    public List<String> getMxRecords() {
        return mxRecords;
    }

    public void setMxRecords(List<String> mxRecords) {
        this.mxRecords = mxRecords;
    }

    public String getSpfRecord() {
        return spfRecord;
    }

    public void setSpfRecord(String spfRecord) {
        this.spfRecord = spfRecord;
    }

    public String getDmarcRecord() {
        return dmarcRecord;
    }

    public void setDmarcRecord(String dmarcRecord) {
        this.dmarcRecord = dmarcRecord;
    }

    public String getTlsKeyAlgorithm() {
        return tlsKeyAlgorithm;
    }

    public void setTlsKeyAlgorithm(String tlsKeyAlgorithm) {
        this.tlsKeyAlgorithm = tlsKeyAlgorithm;
    }

    public String getTlsValidFrom() {
        return tlsValidFrom;
    }

    public void setTlsValidFrom(String tlsValidFrom) {
        this.tlsValidFrom = tlsValidFrom;
    }

    public String getTlsValidUntil() {
        return tlsValidUntil;
    }

    public void setTlsValidUntil(String tlsValidUntil) {
        this.tlsValidUntil = tlsValidUntil;
    }

    public String getTlsSerialNumber() {
        return tlsSerialNumber;
    }

    public void setTlsSerialNumber(String tlsSerialNumber) {
        this.tlsSerialNumber = tlsSerialNumber;
    }

    public List<String> getTlsSans() {
        return tlsSans;
    }

    public void setTlsSans(List<String> tlsSans) {
        this.tlsSans = tlsSans;
    }

    public int getTlsSanCount() {
        return tlsSanCount;
    }

    public void setTlsSanCount(int tlsSanCount) {
        this.tlsSanCount = tlsSanCount;
    }

    public String getHttpProtocol() {
        return httpProtocol;
    }

    public void setHttpProtocol(String httpProtocol) {
        this.httpProtocol = httpProtocol;
    }

    public Long getProbeLatencyMs() {
        return probeLatencyMs;
    }

    public void setProbeLatencyMs(Long probeLatencyMs) {
        this.probeLatencyMs = probeLatencyMs;
    }

    public String getContentType() {
        return contentType;
    }

    public void setContentType(String contentType) {
        this.contentType = contentType;
    }

    public String getFinalUrl() {
        return finalUrl;
    }

    public void setFinalUrl(String finalUrl) {
        this.finalUrl = finalUrl;
    }

    public boolean isCrossOriginRedirect() {
        return crossOriginRedirect;
    }

    public void setCrossOriginRedirect(boolean crossOriginRedirect) {
        this.crossOriginRedirect = crossOriginRedirect;
    }

    public int getUrlLength() {
        return urlLength;
    }

    public void setUrlLength(int urlLength) {
        this.urlLength = urlLength;
    }

    public int getPathDepth() {
        return pathDepth;
    }

    public void setPathDepth(int pathDepth) {
        this.pathDepth = pathDepth;
    }

    public int getQueryParamCount() {
        return queryParamCount;
    }

    public void setQueryParamCount(int queryParamCount) {
        this.queryParamCount = queryParamCount;
    }

    public String getDomainCreatedDate() {
        return domainCreatedDate;
    }

    public void setDomainCreatedDate(String domainCreatedDate) {
        this.domainCreatedDate = domainCreatedDate;
    }

    public Long getDomainAgeDays() {
        return domainAgeDays;
    }

    public void setDomainAgeDays(Long domainAgeDays) {
        this.domainAgeDays = domainAgeDays;
    }

    public String getRegistrarName() {
        return registrarName;
    }

    public void setRegistrarName(String registrarName) {
        this.registrarName = registrarName;
    }

    public String getDomainAgeStatus() {
        return domainAgeStatus;
    }

    public void setDomainAgeStatus(String domainAgeStatus) {
        this.domainAgeStatus = domainAgeStatus;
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
