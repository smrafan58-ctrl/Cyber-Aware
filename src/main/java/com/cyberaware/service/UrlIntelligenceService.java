package com.cyberaware.service;

import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLPeerUnverifiedException;

import com.cyberaware.dto.UrlIntelligence;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Performs SSRF-safe DNS resolution, TLS certificate inspection, redirect-hop
 * tracing, Shannon domain entropy scoring, and URL component decomposition.
 */
@Service
public class UrlIntelligenceService {

    private static final Logger logger = LoggerFactory.getLogger(UrlIntelligenceService.class);

    private static final int CONNECT_TIMEOUT_MS = 1800;
    private static final int READ_TIMEOUT_MS = 1800;
    private static final int MAX_REDIRECT_HOPS = 3;

    private static final List<String> MULTI_PART_TLDS = List.of(
            ".co.in", ".gov.in", ".nic.in", ".org.in", ".ac.in", ".co.uk", ".org.uk"
    );

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    private static final Pattern ISSUER_ORG_PATTERN = Pattern.compile("(?:O|CN)=([^,]+)");

    private final boolean liveProbeEnabled;

    public UrlIntelligenceService(
            @Value("${scanner.live-probe.enabled:true}") boolean liveProbeEnabled) {
        this.liveProbeEnabled = liveProbeEnabled;
    }

    /**
     * Collects structural URL anatomy, Shannon entropy, and optional live DNS/TLS/redirect telemetry.
     */
    public UrlIntelligence inspect(String normalizedUrl, String canonicalDomain) {
        UrlIntelligence info = new UrlIntelligence();
        info.setAnatomy(parseAnatomy(normalizedUrl, canonicalDomain));
        info.setDomainEntropy(computeShannonEntropy(canonicalDomain));
        info.setRedirectChain(new ArrayList<>());

        if (!liveProbeEnabled) {
            info.setDnsResolved(false);
            info.setDnsStatus("Live DNS probe disabled");
            info.setTlsChecked(false);
            info.setTlsStatus("Live TLS probe disabled");
            return info;
        }

        // 1. SSRF-safe DNS resolution check
        InetAddress resolvedAddress = resolvePublicAddress(canonicalDomain, info);
        if (resolvedAddress == null) {
            info.setTlsChecked(false);
            info.setTlsStatus(normalizedUrl.startsWith("https://")
                    ? "Skipped (host did not resolve to a public IP)"
                    : "Unencrypted HTTP (No TLS)");
            return info;
        }

        // 2. Safe HEAD / TLS handshake probe (only for public routable addresses)
        probeHttpAndTls(normalizedUrl, info);
        return info;
    }

    public UrlIntelligence.UrlAnatomy parseAnatomy(String normalizedUrl, String canonicalDomain) {
        try {
            URI uri = URI.create(normalizedUrl);
            String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "https";
            String userInfo = uri.getUserInfo() != null ? uri.getUserInfo() : "";
            String rawHost = uri.getHost() != null ? uri.getHost().toLowerCase(Locale.ROOT) : canonicalDomain;
            String port = uri.getPort() > 0 ? String.valueOf(uri.getPort()) : "";
            String path = (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) ? uri.getRawPath() : "/";
            String query = uri.getRawQuery() != null ? uri.getRawQuery() : "";

            String subdomain = "";
            String registeredDomain = rawHost;

            if (!IPV4_PATTERN.matcher(rawHost).matches()) {
                String[] split = splitSubdomainAndRoot(rawHost);
                subdomain = split[0];
                registeredDomain = split[1];
            }

            return new UrlIntelligence.UrlAnatomy(scheme, userInfo, subdomain, registeredDomain, port, path, query);
        } catch (IllegalArgumentException ex) {
            return new UrlIntelligence.UrlAnatomy("https", "", "", canonicalDomain, "", "/", "");
        }
    }

    public double computeShannonEntropy(String input) {
        if (input == null || input.isEmpty()) {
            return 0.0;
        }
        Map<Character, Integer> counts = new LinkedHashMap<>();
        for (char c : input.toCharArray()) {
            counts.merge(c, 1, Integer::sum);
        }
        double entropy = 0.0;
        double len = input.length();
        for (int count : counts.values()) {
            double p = count / len;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return Math.round(entropy * 100.0) / 100.0;
    }

    private InetAddress resolvePublicAddress(String host, UrlIntelligence info) {
        if (host == null || host.isBlank()) {
            info.setDnsResolved(false);
            info.setDnsStatus("Invalid host");
            return null;
        }
        try {
            InetAddress address = InetAddress.getByName(host);
            if (isNonPublicAddress(address)) {
                info.setDnsResolved(false);
                info.setResolvedIp("Restricted / Non-Public");
                info.setDnsStatus("Blocked private/loopback IP probe (SSRF protection)");
                return null;
            }
            info.setDnsResolved(true);
            info.setResolvedIp(address.getHostAddress());
            info.setDnsStatus("Resolved (" + address.getHostAddress() + ")");
            return address;
        } catch (Exception ex) {
            info.setDnsResolved(false);
            info.setDnsStatus("Unresolved (NXDOMAIN or offline)");
            return null;
        }
    }

    private void probeHttpAndTls(String startUrl, UrlIntelligence info) {
        boolean isHttpsStart = startUrl.toLowerCase(Locale.ROOT).startsWith("https://");
        if (!isHttpsStart) {
            info.setTlsChecked(false);
            info.setTlsValid(false);
            info.setTlsStatus("Unencrypted HTTP (No TLS)");
        }

        String currentUrl = startUrl;
        List<String> chain = new ArrayList<>();
        chain.add(currentUrl);

        for (int hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
            HttpURLConnection conn = null;
            try {
                URI uri = URI.create(currentUrl);
                String host = uri.getHost();
                if (host == null || isNonPublicAddress(InetAddress.getByName(host))) {
                    break;
                }

                URL url = uri.toURL();
                conn = (HttpURLConnection) url.openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setRequestMethod("HEAD");
                conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
                conn.setReadTimeout(READ_TIMEOUT_MS);
                conn.setRequestProperty("User-Agent", "CyberAware-URL-Scanner/1.0");

                int status = conn.getResponseCode();
                info.setHttpStatusCode(status);

                if (conn instanceof HttpsURLConnection httpsConn && !info.isTlsChecked()) {
                    extractTlsMetadata(httpsConn, info);
                }

                if (status >= 300 && status < 400) {
                    String location = conn.getHeaderField("Location");
                    if (location == null || location.isBlank()) {
                        break;
                    }
                    URI resolved = uri.resolve(location.trim());
                    String nextScheme = resolved.getScheme();
                    if (!"http".equalsIgnoreCase(nextScheme) && !"https".equalsIgnoreCase(nextScheme)) {
                        break;
                    }
                    currentUrl = resolved.toString();
                    chain.add(currentUrl);
                } else {
                    break;
                }
            } catch (Exception ex) {
                logger.debug("Live probe skipped/incomplete for {}: {}", currentUrl, ex.getMessage());
                if (isHttpsStart && !info.isTlsChecked()) {
                    info.setTlsChecked(true);
                    info.setTlsValid(false);
                    info.setTlsStatus("TLS handshake failed or untrusted certificate");
                }
                break;
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }

        info.setRedirectChain(chain);
    }

    private void extractTlsMetadata(HttpsURLConnection httpsConn, UrlIntelligence info) {
        info.setTlsChecked(true);
        try {
            Certificate[] certs = httpsConn.getServerCertificates();
            if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate x509) {
                Instant now = Instant.now();
                Instant notAfter = x509.getNotAfter().toInstant();
                Instant notBefore = x509.getNotBefore().toInstant();
                long daysRemaining = ChronoUnit.DAYS.between(now, notAfter);
                boolean currentlyValid = !now.isBefore(notBefore) && !now.isAfter(notAfter);

                String issuerDn = x509.getIssuerX500Principal().getName();
                String issuerLabel = extractIssuerLabel(issuerDn);

                info.setTlsValid(currentlyValid);
                info.setTlsIssuer(issuerLabel);
                info.setTlsDaysRemaining(daysRemaining);
                info.setTlsStatus(currentlyValid
                        ? String.format("Valid TLS (%s, %d days left)", issuerLabel, daysRemaining)
                        : "Expired TLS Certificate");
            }
        } catch (SSLPeerUnverifiedException ex) {
            info.setTlsValid(false);
            info.setTlsStatus("Unverified TLS peer certificate");
        }
    }

    private String extractIssuerLabel(String dn) {
        if (dn == null || dn.isBlank()) {
            return "Unknown CA";
        }
        Matcher matcher = ISSUER_ORG_PATTERN.matcher(dn);
        if (matcher.find()) {
            return matcher.group(1).trim();
        }
        return dn.length() > 36 ? dn.substring(0, 36) + "..." : dn;
    }

    private boolean isNonPublicAddress(InetAddress addr) {
        return addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress();
    }

    private String[] splitSubdomainAndRoot(String host) {
        for (String multiTld : MULTI_PART_TLDS) {
            if (host.endsWith(multiTld)) {
                String prefix = host.substring(0, host.length() - multiTld.length());
                int lastDot = prefix.lastIndexOf('.');
                if (lastDot < 0) {
                    return new String[]{"", host};
                }
                return new String[]{
                        prefix.substring(0, lastDot),
                        prefix.substring(lastDot + 1) + multiTld
                };
            }
        }
        String[] parts = host.split("\\.");
        if (parts.length <= 2) {
            return new String[]{"", host};
        }
        int rootStart = host.length() - parts[parts.length - 1].length() - parts[parts.length - 2].length() - 1;
        return new String[]{
                host.substring(0, rootStart - 1),
                host.substring(rootStart)
        };
    }
}
