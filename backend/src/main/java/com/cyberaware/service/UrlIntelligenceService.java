package com.cyberaware.service;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;

import com.cyberaware.dto.UrlIntelligence;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Performs SSRF-safe DNS resolution (IPv4/IPv6, PTR, CNAME, NS, MX, SPF/DMARC),
 * TLS certificate & cipher inspection, HTTP/2 protocol & security header auditing,
 * redirect-hop tracing, entropy scoring, and structural URL anatomy decomposition.
 */
@Service
public class UrlIntelligenceService {

    private static final Logger logger = LoggerFactory.getLogger(UrlIntelligenceService.class);

    private static final int CONNECT_TIMEOUT_MS = 1800;
    private static final int READ_TIMEOUT_MS = 1800;
    private static final int RDAP_TIMEOUT_MS = 1600;
    private static final int MAX_REDIRECT_HOPS = 3;
    private static final DateTimeFormatter ISO_DATE_UTC = DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneOffset.UTC);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private static final List<String> MULTI_PART_TLDS = List.of(
            ".co.in", ".gov.in", ".nic.in", ".org.in", ".ac.in", ".co.uk", ".org.uk"
    );

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    private static final Pattern DN_FIELD_PATTERN = Pattern.compile("(?:O|CN)=([^,]+)");

    private static final List<String[]> AUDITED_SECURITY_HEADERS = List.of(
            new String[]{"Strict-Transport-Security", "Enforces HTTPS connections (HSTS)"},
            new String[]{"Content-Security-Policy", "Mitigates XSS and script injection"},
            new String[]{"X-Frame-Options", "Protects against clickjacking"},
            new String[]{"X-Content-Type-Options", "Prevents MIME-type sniffing"},
            new String[]{"Referrer-Policy", "Controls referrer leakage across links"},
            new String[]{"Permissions-Policy", "Restricts browser APIs and device sensors"}
    );

    private final boolean liveProbeEnabled;
    private final HttpClient httpClient;

    public UrlIntelligenceService(
            @Value("${scanner.live-probe.enabled:true}") boolean liveProbeEnabled) {
        this.liveProbeEnabled = liveProbeEnabled;
        this.httpClient = liveProbeEnabled
                ? HttpClient.newBuilder()
                        .connectTimeout(Duration.ofMillis(CONNECT_TIMEOUT_MS))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build()
                : null;
    }

    /**
     * Collects structural URL anatomy, Shannon entropy, and optional live DNS/TLS/header telemetry.
     */
    public UrlIntelligence inspect(String normalizedUrl, String canonicalDomain) {
        UrlIntelligence info = new UrlIntelligence();
        UrlIntelligence.UrlAnatomy anatomy = parseAnatomy(normalizedUrl, canonicalDomain);
        info.setAnatomy(anatomy);
        info.setDomainEntropy(computeShannonEntropy(canonicalDomain));
        populateLexicalMetrics(normalizedUrl, anatomy, info);

        info.setResolvedIps(List.of());
        info.setIpv4Addresses(List.of());
        info.setIpv6Addresses(List.of());
        info.setNameservers(List.of());
        info.setMxRecords(List.of());
        info.setTlsSans(List.of());
        info.setSecurityHeaders(List.of());
        info.setRedirectChain(new ArrayList<>());

        if (!liveProbeEnabled) {
            info.setDnsResolved(false);
            info.setDnsStatus("Live DNS probe disabled");
            info.setTlsChecked(false);
            info.setTlsStatus("Live TLS probe disabled");
            return info;
        }

        InetAddress resolvedAddress = resolvePublicAddresses(canonicalDomain, info);
        if (resolvedAddress == null) {
            info.setTlsChecked(false);
            info.setTlsStatus(normalizedUrl.startsWith("https://")
                    ? "Skipped (host did not resolve to a public IP)"
                    : "Unencrypted HTTP (No TLS)");
            return info;
        }

        if (!IPV4_PATTERN.matcher(canonicalDomain).matches()) {
            inspectDnsRecords(canonicalDomain, anatomy.domain(), info);
            inspectRdapMetadata(anatomy.domain(), info);
        }

        probeHttpAndTls(normalizedUrl, anatomy.domain(), info);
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

    private void populateLexicalMetrics(
            String normalizedUrl,
            UrlIntelligence.UrlAnatomy anatomy,
            UrlIntelligence info) {
        info.setUrlLength(normalizedUrl != null ? normalizedUrl.length() : 0);

        int depth = 0;
        String path = anatomy != null ? anatomy.path() : "/";
        if (path != null && !path.isEmpty() && !"/".equals(path)) {
            for (String segment : path.split("/")) {
                if (!segment.isEmpty()) {
                    depth++;
                }
            }
        }
        info.setPathDepth(depth);

        int qCount = 0;
        String query = anatomy != null ? anatomy.query() : "";
        if (query != null && !query.isEmpty()) {
            for (String param : query.split("&")) {
                if (!param.isEmpty()) {
                    qCount++;
                }
            }
        }
        info.setQueryParamCount(qCount);
    }

    private InetAddress resolvePublicAddresses(String host, UrlIntelligence info) {
        if (host == null || host.isBlank()) {
            info.setDnsResolved(false);
            info.setDnsStatus("Invalid host");
            return null;
        }
        long startedNs = System.nanoTime();
        try {
            InetAddress[] all = InetAddress.getAllByName(host);
            long elapsedMs = Math.max(1L, (System.nanoTime() - startedNs) / 1_000_000L);
            info.setDnsLatencyMs(elapsedMs);

            if (all == null || all.length == 0) {
                info.setDnsResolved(false);
                info.setDnsStatus("Unresolved (no DNS records)");
                return null;
            }
            Set<String> publicIps = new LinkedHashSet<>();
            Set<String> ipv4s = new LinkedHashSet<>();
            Set<String> ipv6s = new LinkedHashSet<>();
            InetAddress primaryPublic = null;
            for (InetAddress addr : all) {
                if (isNonPublicAddress(addr)) {
                    info.setDnsResolved(false);
                    info.setResolvedIp("Restricted / Non-Public");
                    info.setDnsStatus("Blocked private/loopback IP probe (SSRF protection)");
                    return null;
                }
                if (primaryPublic == null) {
                    primaryPublic = addr;
                }
                String ipText = addr.getHostAddress();
                publicIps.add(ipText);
                if (addr instanceof Inet4Address) {
                    ipv4s.add(ipText);
                } else if (addr instanceof Inet6Address) {
                    ipv6s.add(ipText);
                }
            }

            info.setDnsResolved(true);
            info.setResolvedIp(primaryPublic.getHostAddress());
            info.setResolvedIps(new ArrayList<>(publicIps));
            info.setIpv4Addresses(new ArrayList<>(ipv4s));
            info.setIpv6Addresses(new ArrayList<>(ipv6s));
            String ptr = primaryPublic.getCanonicalHostName();
            if (ptr != null && !ptr.equals(primaryPublic.getHostAddress())) {
                info.setReverseDns(ptr);
            }
            String countNote = publicIps.size() > 1 ? String.format(" (+%d more)", publicIps.size() - 1) : "";
            info.setDnsStatus("Resolved (" + primaryPublic.getHostAddress() + ")" + countNote);
            return primaryPublic;
        } catch (Exception ex) {
            info.setDnsResolved(false);
            info.setDnsStatus("Unresolved (NXDOMAIN or offline)");
            return null;
        }
    }

    private void inspectDnsRecords(String host, String registeredDomain, UrlIntelligence info) {
        String rootDomain = (registeredDomain != null && !registeredDomain.isBlank()) ? registeredDomain : host;
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
        env.put("com.sun.jndi.dns.timeout.initial", "800");
        env.put("com.sun.jndi.dns.timeout.retries", "1");

        DirContext ctx = null;
        try {
            ctx = new InitialDirContext(env);

            List<String> cnames = lookupDnsValues(ctx, host, "CNAME");
            if (!cnames.isEmpty()) {
                info.setCnameTarget(stripTrailingDot(cnames.get(0)));
            }

            List<String> nsRaw = lookupDnsValues(ctx, rootDomain, "NS");
            List<String> nsList = new ArrayList<>();
            for (String ns : nsRaw) {
                nsList.add(stripTrailingDot(ns).toLowerCase(Locale.ROOT));
                if (nsList.size() >= 6) {
                    break;
                }
            }
            info.setNameservers(nsList);

            List<String> mxRaw = lookupDnsValues(ctx, rootDomain, "MX");
            List<String> mxList = new ArrayList<>();
            for (String mx : mxRaw) {
                mxList.add(stripTrailingDot(mx).toLowerCase(Locale.ROOT));
                if (mxList.size() >= 5) {
                    break;
                }
            }
            info.setMxRecords(mxList);

            List<String> txtRecords = lookupDnsValues(ctx, rootDomain, "TXT");
            String spf = findMatchingTxt(txtRecords, "v=spf1");
            info.setSpfRecord(spf != null ? spf : "None published");

            List<String> dmarcTxt = lookupDnsValues(ctx, "_dmarc." + rootDomain, "TXT");
            String dmarc = findMatchingTxt(dmarcTxt, "v=dmarc1");
            info.setDmarcRecord(dmarc != null ? dmarc : "None published");
        } catch (NamingException ex) {
            logger.debug("JNDI DNS lookup unavailable for {}: {}", host, ex.getMessage());
        } finally {
            if (ctx != null) {
                try {
                    ctx.close();
                } catch (NamingException ignored) {
                    // Best-effort cleanup
                }
            }
        }
    }

    private List<String> lookupDnsValues(DirContext ctx, String target, String recordType) {
        List<String> values = new ArrayList<>();
        try {
            Attributes attrs = ctx.getAttributes(target, new String[]{recordType});
            Attribute attr = attrs != null ? attrs.get(recordType) : null;
            if (attr == null) {
                return values;
            }
            NamingEnumeration<?> all = attr.getAll();
            while (all != null && all.hasMore()) {
                Object next = all.next();
                if (next != null) {
                    String normalized = String.valueOf(next).replace("\"", "").trim();
                    if (!normalized.isEmpty()) {
                        values.add(normalized);
                    }
                }
            }
        } catch (NamingException ignored) {
            // Absent record type is normal for many domains
        }
        return values;
    }

    private String findMatchingTxt(List<String> records, String prefixLower) {
        for (String rec : records) {
            if (rec.toLowerCase(Locale.ROOT).startsWith(prefixLower)) {
                return rec.length() > 140 ? rec.substring(0, 137) + "..." : rec;
            }
        }
        return null;
    }

    private String stripTrailingDot(String value) {
        return value != null && value.endsWith(".") ? value.substring(0, value.length() - 1) : value;
    }

    private void inspectRdapMetadata(String registeredDomain, UrlIntelligence info) {
        if (httpClient == null || registeredDomain == null || registeredDomain.isBlank()) {
            return;
        }
        String currentUrl = "https://rdap.org/domain/" + registeredDomain;
        for (int hop = 0; hop <= 2; hop++) {
            try {
                URI uri = URI.create(currentUrl);
                String host = uri.getHost();
                if (host == null || resolvesToNonPublic(host)) {
                    return;
                }
                HttpRequest req = HttpRequest.newBuilder(uri)
                        .timeout(Duration.ofMillis(RDAP_TIMEOUT_MS))
                        .header("User-Agent", "CyberAware-URL-Intelligence/2.0")
                        .header("Accept", "application/rdap+json, application/json")
                        .GET()
                        .build();
                HttpResponse<String> response = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
                int status = response.statusCode();
                if (status >= 200 && status < 300) {
                    parseRdapJson(response.body(), info);
                    return;
                }
                if (status >= 300 && status < 400) {
                    Optional<String> loc = response.headers().firstValue("Location");
                    if (loc.isEmpty() || loc.get().isBlank()) {
                        return;
                    }
                    URI next = uri.resolve(loc.get().trim());
                    if (!"https".equalsIgnoreCase(next.getScheme()) && !"http".equalsIgnoreCase(next.getScheme())) {
                        return;
                    }
                    currentUrl = next.toString();
                } else {
                    return;
                }
            } catch (Exception ex) {
                logger.debug("RDAP lookup skipped for {}: {}", registeredDomain, ex.getMessage());
                return;
            }
        }
    }

    void parseRdapJson(String jsonBody, UrlIntelligence info) {
        if (jsonBody == null || jsonBody.isBlank()) {
            return;
        }
        try {
            JsonNode root = OBJECT_MAPPER.readTree(jsonBody);

            Instant createdInstant = null;
            JsonNode events = root.path("events");
            if (events.isArray()) {
                for (JsonNode ev : events) {
                    String action = ev.path("eventAction").asText("");
                    if ("registration".equalsIgnoreCase(action) || "registered".equalsIgnoreCase(action)) {
                        createdInstant = parseRdapInstant(ev.path("eventDate").asText(""));
                        if (createdInstant != null) {
                            break;
                        }
                    }
                }
            }

            if (createdInstant != null) {
                long ageDays = Math.max(0L, ChronoUnit.DAYS.between(createdInstant, Instant.now()));
                String isoDate = ISO_DATE_UTC.format(createdInstant);
                info.setDomainCreatedDate(isoDate);
                info.setDomainAgeDays(ageDays);
                info.setDomainAgeStatus(formatDomainAge(ageDays, isoDate));
            }

            String registrar = extractRdapRegistrar(root.path("entities"));
            if (registrar != null && !registrar.isBlank()) {
                info.setRegistrarName(registrar);
            }
        } catch (Exception ex) {
            logger.debug("RDAP JSON parse error: {}", ex.getMessage());
        }
    }

    private Instant parseRdapInstant(String rawDate) {
        if (rawDate == null || rawDate.isBlank()) {
            return null;
        }
        try {
            return OffsetDateTime.parse(rawDate.trim()).toInstant();
        } catch (Exception ignored) {
            try {
                if (rawDate.length() >= 10) {
                    return LocalDate.parse(rawDate.substring(0, 10)).atStartOfDay(ZoneOffset.UTC).toInstant();
                }
            } catch (Exception ignoredAgain) {
                return null;
            }
        }
        return null;
    }

    private String extractRdapRegistrar(JsonNode entities) {
        if (!entities.isArray()) {
            return null;
        }
        for (JsonNode entity : entities) {
            JsonNode roles = entity.path("roles");
            boolean isRegistrar = false;
            if (roles.isArray()) {
                for (JsonNode role : roles) {
                    if ("registrar".equalsIgnoreCase(role.asText())) {
                        isRegistrar = true;
                        break;
                    }
                }
            }
            if (!isRegistrar) {
                continue;
            }
            JsonNode vcard = entity.path("vcardArray");
            if (vcard.isArray() && vcard.size() > 1 && vcard.get(1).isArray()) {
                for (JsonNode prop : vcard.get(1)) {
                    if (prop.isArray() && prop.size() >= 4 && "fn".equalsIgnoreCase(prop.get(0).asText())) {
                        String fn = prop.get(3).asText("").trim();
                        if (!fn.isEmpty()) {
                            return fn.length() > 64 ? fn.substring(0, 61) + "..." : fn;
                        }
                    }
                }
            }
            String handle = entity.path("handle").asText("").trim();
            if (!handle.isEmpty()) {
                return handle;
            }
        }
        return null;
    }

    private String formatDomainAge(long ageDays, String isoDate) {
        if (ageDays < 30) {
            return ageDays + " days (registered " + isoDate + ")";
        }
        if (ageDays < 365) {
            return (ageDays / 30) + " mos (registered " + isoDate + ")";
        }
        return (ageDays / 365) + " yrs (registered " + isoDate + ")";
    }

    private void probeHttpAndTls(String startUrl, String initialRootDomain, UrlIntelligence info) {
        boolean isHttpsStart = startUrl.toLowerCase(Locale.ROOT).startsWith("https://");
        if (!isHttpsStart) {
            info.setTlsChecked(false);
            info.setTlsValid(false);
            info.setTlsStatus("Unencrypted HTTP (No TLS)");
        }

        String currentUrl = startUrl;
        List<String> chain = new ArrayList<>();
        chain.add(currentUrl);
        long probeStartedNs = System.nanoTime();

        for (int hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
            try {
                URI uri = URI.create(currentUrl);
                String host = uri.getHost();
                if (host == null || resolvesToNonPublic(host)) {
                    break;
                }

                HttpRequest req = HttpRequest.newBuilder(uri)
                        .timeout(Duration.ofMillis(READ_TIMEOUT_MS))
                        .header("User-Agent", "CyberAware-URL-Intelligence/2.0")
                        .method("HEAD", HttpRequest.BodyPublishers.noBody())
                        .build();

                HttpResponse<Void> response = httpClient.send(req, HttpResponse.BodyHandlers.discarding());
                int status = response.statusCode();
                info.setHttpStatusCode(status);
                info.setHttpProtocol(response.version() == HttpClient.Version.HTTP_2 ? "HTTP/2" : "HTTP/1.1");
                info.setFinalUrl(currentUrl);

                Optional<SSLSession> sslSession = response.sslSession();
                if (sslSession.isPresent() && !info.isTlsChecked()) {
                    extractTlsMetadata(sslSession.get(), info);
                }

                auditSecurityHeaders(response.headers(), info);

                if (status >= 300 && status < 400) {
                    Optional<String> locationOpt = response.headers().firstValue("Location");
                    if (locationOpt.isEmpty() || locationOpt.get().isBlank()) {
                        break;
                    }
                    URI resolved = uri.resolve(locationOpt.get().trim());
                    String nextScheme = resolved.getScheme();
                    if (!"http".equalsIgnoreCase(nextScheme) && !"https".equalsIgnoreCase(nextScheme)) {
                        break;
                    }
                    String nextHost = resolved.getHost() != null ? resolved.getHost().toLowerCase(Locale.ROOT) : "";
                    if (!nextHost.isEmpty() && !IPV4_PATTERN.matcher(nextHost).matches()) {
                        String nextRoot = splitSubdomainAndRoot(nextHost)[1];
                        if (initialRootDomain != null && !initialRootDomain.equalsIgnoreCase(nextRoot)) {
                            info.setCrossOriginRedirect(true);
                        }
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
            }
        }

        info.setProbeLatencyMs(Math.max(1L, (System.nanoTime() - probeStartedNs) / 1_000_000L));
        info.setFinalUrl(chain.get(chain.size() - 1));
        info.setRedirectChain(chain);
    }

    private void extractTlsMetadata(SSLSession session, UrlIntelligence info) {
        info.setTlsChecked(true);
        try {
            info.setTlsProtocol(session.getProtocol());
            info.setTlsCipherSuite(session.getCipherSuite());
            Certificate[] certs = session.getPeerCertificates();
            if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate x509) {
                Instant now = Instant.now();
                Instant notAfter = x509.getNotAfter().toInstant();
                Instant notBefore = x509.getNotBefore().toInstant();
                long daysRemaining = ChronoUnit.DAYS.between(now, notAfter);
                boolean currentlyValid = !now.isBefore(notBefore) && !now.isAfter(notAfter);

                String issuerDn = x509.getIssuerX500Principal().getName();
                String subjectDn = x509.getSubjectX500Principal().getName();
                String issuerLabel = extractDnField(issuerDn);
                String subjectLabel = extractDnField(subjectDn);
                boolean selfSigned = issuerDn != null && issuerDn.equalsIgnoreCase(subjectDn);

                info.setTlsValid(currentlyValid && !selfSigned);
                info.setTlsSelfSigned(selfSigned);
                info.setTlsIssuer(issuerLabel);
                info.setTlsSubject(subjectLabel);
                info.setTlsDaysRemaining(daysRemaining);
                info.setTlsValidFrom(ISO_DATE_UTC.format(notBefore));
                info.setTlsValidUntil(ISO_DATE_UTC.format(notAfter));
                info.setTlsKeyAlgorithm(formatPublicKey(x509.getPublicKey()));
                String serialHex = x509.getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
                info.setTlsSerialNumber(serialHex.length() > 24 ? serialHex.substring(0, 24) + "..." : serialHex);
                extractTlsSans(x509, info);

                if (selfSigned) {
                    info.setTlsStatus("Self-Signed TLS Certificate (" + issuerLabel + ")");
                } else if (!currentlyValid) {
                    info.setTlsStatus("Expired TLS Certificate");
                } else {
                    info.setTlsStatus(String.format("Valid TLS (%s, %d days left)", issuerLabel, daysRemaining));
                }
            }
        } catch (SSLPeerUnverifiedException ex) {
            info.setTlsValid(false);
            info.setTlsStatus("Unverified TLS peer certificate");
        }
    }

    private String formatPublicKey(PublicKey key) {
        if (key == null) {
            return "Unknown";
        }
        if (key instanceof ECPublicKey ec && ec.getParams() != null) {
            return "EC (" + ec.getParams().getCurve().getField().getFieldSize() + "-bit)";
        }
        if (key instanceof RSAPublicKey rsa) {
            return "RSA (" + rsa.getModulus().bitLength() + "-bit)";
        }
        return key.getAlgorithm();
    }

    private void extractTlsSans(X509Certificate x509, UrlIntelligence info) {
        try {
            Collection<List<?>> rawSans = x509.getSubjectAlternativeNames();
            if (rawSans == null || rawSans.isEmpty()) {
                info.setTlsSans(List.of());
                info.setTlsSanCount(0);
                return;
            }
            Set<String> allSans = new LinkedHashSet<>();
            for (List<?> entry : rawSans) {
                if (entry.size() >= 2 && entry.get(0) instanceof Integer type && (type == 2 || type == 7)) {
                    allSans.add(String.valueOf(entry.get(1)));
                }
            }
            info.setTlsSanCount(allSans.size());
            List<String> preview = new ArrayList<>();
            for (String san : allSans) {
                preview.add(san);
                if (preview.size() >= 50) {
                    break;
                }
            }
            info.setTlsSans(preview);
        } catch (Exception ignored) {
            info.setTlsSans(List.of());
            info.setTlsSanCount(0);
        }
    }

    private void auditSecurityHeaders(HttpHeaders headers, UrlIntelligence info) {
        headers.firstValue("Server")
                .filter(s -> !s.isBlank())
                .ifPresent(s -> info.setServerHeader(s.trim()));

        headers.firstValue("Content-Type")
                .filter(s -> !s.isBlank())
                .ifPresent(s -> {
                    String clean = s.trim();
                    info.setContentType(clean.length() > 64 ? clean.substring(0, 61) + "..." : clean);
                });

        List<UrlIntelligence.SecurityHeaderCheck> checks = new ArrayList<>();
        for (String[] headerDef : AUDITED_SECURITY_HEADERS) {
            String headerName = headerDef[0];
            String purpose = headerDef[1];
            String headerValue = headers.firstValue(headerName).orElse(null);
            boolean present = headerValue != null && !headerValue.isBlank();
            String safePreview = present
                    ? (headerValue.length() > 80 ? headerValue.substring(0, 77) + "..." : headerValue)
                    : "Missing";
            checks.add(new UrlIntelligence.SecurityHeaderCheck(headerName, present, safePreview, purpose));
        }
        info.setSecurityHeaders(checks);
    }

    private String extractDnField(String dn) {
        if (dn == null || dn.isBlank()) {
            return "Unknown";
        }
        Matcher matcher = DN_FIELD_PATTERN.matcher(dn);
        if (matcher.find()) {
            return matcher.group(1).trim();
        }
        return dn.length() > 36 ? dn.substring(0, 36) + "..." : dn;
    }

    private boolean resolvesToNonPublic(String host) {
        try {
            InetAddress[] all = InetAddress.getAllByName(host);
            if (all == null || all.length == 0) {
                return true;
            }
            for (InetAddress addr : all) {
                if (isNonPublicAddress(addr)) {
                    return true;
                }
            }
            return false;
        } catch (Exception ex) {
            return true;
        }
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
