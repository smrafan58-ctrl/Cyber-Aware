(() => {
    "use strict";

    const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 56; // 351.86

    const htmlEl = document.documentElement;
    const mainShell = document.getElementById("main-shell");
    const themeToggleBtn = document.getElementById("theme-toggle-btn");
    const themeIconMoon = document.getElementById("theme-icon-moon");
    const themeIconSun = document.getElementById("theme-icon-sun");
    const themeLabel = document.getElementById("theme-label");

    const form = document.getElementById("url-scan-form");
    const urlInput = document.getElementById("url-input");
    const kbdHint = document.getElementById("kbd-hint");
    const clearBtn = document.getElementById("clear-btn");
    const scanBtn = document.getElementById("scan-btn");
    const scanError = document.getElementById("scan-error");

    const statTotal = document.getElementById("stat-total");
    const statHigh = document.getElementById("stat-high");
    const statBlacklist = document.getElementById("stat-blacklist");

    const preflightLine = document.getElementById("preflight-line");
    const pfStatus = document.getElementById("pf-status");
    const scanPipeline = document.getElementById("scan-pipeline");
    const recentUrlsBar = document.getElementById("recent-urls-bar");
    const recentUrlsList = document.getElementById("recent-urls-list");

    const resultPlaceholder = document.getElementById("result-placeholder");
    const resultContent = document.getElementById("result-content");
    const gaugeProgress = document.getElementById("gauge-progress");
    const gaugeScore = document.getElementById("gauge-score");
    const securityGradeBadge = document.getElementById("security-grade-badge");
    const riskLevelBadge = document.getElementById("risk-level-badge");
    const threatCategoryBadge = document.getElementById("threat-category-badge");
    const blacklistStatusBadge = document.getElementById("blacklist-status-badge");
    const verdictHeadline = document.getElementById("verdict-headline");
    const verdictMeta = document.getElementById("verdict-meta");
    const defangedUrlText = document.getElementById("defanged-url-text");
    const copyDefangedBtn = document.getElementById("copy-defanged-btn");

    const spectrumMarker = document.getElementById("spectrum-marker");
    const ruleCountPill = document.getElementById("rule-count-pill");
    const barBlacklist = document.getElementById("bar-blacklist");
    const barInfra = document.getElementById("bar-infra");
    const barHeuristics = document.getElementById("bar-heuristics");
    const ptsBlacklist = document.getElementById("pts-blacklist");
    const ptsInfra = document.getElementById("pts-infra");
    const ptsHeuristics = document.getElementById("pts-heuristics");

    const recommendationBox = document.getElementById("recommendation-box");
    const recommendationText = document.getElementById("recommendation-text");

    const blacklistDetail = document.getElementById("blacklist-detail");
    const telDns = document.getElementById("tel-dns");
    const telTls = document.getElementById("tel-tls");
    const telEntropyHttp = document.getElementById("tel-entropy-http");

    const inspectedUrl = document.getElementById("inspected-url");
    const lexicalMeta = document.getElementById("lexical-meta");
    const anatomyTokens = document.getElementById("anatomy-tokens");
    const queryParamsWrap = document.getElementById("query-params-wrap");
    const queryParamsBody = document.getElementById("query-params-body");

    // View 2: DNS, Domain Posture, TLS & Security Headers
    const infraIpv4 = document.getElementById("infra-ipv4");
    const infraIpv6 = document.getElementById("infra-ipv6");
    const infraPtr = document.getElementById("infra-ptr");
    const infraCname = document.getElementById("infra-cname");
    const infraNs = document.getElementById("infra-ns");
    const infraMx = document.getElementById("infra-mx");
    const infraSpf = document.getElementById("infra-spf");
    const infraDmarc = document.getElementById("infra-dmarc");
    const infraDnsLatency = document.getElementById("infra-dns-latency");
    const infraDomainAge = document.getElementById("infra-domain-age");
    const infraRegistrar = document.getElementById("infra-registrar");

    const infraTlsStatus = document.getElementById("infra-tls-status");
    const infraTlsCipher = document.getElementById("infra-tls-cipher");
    const infraTlsKey = document.getElementById("infra-tls-key");
    const infraTlsIssuerSubject = document.getElementById("infra-tls-issuer-subject");
    const infraTlsValidity = document.getElementById("infra-tls-validity");
    const infraTlsSans = document.getElementById("infra-tls-sans");
    const infraServer = document.getElementById("infra-server");
    const infraContentType = document.getElementById("infra-content-type");
    const infraHttpLatency = document.getElementById("infra-http-latency");

    const headersSummaryText = document.getElementById("headers-summary-text");
    const headersEmptyState = document.getElementById("headers-empty-state");
    const headersTableWrap = document.getElementById("headers-table-wrap");
    const headersTableBody = document.getElementById("headers-table-body");

    // View 3: Findings & Redirects
    const redirectSection = document.getElementById("redirect-section");
    const redirectCrossBadge = document.getElementById("redirect-cross-badge");
    const redirectChain = document.getElementById("redirect-chain");
    const findingsCountBadge = document.getElementById("findings-count-badge");
    const findingsSummaryLabel = document.getElementById("findings-summary-label");
    const findingsSafeState = document.getElementById("findings-safe-state");
    const findingsTableWrap = document.getElementById("findings-table-wrap");
    const ruleHitsBody = document.getElementById("rule-hits-body");

    // Export Actions & Subnav
    const subnavButtons = document.querySelectorAll(".subnav-btn");
    const reportViews = document.querySelectorAll(".report-view");
    const copySummaryBtn = document.getElementById("copy-summary-btn");
    const copyLinkBtn = document.getElementById("copy-link-btn");
    const copyJsonBtn = document.getElementById("copy-json-btn");
    const copyJsonInlineBtn = document.getElementById("copy-json-inline-btn");
    const downloadJsonBtn = document.getElementById("download-json-btn");
    const downloadCsvBtn = document.getElementById("download-csv-btn");
    const printReportBtn = document.getElementById("print-report-btn");
    const jsonPreviewCode = document.getElementById("json-preview-code");

    let lastExportReport = null;

    // ---------------- Theme Switcher ----------------
    initTheme();

    function initTheme() {
        const saved = localStorage.getItem("cyberaware-theme") || "light";
        applyTheme(saved);
    }

    themeToggleBtn.addEventListener("click", () => {
        const current = htmlEl.getAttribute("data-theme") || "light";
        const next = current === "light" ? "dark" : "light";
        applyTheme(next);
        localStorage.setItem("cyberaware-theme", next);
    });

    function applyTheme(theme) {
        htmlEl.setAttribute("data-theme", theme);
        const isDark = theme === "dark";
        themeIconMoon.classList.toggle("hidden", isDark);
        themeIconSun.classList.toggle("hidden", !isDark);
        themeLabel.textContent = isDark ? "Light" : "Dark";
    }

    // Quick keyboard focus shortcut ('/' or Ctrl/Cmd+K)
    document.addEventListener("keydown", (e) => {
        const tag = (document.activeElement?.tagName || "").toLowerCase();
        const editing = tag === "input" || tag === "textarea";
        if ((e.key === "/" && !editing) || ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k")) {
            e.preventDefault();
            urlInput.focus();
            urlInput.select();
        }
    });

    urlInput.addEventListener("focus", updateInputChrome);
    urlInput.addEventListener("blur", updateInputChrome);
    urlInput.addEventListener("input", () => {
        updateInputChrome();
        updatePreflightPreview();
    });

    function updateInputChrome() {
        const hasText = urlInput.value.trim().length > 0;
        const focused = document.activeElement === urlInput;
        clearBtn.classList.toggle("hidden", !hasText);
        kbdHint.classList.toggle("hidden", hasText || focused);
    }

    // ---------------- Report Sub-Navigation ----------------
    subnavButtons.forEach((btn) => {
        btn.addEventListener("click", () => {
            activateReportView(btn.getAttribute("data-view"));
        });
    });

    function activateReportView(viewName) {
        subnavButtons.forEach((b) => {
            const isTarget = b.getAttribute("data-view") === viewName;
            b.classList.toggle("active", isTarget);
            b.setAttribute("aria-selected", String(isTarget));
        });
        reportViews.forEach((v) => {
            v.classList.toggle("active", v.id === `view-${viewName}`);
        });
    }

    // ---------------- Live Single-Line URL Pre-flight ----------------
    function updatePreflightPreview() {
        const raw = urlInput.value.trim();
        if (!raw) {
            pfStatus.textContent = "Supports http:// and https:// URLs";
            preflightLine.className = "preflight-line";
            return;
        }

        if (/\s/.test(raw)) {
            pfStatus.textContent = "Enter a single URL without spaces";
            preflightLine.className = "preflight-line pf-bad";
            return;
        }

        const lower = raw.toLowerCase();
        const protocolNote = lower.startsWith("https://")
            ? "HTTPS"
            : lower.startsWith("http://")
            ? "HTTP (unencrypted)"
            : "Auto HTTPS";

        try {
            const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
            const parsed = new URL(candidate);
            if (parsed.hostname && parsed.hostname.includes(".")) {
                const paramCount = Array.from(parsed.searchParams.keys()).length;
                const queryNote = paramCount > 0 ? ` · ${paramCount} query param${paramCount === 1 ? "" : "s"}` : "";
                pfStatus.textContent = `${protocolNote} · ${parsed.hostname}${queryNote}`;
                preflightLine.className = lower.startsWith("http://") ? "preflight-line pf-warn" : "preflight-line pf-ok";
            } else {
                pfStatus.textContent = "Enter a complete domain (e.g. https://example.com)";
                preflightLine.className = "preflight-line pf-warn";
            }
        } catch {
            pfStatus.textContent = "Invalid URL syntax";
            preflightLine.className = "preflight-line pf-bad";
        }
    }

    clearBtn.addEventListener("click", () => {
        urlInput.value = "";
        updateInputChrome();
        updatePreflightPreview();
        hideError();
        lastExportReport = null;
        mainShell.classList.remove("has-report");
        resultContent.classList.add("hidden");
        resultPlaceholder.classList.remove("hidden");
        window.history.replaceState(null, "", window.location.pathname);
        urlInput.focus();
    });

    form.addEventListener("submit", (e) => {
        e.preventDefault();
        executeUrlScan(urlInput.value);
    });

    copyDefangedBtn.addEventListener("click", async () => {
        if (!lastExportReport?.defangedUrl) return;
        const ok = await copyTextToClipboard(lastExportReport.defangedUrl);
        copyDefangedBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => { copyDefangedBtn.textContent = "Copy"; }, 1500);
    });

    copySummaryBtn.addEventListener("click", async () => {
        if (!lastExportReport) return;
        const ok = await copyTextToClipboard(buildExecutiveSummary(lastExportReport));
        copySummaryBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => { copySummaryBtn.textContent = "Summary"; }, 1500);
    });

    copyLinkBtn.addEventListener("click", async () => {
        if (!lastExportReport?.url) return;
        const shareUrl = `${window.location.origin}${window.location.pathname}?url=${encodeURIComponent(lastExportReport.url)}`;
        const ok = await copyTextToClipboard(shareUrl);
        copyLinkBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => { copyLinkBtn.textContent = "Share Link"; }, 1500);
    });

    copyJsonBtn.addEventListener("click", async () => {
        if (!lastExportReport) return;
        const ok = await copyTextToClipboard(JSON.stringify(lastExportReport, null, 2));
        copyJsonBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => { copyJsonBtn.textContent = "Copy JSON"; }, 1500);
    });

    copyJsonInlineBtn.addEventListener("click", async () => {
        if (!lastExportReport) return;
        const ok = await copyTextToClipboard(JSON.stringify(lastExportReport, null, 2));
        copyJsonInlineBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => { copyJsonInlineBtn.textContent = "Copy"; }, 1500);
    });

    downloadJsonBtn.addEventListener("click", () => {
        if (!lastExportReport) return;
        downloadFile(
            JSON.stringify(lastExportReport, null, 2),
            `cyberaware-report-${safeFileToken(lastExportReport.domain)}.json`,
            "application/json"
        );
    });

    downloadCsvBtn.addEventListener("click", () => {
        if (!lastExportReport) return;
        downloadFile(
            buildCsvReport(lastExportReport),
            `cyberaware-report-${safeFileToken(lastExportReport.domain)}.csv`,
            "text/csv;charset=utf-8"
        );
    });

    printReportBtn.addEventListener("click", () => {
        if (lastExportReport) window.print();
    });

    function safeFileToken(value) {
        return (value || "url").replace(/[^a-zA-Z0-9.-]/g, "_");
    }

    function downloadFile(content, filename, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    function buildCsvReport(r) {
        const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
        const intel = r.intelligence || {};
        const rows = [
            [
                "ScanID", "URL", "DefangedURL", "Domain", "Protocol", "RiskScore", "RiskLevel",
                "SecurityGrade", "ThreatCategory", "BlacklistStatus", "DomainCreated", "DomainAgeDays",
                "Registrar", "DNS", "TLS", "TLSProtocol", "HTTPProtocol", "SPF", "DMARC", "Entropy", "RuleCount"
            ],
            [
                r.scanId,
                r.url,
                r.defangedUrl,
                r.domain,
                r.protocol,
                r.riskScore,
                r.riskLevel,
                r.securityGrade,
                r.threatCategory,
                r.blacklistStatus,
                intel.domainCreatedDate || "",
                intel.domainAgeDays ?? "",
                intel.registrarName || "",
                intel.dnsStatus || "",
                intel.tlsStatus || "",
                intel.tlsProtocol || "",
                intel.httpProtocol || "",
                intel.spfRecord || "",
                intel.dmarcRecord || "",
                intel.domainEntropy ?? "",
                (r.triggeredRules || []).length
            ]
        ];
        return rows.map((row) => row.map(esc).join(",")).join("\n");
    }

    function buildExecutiveSummary(r) {
        const intel = r.intelligence || {};
        const lines = [
            `CyberAware URL Security Assessment (#${r.scanId ?? "-"})`,
            `Target (Defanged): ${r.defangedUrl || r.url}`,
            `Verdict: ${r.riskLevel} RISK (${r.riskScore}/100) · Grade ${r.securityGrade} · ${r.threatCategory}`,
            `Blacklist: ${r.blacklistDetail || r.blacklistStatus}`,
            `DNS: ${intel.dnsStatus || "Not probed"} | Domain Age: ${intel.domainAgeStatus || "Unavailable"}${intel.registrarName ? " (" + intel.registrarName + ")" : ""}`,
            `TLS: ${intel.tlsStatus || "N/A"}${intel.tlsProtocol ? " · " + intel.tlsProtocol : ""}`,
            `SPF: ${intel.spfRecord || "Unavailable"} | DMARC: ${intel.dmarcRecord || "Unavailable"}`
        ];
        const rules = Array.isArray(r.triggeredRules) ? r.triggeredRules : [];
        if (rules.length > 0) {
            lines.push(`Findings (${rules.length}): ` + rules.map((hit) => `${hit.rule} (+${hit.points})`).join("; "));
        } else {
            lines.push("Findings: None");
        }
        lines.push(`Recommendation: ${r.recommendation || ""}`);
        return lines.join("\n");
    }

    async function copyTextToClipboard(text) {
        if (navigator.clipboard && window.isSecureContext) {
            try {
                await navigator.clipboard.writeText(text);
                return true;
            } catch {
                // Fallback below
            }
        }
        try {
            const helper = document.createElement("textarea");
            helper.value = text;
            helper.setAttribute("readonly", "");
            helper.style.position = "fixed";
            helper.style.opacity = "0";
            document.body.appendChild(helper);
            helper.select();
            const ok = document.execCommand("copy");
            document.body.removeChild(helper);
            return ok;
        } catch {
            return false;
        }
    }

    function buildExportReport(result) {
        return {
            scanId: result.scanId,
            url: result.analyzedUrl,
            defangedUrl: result.defangedUrl,
            domain: result.domain,
            protocol: result.https ? "HTTPS" : "HTTP",
            riskScore: result.riskScore,
            riskLevel: result.riskLevel,
            securityGrade: result.securityGrade,
            threatCategory: result.threatCategory,
            blacklistStatus: result.blacklistStatus,
            blacklistDetail: result.blacklistDetail,
            scoreBreakdown: result.scoreBreakdown || null,
            structure: {
                hyphens: Number(result.hyphenCount) || 0,
                subdomains: Number(result.subdomainCount) || 0
            },
            intelligence: result.intelligence || null,
            triggeredRules: Array.isArray(result.ruleHits) ? result.ruleHits : [],
            recommendation: result.recommendation,
            scannedAt: result.scannedAt
        };
    }

    async function executeUrlScan(rawValue) {
        const trimmed = (rawValue || "").trim();
        if (!trimmed) {
            showError("Please enter a URL to inspect.");
            return;
        }
        if (/\s/.test(trimmed)) {
            showError("Please enter a single valid URL without spaces.");
            return;
        }

        hideError();
        setLoading(true);

        try {
            const response = await fetch("/api/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: trimmed })
            });

            const data = await response.json();
            if (!response.ok) {
                throw new Error(data.error || "Invalid URL or assessment error.");
            }

            lastExportReport = buildExportReport(data);
            jsonPreviewCode.textContent = JSON.stringify(lastExportReport, null, 2);
            renderResult(data);
            activateReportView("overview");
            if (data.analyzedUrl) {
                window.history.replaceState(null, "", `?url=${encodeURIComponent(data.analyzedUrl)}`);
            }
            loadRecentUrls();
            loadStats();
        } catch (err) {
            showError(err.message || "Unable to reach CyberAware analysis service.");
        } finally {
            setLoading(false);
        }
    }

    function renderResult(result) {
        mainShell.classList.add("has-report");
        resultPlaceholder.classList.add("hidden");
        resultContent.classList.remove("hidden");

        const score = Math.max(0, Math.min(100, Number(result.riskScore) || 0));
        const riskLevel = (result.riskLevel || "LOW").toUpperCase();
        const color = riskLevel === "HIGH" ? "#b91c1c" : riskLevel === "MEDIUM" ? "#b45309" : "#047857";

        gaugeProgress.style.stroke = color;
        gaugeProgress.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
        const targetOffset = GAUGE_CIRCUMFERENCE * (1 - score / 100);
        gaugeProgress.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE);
        requestAnimationFrame(() => {
            requestAnimationFrame(() => {
                gaugeProgress.style.strokeDashoffset = String(targetOffset);
            });
        });

        spectrumMarker.style.left = `${score}%`;
        animateScoreNumber(gaugeScore, score, color);

        const grade = (result.securityGrade || "A").toUpperCase();
        securityGradeBadge.textContent = `Grade ${grade}`;
        securityGradeBadge.className = "grade-pill";
        if (grade.startsWith("A")) {
            securityGradeBadge.classList.add("grade-a");
        } else if (grade === "B") {
            securityGradeBadge.classList.add("grade-b");
        } else if (grade === "C" || grade === "D") {
            securityGradeBadge.classList.add("grade-cd");
        } else {
            securityGradeBadge.classList.add("grade-f");
        }

        riskLevelBadge.className = "tag";
        recommendationBox.className = "advisory-panel";
        if (riskLevel === "HIGH") {
            riskLevelBadge.classList.add("tag-high");
            riskLevelBadge.textContent = "High Risk";
            recommendationBox.classList.add("adv-high");
            verdictHeadline.textContent = `Block Recommended (${result.threatCategory || "Threat"})`;
        } else if (riskLevel === "MEDIUM") {
            riskLevelBadge.classList.add("tag-medium");
            riskLevelBadge.textContent = "Medium Risk";
            recommendationBox.classList.add("adv-medium");
            verdictHeadline.textContent = "Caution Advised";
        } else {
            riskLevelBadge.classList.add("tag-low");
            riskLevelBadge.textContent = "Low Risk";
            recommendationBox.classList.add("adv-low");
            verdictHeadline.textContent = "Destination Verified Safe";
        }

        const showCategoryBadge = result.threatCategory && result.threatCategory !== "Safe";
        threatCategoryBadge.classList.toggle("hidden", !showCategoryBadge);
        threatCategoryBadge.textContent = result.threatCategory || "";

        const blStatus = (result.blacklistStatus || "LOCAL_VERIFIED").toUpperCase();
        blacklistStatusBadge.className = "tag";
        if (blStatus === "FLAGGED") {
            blacklistStatusBadge.classList.add("tag-flagged");
            blacklistStatusBadge.textContent = "Flagged";
        } else if (blStatus === "CHECKED") {
            blacklistStatusBadge.classList.add("tag-safe");
            blacklistStatusBadge.textContent = "Cloud Checked";
        } else if (blStatus === "LOCAL_VERIFIED") {
            blacklistStatusBadge.classList.add("tag-safe");
            blacklistStatusBadge.textContent = "Local DB Checked";
        } else {
            blacklistStatusBadge.classList.add("tag-fallback");
            blacklistStatusBadge.textContent = "Local Fallback";
        }

        const intel = result.intelligence || {};
        const latencyLabel = intel.probeLatencyMs ? ` · ${intel.probeLatencyMs} ms` : "";
        verdictMeta.textContent = `${result.domain} · #${result.scanId ?? "—"} · ${formatDateTime(result.scannedAt)}${latencyLabel}`;
        defangedUrlText.textContent = result.defangedUrl || result.analyzedUrl || "";

        // Risk Breakdown
        const sb = result.scoreBreakdown || { blacklistPoints: 0, infrastructurePoints: 0, heuristicPoints: 0 };
        const blPts = Number(sb.blacklistPoints) || 0;
        const infPts = Number(sb.infrastructurePoints) || 0;
        const heuPts = Number(sb.heuristicPoints) || 0;
        ptsBlacklist.textContent = `+${blPts}`;
        ptsInfra.textContent = `+${infPts}`;
        ptsHeuristics.textContent = `+${heuPts}`;
        barBlacklist.style.width = `${Math.min(100, blPts)}%`;
        barInfra.style.width = `${Math.min(100, infPts)}%`;
        barHeuristics.style.width = `${Math.min(100, heuPts)}%`;

        recommendationText.textContent = result.recommendation || "";

        // Telemetry Strip
        blacklistDetail.textContent = result.blacklistDetail || "Verified";
        telDns.textContent = intel.dnsStatus || "Not probed";
        telDns.className = `telemetry-val ${intel.dnsResolved ? "tel-safe" : "tel-warn"}`;

        telTls.textContent = intel.tlsStatus || (result.https ? "Not verified" : "Unencrypted HTTP");
        telTls.className = `telemetry-val ${
            intel.tlsValid ? "tel-safe" : result.https ? "tel-warn" : "tel-bad"
        }`;

        const entropy = typeof intel.domainEntropy === "number" ? intel.domainEntropy.toFixed(2) : "0.00";
        const httpStr = intel.httpStatusCode > 0 ? `HTTP ${intel.httpStatusCode}` : "No HTTP response";
        const protoPrefix = intel.httpProtocol ? `${intel.httpProtocol} · ` : "";
        telEntropyHttp.textContent = `${protoPrefix}${httpStr} · ${entropy} bits`;
        telEntropyHttp.className = `telemetry-val ${Number(entropy) >= 3.85 ? "tel-warn" : ""}`;

        // Anatomy & Lexical Metrics
        inspectedUrl.textContent = result.analyzedUrl || "";
        const urlLen = intel.urlLength || (result.analyzedUrl || "").length;
        const depth = intel.pathDepth ?? 0;
        const qParams = intel.queryParamCount ?? 0;
        lexicalMeta.textContent = `${urlLen} chars · depth ${depth} · ${qParams} param${qParams === 1 ? "" : "s"}`;
        renderAnatomyTokens(intel.anatomy, result);
        renderQueryParams(result.analyzedUrl);

        // View 2: Extended DNS & Domain Posture
        infraIpv4.textContent = formatList(intel.ipv4Addresses, intel.dnsResolved ? "None" : "Unresolved");
        infraIpv6.textContent = formatList(intel.ipv6Addresses, "None");
        infraPtr.textContent = intel.reverseDns || "None";
        infraCname.textContent = intel.cnameTarget || "Direct record (no CNAME)";
        infraNs.textContent = formatList(intel.nameservers, "Unavailable");
        infraMx.textContent = formatList(intel.mxRecords, "None");
        infraSpf.textContent = intel.spfRecord || "Unavailable";
        infraDmarc.textContent = intel.dmarcRecord || "Unavailable";
        infraDnsLatency.textContent = intel.dnsLatencyMs ? `${intel.dnsLatencyMs} ms` : "—";
        infraDomainAge.textContent = intel.domainAgeStatus || "Unavailable";
        infraDomainAge.className = `mono ${
            intel.domainAgeDays != null && intel.domainAgeDays < 30 ? "tel-warn" : ""
        }`.trim();
        infraRegistrar.textContent = intel.registrarName || "Unavailable";

        // View 2: TLS & HTTP Transport
        infraTlsStatus.textContent = intel.tlsStatus || "Not checked";
        const tlsProto = intel.tlsProtocol || "";
        const tlsCipher = intel.tlsCipherSuite || "";
        infraTlsCipher.textContent = tlsProto && tlsCipher
            ? `${tlsProto} · ${tlsCipher}`
            : (tlsCipher || tlsProto || "N/A");
        infraTlsKey.textContent = intel.tlsKeyAlgorithm || "N/A";
        infraTlsIssuerSubject.textContent = intel.tlsIssuer || intel.tlsSubject
            ? `${intel.tlsIssuer || "?"} -> ${intel.tlsSubject || "?"}`
            : "N/A";

        if (intel.tlsValidFrom && intel.tlsValidUntil) {
            const daysLeft = intel.tlsDaysRemaining != null ? ` (${intel.tlsDaysRemaining}d)` : "";
            infraTlsValidity.textContent = `${intel.tlsValidFrom} to ${intel.tlsValidUntil}${daysLeft}`;
        } else {
            infraTlsValidity.textContent = "N/A";
        }

        renderTlsSans(intel);

        const serverPart = intel.serverHeader ? ` (${intel.serverHeader})` : "";
        infraServer.textContent = `${protoPrefix}${httpStr}${serverPart}`;
        infraContentType.textContent = intel.contentType || "Not reported";
        infraHttpLatency.textContent = intel.probeLatencyMs ? `${intel.probeLatencyMs} ms` : "—";

        renderSecurityHeaders(intel.securityHeaders);

        // View 3: Redirects & Findings
        const hops = Array.isArray(intel.redirectChain) ? intel.redirectChain : [];
        redirectChain.innerHTML = "";
        redirectCrossBadge.classList.toggle("hidden", !intel.crossOriginRedirect);
        if (hops.length > 1) {
            redirectSection.classList.remove("hidden");
            hops.forEach((hopUrl, idx) => {
                const row = document.createElement("div");
                row.className = "redirect-hop";
                row.textContent = `${idx + 1}. ${hopUrl}`;
                redirectChain.appendChild(row);
            });
        } else {
            redirectSection.classList.add("hidden");
        }

        const ruleHits = Array.isArray(result.ruleHits) ? result.ruleHits : [];
        ruleCountPill.textContent = `${ruleHits.length} indicator${ruleHits.length === 1 ? "" : "s"}`;
        findingsCountBadge.textContent = String(ruleHits.length);
        findingsSummaryLabel.textContent = `${ruleHits.length} policy rule${ruleHits.length === 1 ? "" : "s"} triggered`;
        ruleHitsBody.innerHTML = "";

        if (ruleHits.length === 0) {
            findingsSafeState.classList.remove("hidden");
            findingsTableWrap.classList.add("hidden");
        } else {
            findingsSafeState.classList.add("hidden");
            findingsTableWrap.classList.remove("hidden");

            ruleHits.forEach((hit) => {
                const tr = document.createElement("tr");

                const tdWeight = document.createElement("td");
                const badge = document.createElement("span");
                badge.className = `weight-badge ${hit.points < 30 ? "pts-med" : ""}`;
                badge.textContent = `+${hit.points}`;
                tdWeight.appendChild(badge);

                const tdRule = document.createElement("td");
                tdRule.className = "rule-name-cell";
                tdRule.textContent = hit.rule;

                const tdCat = document.createElement("td");
                tdCat.textContent = hit.category;

                const tdDetail = document.createElement("td");
                tdDetail.textContent = hit.detail;

                tr.appendChild(tdWeight);
                tr.appendChild(tdRule);
                tr.appendChild(tdCat);
                tr.appendChild(tdDetail);
                ruleHitsBody.appendChild(tr);
            });
        }
    }

    function formatList(items, fallbackText) {
        if (!Array.isArray(items) || items.length === 0) {
            return fallbackText;
        }
        return items.join(", ");
    }

    function renderTlsSans(intel) {
        infraTlsSans.innerHTML = "";
        const sans = Array.isArray(intel.tlsSans) ? intel.tlsSans : [];
        if (sans.length === 0) {
            infraTlsSans.textContent = "N/A";
            return;
        }

        const totalCount = intel.tlsSanCount || sans.length;
        const collapsedCount = 3;
        const collapsedText = sans.slice(0, collapsedCount).join(", ");

        const summarySpan = document.createElement("span");
        summarySpan.textContent = collapsedText;
        infraTlsSans.appendChild(summarySpan);

        if (totalCount <= collapsedCount) {
            return;
        }

        const remaining = totalCount - collapsedCount;
        const toggleBtn = document.createElement("button");
        toggleBtn.type = "button";
        toggleBtn.className = "mini-link-btn";
        toggleBtn.textContent = ` (+${remaining} more)`;

        const expandedWrap = document.createElement("div");
        expandedWrap.className = "san-expanded-list hidden";
        sans.forEach((san) => {
            const item = document.createElement("span");
            item.className = "san-item";
            item.textContent = san;
            expandedWrap.appendChild(item);
        });
        if (totalCount > sans.length) {
            const capNote = document.createElement("span");
            capNote.className = "muted small-text";
            capNote.textContent = `+${totalCount - sans.length} more on cert`;
            expandedWrap.appendChild(capNote);
        }

        let isExpanded = false;
        toggleBtn.addEventListener("click", () => {
            isExpanded = !isExpanded;
            expandedWrap.classList.toggle("hidden", !isExpanded);
            toggleBtn.textContent = isExpanded ? " (Show less)" : ` (+${remaining} more)`;
        });

        infraTlsSans.appendChild(toggleBtn);
        infraTlsSans.appendChild(expandedWrap);
    }

    function renderQueryParams(analyzedUrl) {
        queryParamsBody.innerHTML = "";
        if (!analyzedUrl) {
            queryParamsWrap.classList.add("hidden");
            return;
        }
        let entries = [];
        try {
            entries = Array.from(new URL(analyzedUrl).searchParams.entries());
        } catch {
            queryParamsWrap.classList.add("hidden");
            return;
        }
        if (entries.length === 0) {
            queryParamsWrap.classList.add("hidden");
            return;
        }

        const sensitiveKeys = new Set([
            "redirect", "next", "url", "goto", "return", "returnurl", "dest", "target", "apk", "token"
        ]);
        queryParamsWrap.classList.remove("hidden");

        entries.forEach(([key, val]) => {
            const tr = document.createElement("tr");

            const tdKey = document.createElement("td");
            tdKey.className = "rule-name-cell mono";
            const keyWrap = document.createElement("span");
            keyWrap.className = "param-key-wrap";
            const keyText = document.createElement("span");
            keyText.textContent = key;
            keyWrap.appendChild(keyText);
            if (sensitiveKeys.has(key.toLowerCase())) {
                const flag = document.createElement("span");
                flag.className = "tag tag-medium";
                flag.textContent = "Redirect / Payload Key";
                keyWrap.appendChild(flag);
            }
            tdKey.appendChild(keyWrap);

            const tdVal = document.createElement("td");
            tdVal.className = "mono small-text";
            tdVal.textContent = val || "(empty)";

            tr.appendChild(tdKey);
            tr.appendChild(tdVal);
            queryParamsBody.appendChild(tr);
        });
    }

    function renderSecurityHeaders(headers) {
        headersTableBody.innerHTML = "";
        if (!Array.isArray(headers) || headers.length === 0) {
            headersSummaryText.textContent = "Not available";
            headersEmptyState.classList.remove("hidden");
            headersTableWrap.classList.add("hidden");
            return;
        }

        const presentCount = headers.filter((h) => h.present).length;
        headersSummaryText.textContent = `${presentCount} of ${headers.length} present`;
        headersEmptyState.classList.add("hidden");
        headersTableWrap.classList.remove("hidden");

        headers.forEach((h) => {
            const tr = document.createElement("tr");

            const tdName = document.createElement("td");
            tdName.className = "rule-name-cell mono";
            tdName.textContent = h.header;

            const tdStatus = document.createElement("td");
            const tag = document.createElement("span");
            tag.className = `tag ${h.present ? "tag-safe" : "tag-fallback"}`;
            tag.textContent = h.present ? "Present" : "Missing";
            tdStatus.appendChild(tag);

            const tdVal = document.createElement("td");
            tdVal.className = "mono small-text";
            tdVal.textContent = h.value || "Missing";

            const tdPurpose = document.createElement("td");
            tdPurpose.textContent = h.purpose;

            tr.appendChild(tdName);
            tr.appendChild(tdStatus);
            tr.appendChild(tdVal);
            tr.appendChild(tdPurpose);
            headersTableBody.appendChild(tr);
        });
    }

    function renderAnatomyTokens(anatomy, result) {
        anatomyTokens.innerHTML = "";
        const a = anatomy || {
            scheme: result.scheme || "https",
            userInfo: "",
            subdomain: "",
            domain: result.domain || "",
            port: "",
            path: "/",
            query: ""
        };

        addAnatomyChip(
            "Scheme",
            `${a.scheme}://`,
            a.scheme === "https" ? "tok-safe" : "tok-danger",
            a.scheme === "https" ? "Encrypted HTTPS transport" : "Unencrypted HTTP transport"
        );
        if (a.userInfo) {
            addAnatomyChip("Userinfo", `${a.userInfo}@`, "tok-danger", "Credential prefix often abused in phishing");
        }
        if (a.subdomain) {
            addAnatomyChip("Subdomain", a.subdomain, "", "Subdomain prefix");
        }
        addAnatomyChip("Domain", a.domain, "tok-domain", "Authoritative registered domain");
        if (a.port) {
            addAnatomyChip("Port", `:${a.port}`, "", "Explicit network port");
        }
        addAnatomyChip("Path", a.path || "/", "", "Requested resource path");
        if (a.query) {
            addAnatomyChip("Query", `?${a.query}`, "", "Query parameters");
        }
    }

    function addAnatomyChip(label, value, extraClass, tooltip) {
        const chip = document.createElement("div");
        chip.className = `anatomy-part ${extraClass}`.trim();
        if (tooltip) chip.title = tooltip;

        const lbl = document.createElement("span");
        lbl.className = "anatomy-label";
        lbl.textContent = label;

        const val = document.createElement("code");
        val.className = "anatomy-val";
        val.textContent = value;

        chip.appendChild(lbl);
        chip.appendChild(val);
        anatomyTokens.appendChild(chip);
    }

    async function loadRecentUrls() {
        try {
            const response = await fetch("/api/recent-urls");
            if (!response.ok) return;
            const items = await response.json();
            if (!Array.isArray(items) || items.length === 0) {
                recentUrlsBar.classList.add("hidden");
                return;
            }
            recentUrlsBar.classList.remove("hidden");
            recentUrlsList.innerHTML = "";

            items.forEach((item) => {
                const btn = document.createElement("button");
                btn.type = "button";
                btn.className = "recent-link";
                btn.title = `Inspect ${item.scannedUrl}`;
                btn.textContent = `${item.domain} (${item.riskScore})`;
                btn.addEventListener("click", () => {
                    urlInput.value = item.scannedUrl;
                    updateInputChrome();
                    updatePreflightPreview();
                    executeUrlScan(item.scannedUrl);
                });
                recentUrlsList.appendChild(btn);
            });
        } catch {
            // Non-critical
        }
    }

    async function loadStats() {
        try {
            const response = await fetch("/api/stats");
            if (!response.ok) return;
            const stats = await response.json();
            statTotal.textContent = String(stats.totalScans ?? 0);
            statHigh.textContent = String(stats.highRiskScans ?? 0);
            statBlacklist.textContent = String(stats.blacklistedDomains ?? 0);
        } catch {
            // Non-critical
        }
    }

    function animateScoreNumber(element, targetScore, color) {
        element.style.color = color;
        const duration = 420;
        const startTime = performance.now();

        function step(now) {
            const elapsed = now - startTime;
            const progress = Math.min(elapsed / duration, 1);
            element.textContent = String(Math.round(targetScore * progress));
            if (progress < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
    }

    function setLoading(isLoading) {
        scanBtn.disabled = isLoading;
        preflightLine.classList.toggle("hidden", isLoading);
        scanPipeline.classList.toggle("hidden", !isLoading);
        const text = scanBtn.querySelector(".btn-text");
        const spinner = scanBtn.querySelector(".spinner");
        if (text) text.textContent = isLoading ? "Analyzing..." : "Analyze";
        if (spinner) spinner.classList.toggle("hidden", !isLoading);
    }

    function showError(msg) {
        scanError.textContent = msg;
        scanError.classList.remove("hidden");
    }

    function hideError() {
        scanError.classList.add("hidden");
    }

    function formatDateTime(isoString) {
        if (!isoString) return "Just now";
        const date = new Date(isoString);
        if (Number.isNaN(date.getTime())) return isoString;
        return date.toLocaleString(undefined, {
            month: "short",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit"
        });
    }

    updateInputChrome();
    updatePreflightPreview();
    loadRecentUrls();
    loadStats();

    const initialSharedUrl = new URLSearchParams(window.location.search).get("url");
    if (initialSharedUrl && initialSharedUrl.trim()) {
        urlInput.value = initialSharedUrl.trim();
        updateInputChrome();
        updatePreflightPreview();
        executeUrlScan(initialSharedUrl.trim());
    }
})();
