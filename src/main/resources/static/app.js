(() => {
    "use strict";

    const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 56; // 351.86

    const htmlEl = document.documentElement;
    const themeToggleBtn = document.getElementById("theme-toggle-btn");
    const themeIcon = document.getElementById("theme-icon");
    const themeLabel = document.getElementById("theme-label");

    const form = document.getElementById("url-scan-form");
    const urlInput = document.getElementById("url-input");
    const clearBtn = document.getElementById("clear-btn");
    const scanBtn = document.getElementById("scan-btn");
    const scanError = document.getElementById("scan-error");

    const statTotal = document.getElementById("stat-total");
    const statHigh = document.getElementById("stat-high");
    const statLow = document.getElementById("stat-low");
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

    const anatomyTokens = document.getElementById("anatomy-tokens");
    const inspectedUrl = document.getElementById("inspected-url");

    // View 2: DNS & TLS Security
    const infraIps = document.getElementById("infra-ips");
    const infraPtr = document.getElementById("infra-ptr");
    const infraServer = document.getElementById("infra-server");
    const summaryProtocol = document.getElementById("summary-protocol");
    const infraTlsStatus = document.getElementById("infra-tls-status");
    const infraTlsIssuer = document.getElementById("infra-tls-issuer");
    const infraTlsSubject = document.getElementById("infra-tls-subject");
    const infraTlsCipher = document.getElementById("infra-tls-cipher");
    const headersSummaryText = document.getElementById("headers-summary-text");
    const headersEmptyState = document.getElementById("headers-empty-state");
    const headersTableWrap = document.getElementById("headers-table-wrap");
    const headersTableBody = document.getElementById("headers-table-body");

    // View 3: Findings & Redirects
    const redirectSection = document.getElementById("redirect-section");
    const redirectChain = document.getElementById("redirect-chain");
    const findingsCountBadge = document.getElementById("findings-count-badge");
    const findingsSummaryLabel = document.getElementById("findings-summary-label");
    const findingsSafeState = document.getElementById("findings-safe-state");
    const findingsTableWrap = document.getElementById("findings-table-wrap");
    const ruleHitsBody = document.getElementById("rule-hits-body");

    // Export Actions & Subnav
    const subnavButtons = document.querySelectorAll(".subnav-btn");
    const reportViews = document.querySelectorAll(".report-view");
    const copyJsonBtn = document.getElementById("copy-json-btn");
    const copyJsonInlineBtn = document.getElementById("copy-json-inline-btn");
    const downloadJsonBtn = document.getElementById("download-json-btn");
    const downloadCsvBtn = document.getElementById("download-csv-btn");
    const printReportBtn = document.getElementById("print-report-btn");
    const jsonPreviewCode = document.getElementById("json-preview-code");

    let lastExportReport = null;

    // ---------------- Theme Switcher (Default: Light) ----------------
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
        if (theme === "dark") {
            themeIcon.innerHTML = "&#9728;";
            themeLabel.textContent = "Light";
        } else {
            themeIcon.innerHTML = "&#9790;";
            themeLabel.textContent = "Dark";
        }
    }

    // ---------------- Internal Report Sub-Navigation ----------------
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
    urlInput.addEventListener("input", updatePreflightPreview);

    function updatePreflightPreview() {
        const raw = urlInput.value.trim();
        clearBtn.classList.toggle("hidden", raw.length === 0);

        if (!raw) {
            pfStatus.textContent = "Supports http:// and https:// destinations";
            preflightLine.className = "preflight-line";
            return;
        }

        if (/\s/.test(raw)) {
            pfStatus.textContent = "Enter a single URL without spaces or message text";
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
                pfStatus.textContent = `${protocolNote} · Target host: ${parsed.hostname}${queryNote}`;
                preflightLine.className = lower.startsWith("http://") ? "preflight-line pf-warn" : "preflight-line pf-ok";
            } else {
                pfStatus.textContent = "Enter a complete domain name (e.g. https://example.com)";
                preflightLine.className = "preflight-line pf-warn";
            }
        } catch {
            pfStatus.textContent = "Invalid URL syntax";
            preflightLine.className = "preflight-line pf-bad";
        }
    }

    clearBtn.addEventListener("click", () => {
        urlInput.value = "";
        updatePreflightPreview();
        hideError();
        lastExportReport = null;
        resultContent.classList.add("hidden");
        resultPlaceholder.classList.remove("hidden");
        urlInput.focus();
    });

    form.addEventListener("submit", (e) => {
        e.preventDefault();
        executeUrlScan(urlInput.value);
    });

    copyDefangedBtn.addEventListener("click", async () => {
        if (!lastExportReport || !lastExportReport.defangedUrl) return;
        const ok = await copyTextToClipboard(lastExportReport.defangedUrl);
        copyDefangedBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => {
            copyDefangedBtn.textContent = "Copy Defanged";
        }, 1500);
    });

    copyJsonBtn.addEventListener("click", async () => {
        if (!lastExportReport) return;
        const ok = await copyTextToClipboard(JSON.stringify(lastExportReport, null, 2));
        copyJsonBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => {
            copyJsonBtn.textContent = "Copy JSON";
        }, 1500);
    });

    copyJsonInlineBtn.addEventListener("click", async () => {
        if (!lastExportReport) return;
        const ok = await copyTextToClipboard(JSON.stringify(lastExportReport, null, 2));
        copyJsonInlineBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => {
            copyJsonInlineBtn.textContent = "Copy Payload";
        }, 1500);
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
        const csv = buildCsvReport(lastExportReport);
        downloadFile(
            csv,
            `cyberaware-report-${safeFileToken(lastExportReport.domain)}.csv`,
            "text/csv;charset=utf-8"
        );
    });

    printReportBtn.addEventListener("click", () => {
        if (!lastExportReport) return;
        window.print();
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
        const rows = [
            ["ScanID", "URL", "DefangedURL", "Domain", "Protocol", "RiskScore", "RiskLevel", "SecurityGrade", "ThreatCategory", "BlacklistStatus", "DNS", "TLS", "Entropy", "RuleCount"],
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
                r.intelligence?.dnsStatus || "",
                r.intelligence?.tlsStatus || "",
                r.intelligence?.domainEntropy ?? "",
                (r.triggeredRules || []).length
            ]
        ];
        return rows.map((row) => row.map(esc).join(",")).join("\n");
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
            showError("Please enter a URL to analyze.");
            return;
        }
        if (/\s/.test(trimmed)) {
            showError("Please enter a single valid URL only (no spaces or message text).");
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
            loadRecentUrls();
            loadStats();
        } catch (err) {
            showError(err.message || "Unable to connect to CyberAware analysis service.");
        } finally {
            setLoading(false);
        }
    }

    function renderResult(result) {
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

        // Security Grade badge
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
            verdictHeadline.textContent = "Caution Advised — Verify Destination";
        } else {
            riskLevelBadge.classList.add("tag-low");
            riskLevelBadge.textContent = "Low Risk";
            recommendationBox.classList.add("adv-low");
            verdictHeadline.textContent = "Destination Verified Safe";
        }

        const formattedTime = formatDateTime(result.scannedAt);
        verdictMeta.textContent = `${result.domain} · Assessment #${result.scanId ?? "—"} · ${formattedTime}`;
        defangedUrlText.textContent = result.defangedUrl || result.analyzedUrl || "";

        threatCategoryBadge.textContent = result.threatCategory || "Safe";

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

        // Sub-score breakdown bars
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

        blacklistDetail.textContent = result.blacklistDetail || "Verified";
        summaryProtocol.textContent = result.https ? "HTTPS (Encrypted)" : "HTTP (Unencrypted)";

        recommendationText.textContent = result.recommendation || "";
        inspectedUrl.textContent = result.analyzedUrl || "";

        const intel = result.intelligence || {};
        renderAnatomyTokens(intel.anatomy, result);

        telDns.textContent = intel.dnsStatus || "Not probed";
        telDns.className = `telemetry-val ${intel.dnsResolved ? "tel-safe" : "tel-warn"}`;

        telTls.textContent = intel.tlsStatus || (result.https ? "Not verified" : "Unencrypted HTTP");
        telTls.className = `telemetry-val ${
            intel.tlsValid ? "tel-safe" : result.https ? "tel-warn" : "tel-bad"
        }`;

        const entropy = typeof intel.domainEntropy === "number" ? intel.domainEntropy.toFixed(2) : "0.00";
        const httpStr = intel.httpStatusCode > 0 ? `HTTP ${intel.httpStatusCode}` : "No HTTP response";
        telEntropyHttp.textContent = `${entropy} bits · ${httpStr}`;
        telEntropyHttp.className = `telemetry-val ${Number(entropy) >= 3.85 ? "tel-warn" : ""}`;

        // View 2: DNS & TLS Security Details
        const ips = Array.isArray(intel.resolvedIps) && intel.resolvedIps.length > 0
                ? intel.resolvedIps.join(", ")
                : intel.resolvedIp || "Unresolved";
        infraIps.textContent = ips;
        infraPtr.textContent = intel.reverseDns || "None / Not published";
        const serverPart = intel.serverHeader ? ` (${intel.serverHeader})` : "";
        infraServer.textContent = `${httpStr}${serverPart}`;

        infraTlsStatus.textContent = intel.tlsStatus || "Not checked";
        infraTlsIssuer.textContent = intel.tlsIssuer || "N/A";
        infraTlsSubject.textContent = intel.tlsSubject || "N/A";
        infraTlsCipher.textContent = intel.tlsCipherSuite || "N/A";

        renderSecurityHeaders(intel.securityHeaders);

        // View 3: Redirects & Findings Table
        const hops = Array.isArray(intel.redirectChain) ? intel.redirectChain : [];
        redirectChain.innerHTML = "";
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

    function renderSecurityHeaders(headers) {
        headersTableBody.innerHTML = "";
        if (!Array.isArray(headers) || headers.length === 0) {
            headersSummaryText.textContent = "Not available";
            headersEmptyState.classList.remove("hidden");
            headersTableWrap.classList.add("hidden");
            return;
        }

        const presentCount = headers.filter((h) => h.present).length;
        headersSummaryText.textContent = `${presentCount} of ${headers.length} recommended security headers present`;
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
            addAnatomyChip(
                "Userinfo (@ Spoof)",
                `${a.userInfo}@`,
                "tok-danger",
                "Credential prefix often abused to masquerade as a trusted domain"
            );
        }
        if (a.subdomain) {
            addAnatomyChip("Subdomain", a.subdomain, "", "Subdomain label preceding the registered domain");
        }
        addAnatomyChip(
            "Registered Host",
            a.domain,
            "tok-domain",
            "Authoritative registered domain controlling this destination"
        );
        if (a.port) {
            addAnatomyChip("Port", `:${a.port}`, "", "Explicit TCP network port");
        }
        addAnatomyChip("Path", a.path || "/", "", "Resource path on the target server");
        if (a.query) {
            addAnatomyChip("Query", `?${a.query}`, "", "Query parameters passed in the URL");
        }
    }

    function addAnatomyChip(label, value, extraClass, tooltip) {
        const chip = document.createElement("div");
        chip.className = `anatomy-part ${extraClass}`.trim();
        if (tooltip) {
            chip.title = tooltip;
        }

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
            statLow.textContent = String(stats.lowRiskScans ?? 0);
            statBlacklist.textContent = String(stats.blacklistedDomains ?? 0);
        } catch {
            // Non-critical
        }
    }

    function animateScoreNumber(element, targetScore, color) {
        element.style.color = color;
        const duration = 450;
        const startTime = performance.now();

        function step(now) {
            const elapsed = now - startTime;
            const progress = Math.min(elapsed / duration, 1);
            element.textContent = String(Math.round(targetScore * progress));
            if (progress < 1) {
                requestAnimationFrame(step);
            }
        }
        requestAnimationFrame(step);
    }

    function setLoading(isLoading) {
        scanBtn.disabled = isLoading;
        preflightLine.classList.toggle("hidden", isLoading);
        scanPipeline.classList.toggle("hidden", !isLoading);
        const text = scanBtn.querySelector(".btn-text");
        const spinner = scanBtn.querySelector(".spinner");
        if (text) text.textContent = isLoading ? "Analyzing..." : "Analyze URL";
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

    updatePreflightPreview();
    loadRecentUrls();
    loadStats();
})();
