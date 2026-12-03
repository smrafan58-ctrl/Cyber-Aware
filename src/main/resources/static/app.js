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
    const riskLevelBadge = document.getElementById("risk-level-badge");
    const threatCategoryBadge = document.getElementById("threat-category-badge");
    const blacklistStatusBadge = document.getElementById("blacklist-status-badge");
    const verdictHeadline = document.getElementById("verdict-headline");
    const verdictMeta = document.getElementById("verdict-meta");

    const spectrumMarker = document.getElementById("spectrum-marker");
    const ruleCountPill = document.getElementById("rule-count-pill");
    const recommendationBox = document.getElementById("recommendation-box");
    const recommendationText = document.getElementById("recommendation-text");

    const blacklistDetail = document.getElementById("blacklist-detail");
    const telDns = document.getElementById("tel-dns");
    const telTls = document.getElementById("tel-tls");
    const telEntropyHttp = document.getElementById("tel-entropy-http");

    const anatomyTokens = document.getElementById("anatomy-tokens");
    const inspectedUrl = document.getElementById("inspected-url");
    const summaryProtocol = document.getElementById("summary-protocol");

    const redirectSection = document.getElementById("redirect-section");
    const redirectChain = document.getElementById("redirect-chain");

    const findingsSafeState = document.getElementById("findings-safe-state");
    const findingsTableWrap = document.getElementById("findings-table-wrap");
    const ruleHitsBody = document.getElementById("rule-hits-body");

    const toggleJsonBtn = document.getElementById("toggle-json-btn");
    const copyJsonBtn = document.getElementById("copy-json-btn");
    const downloadJsonBtn = document.getElementById("download-json-btn");
    const printReportBtn = document.getElementById("print-report-btn");
    const jsonPreviewBox = document.getElementById("json-preview-box");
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
        jsonPreviewBox.classList.add("hidden");
        toggleJsonBtn.textContent = "View JSON";
        resultContent.classList.add("hidden");
        resultPlaceholder.classList.remove("hidden");
        urlInput.focus();
    });

    form.addEventListener("submit", (e) => {
        e.preventDefault();
        executeUrlScan(urlInput.value);
    });

    toggleJsonBtn.addEventListener("click", () => {
        if (!lastExportReport) return;
        const isHidden = jsonPreviewBox.classList.toggle("hidden");
        toggleJsonBtn.textContent = isHidden ? "View JSON" : "Hide JSON";
    });

    copyJsonBtn.addEventListener("click", async () => {
        if (!lastExportReport) return;
        const jsonText = JSON.stringify(lastExportReport, null, 2);
        const copied = await copyTextToClipboard(jsonText);
        copyJsonBtn.textContent = copied ? "Copied" : "Failed";
        setTimeout(() => {
            copyJsonBtn.textContent = "Copy";
        }, 1600);
    });

    downloadJsonBtn.addEventListener("click", () => {
        if (!lastExportReport) return;
        const blob = new Blob([JSON.stringify(lastExportReport, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        const safeDomain = (lastExportReport.domain || "url").replace(/[^a-zA-Z0-9.-]/g, "_");
        a.href = url;
        a.download = `cyberaware-report-${safeDomain}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    });

    printReportBtn.addEventListener("click", () => {
        if (!lastExportReport) return;
        window.print();
    });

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
            domain: result.domain,
            protocol: result.https ? "HTTPS" : "HTTP",
            riskScore: result.riskScore,
            riskLevel: result.riskLevel,
            threatCategory: result.threatCategory,
            blacklistStatus: result.blacklistStatus,
            blacklistDetail: result.blacklistDetail,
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

        // Redirects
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

        // Findings Table
        const ruleHits = Array.isArray(result.ruleHits) ? result.ruleHits : [];
        ruleCountPill.textContent = `${ruleHits.length} indicator${ruleHits.length === 1 ? "" : "s"}`;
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

        addAnatomyChip("Scheme", `${a.scheme}://`, a.scheme === "https" ? "tok-safe" : "tok-danger");
        if (a.userInfo) {
            addAnatomyChip("Userinfo (@ Spoof)", `${a.userInfo}@`, "tok-danger");
        }
        if (a.subdomain) {
            addAnatomyChip("Subdomain", a.subdomain, "");
        }
        addAnatomyChip("Registered Host", a.domain, "tok-domain");
        if (a.port) {
            addAnatomyChip("Port", `:${a.port}`, "");
        }
        addAnatomyChip("Path", a.path || "/", "");
        if (a.query) {
            addAnatomyChip("Query", `?${a.query}`, "");
        }
    }

    function addAnatomyChip(label, value, extraClass) {
        const chip = document.createElement("div");
        chip.className = `anatomy-part ${extraClass}`.trim();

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
