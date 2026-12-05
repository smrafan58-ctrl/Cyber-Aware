(() => {
    "use strict";

    const TOKEN_KEY = "cyberaware-admin-token";

    const htmlEl = document.documentElement;
    const themeToggleBtn = document.getElementById("theme-toggle-btn");
    const themeIcon = document.getElementById("theme-icon");
    const themeLabel = document.getElementById("theme-label");
    const logoutBtn = document.getElementById("admin-logout-btn");

    const loginSection = document.getElementById("admin-login-section");
    const loginForm = document.getElementById("admin-login-form");
    const usernameInput = document.getElementById("admin-username");
    const passwordInput = document.getElementById("admin-password");
    const loginBtn = document.getElementById("admin-login-btn");
    const loginError = document.getElementById("admin-login-error");

    const dashboardSection = document.getElementById("admin-dashboard-section");
    const adminUserLabel = document.getElementById("admin-user-label");
    const refreshBtn = document.getElementById("admin-refresh-btn");
    const exportCsvBtn = document.getElementById("admin-export-csv-btn");
    const clearScansBtn = document.getElementById("admin-clear-scans-btn");

    const statTotal = document.getElementById("adm-stat-total");
    const statHigh = document.getElementById("adm-stat-high");
    const statMedium = document.getElementById("adm-stat-medium");
    const statLow = document.getElementById("adm-stat-low");
    const statBlacklist = document.getElementById("adm-stat-blacklist");

    const catPhishing = document.getElementById("adm-cat-phishing");
    const catMalware = document.getElementById("adm-cat-malware");
    const catUnwanted = document.getElementById("adm-cat-unwanted");
    const catSafe = document.getElementById("adm-cat-safe");

    const scansBadge = document.getElementById("adm-scans-badge");
    const blacklistBadge = document.getElementById("adm-blacklist-badge");
    const adminTabButtons = document.querySelectorAll("[data-admin-tab]");
    const tabScansView = document.getElementById("admin-tab-scans");
    const tabBlacklistView = document.getElementById("admin-tab-blacklist");

    const searchInput = document.getElementById("adm-search-input");
    const riskFilter = document.getElementById("adm-risk-filter");
    const categoryFilter = document.getElementById("adm-category-filter");
    const scansEmpty = document.getElementById("adm-scans-empty");
    const scansTableWrap = document.getElementById("adm-scans-table-wrap");
    const scansBody = document.getElementById("adm-scans-body");

    const blForm = document.getElementById("adm-blacklist-form");
    const blDomainInput = document.getElementById("adm-bl-domain");
    const blCategorySelect = document.getElementById("adm-bl-category");
    const blReasonInput = document.getElementById("adm-bl-reason");
    const blFeedback = document.getElementById("adm-bl-feedback");
    const blacklistBody = document.getElementById("adm-blacklist-body");

    const entryModal = document.getElementById("entry-modal");
    const modalCloseBtn = document.getElementById("modal-close-btn");
    const modalBody = document.getElementById("modal-body");

    let searchDebounceTimer = null;

    // ---------------- Theme ----------------
    const savedTheme = localStorage.getItem("cyberaware-theme") || "light";
    applyTheme(savedTheme);

    themeToggleBtn.addEventListener("click", () => {
        const next = (htmlEl.getAttribute("data-theme") || "light") === "light" ? "dark" : "light";
        applyTheme(next);
        localStorage.setItem("cyberaware-theme", next);
    });

    function applyTheme(theme) {
        htmlEl.setAttribute("data-theme", theme);
        themeIcon.innerHTML = theme === "dark" ? "&#9728;" : "&#9790;";
        themeLabel.textContent = theme === "dark" ? "Light" : "Dark";
    }

    // ---------------- Session & Auth ----------------
    function getToken() {
        return sessionStorage.getItem(TOKEN_KEY) || "";
    }

    function setToken(token) {
        if (token) {
            sessionStorage.setItem(TOKEN_KEY, token);
        } else {
            sessionStorage.removeItem(TOKEN_KEY);
        }
    }

    async function apiFetch(url, options = {}) {
        const headers = Object.assign({}, options.headers || {});
        const token = getToken();
        if (token) {
            headers["X-Admin-Token"] = token;
        }
        const response = await fetch(url, Object.assign({}, options, { headers }));
        if (response.status === 401) {
            handleSignedOut();
            throw new Error("Session expired or invalid. Please sign in.");
        }
        return response;
    }

    async function checkExistingSession() {
        const token = getToken();
        if (!token) {
            handleSignedOut();
            return;
        }
        try {
            const response = await apiFetch("/api/admin/session");
            if (response.ok) {
                const data = await response.json();
                showDashboard(data.username || "admin");
            } else {
                handleSignedOut();
            }
        } catch {
            handleSignedOut();
        }
    }

    function handleSignedOut() {
        setToken("");
        dashboardSection.classList.add("hidden");
        logoutBtn.classList.add("hidden");
        loginSection.classList.remove("hidden");
    }

    function showDashboard(username) {
        adminUserLabel.textContent = username;
        loginSection.classList.add("hidden");
        dashboardSection.classList.remove("hidden");
        logoutBtn.classList.remove("hidden");
        loadAllAdminData();
    }

    loginForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const username = usernameInput.value.trim();
        const password = passwordInput.value;
        if (!username || !password) {
            showLoginError("Please enter both username and password.");
            return;
        }

        hideLoginError();
        setLoginLoading(true);
        try {
            const response = await fetch("/api/admin/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ username, password })
            });
            const data = await response.json();
            if (!response.ok) {
                throw new Error(data.error || "Authentication failed.");
            }
            setToken(data.token);
            passwordInput.value = "";
            showDashboard(data.username || username);
        } catch (err) {
            showLoginError(err.message || "Unable to sign in.");
        } finally {
            setLoginLoading(false);
        }
    });

    logoutBtn.addEventListener("click", async () => {
        const token = getToken();
        if (token) {
            try {
                await fetch("/api/admin/logout", {
                    method: "POST",
                    headers: { "X-Admin-Token": token }
                });
            } catch {
                // Ignore network errors on logout
            }
        }
        handleSignedOut();
    });

    // ---------------- Admin Sub-Tabs ----------------
    adminTabButtons.forEach((btn) => {
        btn.addEventListener("click", () => {
            const target = btn.getAttribute("data-admin-tab");
            adminTabButtons.forEach((b) => {
                const active = b.getAttribute("data-admin-tab") === target;
                b.classList.toggle("active", active);
                b.setAttribute("aria-selected", String(active));
            });
            tabScansView.classList.toggle("active", target === "scans");
            tabBlacklistView.classList.toggle("active", target === "blacklist");
        });
    });

    // ---------------- Data Loaders ----------------
    async function loadAllAdminData() {
        await Promise.all([loadOverview(), loadScanEntries(), loadBlacklistEntries()]);
    }

    async function loadOverview() {
        try {
            const res = await apiFetch("/api/admin/overview");
            if (!res.ok) return;
            const data = await res.json();
            statTotal.textContent = String(data.totalScans ?? 0);
            statHigh.textContent = String(data.highRiskScans ?? 0);
            statMedium.textContent = String(data.mediumRiskScans ?? 0);
            statLow.textContent = String(data.lowRiskScans ?? 0);
            statBlacklist.textContent = String(data.blacklistedDomains ?? 0);

            catPhishing.textContent = String(data.phishingCount ?? 0);
            catMalware.textContent = String(data.malwareCount ?? 0);
            catUnwanted.textContent = String(data.unwantedCount ?? 0);
            catSafe.textContent = String(data.safeCount ?? 0);
        } catch {
            // Handled in apiFetch if 401
        }
    }

    async function loadScanEntries() {
        const params = new URLSearchParams();
        if (riskFilter.value !== "ALL") params.set("riskLevel", riskFilter.value);
        if (categoryFilter.value !== "ALL") params.set("category", categoryFilter.value);
        if (searchInput.value.trim()) params.set("q", searchInput.value.trim());

        const url = `/api/admin/scans${params.toString() ? "?" + params.toString() : ""}`;
        try {
            const res = await apiFetch(url);
            if (!res.ok) return;
            const items = await res.json();
            scansBadge.textContent = String(items.length);
            renderScanEntries(items);
        } catch {
            // Handled in apiFetch
        }
    }

    function renderScanEntries(items) {
        scansBody.innerHTML = "";
        if (!Array.isArray(items) || items.length === 0) {
            scansEmpty.classList.remove("hidden");
            scansTableWrap.classList.add("hidden");
            return;
        }

        scansEmpty.classList.add("hidden");
        scansTableWrap.classList.remove("hidden");

        items.forEach((entry) => {
            const tr = document.createElement("tr");

            const tdId = document.createElement("td");
            tdId.className = "mono small-text";
            tdId.textContent = `#${entry.id}`;

            const tdTime = document.createElement("td");
            tdTime.className = "small-text muted";
            tdTime.textContent = formatDateTime(entry.scannedAt);

            const tdUrl = document.createElement("td");
            const code = document.createElement("code");
            code.className = "table-url-code";
            code.textContent = entry.scannedUrl || entry.domain;
            tdUrl.appendChild(code);

            const tdScore = document.createElement("td");
            const riskTag = document.createElement("span");
            const lvl = (entry.riskLevel || "LOW").toUpperCase();
            riskTag.className = `tag ${lvl === "HIGH" ? "tag-high" : lvl === "MEDIUM" ? "tag-medium" : "tag-low"}`;
            riskTag.textContent = `${entry.riskScore} · ${lvl}`;
            tdScore.appendChild(riskTag);

            const tdCat = document.createElement("td");
            tdCat.textContent = entry.threatCategory || "Safe";

            const tdBl = document.createElement("td");
            const blTag = document.createElement("span");
            const bl = (entry.blacklistStatus || "").toUpperCase();
            blTag.className = `tag ${bl === "FLAGGED" ? "tag-flagged" : bl === "LOCAL_FALLBACK" ? "tag-fallback" : "tag-safe"}`;
            blTag.textContent = bl === "FLAGGED" ? "Flagged" : bl === "CHECKED" ? "Cloud Checked" : bl === "LOCAL_VERIFIED" ? "Local Checked" : "Fallback";
            tdBl.appendChild(blTag);

            const tdActions = document.createElement("td");
            tdActions.className = "actions-cell";

            const viewBtn = document.createElement("button");
            viewBtn.type = "button";
            viewBtn.className = "mini-link-btn";
            viewBtn.textContent = "View";
            viewBtn.addEventListener("click", () => openEntryModal(entry));

            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.className = "mini-link-btn mini-danger";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", () => deleteScanEntry(entry.id));

            tdActions.appendChild(viewBtn);
            tdActions.appendChild(delBtn);

            tr.appendChild(tdId);
            tr.appendChild(tdTime);
            tr.appendChild(tdUrl);
            tr.appendChild(tdScore);
            tr.appendChild(tdCat);
            tr.appendChild(tdBl);
            tr.appendChild(tdActions);
            scansBody.appendChild(tr);
        });
    }

    async function deleteScanEntry(id) {
        try {
            const res = await apiFetch(`/api/admin/scans/${id}`, { method: "DELETE" });
            if (res.ok) {
                loadAllAdminData();
            }
        } catch {
            // Handled
        }
    }

    clearScansBtn.addEventListener("click", async () => {
        if (!window.confirm("Delete all URL scan history entries?")) {
            return;
        }
        try {
            const res = await apiFetch("/api/admin/scans", { method: "DELETE" });
            if (res.ok) {
                loadAllAdminData();
            }
        } catch {
            // Handled
        }
    });

    exportCsvBtn.addEventListener("click", async () => {
        try {
            const res = await apiFetch("/api/admin/scans/export");
            if (!res.ok) return;
            const blob = await res.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = "cyberaware-scan-entries.csv";
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        } catch {
            // Handled
        }
    });

    refreshBtn.addEventListener("click", loadAllAdminData);

    searchInput.addEventListener("input", () => {
        clearTimeout(searchDebounceTimer);
        searchDebounceTimer = setTimeout(loadScanEntries, 200);
    });
    riskFilter.addEventListener("change", loadScanEntries);
    categoryFilter.addEventListener("change", loadScanEntries);

    // ---------------- Blacklist Management ----------------
    async function loadBlacklistEntries() {
        try {
            const res = await apiFetch("/api/admin/blacklist");
            if (!res.ok) return;
            const entries = await res.json();
            blacklistBadge.textContent = String(entries.length);
            renderBlacklist(entries);
        } catch {
            // Handled
        }
    }

    function renderBlacklist(entries) {
        blacklistBody.innerHTML = "";
        if (!Array.isArray(entries) || entries.length === 0) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 7;
            td.className = "muted";
            td.textContent = "No blacklisted domains stored.";
            tr.appendChild(td);
            blacklistBody.appendChild(tr);
            return;
        }

        entries.forEach((entry) => {
            const tr = document.createElement("tr");

            const tdId = document.createElement("td");
            tdId.className = "mono small-text";
            tdId.textContent = `#${entry.id}`;

            const tdDomain = document.createElement("td");
            tdDomain.className = "rule-name-cell mono";
            tdDomain.textContent = entry.domain;

            const tdCat = document.createElement("td");
            tdCat.textContent = entry.threatCategory;

            const tdReason = document.createElement("td");
            tdReason.textContent = entry.reason || "—";

            const tdSource = document.createElement("td");
            tdSource.className = "mono small-text";
            tdSource.textContent = entry.source;

            const tdDate = document.createElement("td");
            tdDate.className = "small-text muted";
            tdDate.textContent = formatDateTime(entry.reportedAt);

            const tdAction = document.createElement("td");
            const rmBtn = document.createElement("button");
            rmBtn.type = "button";
            rmBtn.className = "mini-link-btn mini-danger";
            rmBtn.textContent = "Remove";
            rmBtn.addEventListener("click", () => deleteBlacklistEntry(entry.id));
            tdAction.appendChild(rmBtn);

            tr.appendChild(tdId);
            tr.appendChild(tdDomain);
            tr.appendChild(tdCat);
            tr.appendChild(tdReason);
            tr.appendChild(tdSource);
            tr.appendChild(tdDate);
            tr.appendChild(tdAction);
            blacklistBody.appendChild(tr);
        });
    }

    blForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const domain = blDomainInput.value.trim();
        if (!domain) {
            showBlFeedback("Please enter a domain or URL to blacklist.", false);
            return;
        }

        try {
            const res = await apiFetch("/api/admin/blacklist", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    domain,
                    threatCategory: blCategorySelect.value,
                    reason: blReasonInput.value.trim()
                })
            });
            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.error || "Could not add domain.");
            }
            showBlFeedback(`Added '${data.domain}' to the blacklist.`, true);
            blDomainInput.value = "";
            blReasonInput.value = "";
            loadAllAdminData();
        } catch (err) {
            showBlFeedback(err.message || "Error adding blacklist domain.", false);
        }
    });

    async function deleteBlacklistEntry(id) {
        try {
            const res = await apiFetch(`/api/admin/blacklist/${id}`, { method: "DELETE" });
            if (res.ok) {
                loadAllAdminData();
            }
        } catch {
            // Handled
        }
    }

    // ---------------- Entry Detail Modal ----------------
    function openEntryModal(entry) {
        modalBody.innerHTML = "";

        const fields = [
            ["Entry ID", `#${entry.id}`],
            ["Scanned At", formatDateTime(entry.scannedAt)],
            ["Target URL", entry.scannedUrl],
            ["Domain", entry.domain],
            ["Risk Score", `${entry.riskScore} / 100 (${entry.riskLevel})`],
            ["Threat Category", entry.threatCategory],
            ["Blacklist Status", entry.blacklistStatus]
        ];

        const dl = document.createElement("dl");
        dl.className = "detail-dl";
        fields.forEach(([k, v]) => {
            const row = document.createElement("div");
            row.className = "detail-row";
            const dt = document.createElement("dt");
            dt.textContent = k;
            const dd = document.createElement("dd");
            dd.className = k === "Target URL" || k === "Domain" ? "mono" : "";
            dd.textContent = v || "—";
            row.appendChild(dt);
            row.appendChild(dd);
            dl.appendChild(row);
        });
        modalBody.appendChild(dl);

        const findingsTitle = document.createElement("span");
        findingsTitle.className = "section-label modal-findings-label";
        findingsTitle.textContent = "Recorded Findings";
        modalBody.appendChild(findingsTitle);

        const ul = document.createElement("ul");
        ul.className = "modal-findings-list";
        const parts = (entry.reasonsSummary || "").split(" | ").filter((s) => s.trim().length > 0);
        if (parts.length === 0) {
            const li = document.createElement("li");
            li.textContent = "No suspicious indicators recorded.";
            ul.appendChild(li);
        } else {
            parts.forEach((item) => {
                const li = document.createElement("li");
                li.textContent = item;
                ul.appendChild(li);
            });
        }
        modalBody.appendChild(ul);
        entryModal.classList.remove("hidden");
    }

    modalCloseBtn.addEventListener("click", () => entryModal.classList.add("hidden"));
    entryModal.addEventListener("click", (e) => {
        if (e.target === entryModal) {
            entryModal.classList.add("hidden");
        }
    });

    // ---------------- Helpers ----------------
    function showLoginError(msg) {
        loginError.textContent = msg;
        loginError.classList.remove("hidden");
    }

    function hideLoginError() {
        loginError.classList.add("hidden");
    }

    function setLoginLoading(isLoading) {
        loginBtn.disabled = isLoading;
        const text = loginBtn.querySelector(".btn-text");
        const spinner = loginBtn.querySelector(".spinner");
        if (text) text.textContent = isLoading ? "Signing in..." : "Sign In";
        if (spinner) spinner.classList.toggle("hidden", !isLoading);
    }

    function showBlFeedback(msg, isSuccess) {
        blFeedback.textContent = msg;
        blFeedback.className = `inline-notice ${isSuccess ? "notice-ok" : "notice-err"}`;
    }

    function formatDateTime(isoString) {
        if (!isoString) return "—";
        const date = new Date(isoString);
        if (Number.isNaN(date.getTime())) return isoString;
        return date.toLocaleString(undefined, {
            year: "numeric",
            month: "short",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit"
        });
    }

    checkExistingSession();
})();
