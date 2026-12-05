# CyberAware — URL Security Scanner

A focused, production-ready **Java 17+ / Spring Boot 3** web application that scans URLs for **Phishing**, **Malware / Malicious APK links**, and **Cloud Blacklist matches** using **Google Safe Browsing API v4**, a database-backed `BlacklistedUrl` table, and structural URL heuristics.

---

## Features

- **Strict URL-Only Scanning (`POST /api/scan`)**
  - Validates that inputs are valid `http://` or `https://` URLs (rejects non-URL message text or unsupported schemes like `javascript:`).
  - Evaluates a weighted **Risk Score (0–100)** classifying URLs into `LOW` (0–30), `MEDIUM` (31–65), and `HIGH` (66–100) across `Phishing`, `Malware`, `Unwanted Software`, or `Safe`.
  - Explains every triggered URL indicator (raw IP host, `@` authority obfuscation, punycode `xn--`, excessive hyphens/subdomains, URL shorteners, high-abuse TLDs, unencrypted `http://` with login/banking paths, `.apk`/executable download links, and lookalike brand domains).
- **Cloud Blacklist Integration (`CloudBlacklistService`)**
  - Checks URLs against **Google Safe Browsing API v4** (`MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`).
  - Cross-checks the `blacklisted_urls` database table (seeded on startup with 5 sample malicious/phishing domains).
  - Gracefully falls back to local URL heuristics + database blacklist if the API key is missing or external requests fail.
- **Live Infrastructure & Threat Intelligence (`UrlIntelligenceService`)**
  - SSRF-protected multi-record DNS & reverse-DNS PTR resolution, live HTTPS X.509 certificate & TLS cipher suite inspection, HTTP Security Headers audit (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy), safe redirect-hop tracing, Shannon entropy scoring, and segmented URL Anatomy decomposition.
- **Enterprise URL Intelligence Console (`src/main/resources/static/`)**
  - Minimalist executive interface with Light/Dark theme toggle, header telemetry (`GET /api/stats`), unified URL search capsule, live pre-flight validation, and clickable recent inspections (`GET /api/recent-urls`).
  - Multi-view Security Assessment Report (**Overview**, **DNS & TLS Security**, **Policy Findings**, **Audit JSON**) featuring Security Grade (`A+`–`F`), sub-score composition bars, cybersecurity defanged URL copy (`hxxp://...[.]...`), CSV & JSON downloads, and multi-section Print/PDF audit layout.
- **Protected Admin Portal (`/admin` / `/admin.html`)**
  - Token-authenticated portal (`POST /api/admin/login`) displaying all logged `ScanHistory` entries with live search, risk/category filtering, full-entry detail inspection modal, CSV log export (`GET /api/admin/scans/export`), and custom `BlacklistedUrl` database management.
  - Default local credentials: `admin` / `admin123` (override with `ADMIN_USERNAME` and `ADMIN_PASSWORD` environment variables or `application.properties`).

---

## Tech Stack

- **Backend:** Java 17+, Spring Boot 3.3.5 (Spring Web, Spring Data JPA, Validation)
- **Database:** H2 In-Memory (default) / PostgreSQL (Supabase or Neon ready)
- **Cloud API:** Google Safe Browsing API v4 (`RestTemplate`)
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (`fetch` API)

---

## Quick Start

### Prerequisites
- **Java 17** or higher (`java -version`)
- **Maven 3.8+** (`mvn -version`)

### Run Locally (H2 In-Memory)
```bash
mvn spring-boot:run
```

Then open:
- **URL Scanner UI:** [http://localhost:8080](http://localhost:8080)
- **H2 Console:** [http://localhost:8080/h2-console](http://localhost:8080/h2-console) (JDBC URL: `jdbc:h2:mem:cyberawaredb`, Username: `sa`, Password: empty)

Run automated tests:
```bash
mvn clean test
```

---

## Adding Your Google Safe Browsing API Key

By default, `google.safebrowsing.api.key` is empty and the scanner operates in **Local Fallback** mode (URL heuristics + seeded database blacklist).

To enable live Google Safe Browsing API v4 checks:
1. Create an API key in Google Cloud Console and enable **Safe Browsing API**.
2. Set `GOOGLE_SAFEBROWSING_API_KEY` or configure `src/main/resources/application.properties`:
   ```properties
   google.safebrowsing.api.key=YOUR_API_KEY_HERE
   ```

---

## Switching to Cloud PostgreSQL (Supabase / Neon)

The PostgreSQL JDBC driver is pre-included in `pom.xml`. To persist URL scan history and blacklisted URLs in PostgreSQL:
1. Open `src/main/resources/application.properties`.
2. Comment out the H2 datasource properties.
3. Uncomment and populate the PostgreSQL connection settings (`spring.datasource.url`, `username`, `password`, `driverClassName`, `spring.jpa.database-platform`).

---

## REST API

### `POST /api/scan`
Request:
```json
{
  "url": "http://secure-kyc-update-sbi.com/login"
}
```

Response (`200 OK`):
```json
{
  "scanId": 1,
  "analyzedUrl": "http://secure-kyc-update-sbi.com/login",
  "domain": "secure-kyc-update-sbi.com",
  "riskScore": 100,
  "riskLevel": "HIGH",
  "threatCategory": "Phishing",
  "blacklistStatus": "FLAGGED",
  "blacklistDetail": "Flagged by Custom Blacklist DB (Google Safe Browsing API key not configured — local fallback active).",
  "reasons": [
    "Cloud Blacklist Match (+80): ..."
  ],
  "recommendation": "...",
  "scannedAt": "2026-12-02T19:50:00"
}
```
