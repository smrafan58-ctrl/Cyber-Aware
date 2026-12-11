# CyberAware — URL Security Scanner

A **Java 17+ / Spring Boot 3** API backend and standalone static web console that scan URLs for **Phishing**, **Malware / Malicious APK links**, and **Cloud Blacklist matches** using **Google Safe Browsing API v4**, a database-backed `BlacklistedUrl` table, live DNS/TLS probing, and structural URL heuristics.

---

## Project Structure

```text
.
├── backend/                  # Spring Boot 3.3.5 REST API & threat engine
│   ├── pom.xml
│   └── src/
│       ├── main/java/com/cyberaware/
│       ├── main/resources/application.properties
│       └── test/java/com/cyberaware/
├── frontend/                 # Standalone static UI (HTML5 / CSS3 / Vanilla JS)
│   ├── index.html
│   ├── style.css
│   ├── app.js
│   └── config.js             # Runtime backend API origin configuration
└── deploy/                   # Dockerfiles, Nginx proxy, Compose & deployment guide
    ├── backend/
    ├── frontend/
    ├── docker-compose.yml
    ├── .env.example
    └── README.md
```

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
- **Standalone URL Intelligence Console (`frontend/`)**
  - Minimalist executive interface with Light/Dark theme toggle, header telemetry (`GET /api/stats`), unified URL search capsule, live pre-flight validation, and configurable backend API origin via `frontend/config.js`.
  - Multi-view Security Assessment Report (**Overview**, **DNS & TLS**, **Policy Findings**, **Audit JSON**) featuring Security Grade (`A+`–`F`), sub-score composition bars, cybersecurity defanged URL copy (`hxxp://...[.]...`), CSV & JSON downloads, and multi-section Print/PDF audit layout.

---

## Quick Start (Decoupled Local Dev)

### Prerequisites
- **Java 17** or higher (`java -version`)
- **Maven 3.8+** (`mvn -version`)
- Any static file server for `frontend/` (e.g., Python `http.server`, Node `serve`, or VS Code Live Server)

### 1. Run the Backend API (`backend/`)
```bash
cd backend
mvn spring-boot:run
```
The API listens on `http://127.0.0.1:8080` by default (`GET /api/health`, `GET /api/stats`, `POST /api/scan`, `GET /api/recent-urls`), with CORS enabled for `http://localhost:*` and `http://127.0.0.1:*`.

Run automated backend tests:
```bash
cd backend
mvn clean test
```

### 2. Run the Frontend (`frontend/`)
Confirm `apiBaseUrl` in `frontend/config.js` matches your backend URL (`"http://localhost:8080"` by default), then serve `frontend/`:
```bash
cd frontend
python -m http.server 3000
```
Open `http://localhost:3000` in your browser.

---

## Deployment & Configuration

See [deploy/README.md](deploy/README.md) for container and cloud hosting instructions (Railway, Render, Fly.io, Cloud Run, Vercel, Netlify, Docker Compose), plus [deploy/.env.example](deploy/.env.example) for environment variables.

### Adding Your Google Safe Browsing API Key
By default, `google.safebrowsing.api.key` is empty and the scanner operates in **Local Fallback** mode (URL heuristics + seeded database blacklist).

To enable live Google Safe Browsing API v4 checks, set `GOOGLE_SAFEBROWSING_API_KEY` or configure `backend/src/main/resources/application.properties`:
```properties
google.safebrowsing.api.key=YOUR_API_KEY_HERE
```

### Switching to Cloud PostgreSQL (Supabase / Neon)
The PostgreSQL JDBC driver is pre-included in `backend/pom.xml`. To persist URL scan history and blacklisted URLs in PostgreSQL:
1. Open `backend/src/main/resources/application.properties` (or pass `SPRING_DATASOURCE_*` env vars in production).
2. Comment out the H2 datasource properties and populate the PostgreSQL connection settings.
