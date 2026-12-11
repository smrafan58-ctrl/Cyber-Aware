# Deployment Templates (`deploy/`)

This folder contains container and cloud-deployment templates for running the decoupled **CyberAware** frontend and backend.

## Contents

- [backend/Dockerfile](backend/Dockerfile) & [backend/Dockerfile.dockerignore](backend/Dockerfile.dockerignore) — Multi-stage Maven + Eclipse Temurin 17 JRE image for the Spring Boot API (`GET /api/health` ready).
- [frontend/Dockerfile](frontend/Dockerfile) & [frontend/nginx.conf](frontend/nginx.conf) — Nginx static server for `frontend/` that proxies `/api/*` to the backend container.
- [docker-compose.yml](docker-compose.yml) — Local/VPS full-stack composition (`frontend` on `:3000`, `backend` on `:8080`).
- [.env.example](.env.example) — Reference environment variables for production hosting and PostgreSQL (Supabase / Neon).

---

## 1. Separate Cloud Hosting (Recommended)

### Backend (`backend/` -> Railway / Render / Fly.io / Cloud Run)
1. Deploy from repository root using `deploy/backend/Dockerfile` (e.g. `docker build -f deploy/backend/Dockerfile .`).
2. Set environment variables (see [.env.example](.env.example)):
   - `SERVER_ADDRESS=0.0.0.0` (already set in the Dockerfile; override `PORT` if your host injects a custom port)
   - `CORS_ALLOWED_ORIGINS=https://your-frontend-url.example.com`
   - Optional: `GOOGLE_SAFEBROWSING_API_KEY` and PostgreSQL `SPRING_DATASOURCE_*` (Supabase / Neon) for persistent scan history.
3. Point your platform health check at `GET /api/health`.

### Frontend (`frontend/` -> Vercel / Netlify / Cloudflare Pages)
1. Set the project **Root Directory** to `frontend` (no build step required — pure static HTML/CSS/JS).
2. Update `apiBaseUrl` in `frontend/config.js` to your deployed backend origin, e.g.:
   ```js
   window.CYBERAWARE_CONFIG = {
       apiBaseUrl: "https://your-backend-url.example.com"
   };
   ```

---

## 2. Full Stack via Docker Compose

From the `deploy/` directory (or repository root):
```bash
docker compose -f deploy/docker-compose.yml up --build
```
Then open `http://localhost:3000`.
