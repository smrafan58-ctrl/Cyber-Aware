/**
 * CyberAware Frontend Runtime Configuration.
 *
 * - Local decoupled dev: point to the running Spring Boot backend origin
 *   (default is "http://localhost:8080"; currently set to "http://localhost:8081" while 8080 is in use).
 * - Separate cloud hosting (Vercel/Netlify/Cloudflare Pages): set to your deployed backend URL
 *   (e.g. "https://cyberaware-api.up.railway.app"), with no trailing slash.
 * - Same-origin or reverse-proxy hosting (Nginx / rewrites routing /api/* to backend): set to "".
 */
window.CYBERAWARE_CONFIG = {
    apiBaseUrl: "http://localhost:8081"
};
