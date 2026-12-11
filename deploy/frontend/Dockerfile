# Build from repository root:
#   docker build -f deploy/frontend/Dockerfile -t cyberaware-frontend .

FROM nginx:1.27-alpine

COPY deploy/frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY frontend/ /usr/share/nginx/html/

# Inside the Nginx container, /api/* is reverse-proxied to backend:8080 on the same origin.
RUN printf 'window.CYBERAWARE_CONFIG = { apiBaseUrl: "" };\n' > /usr/share/nginx/html/config.js

EXPOSE 80
