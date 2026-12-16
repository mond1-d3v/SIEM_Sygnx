# © 2026 Mondi XHARDA (mond1-d3v). Tous droits réservés. Logiciel propriétaire — voir LICENSE et AUTHENTICITY.md.
# Image Sygnx : console web + API + récepteurs syslog, en un seul conteneur sans privilèges.
#   docker compose up -d        (voir docker-compose.yml et .env)

# ---------------------------------------------------------------- 1. Construction de la console (Vite)
FROM node:24-bookworm-slim AS build
WORKDIR /src
COPY package.json package-lock.json .npmrc ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# ---------------------------------------------------------------- 2. Image d'exécution (aucune dépendance npm : Node seul)
FROM node:24-bookworm-slim
LABEL org.opencontainers.image.title="Sygnx" \
      org.opencontainers.image.description="Console SecOps / SIEM Sygnx" \
      org.opencontainers.image.source="https://github.com/mond1-d3v/SIEM_Sygnx" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data /opt/sygnx && chown node:node /data && chmod 700 /data
WORKDIR /opt/sygnx
COPY --from=build /src/dist ./dist
COPY package.json security-headers.ts ./
COPY server ./server
COPY agent ./agent
ENV NODE_ENV=production \
    SYGNX_HOST=0.0.0.0 \
    SYGNX_PORT=8787 \
    SYGNX_DATA=/data \
    SYGNX_DIST=/opt/sygnx/dist \
    SYGNX_AGENT_DIR=/opt/sygnx/agent \
    SYGNX_SYSLOG_UDP=5514 \
    SYGNX_SYSLOG_TCP=5514 \
    SYGNX_SYSLOG_TLS=6514 \
    SYGNX_BANNER_COLOR=1
USER node
VOLUME ["/data"]
EXPOSE 8787 5514/udp 5514/tcp 6514/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.SYGNX_PORT||8787)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "--disable-warning=ExperimentalWarning", "server/main.ts"]
