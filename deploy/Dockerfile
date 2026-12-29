FROM node:24-bookworm-slim AS build

WORKDIR /build/server
COPY server/package.json server/package-lock.json ./
RUN npm ci
COPY server/tsconfig.json ./
COPY server/src ./src
RUN npm run build && npm prune --omit=dev

FROM node:24-bookworm-slim AS runtime

ENV NODE_ENV=production \
    KV_PORT=8787 \
    KV_DATA_DIR=/data

WORKDIR /app
COPY --from=build --chown=node:node /build/server/package.json /build/server/package-lock.json ./
COPY --from=build --chown=node:node /build/server/node_modules ./node_modules
COPY --from=build --chown=node:node /build/server/dist ./dist

RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 8787
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8787/api/v1/health').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]

CMD ["node", "dist/index.js"]
