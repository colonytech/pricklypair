FROM node:24-bookworm-slim

ENV NODE_ENV=production \
    PRICKLYPAIR_HOME=/data/state \
    PRICKLYPAIR_ORIGIN=http://localhost:8787

# Docker copies the node-owned state directory into a new /data volume.
RUN install -d -m 0700 -o node -g node /data/state /opt/pricklypair \
    && ln -s /opt/pricklypair/bin/pricklypair.js /usr/local/bin/pricklypair
USER node
WORKDIR /opt/pricklypair
COPY --chown=node:node package.json npm-shrinkwrap.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && npm cache clean --force
COPY --chown=node:node . .
RUN chmod 0755 bin/pricklypair.js && pricklypair --help >/dev/null \
    && test -s vendor/zkqx/LICENSE && test -s vendor/zkqx/NOTICE \
    && test -s wasm/pricklypair_core.wasm && test -s wasm/zkqx-phase.wasm

VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=10s --timeout=4s --start-period=5s --retries=3 CMD ["node", "deploy/health.mjs"]
CMD ["node", "deploy/worker.mjs"]
