# Multi-stage build. Node 22 is kept on purpose: Node 20 is end-of-life.
# --- Stage 1: install production dependencies only ---
FROM node:22-alpine AS deps
WORKDIR /usr/src/app
COPY package*.json ./
# Reproducible install from package-lock.json; dev dependencies are stripped
RUN npm ci --omit=dev && npm cache clean --force

# --- Stage 2: minimal runtime image ---
FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /usr/src/app

COPY --from=deps --chown=node:node /usr/src/app/node_modules ./node_modules
COPY --chown=node:node package.json app.js ./
COPY --chown=node:node src ./src
COPY --chown=node:node public ./public
COPY --chown=node:node views ./views

# The runtime only needs node. npm and npx (and the packages bundled inside
# npm, such as tar) are not used here, so removing them shrinks the attack surface.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

# Do not run as root
USER node

EXPOSE 3000

# Used by plain Docker; ECS uses the health check in the task definition
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:3000/health || exit 1

# Run node directly so SIGTERM reaches the app (graceful shutdown)
CMD ["node", "app.js"]

