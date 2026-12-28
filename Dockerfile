# Current Node.js LTS on a small Alpine base (node:18 is end-of-life)
FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /usr/src/app

# Copy manifests first so the dependency layer is cached
COPY package*.json ./

# Reproducible, production-only install from package-lock.json
RUN npm ci --omit=dev && npm cache clean --force

# Copy the application, owned by the unprivileged "node" user
COPY --chown=node:node . .

# Do not run as root
USER node

EXPOSE 3000

# Used by plain Docker; ECS uses the health check in the task definition
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:3000/health || exit 1

# Run node directly so SIGTERM reaches the app (graceful shutdown)
CMD ["node", "app.js"]

