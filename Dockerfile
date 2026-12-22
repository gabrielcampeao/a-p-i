# syntax=docker/dockerfile:1

# Multi-stage build. The runtime image carries no compiler, no dev dependencies and no
# source, which keeps it small and removes a large amount of attack surface that a
# single-stage build would ship to production.

# ---------------------------------------------------------------------------
# Stage 1: dependencies
# ---------------------------------------------------------------------------
FROM node:24-bookworm-slim AS deps
WORKDIR /app

# Prisma picks its engine at install time from the OpenSSL it finds. Without this it
# downloads the 1.1 build, and the runtime image then tries to fetch another one as a user
# that cannot write to node_modules.
RUN apt-get update \
  && apt-get install -y --no-install-recommends openssl \
  && rm -rf /var/lib/apt/lists/*

# Only the manifests, so this layer is cached until a dependency actually changes.
COPY package.json package-lock.json ./
RUN npm ci

# ---------------------------------------------------------------------------
# Stage 2: build
# ---------------------------------------------------------------------------
FROM node:24-bookworm-slim AS build
WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY package.json package-lock.json tsconfig.json tsconfig.build.json nest-cli.json prisma.config.ts ./
COPY prisma ./prisma
COPY src ./src

# The generated client is a build artifact and must exist before tsc runs.
RUN npx prisma generate && npm run build

# Drop dev dependencies from the tree that will be copied into the runtime image.
RUN npm prune --omit=dev

# ---------------------------------------------------------------------------
# Stage 3: runtime
# ---------------------------------------------------------------------------
FROM node:24-bookworm-slim AS runtime
WORKDIR /app

ENV NODE_ENV=production
# Node does not read container memory limits by default and will happily grow past them
# until the kernel kills it. This keeps the heap inside a 512 MiB container.
ENV NODE_OPTIONS="--max-old-space-size=384"

# openssl is required by the Prisma engines; tini gives us a real init so SIGTERM
# reaches Node instead of being swallowed by PID 1 semantics.
RUN apt-get update \
  && apt-get install -y --no-install-recommends openssl tini \
  && rm -rf /var/lib/apt/lists/*

COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /app/package.json ./package.json
# Migrations and the Prisma config ship with the image so `prisma migrate deploy` can be
# run as a release step against the exact code being deployed.
COPY --from=build /app/prisma ./prisma
COPY --from=build /app/prisma.config.ts ./prisma.config.ts

# node is an unprivileged user that already exists in the base image.
USER node

EXPOSE 3000

# Uses the liveness probe, which deliberately touches no external dependency - a
# container must not be restarted because Postgres is briefly unavailable.
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/health/live').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "dist/main.js"]
