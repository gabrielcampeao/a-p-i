# SentinelOps

A multi-tenant incident response and automation platform. Monitoring systems push alerts
in, SentinelOps deduplicates them into incidents, pages the right people on a schedule,
and keeps an auditable record of what happened and who did what.

It is a backend project, built to show how the parts of a production system fit together:
tenant isolation, an explicit domain model, idempotent APIs, background processing with a
dead-letter path, and observability you could actually operate against.

```
POST /v1/alerts ──▶ deduplicate ──▶ incident ──▶ escalation ladder ──▶ page responders
                         │              │                                    │
                         │              ├──▶ timeline (who did what, when)    │
                         │              ├──▶ outbox ──▶ signed webhooks       │
                         │              └──▶ audit log (append-only)          │
                         │                                                    │
                         └──────────── repeat alerts join the open incident ──┘
```

---

## Contents

- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Stack](#stack)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Database](#database)
- [API](#api)
- [Security model](#security-model)
- [Multi-tenancy](#multi-tenancy)
- [Background jobs](#background-jobs)
- [Observability](#observability)
- [Testing](#testing)
- [Deployment](#deployment)
- [Troubleshooting](#troubleshooting)
- [Known limitations](#known-limitations)
- [Further reading](#further-reading)

---

## What it does

**Alert ingestion and deduplication.** Monitoring systems are chatty and retry
aggressively. `POST /v1/alerts` deduplicates at two independent levels: an `externalId`
that has been seen before is a no-op, and an alert whose *fingerprint* matches an open
incident joins that incident instead of opening another. A condition firing every thirty
seconds for an hour produces one incident, not one hundred and twenty.

**Incident lifecycle.** `TRIGGERED → INVESTIGATING → IDENTIFIED → MITIGATING → RESOLVED →
CLOSED`, enforced by an explicit state machine. Invalid transitions return a
machine-readable error that lists what *would* have been allowed. Every transition writes
a timeline event, and the lifecycle timestamps are constrained by the database so MTTA and
MTTR cannot silently drift from reality.

**Escalation.** Policies define a ladder of levels, each with a delay and a set of team or
user targets. Unacknowledged incidents walk the ladder in the background. SEV1 skips the
first delay, because a five-minute silence is the wrong default when the payment path is
down.

**Runbooks** are versioned, and published versions are immutable — editing one opens a new
draft. A responder who followed version 2 during an incident can still show exactly what
version 2 said.

**Postmortems** are one per incident, require a root cause before publication, and are
frozen once published.

**Webhooks** are signed with HMAC-SHA256 over a payload that binds the timestamp and event
id, so a captured delivery cannot be replayed. Endpoint secrets are encrypted at rest and
returned exactly once.

**Audit log** is append-only — a database trigger rejects `UPDATE` and `DELETE`, so
tampering requires database superuser access rather than a bug in an API handler.

---

## Architecture

A **modular monolith**: one deployable, with modules that only talk to each other through
exported services rather than by reaching into each other's tables. Every module is a
seam where a service could be cut out later, and none of them has been cut out now,
because a five-service deployment for this amount of domain would be cost without benefit.

```
                     ┌─────────────────────────────────────────┐
   HTTP ────────────▶│  Guards: authenticate → rate limit →    │
                     │          authorize                      │
                     └───────────────────┬─────────────────────┘
                                         │
                     ┌───────────────────▼─────────────────────┐
                     │  Domain modules                         │
                     │  incidents · alerts · escalation ·      │
                     │  runbooks · postmortems · webhooks ·    │
                     │  services · teams · organizations       │
                     └───────┬─────────────────────┬───────────┘
                             │                     │
                    ┌────────▼────────┐   ┌────────▼─────────┐
                    │   PostgreSQL    │   │  Transactional   │
                    │  source of      │   │  outbox (same    │
                    │  truth          │   │  transaction)    │
                    └─────────────────┘   └────────┬─────────┘
                                                   │  relay
                    ┌─────────────────┐   ┌────────▼─────────┐
                    │      Redis      │◀──│   BullMQ queues  │
                    │  locks · rate   │   │  escalation ·    │
                    │  limits · queues│   │  webhooks · ...  │
                    └─────────────────┘   └────────┬─────────┘
                                                   │
                                          ┌────────▼─────────┐
                                          │ Workers          │
                                          │ (same image,     │
                                          │  APP_ROLE=worker)│
                                          └──────────────────┘
```

Three decisions shape most of the code:

**PostgreSQL is the source of truth; Redis is never.** Redis holds rate-limit counters,
queue state and short-lived coordination. Losing it degrades the system; it does not lose
data.

**Domain events go through a transactional outbox.** Enqueuing a webhook job directly from
a service method is wrong in both directions — before commit, a rolled-back transaction
still notifies the customer; after commit, a crash loses the notification silently.
Writing the event to Postgres in the same transaction makes the two atomic, and a relay
worker moves committed rows onto the queue. That gives at-least-once delivery, which is
why every consumer downstream is written to be idempotent.

**The API and the workers are the same image.** `APP_ROLE` decides which half comes up, so
a burst of webhook retries cannot compete with request handling for CPU, and each half
scales on its own signal.

Detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
Decisions and their trade-offs: [docs/DECISIONS.md](docs/DECISIONS.md)

---

## Stack

| Concern | Choice | Why |
| --- | --- | --- |
| Runtime | Node.js 24 LTS, TypeScript 5.9 (strict) | `noUncheckedIndexedAccess` and friends on |
| Framework | NestJS 11 | Explicit DI; guards and interceptors registered globally apply to every new route by default |
| Database | PostgreSQL 16 | Constraints, partial-index tricks, advisory locks, `SKIP LOCKED` |
| ORM | Prisma 7 with the `pg` driver adapter | Typed queries; the connection pool is ours to tune |
| Cache / queues | Redis 7, BullMQ 5 | Delayed jobs, retries with backoff, atomic Lua |
| Passwords | Argon2id (`@node-rs/argon2`) | Memory-hard, prebuilt binaries, no C toolchain needed |
| Logging | Pino via nestjs-pino | Structured JSON with explicit redaction |
| Metrics | prom-client | Plain Prometheus exposition |
| Tests | Jest 30, Supertest | Unit, integration and E2E against real services |

NestJS 11 rather than 12 is deliberate — see
[ADR-0009](docs/DECISIONS.md#adr-0009-stay-on-the-commonjs-nestjs-11-line).

---

## Getting started

### With Docker (recommended)

```bash
git clone <repository-url> sentinelops && cd sentinelops
cp .env.example .env          # required: compose refuses to start without it

docker compose up -d          # postgres, redis, migrations, api, worker
npm install && npm run db:seed                      # demo data
```

The compose stack reads `.env` for every secret. It contains no secret of its own, so
`docker compose up` without that file fails immediately with a named variable rather than
silently starting on credentials that are published in this repository:

```
error: JWT_SECRET must be set - run "cp .env.example .env" first
```

> **The compose stack is for local development only.** It sets `NODE_ENV=development`,
> `CORS_ORIGINS=*` and `ALLOW_PRIVATE_WEBHOOK_TARGETS=true`, each of which the application
> refuses to start with under `NODE_ENV=production`. To run SentinelOps for real, build the
> image and supply configuration from your platform's secret store — see
> [Deployment](#deployment).

The API is on <http://localhost:3000>, documentation on <http://localhost:3000/docs>.

### Without Docker

Requires Node.js 24+, PostgreSQL 16+ and Redis 7+ running locally.

```bash
npm install
cp .env.example .env           # adjust DATABASE_URL and REDIS_URL
npx prisma generate
npx prisma migrate deploy
npm run db:seed
npm run start:dev              # API and workers in one process (APP_ROLE=all)
```

### Demo credentials

`npm run db:seed` creates **Acme Engineering** with six services, three teams, two
escalation policies, incidents across the lifecycle, versioned runbooks and a published
postmortem.

| Email | Role | Password |
| --- | --- | --- |
| `owner@acme.local` | OWNER | `sentinelops-demo-2026` |
| `admin@acme.local` | ADMIN | `sentinelops-demo-2026` |
| `responder@acme.local` | RESPONDER | `sentinelops-demo-2026` |
| `viewer@acme.local` | VIEWER | `sentinelops-demo-2026` |

> These are demo credentials for a local database. The seed refuses to run with
> `NODE_ENV=production`.

The seed prints a freshly generated **demo API key** on every run. It is not committed
anywhere and is shown only once — copy it from the seed output if you want to exercise
alert ingestion.

Try it:

```bash
TOKEN=$(curl -s localhost:3000/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"responder@acme.local","password":"sentinelops-demo-2026"}' \
  | node -pe 'JSON.parse(require("fs").readFileSync(0)).accessToken')

curl -s localhost:3000/v1/incidents?activeOnly=true -H "authorization: Bearer $TOKEN"
```

### Seeding safely

`npm run db:seed` is destructive: it rebuilds the demo organization and creates accounts
whose password is printed above. It therefore refuses to run unless the target is safe:

| `DATABASE_URL` points at | Behaviour |
| --- | --- |
| `localhost`, `127.0.0.0/8`, `::1`, a unix socket | Seeds normally |
| Anything else (including `postgres`, `host.docker.internal`, any private IP) | **Refused** unless `SEED_CONFIRM=yes` |
| Any host, with `NODE_ENV=production` | **Refused unconditionally** |

The check inspects the connection target rather than `NODE_ENV`, because `NODE_ENV` is
usually set inside the container and not in the shell of whoever runs a maintenance
command — which is exactly the situation where a mistake would be costly.

```bash
# disposable remote database, seeded deliberately
SEED_CONFIRM=yes DATABASE_URL=postgresql://…@staging-db/sentinelops npm run db:seed
```

---

## Configuration

Every variable is validated by a Zod schema at boot
([`src/config/env.validation.ts`](src/config/env.validation.ts)). Invalid configuration
means the process exits with a list of every problem, rather than starting half-configured.

Required everywhere:

| Variable | Notes |
| --- | --- |
| `DATABASE_URL` | PostgreSQL connection string |
| `REDIS_URL` | Redis connection string |
| `JWT_SECRET` | ≥32 chars, access tokens |
| `JWT_REFRESH_SECRET` | ≥32 chars, must differ from `JWT_SECRET` |
| `WEBHOOK_SIGNING_SECRET` | ≥32 chars, also derives the key that encrypts endpoint secrets |

Optional: `WEBHOOK_SIGNING_SECRET_PREVIOUS` lists retired signing secrets, comma-separated,
during a key rotation (see [Rotating secrets](docs/SECURITY.md#rotating-secrets)).

Required in production when the corresponding surface is enabled:

| Variable | Required when | Notes |
| --- | --- | --- |
| `METRICS_TOKEN` | `METRICS_ENABLED=true` | Bearer token for `GET /metrics` |
| `DOCS_TOKEN` | `SWAGGER_ENABLED=true` | Bearer token for `/docs` and `/docs/openapi.json` |

Both are optional in development, where open operator surfaces are a convenience. In
production they are mandatory and the process **will not start** without them — an
unauthenticated metrics endpoint or a public API schema is not something that should
depend on somebody remembering an optional variable. Set `METRICS_ENABLED=false` or
`SWAGGER_ENABLED=false` if you would rather not expose the surface at all.

Each must be at least 32 characters, must differ from each other, and must not reuse one
of the signing secrets — a bearer token handed to a scraper travels much further than a
signing key should.

Production additionally **refuses to start** if any secret or token still contains a
placeholder from `.env.example` or has fewer than 10 distinct characters, if `DATABASE_URL`
has no password or a well-known default one (including this repository's development
credentials), if `CORS_ORIGINS` contains `*`, if `LOG_PRETTY` is on, or if
`ALLOW_PRIVATE_WEBHOOK_TARGETS` is enabled.

`.env.test` is read only when `NODE_ENV=test`; in every other mode only `.env` fills in
unset variables, and real environment variables always win. Failing to boot is the correct response to a
configuration that would be quietly insecure.

`APP_ROLE` selects the topology: `api` (HTTP only), `worker` (queue consumers only) or
`all` (both — convenient locally).

The full list, with defaults and explanations, is in [`.env.example`](.env.example).

---

## Database

28 tables. Every table holding customer data carries `organization_id`, and every index
supporting a list query leads with it.

```
Organization ─┬─ Membership ── User ── Session (refresh token chain)
              ├─ Team ── TeamMember
              ├─ Service ──────────────┬─ Incident ─┬─ IncidentTimelineEvent
              ├─ EscalationPolicy ─────┘            ├─ IncidentResponder
              │    └─ EscalationLevel               ├─ Alert
              │         └─ EscalationTarget         └─ Postmortem
              ├─ Runbook ── RunbookVersion
              ├─ Webhook ── WebhookDelivery
              ├─ ApiKey
              ├─ AuditLog (append-only)
              ├─ IdempotencyKey
              ├─ OutboxEvent
              └─ FailedJob (dead letters)
```

Invariants live in the database wherever they can, not only in service methods:

- **One open incident per fingerprint** — `UNIQUE (organization_id, active_dedup_key)`,
  with the key released on resolve. NULLs do not collide in Postgres, so plain uniqueness
  gives us partial uniqueness for free.
- **Lifecycle coherence** — CHECK constraints tie `resolved_at` and `closed_at` to the
  status, so an incorrect transition fails at the database.
- **Per-tenant incident numbers** — a `next_incident_number()` function takes a
  transaction-scoped advisory lock on *that organization only*, so two tenants never
  contend.
- **Append-only audit** — a trigger raises on `UPDATE` and `DELETE`.
- **Escalation targets** — a CHECK enforces exactly one of team or user, matching the type.

Migrations:

```bash
npx prisma migrate dev --name what_changed   # develop
npx prisma migrate deploy                    # deploy (idempotent, safe to re-run)
npm run db:reset                             # drop, re-migrate, re-seed (local only)
```

Detail: [docs/DATABASE.md](docs/DATABASE.md)

---

## API

REST, versioned under `/v1`. Interactive documentation at `/docs`; the machine-readable
document is at `/docs/openapi.json` or via `npm run openapi:export`.

```
POST   /v1/auth/register              POST   /v1/incidents
POST   /v1/auth/login                 GET    /v1/incidents
POST   /v1/auth/refresh               GET    /v1/incidents/:id
POST   /v1/auth/logout                PATCH  /v1/incidents/:id
POST   /v1/auth/logout-all            POST   /v1/incidents/:id/acknowledge
GET    /v1/auth/sessions              POST   /v1/incidents/:id/resolve
POST   /v1/auth/password-reset/…      POST   /v1/incidents/:id/close
                                      GET    /v1/incidents/:id/timeline
GET    /v1/organization
GET    /v1/organization/members       POST   /v1/alerts        (API key)
POST   /v1/organization/members       GET    /v1/alerts
PATCH  /v1/organization/members/:id/role
                                      GET    /v1/runbooks · /v1/postmortems
GET/POST /v1/services · /v1/teams     GET/POST /v1/webhooks · /v1/api-keys
GET/POST /v1/escalation-policies      GET    /v1/audit-logs · /v1/jobs/failed
```

**Errors** are uniform. Branch on `code`, never on `message`:

```json
{
  "statusCode": 422,
  "code": "INCIDENT_INVALID_TRANSITION",
  "message": "Incident cannot transition from RESOLVED to INVESTIGATING",
  "requestId": "3f9a2c7e-11b4-4a6d-9c08-5d2e7a1b3c4f",
  "details": { "from": "RESOLVED", "to": "INVESTIGATING", "allowed": ["CLOSED"] }
}
```

**Idempotency.** Send `Idempotency-Key` on `POST /v1/incidents` and `POST /v1/alerts`.
A repeat returns the original response with `Idempotent-Replay: true`; the same key with a
different body is rejected rather than silently served from cache.

**Pagination** is keyset, not offset — pass the previous response's `nextCursor` as
`?cursor=`. `OFFSET 5000` makes Postgres walk and discard five thousand rows, and rows
inserted while a client pages cause items to be shown twice or skipped. Cursors over
`(created_at, id)` cost the same on page 500 as on page 1 and are stable under concurrent
writes.

**Request ids.** Every response carries `X-Request-Id`; a client-supplied one is accepted
if it matches `[A-Za-z0-9_-]{8,64}` and replaced otherwise. The same id appears in logs,
error bodies and audit rows.

Detail: [docs/API.md](docs/API.md)

---

## Security model

| Control | Implementation |
| --- | --- |
| Passwords | Argon2id, 19 MiB / 2 iterations, per-password salt |
| Account enumeration | Login burns equivalent CPU on unknown accounts; password reset always returns 202 |
| Access tokens | HS256, 15 min, algorithm pinned, issuer and audience checked |
| Refresh tokens | Rotated on every use; replay of a rotated token revokes the entire session chain |
| Immediate revocation | `tokens_valid_from` invalidates tokens already in circulation, with no blocklist |
| Authorization | Permission matrix; a globally registered deny-by-default guard |
| Tenant isolation | `organization_id` from the verified principal in every query predicate |
| IDOR | Foreign resources return 404, never 403 |
| API keys | SHA-256 stored, shown once, narrowly scoped, accepted only on opted-in routes |
| SSRF | Protocol, hostname, and *every resolved address* checked; connections pinned to the validated IP |
| Webhooks | HMAC-SHA256 over `version:timestamp:eventId:body`, 5-minute tolerance |
| Secrets at rest | AES-256-GCM with HKDF-derived, purpose-bound keys |
| Rate limiting | Redis sliding window via an atomic Lua script |
| Mass assignment | `whitelist` + `forbidNonWhitelisted` — unknown properties are a 400 |
| Error responses | Opaque 500s; stack traces go to logs only |
| Logs | Explicit pino serialisers plus a redaction list |

Two that are worth reading the code for:

**Refresh-token reuse detection.** Each login starts a session *family*; each refresh marks
the current row rotated and appends a child. Presenting an already-rotated token means a
copy exists somewhere it should not, and since we cannot tell which holder is the thief,
the whole family is burned. The detector is a conditional `UPDATE`, not a read — two
concurrent refreshes both pass a read, and exactly one wins the update.

**SSRF.** Hostname checks alone are useless: an attacker controls DNS for their own domain
and can point it at `169.254.169.254`. So every resolved address is checked, *and* the
socket connects to the address that was validated, via a custom `lookup`. A second DNS
query would let the attacker answer "public" for the check and "metadata" for the
connection.

Detail: [docs/SECURITY.md](docs/SECURITY.md)

---

## Multi-tenancy

Shared database, shared schema, `organization_id` on every tenant-owned row.

The rule that makes it hold: **the tenant is always taken from the verified principal,
never from the request.** No endpoint accepts an organization id as a parameter, so there
is nothing for a caller to tamper with. `@CurrentOrg()` reads it from the authenticated
principal, and every repository method takes it as an argument and puts it in the `WHERE`
clause — there is no code path that reaches a row by id alone.

Referenced ids in request bodies are checked too. Assigning an incident to a user, or a
service to a team, verifies that the referenced row belongs to the caller's tenant — the
foreign key alone would happily allow a cross-tenant reference.

Accounts can belong to several organizations. Inviting an address that already has an
account creates a pending invitation the account holder accepts at `/v1/invitations`;
nobody is added to an organization without agreeing to it. A session records the
organization it was signed into and stays there across refreshes.

`test/e2e/tenant-isolation.spec.ts` enumerates everything one organization owns and points
a second organization at every id, on every endpoint that accepts one.

---

## Background jobs

Five queues, split by failure domain so a dead webhook endpoint cannot delay a page:

| Queue | Work | Concurrency |
| --- | --- | --- |
| `escalation` | Walk the ladder for unacknowledged incidents | 10 |
| `notifications` | Deliver pages | 15 |
| `webhook-delivery` | Outbound HTTP with retries | 20 |
| `outbox-relay` | Move committed events onto the queue (every 2s) | 1 |
| `maintenance` | Stale incidents, postmortem reminders, purges | 2 |

Retries use exponential backoff from a 2 s base. Jobs that exhaust their retries are
copied into the `failed_jobs` table — Redis is memory-bound, trimmed, and the first thing
flushed during an outage, which makes it a poor system of record. The dead letter store is
queryable, tenant-scoped, and exposed at `GET /v1/jobs/failed` with retry and discard.
**Payloads are redacted on the way in**, so an operator inspecting the DLQ never sees a
secret that rode along on a job.

Every job is idempotent, because at-least-once delivery means they genuinely do run twice:

- Escalation advances on a conditional `UPDATE` of `(round, level)`, committed together with
  its timeline entry and outbox event. A replayed job matches nothing and exits without
  paging anyone; a retry of a rung whose transaction already committed resumes only the
  idempotent steps after it.
- Webhook delivery converges on one `WebhookDelivery` row per `(endpoint, event)`. The last
  failed attempt marks the delivery `FAILED`, so the maintenance sweep never re-queues it.
- Notifications claim a dedupe key in `notification_deliveries` before sending, so a
  retried, re-delivered or re-enqueued job does not page twice — even after BullMQ has
  forgotten the job. The one unavoidable window is a crash after the provider accepted a
  message and before it is recorded as sent; that message is sent again after a two-minute
  lease.
- A webhook delivery is claimed with a conditional update before it is sent, so two runs of
  the same delivery send once; a claim abandoned by a crashed worker expires.
- Producers pass deterministic job ids built by `src/jobs/job-id.ts`, so a duplicate enqueue
  is ignored. BullMQ rejects ids containing `:` in most shapes; building ids by hand is how
  every escalation enqueue once failed, so nothing else constructs them.

Postgres is the source of truth and Redis is not. With Redis unreachable, readiness reports
it, requests that only need Postgres keep working, producers fail fast rather than hanging
the request, and an incident still commits — the maintenance sweep re-arms any escalation
that could not be queued.

---

## Observability

**Logs** are structured JSON with the request id, organization and user on every line.
Serialisers are explicit allow-lists, so a field that is not named is not emitted; a
redaction list covers fields logged by other paths.

**Metrics** at `GET /metrics`, served as `text/plain; version=0.0.4` and protected by
`METRICS_TOKEN` — optional in development, mandatory in production:

```bash
curl -H "authorization: Bearer $METRICS_TOKEN" localhost:3000/metrics
```


```
sentinelops_http_requests_total{method,route,status}
sentinelops_http_request_duration_seconds        # histogram
sentinelops_incidents_active{severity}           # gauge
sentinelops_incidents_created_total{severity,origin}
sentinelops_alerts_ingested_total{source,outcome}
sentinelops_escalations_total{level}
sentinelops_queue_depth{queue,state}
sentinelops_jobs_processed_total{queue,job,outcome}
sentinelops_dead_letter_jobs_total{queue,job}
sentinelops_webhook_deliveries_total{outcome}
sentinelops_auth_failures_total{reason}          # refresh_reuse here is a live incident
sentinelops_dependency_up{dependency}
```

Route labels are templates (`/v1/incidents/:id`), never resolved paths — a label containing
an incident id creates one time series per incident and eventually takes the scrape down.
For the same reason the alert `source` label is normalised to a fixed set (`prometheus`,
`alertmanager`, `datadog`, `grafana`, `cloudwatch`, `sentry`, `newrelic`, `manual`, and
`other` for everything else). The database keeps the value the integration actually sent;
only the metric dimension is bounded, so a tenant cannot grow the registry by inventing a
source per alert.

**Health.** `GET /health/live` checks nothing external: a liveness probe that touches the
database turns a brief database blip into a rolling restart of every instance.
`GET /health/ready` checks Postgres and Redis and returns 503 when either is down, so the
instance is drained instead of serving errors.

Detail: [docs/OBSERVABILITY.md](docs/OBSERVABILITY.md)

---

## Testing

```bash
npm test                  # unit — no database, no network, ~2s
npm run test:cov          # unit with coverage thresholds
npm run test:integration  # against real Postgres and Redis
npm run test:e2e          # full journeys and the security negatives
npm run lint && npm run typecheck && npm run build
```

Integration and E2E need the datastores running (`docker compose up -d postgres redis`)
and a migrated test database. Nothing in them is mocked except, in most suites, the queue
producer; `test/integration/queues.spec.ts` runs the real BullMQ workers (on Redis database
2), `test/integration/redis-outage.spec.ts` runs the API against a Redis that never
answers, and `test/integration/rate-limit-outage.spec.ts` cuts and restores Redis through a
proxy. Race tests in `session-races.spec.ts`, `failed-jobs.spec.ts` and `queues.spec.ts` use
a row-lock barrier (`test/helpers/pg-barrier.ts`) to force the interleaving they test:

```bash
export DATABASE_URL='postgresql://sentinelops:sentinelops@localhost:5432/sentinelops_test?schema=public'
npx prisma migrate deploy
npm run test:integration && npm run test:e2e
```

The split is by what each layer can actually prove. Unit tests cover pure logic — the
state machine, the permission matrix, SSRF validation, signatures, pagination. Integration
tests cover what a fake cannot: constraint violations, transaction boundaries, advisory
locks, the rate limiter's Lua script, and races that only appear when statements genuinely
commit. E2E tests walk complete journeys and then attack them.

Coverage thresholds are scoped to the modules where a regression is a security or
correctness incident, rather than a single global number that controllers could satisfy
without saying anything about the rules that matter.

### CI

`.github/workflows/ci.yml` splits the work by what each job can prove:

| Job | Needs | Proves |
| --- | --- | --- |
| `static` | nothing | lint, typecheck, build, the entrypoints the image runs, the OpenAPI document |
| `test` | Postgres 16 and Redis 7 service containers | migrations apply, no schema drift, unit tests with coverage thresholds, and the full integration and E2E suites — real queues and workers included |
| `security` | nothing | no high/critical `npm audit` advisories, no committed `.env` |
| `docker` | Docker | the runtime image builds and refuses to start on placeholder secrets or unprotected operator surfaces |
| `docker-runtime` | the image, Postgres, Redis | migrations run from the image; API and worker start in production mode; readiness, operator-surface auth and a registration work; `SIGTERM` stops both without a kill |

The image is not run against the integration suite: that would re-test the same code
through a slower path. The `docker-runtime` job covers what only the image can get wrong —
the build output, the runtime dependencies, configuration and signals.

**This workflow has not yet been run on GitHub Actions.** Review found and fixed two defects
in it that would have made the `docker` job fail on every run and let the secrets check pass
when `git` failed; see the remediation report.

---

## Deployment

The image is multi-stage; the runtime layer carries no compiler, no dev dependencies and
no source. It runs as `node`, uses `tini` as init so `SIGTERM` reaches the process, and
caps the heap so Node does not grow past its container limit.

```bash
docker build -t sentinelops:latest .
docker run --rm -e DATABASE_URL=... -e REDIS_URL=... ... sentinelops:latest
```

Run migrations as a release step, then the API and workers as separate services:

```bash
npx prisma migrate deploy                     # release
node dist/main.js     # APP_ROLE=api
node dist/main.js     # APP_ROLE=worker (or: node dist/worker.js)
```

**Graceful shutdown** is wired through Nest's shutdown hooks: on `SIGTERM` the BullMQ workers
first finish their in-flight jobs, then the HTTP server closes, then the queues and the
Postgres and Redis connections close. A job still running when the orchestrator's grace
period ends (Compose defaults to 10 s) is killed; BullMQ hands it to another worker once
its lock expires, and the consumers are idempotent, so the cost is a delay, not lost work.

Nothing is cloud-specific. It runs anywhere that can run a container with a Postgres and a
Redis — Render, Railway, Fly.io, ECS, Kubernetes. Point the health check at `/health/live`
and the readiness probe at `/health/ready`.

---

## Troubleshooting

**`Invalid environment configuration`** — the message lists every problem. In production,
placeholder secrets, wildcard CORS and private webhook targets are refused on purpose.

**`P1012` or "datasource property url is no longer supported"** — Prisma 7 keeps the
connection string in `prisma.config.ts`, not in the schema. `prisma.config.ts` loads
`.env`, so make sure it exists.

**`next_incident_number does not exist`** — the second migration has not been applied. Run
`npx prisma migrate deploy`.

**`/health/ready` returns 503** — the body names the failing dependency and the error.
Liveness stays green on purpose, so the container is not restarted for a datastore blip.

**Rate limiter logs "unavailable, allowing request"** — Redis is unreachable and the
limiter is failing *open*, deliberately: failing closed would turn a cache outage into a
total authentication outage. The instance is already failing readiness and being drained.
See [docs/SECURITY.md](docs/SECURITY.md#rate-limiting).

**Escalation never fires** — check `APP_ROLE`. An `api`-only process enqueues but does not
consume; something must run as `worker` or `all`.

**Webhook says `UNSAFE_URL` locally** — private targets are blocked by default. Set
`ALLOW_PRIVATE_WEBHOOK_TARGETS=true` for local development; it is refused in production.

---

## Known limitations

Stated plainly, because a portfolio project that pretends to be finished is less
interesting than one that knows where its edges are.

- **No email or paging transport.** `NotificationWorker` logs what it would send. The
  queue, retry policy, dead-letter path and idempotency around it are real; a provider is
  added by replacing one method. Password reset and email verification tokens are logged
  in development for the same reason.
- **No on-call schedules.** Escalation targets are teams and users, not rotations. Real
  on-call scheduling is a calendar problem and a substantial feature in its own right.
- **Runbook steps are not executed.** They are reference text shown to a responder. A
  platform that runs operator-supplied shell commands is a remote code execution feature.
- **No MTTA/MTTR reporting endpoints.** The timestamps and constraints that make them
  computable are in place; the aggregation endpoints are not built.
- **Single-region assumptions.** No read replicas, no partitioning. Both are the right next
  step once alert volume justifies them — see [ADR-0010](docs/DECISIONS.md).
- **The rate limiter fails open.** A deliberate trade-off, documented, metered and logged.
- **Account existence is observable through registration and invitations**, throttled by
  rate limits rather than hidden; closing it needs an email transport. See
  [SECURITY.md](docs/SECURITY.md#account-enumeration).
- **Notifications are processed at least once, with a durable claim per logical
  notification.** A retry, a duplicate job or a re-enqueue does not send again. A crash after
  the provider accepted a page and before it was recorded as sent re-sends it after the
  two-minute lease; closing that window needs an idempotency key supported by the provider.
- **Rotating `JWT_REFRESH_SECRET` signs everyone out.** Intentional; see
  [Rotating secrets](docs/SECURITY.md#rotating-secrets).
- **Keep `pg` on 8.x.** Prisma 7.10's query interpreter issues overlapping queries on a
  transaction's connection; `pg` 8 queues them with a deprecation warning, `pg` 9 will reject
  them. Upgrade `pg` only with a Prisma release that fixes it.

---

## Further reading

| Document | Contents |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module boundaries, request lifecycle, the outbox, worker topology |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, every control, and the review findings |
| [docs/API.md](docs/API.md) | Conventions, idempotency, pagination, the full error catalogue |
| [docs/DATABASE.md](docs/DATABASE.md) | Schema, indexes, constraints, query patterns |
| [docs/OBSERVABILITY.md](docs/OBSERVABILITY.md) | Logging, metrics, health, what to alert on |
| [docs/DECISIONS.md](docs/DECISIONS.md) | ADRs — what was chosen, what was rejected, and why |

---

## License

MIT
