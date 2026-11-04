# Architecture

## Shape

SentinelOps is a modular monolith: one deployable unit, built out of modules that only
interact through exported services. No module reads another module's tables.

That constraint is what makes the boundaries real rather than decorative. `AlertsService`
does not insert into `incidents` — it calls `IncidentsService.create`, which owns the
per-tenant numbering, the timeline entry and the outbox event. If alert ingestion ever
needs to become its own service, the seam is already where it would have to be cut.

Why not microservices: the domain here is one bounded context. Incidents, alerts and
escalation are so tightly coupled that splitting them would replace in-process function
calls with network calls and distributed transactions, buying operational cost and
eventual consistency in exchange for nothing. The one split that *is* justified —
request handling versus background processing — is already made, and made along the axis
that actually matters, which is resource contention rather than domain boundaries.

```
src/
  common/        cross-cutting: errors, context, crypto, http, pagination,
                 idempotency, rate limiting, events, logging
  config/        typed configuration, validated at boot
  database/      Prisma client and error translation
  auth/          authentication, the permission matrix, sessions, tokens
  organizations/ tenant settings and membership
  users/         (folded into organizations - a user only exists in a tenant context)
  services/      the catalogue of things that can break
  teams/         groups of responders
  escalation/    policies and the escalation runtime
  incidents/     lifecycle, state machine, timeline
  alerts/        ingestion and deduplication
  runbooks/      versioned procedures
  postmortems/   post-incident reviews
  webhooks/      signatures, endpoints, dispatch
  audit/         append-only trail
  api-keys/      machine credentials
  health/        liveness and readiness
  metrics/       Prometheus registry and the HTTP interceptor
  jobs/          queues, dead letters, workers
```

Inside a module: **controller → service → Prisma**. There is no repository layer. Prisma's
client already is the data-access abstraction, and wrapping it in a hand-written
repository per model would add a layer that only forwards calls while making the query
each endpoint runs harder to see. Where a query is complex enough to deserve a name, it
gets a method on the service.

---

## Request lifecycle

```
  request
     │
     ▼
  RequestContextMiddleware      assign or validate the request id, open AsyncLocalStorage
     │
     ▼
  AuthenticationGuard           verify the bearer token or API key; load the membership
     │                          (a fresh read, so a demotion takes effect immediately)
     ▼
  RateLimitGuard                sliding window in Redis, bucketed by principal
     │
     ▼
  PermissionsGuard              check the permissions the route declares
     │
     ▼
  ValidationPipe                DTO validation; unknown properties are a 400
     │
     ▼
  IdempotencyInterceptor        claim the key, or replay the stored response
     │
     ▼
  controller → service → PostgreSQL
     │                         (state change + timeline + outbox in one transaction)
     ▼
  HttpMetricsInterceptor        count and time the response
     │
     ▼
  AllExceptionsFilter           on failure: one error shape, nothing internal leaked
```

Guard order is deliberate. Authentication runs first so the rate limiter can bucket by
principal rather than by IP — otherwise one noisy tenant behind a shared NAT could exhaust
another tenant's budget. Permissions run last, once we know who the caller is and that
they are within their budget.

Everything cross-cutting is registered globally in `AppModule` rather than decorated onto
each controller. A new controller is authenticated, rate limited and validated the moment
it is written; opting out takes an explicit `@Public()`.

---

## The transactional outbox

The problem: an incident is created and subscribers must be told. Two obvious approaches
are both wrong.

```
  enqueue, then commit   →  transaction rolls back, customer is notified about
                            an incident that does not exist

  commit, then enqueue   →  process dies in between, notification is lost silently
```

The outbox makes the write and the intent-to-notify atomic:

```
  BEGIN
    INSERT INTO incidents ...
    INSERT INTO incident_timeline_events ...
    INSERT INTO outbox_events ...        ← same transaction
  COMMIT
                │
                ▼
  outbox relay (every 2s)
    SELECT ... FROM outbox_events
     WHERE published_at IS NULL
     FOR UPDATE SKIP LOCKED              ← several relays can run safely
                │
                ├── create one WebhookDelivery row per subscribed endpoint
                ├── mark the outbox rows published (same transaction as the claim)
                └── enqueue a delivery job per row
```

`FOR UPDATE SKIP LOCKED` is what allows more than one relay instance: each takes rows
nobody else holds instead of queueing behind a peer.

Polling rather than `LISTEN`/`NOTIFY` is a deliberate trade. A two-second poll is one
cheap indexed query and cannot silently stop working the way a dropped notification
listener can. The cost is up to two seconds of webhook latency, which no subscriber cares
about.

The guarantee is **at-least-once**, so every consumer is written to be idempotent. A crash
between the commit and the enqueue leaves `PENDING` delivery rows, which the maintenance
sweep re-queues.

---

## Idempotency

Two mechanisms, for two different problems.

**Request-level**, for client retries. The `Idempotency-Key` header claims a row in
`idempotency_keys`, whose `UNIQUE (organization_id, endpoint, key)` index decides the
winner when two retries arrive at once. The loser does not guess: it reads the winner's
row and either replays the stored response or reports that the original is still running.

```
  INSERT ──┬── succeeds  → proceed, store the response on completion
           └── conflicts → read the existing row
                            ├── different request hash → 422 IDEMPOTENCY_KEY_REUSED
                            ├── COMPLETED              → replay the stored response
                            ├── IN_PROGRESS, fresh     → 409 IDEMPOTENCY_IN_PROGRESS
                            └── IN_PROGRESS, stale     → take it over
```

A failed attempt releases the row, so a client can retry the same key and actually
succeed.

**Job-level**, for at-least-once queue delivery. Producers pass deterministic job ids
(`src/jobs/job-id.ts`) so BullMQ ignores duplicate enqueues while it still remembers the
job; consumers converge on state in Postgres, which does not forget:

- Escalation advances on a conditional `UPDATE` of `(round, level)`, committed with its
  timeline entry and outbox event. A replayed job finds the incident already past that point
  and exits; a retry of a rung that already committed resumes only the idempotent steps.
- A notification claims its dedupe key in `notification_deliveries` before sending.
- A webhook delivery is claimed with a conditional status update before sending.

The two claims carry a lease, so work abandoned by a crashed worker is taken over rather
than stuck.

---

## Deduplication

Alert ingestion deduplicates twice, because monitoring systems fail in two unrelated ways.

**Transport replay** — the identical delivery arriving twice because our response was
slow. Caught by `UNIQUE (organization_id, source, external_id)`.

**Condition repetition** — "disk still full", fired every thirty seconds for an hour.
Caught by the fingerprint: the incident holds `active_dedup_key` while it is open, and
`UNIQUE (organization_id, active_dedup_key)` guarantees at most one open incident per
condition. Resolving clears the key, so a recurrence opens a fresh incident — which keeps
MTTR honest and leaves the old incident's timeline finished.

The read that looks for an open incident is a fast path. The actual arbiter is the unique
index: when two alerts race, the loser catches the violation and joins the winner's
incident rather than failing.

---

## Worker topology

```
  APP_ROLE=api        HTTP only. Enqueues; consumes nothing.
  APP_ROLE=worker     Queue consumers only. No HTTP listener.
  APP_ROLE=all        Both, in one process. Convenient locally.
```

Same image, same code, different entrypoint. `AppModule` reads `APP_ROLE` at
module-definition time — before any provider exists, which is why this is the one place a
direct `process.env` read is unavoidable — and imports `WorkersModule` only when the role
allows it.

Queues are split by failure domain rather than by feature. A webhook endpoint that has
been down for an hour must not delay an escalation page, and a slow maintenance sweep must
not starve either. Separate queues mean separate concurrency budgets and separate
backlogs.

`BaseWorker` centralises what every worker needs: metrics, a request id derived from the
job id so a delivery can be traced back to the request that caused it, dead-lettering on
final failure, and a graceful close that lets in-flight jobs finish. Subclasses implement
`process` and nothing else — the alternative, each worker wiring its own event handlers,
is how one queue quietly ends up without dead-lettering.

---

## Failure behaviour

| Failure | Behaviour |
| --- | --- |
| PostgreSQL unavailable | `/health/ready` 503 and the instance is drained; `/health/live` stays green so it is not restarted for a blip. Requests fail with an opaque 500; the detail is in the log. |
| Redis unavailable | Rate limiting fails **open**, counted in `rate_limiter_fail_open_total` and logged at most every 10 s. Queue producers fail fast (no offline queue, bounded timeouts) instead of hanging requests. An incident still commits and returns 201; the maintenance sweep re-arms escalation that could not be queued. Readiness reports degraded. |
| Worker crashes | BullMQ returns the job to the queue after its lock expires; another worker takes it. Consumers are idempotent, and a delivery or notification claimed by the dead worker is taken over when its lease expires. |
| Webhook endpoint down | Retried with exponential backoff. Consecutive failures past the threshold auto-disable the endpoint so a decommissioned receiver does not consume attention live endpoints need. |
| Webhook returns 500 | Retried. A 4xx is not — the endpoint understood us and refused; 408 and 429 are the exceptions since both invite a retry. |
| Webhook times out | The whole exchange is bounded by the configured timeout, not just socket idleness; counted as a retryable failure. The last failed attempt marks the delivery `FAILED`. |
| Duplicate alerts | Deduplicated by `externalId` and by fingerprint. |
| Duplicate requests | Idempotency key replays the original response. |
| Concurrent incident edits | Optimistic concurrency: the second writer gets 409 `CONCURRENT_MODIFICATION` and can reload, rather than silently overwriting. |
| Escalation job runs twice | The conditional update on `(round, level)` makes the duplicate a no-op. |
| Refresh token replayed | The whole session family is revoked and the attempt is counted in `sentinelops_auth_failures_total{reason="refresh_reuse"}`. |
| Cross-tenant access | 404, indistinguishable from a resource that does not exist. |

---

## Where things would go next

At roughly 10× the alert volume, in order:

1. **Partition `alerts` and `incident_timeline_events` by month.** Both are append-heavy
   and queried by recency; everything else stays small.
2. **A read replica for list endpoints.** The write path is already narrow, and cursor
   pagination tolerates replica lag far better than offset pagination would.
3. **Cache the membership lookup.** Authentication reads the membership on every request,
   which is deliberate — it makes demotion immediate — but a short Redis cache with
   explicit invalidation on role change would keep that property at lower cost.
4. **Split out ingestion.** It is the only module whose traffic profile differs by an order
   of magnitude from the rest, and the module boundary is already there.
