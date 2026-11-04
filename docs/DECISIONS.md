# Architecture decisions

Short records of the choices that shaped this codebase, including the ones that were
rejected. Each says what was decided, what it cost, and what would change the answer.

---

## ADR-0001: A modular monolith, not microservices

**Decision.** One deployable, built from modules that communicate only through exported
services. No module reads another module's tables.

**Why.** Incidents, alerts and escalation are one bounded context and are tightly coupled
by nature — creating an incident from an alert has to number it per tenant, write a
timeline entry and emit an event atomically. Splitting that across services replaces a
function call with a network call and a transaction with a saga, buying operational cost
and eventual consistency in exchange for nothing.

The one split that *is* justified — request handling versus background processing — is
already made, along the axis that actually matters: resource contention, not domain
boundaries.

**Cost.** One deployment unit scales as a unit. The module boundary is a convention
enforced by review rather than by the network.

**What would change it.** Alert ingestion outgrowing everything else by an order of
magnitude. Its traffic profile already differs, and the seam is already there.

---

## ADR-0002: PostgreSQL is the source of truth; Redis never is

**Decision.** Every durable fact lives in Postgres. Redis holds rate-limit counters, queue
state and short-lived coordination.

**Why.** Losing Redis should degrade the system, not lose data. This is also why the
dead-letter store is a Postgres table rather than BullMQ's failed set: Redis is
memory-bound, trimmed, and the first thing flushed when someone is trying to fix an outage,
which makes it a poor system of record for exactly the evidence you need during one.

**Cost.** A dead-lettered job is written twice — once by BullMQ, once by us.

---

## ADR-0003: A transactional outbox for domain events

**Decision.** Domain events are written to an `outbox_events` table inside the same
transaction as the state change. A relay worker polls committed rows and enqueues them.

**Why.** Enqueuing directly from a service method is wrong in both directions. Before
commit, a rolled-back transaction still notifies the customer about an incident that does
not exist. After commit, a crash in between loses the notification silently, and nothing
reports it.

**Rejected: `LISTEN`/`NOTIFY`.** Lower latency, but a dropped listener fails silently and
the failure mode is "webhooks stopped and nobody noticed". A two-second poll is one cheap
indexed query and cannot fail that way.

**Cost.** Up to two seconds of webhook latency, which no subscriber cares about, and one
poll every two seconds even when idle.

**Consequence.** Delivery is at-least-once, so every consumer must be idempotent. That
constraint is load-bearing throughout the worker layer.

---

## ADR-0004: Idempotency is arbitrated by the database, not by a lock

**Decision.** `Idempotency-Key` claims a row whose `UNIQUE (organization_id, endpoint, key)`
index decides the winner. The loser reads the winner's row and either replays the stored
response or reports that the original is still in flight.

**Why.** A distributed lock needs a lock service, a TTL, and an answer for what happens
when the holder dies. The unique index already provides mutual exclusion, and it is the
same mechanism whether one instance is running or twenty.

**Cost.** An abandoned `IN_PROGRESS` row blocks its key until a stale-lock takeover after
sixty seconds. The alternative — no takeover — would poison the key until it expired.

**Note.** The same key with a different body is rejected rather than served from cache.
Serving the first response would be a lie about what the caller just asked for.

---

## ADR-0005: Keyset pagination, not offset

**Decision.** High-volume collections page on an opaque cursor over `(created_at, id)`.

**Why.** Two independent problems with `OFFSET`. It makes Postgres walk and discard every
skipped row, so page 500 costs 500 pages of work. And rows inserted while a client pages
shift the window, so items are shown twice or skipped — on an incident feed during an
outage, which is exactly when it is being read.

`created_at` alone is not unique; `id` breaks ties, or two incidents created in the same
millisecond would make one of them unreachable.

**Cost.** No random access to page N, and no total count. Neither is needed by the clients
this API serves.

---

## ADR-0006: Per-tenant incident numbers via an advisory lock

**Decision.** A `next_incident_number(org)` function takes `pg_advisory_xact_lock` scoped to
that organization, then selects `MAX(number) + 1`.

**Why.** Customers expect `INC-1`, `INC-2` within their own organization. A global
`SEQUENCE` cannot do that, and would leak our total volume to every tenant. The advisory
lock serialises numbering within one tenant only — two organizations creating incidents at
the same moment never block each other — and is released automatically at commit.

**Rejected: retry on unique violation.** Correct, but turns normal concurrency into a
stream of caught exceptions, which is noise in logs and metrics forever.

**Cost.** Incident creation within a single tenant is serialised. At the rate any one
organization opens incidents, this is not a constraint.

---

## ADR-0007: Invariants belong in the database

**Decision.** CHECK constraints, unique indexes and a trigger enforce the rules that
matter, in addition to the service-layer checks.

**Why.** An invariant that only lives in a service method survives exactly until someone
writes a second code path. The database is the one place every path goes through.

Examples: lifecycle timestamps must agree with the status; a resolved incident must have
released its dedup key; an escalation target is exactly one of team or user; `audit_logs`
rejects `UPDATE` and `DELETE`.

**The one that is more than belt-and-braces:** the audit trigger. It means altering history
requires database superuser access rather than a bug in an API handler.

**Cost.** Constraint violations surface as Prisma errors that need translating. Tests that
manipulate data have to respect them — which is a feature, since it means the constraints
are real.

---

## ADR-0008: One open incident per fingerprint, via NULL semantics

**Decision.** `incidents.active_dedup_key` holds the fingerprint while the incident is
open and is cleared on resolve, under `UNIQUE (organization_id, active_dedup_key)`.

**Why.** What we want is a *partial* unique index — one open incident per fingerprint —
which Prisma cannot express in its schema language. Since NULLs do not collide in a
Postgres unique index, clearing the key on resolve gives exactly that from a plain unique
constraint, with no drift between the schema and the migration.

A CHECK constraint makes the release mandatory rather than merely customary.

**Cost.** One more column, and the coupling between resolution and key release has to be
remembered — which is what the CHECK enforces.

---

## ADR-0009: Stay on the CommonJS NestJS 11 line

**Decision.** Pin NestJS 11 rather than adopt 12.

**Why.** NestJS 12 ships as pure ESM. Adopting it means `.js` extensions on every relative
import, Jest under `--experimental-vm-modules`, and the mocking and `import.meta` friction
that comes with ESM in Jest. For this application the payoff is nil: nothing here needs
top-level `await` or native ESM interop.

That is a real trade and worth naming rather than hiding: NestJS 11 is a supported stable
major, and the risk of a fragile test suite outweighs being on the newest number.

**What would change it.** A dependency that ships ESM-only and is worth having, or Jest's
ESM support becoming unremarkable.

---

## ADR-0010: Prisma 7 with the `pg` driver adapter

**Decision.** Prisma 7, with the connection string in `prisma.config.ts` and the runtime
client constructed over an explicit `pg` pool.

**Why.** Prisma 7 moved connection configuration out of the schema and onto driver
adapters. The upside is that the pool is ours: pool size, idle timeout, connect timeout and
`statement_timeout` are set explicitly rather than inherited from a black box inside the
query engine.

`statement_timeout` is set to 15 seconds. Nothing in this application legitimately runs
longer inside a request, and a statement that does is a bug worth failing loudly.

**Cost.** Prisma 7 is newer than 6, and the CLI needs `dotenv` loaded in `prisma.config.ts`
because it no longer reads `.env` implicitly. Both are one-time setup costs.

---

## ADR-0011: No repository layer

**Decision.** Controllers call services; services use the Prisma client directly.

**Why.** Prisma's client already *is* the data-access abstraction — typed, parameterised,
mockable. A hand-written repository per model would add a layer that mostly forwards calls,
while making the query each endpoint actually runs harder to find. Where a query is complex
enough to deserve a name, it gets a method on the service.

**Cost.** Services are coupled to Prisma. Replacing the ORM would touch every service — and
in exchange, the code that runs is the code you read.

---

## ADR-0012: The rate limiter fails open

**Decision.** When Redis is unreachable, requests are allowed, loudly.

**Why.** Failing closed turns a cache outage into a total authentication outage. The
instance is already failing its readiness probe and being drained, so the exposure window
is short, and the alternative makes a partial outage total.

**Cost.** During a Redis outage there is no brute-force protection. For a system where that
outranks availability, the opposite choice is right — the point is that it is a choice,
metered and logged, rather than an accident.

---

## ADR-0013: Escalation progress is a conditional update on `(round, level)`

**Decision.** An escalation job advances the incident only via an `UPDATE` whose predicate
requires the incident to be strictly behind the rung being fired.

**Why.** BullMQ is at-least-once, and this job wakes people up at 3am. Comparing on level
alone would be wrong for policies that repeat, because round 2 starts again at level 1 —
so progress is the pair, which only ever moves forward. A replayed job matches nothing and
exits without paging anybody.

The job also re-reads the incident and stops if it has been acknowledged, resolved or
closed in the meantime. Cancelling pending jobs on acknowledgement is best-effort on top of
that, not instead of it.

---

## ADR-0014: Notification transports are out of scope

**Decision.** The bound `NotificationTransport` logs what it would send. No email, SMS or
chat provider is integrated; one is added by binding another implementation to that
token.

**Why.** A provider integration is credentials, a vendor SDK and a sandbox account. It
demonstrates nothing this project is not already showing, while the parts that do carry the
interesting failure modes — the queue, the retry policy, the dead-letter path, the
durable duplicate suppression, re-reading membership before sending so a removed employee
is not paged — are all real.

**Consequence.** Password reset and email verification tokens are logged in development so
those flows are exercisable end to end. Both log lines are unreachable in production.

**Cost.** The system cannot actually page anyone. Stated plainly in the README rather than
implied otherwise.
