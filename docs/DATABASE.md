# Database

PostgreSQL 16. 28 tables and 16 enums, managed with Prisma Migrate. The schema is
[`prisma/schema.prisma`](../prisma/schema.prisma); the migrations are the source of truth
for what is actually in a database.

---

## Tenancy

Shared database, shared schema, `organization_id` on every table holding customer data.

Users are the one deliberate exception — a person is global (email is globally unique) and
joins an organization through `Membership`. That is what lets one account belong to several
organizations, which consultancies and contractors genuinely need.

Every index supporting a list query leads with `organization_id`, so the planner is never
tempted into a cross-tenant scan, and a query that forgets the tenant predicate is slow
enough to notice rather than quietly wrong.

**Rejected: row-level security.** Postgres RLS would enforce tenancy at the database, which
is stronger than a `WHERE` clause. It also requires every connection to carry the tenant as
a session variable, which fights with connection pooling, and it makes the boundary
invisible in the application code where people actually read it. The `WHERE` clause is
enforced by a single convention — every service method takes `organizationId` as an
argument — and verified by an E2E suite that attacks it from a second tenant. RLS would be
the right answer for a compliance regime that demands it.

---

## Entities

```
Organization
├── Membership ──── User ──── Session                (refresh token chain, per organization)
├── Invitation ───── User                             (pending consent to join)
├── NotificationDelivery                              (durable duplicate suppression)
│                      ├───── PasswordResetToken
│                      └───── EmailVerificationToken
├── Team ─────────── TeamMember
├── EscalationPolicy
│   └── EscalationLevel
│       └── EscalationTarget                          (exactly one of team | user)
├── Service ─────────────────── Incident
│                                 ├── IncidentTimelineEvent
│                                 ├── IncidentResponder
│                                 ├── Alert
│                                 └── Postmortem      (0..1)
├── Runbook ──────── RunbookVersion                   (published versions immutable)
├── Webhook ──────── WebhookDelivery
├── ApiKey
├── AuditLog                                          (append-only)
├── IdempotencyKey
├── OutboxEvent
└── FailedJob                                         (dead letters)
```

### Notable columns

| Table | Column | Why it exists |
| --- | --- | --- |
| `users` | `tokens_valid_from` | Invalidates access tokens already in circulation, with no blocklist |
| `sessions` | `family`, `parent_session_id`, `rotated_at` | The rotation chain that makes reuse detectable |
| `sessions` | `organization_id` | The organization the chain was signed into; refresh keeps it |
| `invitations` | `organization_id`, `user_id`, `expires_at` | An offer an existing account must accept |
| `notification_deliveries` | `dedupe_key` (unique), `status`, `claimed_at` | Claimed before a page is sent, so a retried or re-enqueued job cannot send it twice; purged after 30 days |
| `incidents` | `number` | Per-tenant sequence, rendered as `INC-42` |
| `incidents` | `active_dedup_key` | Fingerprint held while open; see below |
| `incidents` | `version` | Optimistic concurrency |
| `incidents` | `escalation_level`, `escalation_round` | Progress through the ladder; only ever moves forward |
| `webhooks` | `secret_cipher` | AES-256-GCM, `v1.<iv>.<tag>.<ciphertext>` |
| `api_keys` | `prefix`, `key_hash` | Public lookup handle, private verifier |
| `outbox_events` | `published_at`, `attempts` | Relay bookkeeping |
| `failed_jobs` | `payload` | Stored **redacted** |

---

## Invariants enforced in the database

Everything here is in
[`20260101000100_domain_invariants`](../prisma/migrations/20260101000100_domain_invariants/migration.sql).
An invariant that only lives in a service method survives exactly until someone writes a
second code path.

### One open incident per fingerprint

```sql
UNIQUE (organization_id, active_dedup_key)
CHECK (status NOT IN ('RESOLVED','CLOSED') OR active_dedup_key IS NULL)
```

What we want is a *partial* unique index. NULLs do not collide in a Postgres unique index,
so clearing the key on resolve gives partial uniqueness from a plain constraint — and
unlike a partial index, it is representable in the Prisma schema, so the schema and the
database cannot drift. The CHECK makes releasing the key mandatory rather than customary.

This constraint is also the *arbiter* for concurrent alert ingestion: the fast-path read
finds the open incident, and when two alerts race, the loser catches the violation and
joins the winner's incident.

### Lifecycle coherence

```sql
CHECK ((status IN ('RESOLVED','CLOSED')) = (resolved_at IS NOT NULL))
CHECK ((status =  'CLOSED')              = (closed_at   IS NOT NULL))
CHECK (acknowledged_at >= triggered_at AND resolved_at >= triggered_at
       AND closed_at >= resolved_at)
```

MTTA and MTTR are computed from these timestamps. Tying them to the status means an
incorrect transition fails at the database rather than producing statistics that are
quietly wrong.

### Per-tenant incident numbering

```sql
CREATE FUNCTION next_incident_number(org uuid) RETURNS integer AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('incident_number:' || org::text, 0));
  RETURN (SELECT COALESCE(MAX(number), 0) + 1 FROM incidents WHERE organization_id = org);
END;
$$ LANGUAGE plpgsql;
```

The lock is scoped to one organization and released at commit, so two tenants numbering
concurrently never block each other. A global `SEQUENCE` cannot produce per-tenant numbers
and would leak total volume to every customer.

### Append-only audit log

```sql
CREATE TRIGGER audit_logs_immutable
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION reject_audit_log_mutation();
```

The trail is worth nothing if the application that writes it can also rewrite it. Altering
history now requires database superuser access rather than a bug in an API handler. (The
test helper truncates with `TRUNCATE`, which is DDL and not intercepted by a row-level
trigger — which is exactly why the trigger is not a substitute for restricting who can
reach the database.)

### Others

- `escalation_targets` — exactly one of `team_id` / `user_id`, matching `type`.
- `users.email = lower(email)` — makes the unique index genuinely case-insensitive, so
  `Alice@corp` and `alice@corp` cannot both register.
- `organizations.slug` — matches the DNS-label pattern.
- `runbook_versions.steps` — must be a JSON array.
- `webhooks.events` and `api_keys.scopes` — non-empty.
- `sessions` and `idempotency_keys` — expiry must be after creation.

---

## Indexes

Built from the queries that actually run, not from guesses.

| Index | Serves |
| --- | --- |
| `incidents (organization_id, created_at, id)` | The default feed and its cursor |
| `incidents (organization_id, status, severity, created_at)` | Filtered dashboards, the active-incident gauge |
| `incidents (organization_id, service_id, created_at)` | Per-service history |
| `incidents (organization_id, assignee_id, created_at)` | "My incidents" |
| `alerts (organization_id, fingerprint, received_at)` | Deduplication lookup |
| `alerts (organization_id, received_at, id)` | The alert feed |
| `incident_timeline_events (incident_id, created_at, id)` | Timeline paging |
| `audit_logs (organization_id, action, created_at)` | Filtered audit queries |
| `sessions (token_hash)` unique | Refresh lookup |
| `sessions (family)` | Revoking a chain |
| `sessions (expires_at)` | The purge sweep |
| `outbox_events (published_at, occurred_at)` | The relay's claim query |

The `(organization_id, created_at, id)` shape is the keyset pagination index: the same
three columns the cursor orders by, so a page is a range scan regardless of how deep it is.

---

## Migrations

```bash
npx prisma migrate dev --name what_changed   # develop: generate and apply
npx prisma migrate deploy                    # deploy: apply, idempotent
npx prisma migrate status                    # what is applied where
npm run db:reset                             # drop, re-migrate, re-seed (local only)
```

Four migrations ship:

1. **`20260101000000_init`** — tables, enums, foreign keys, indexes. Generated with
   `prisma migrate diff --from-empty`, which needs no database connection.
2. **`20260101000100_domain_invariants`** — the CHECK constraints, the numbering function
   and the audit trigger. Hand-written, because Prisma's schema language cannot express
   any of them.
3. **`20260915000000_session_organization_and_invitations`** — `sessions.organization_id`
   and the `invitations` table, from the 2026-09 remediation review. The column is nullable:
   rows that predate it are pinned on their next refresh when the user has exactly one
   membership, and otherwise have to sign in again.
4. **`20260916000000_notification_deliveries`** — durable notification duplicate
   suppression, with CHECKs tying `sent_at` to the `SENT` status.

CI applies the migrations to an empty database and then runs
`prisma migrate diff --from-config-datasource --to-schema prisma/schema.prisma --exit-code`,
so a schema change committed without its migration fails the build.

Prisma does not introspect CHECK constraints, functions or triggers, so the second
migration causes no drift.

`migrate deploy` is the release step. It is idempotent and safe to run on every deploy;
running it as a separate step rather than at application start means N instances rolling
out do not race each other to migrate.

---

## Seed

```bash
npm run db:seed
```

Builds **Acme Engineering**: five users across four roles, three teams, two escalation
policies, six services, five incidents spread across the lifecycle, five alerts including
a deduplicated repeat, two runbooks (one with `v1` published, `v2` published and `v3`
draft), a published postmortem, an audit trail, a demo API key and one unpublished outbox
event so the relay has something to do on first start.

INC-2 is deliberately left unacknowledged, so the escalation worker picks it up within a
minute of seeding and the background machinery is visible rather than merely described.

The seed deletes and rebuilds the demo organization, so it is safe to re-run. It refuses to
run with `NODE_ENV=production`.

---

## Operational notes

**Connection pool.** 15 connections per instance, set explicitly on the `pg` adapter, with
a 15-second `statement_timeout`. Postgres handles far fewer concurrent connections well
than people assume; raise it with evidence, and put PgBouncer in front before going much
above this.

**Soft deletion** is used in exactly one place: `services.archived_at`. It earns its keep
there because incidents and alerts reference services with a `RESTRICT` foreign key, so a
hard delete would either orphan history or be refused outright once any incident exists.
Everywhere else, delete means delete — a soft-delete column on every table is a filter
somebody will eventually forget, and that forgetting is a data leak.

**Growth.** `alerts` and `incident_timeline_events` grow fastest and would be the first
candidates for monthly partitioning; both are append-heavy and queried by recency, which is
the ideal shape for it. Everything else stays small.
