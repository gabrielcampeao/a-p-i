# API reference

Interactive documentation is at `/docs` when `SWAGGER_ENABLED=true`. The machine-readable
document is at `/docs/openapi.json`, or generate it without a server:

```bash
npm run openapi:export   # writes openapi.json
```

This document covers the conventions that apply everywhere; the OpenAPI schema covers
per-endpoint request and response shapes.

---

## Conventions

| | |
| --- | --- |
| Base path | `/v1` |
| Content type | `application/json` |
| Authentication | `Authorization: Bearer <access token>` or `X-API-Key: <key>` |
| Versioning | URI (`/v1/...`). `/health/*` and `/metrics` are version-neutral infrastructure. |
| Time | ISO 8601, UTC |
| Ids | UUID v4 |

Every response carries `X-Request-Id`. Supply your own to correlate with your logs — it is
accepted if it matches `[A-Za-z0-9_-]{8,64}` and replaced otherwise, because an unbounded
header would end up in our logs and metric labels.

---

## Authentication

### Users

```http
POST /v1/auth/login
{ "email": "responder@acme.local", "password": "..." }

200 OK
{
  "accessToken": "eyJhbGci...",
  "refreshToken": "eyJhbGci...",
  "tokenType": "Bearer",
  "expiresIn": 900,
  "organizationId": "...",
  "role": "RESPONDER",
  "userId": "..."
}
```

Access tokens last 15 minutes. When one expires, rotate:

```http
POST /v1/auth/refresh
{ "refreshToken": "..." }
```

Rotation invalidates the token you presented. **Store the new one and discard the old.**
Presenting a token that has already been rotated returns 401 `REFRESH_TOKEN_REUSED` and
revokes every session in that chain — the assumption being that a copy exists somewhere it
should not.

If the account belongs to more than one organization, login returns 400
`ORGANIZATION_CONTEXT_REQUIRED` listing the available slugs; retry with
`organizationSlug`. Picking one silently would sign the user into the wrong tenant, which
is the kind of mistake only noticed after they have changed something. Refresh keeps the
organization the session was signed into.

Signing out:

```http
POST /v1/auth/logout           # ends the chain of the refresh token in the body
Authorization: Bearer <access token>
{ "refreshToken": "..." }

204 No Content
```

Only a chain belonging to the authenticated user is revoked. A malformed, expired, already
revoked or someone else's token also returns 204 and changes nothing. The access token of
the session that signed out stops working immediately. `POST /v1/auth/logout-all` ends
every session for the user.

### Invitations

Adding a member whose email has no account creates the account and returns a one-time
password. Adding one who already has an account returns `{ "status": "invited" }` and
creates a pending invitation, valid for seven days, which only that person can act on:

```http
GET    /v1/invitations               # pending invitations for the signed-in account
POST   /v1/invitations/:id/accept    # 201 { "organizationId": "..." }
DELETE /v1/invitations/:id           # decline, 204
```

Unknown, expired and other people's invitations all return 404. API keys are refused.
After accepting, sign in with the new organization's slug to get tokens for it.

### Machines

```http
POST /v1/alerts
X-API-Key: so_a1b2c3d4e5f6_...
```

API keys are accepted only on endpoints that explicitly opt in — alert ingestion, and the
incident endpoints an automation legitimately needs. Everything else returns 401
`INSUFFICIENT_SCOPE`, so a leaked ingestion key cannot wander into account management.

Scopes: `alerts:ingest`, `incidents:read`, `incidents:write`, `services:read`. Grant the
narrowest set that works.

---

## Errors

Every failure has the same shape. **Branch on `code`, never on `message`** — messages are
for humans and may be reworded.

```json
{
  "statusCode": 422,
  "code": "INCIDENT_INVALID_TRANSITION",
  "message": "Incident cannot transition from RESOLVED to INVESTIGATING",
  "requestId": "3f9a2c7e-11b4-4a6d-9c08-5d2e7a1b3c4f",
  "details": { "from": "RESOLVED", "to": "INVESTIGATING", "allowed": ["CLOSED"] }
}
```

`details` is present when there is something actionable to say — which field failed
validation, which transitions would have been legal, which permission was missing.

### Catalogue

**401 Unauthorized**

| Code | Meaning |
| --- | --- |
| `UNAUTHENTICATED` | No credentials supplied |
| `INVALID_CREDENTIALS` | Email or password wrong (deliberately not saying which) |
| `TOKEN_EXPIRED` | Refresh and retry |
| `TOKEN_INVALID` | Malformed, wrong type, or wrong signing key |
| `REFRESH_TOKEN_REUSED` | A rotated token was replayed; the session chain is revoked |
| `SESSION_REVOKED` | Logged out, password changed, or session burned |
| `NOT_A_MEMBER` | No longer a member of the organization |
| `INSUFFICIENT_SCOPE` | An API key was used where a user session is required |

**403 Forbidden**

| Code | Meaning |
| --- | --- |
| `INSUFFICIENT_ROLE` | Role lacks the permission; `details.missing` lists it |
| `INSUFFICIENT_SCOPE` | API key lacks the scope |
| `FORBIDDEN` | Generic refusal |

**404 Not Found** — `RESOURCE_NOT_FOUND`. Also returned for a resource that exists in
another organization. That is deliberate: a 403 would confirm the id is real.

**409 Conflict**

| Code | Meaning |
| --- | --- |
| `RESOURCE_CONFLICT` | Unique constraint, e.g. a duplicate service key |
| `CONCURRENT_MODIFICATION` | Someone else changed it; reload and retry |
| `INCIDENT_ALREADY_ACKNOWLEDGED` | Somebody is already on it |
| `IDEMPOTENCY_IN_PROGRESS` | The original request is still running; retry shortly |
| `POSTMORTEM_IMMUTABLE` | Published; revert to draft first |
| `RUNBOOK_VERSION_IMMUTABLE` | Published versions cannot be modified |
| `EMAIL_ALREADY_REGISTERED`, `ORGANIZATION_SLUG_TAKEN` | Registration conflicts |

**422 Unprocessable Entity**

| Code | Meaning |
| --- | --- |
| `INCIDENT_INVALID_TRANSITION` | Not a legal move; `details.allowed` lists what is |
| `INCIDENT_NOT_RESOLVED` | A postmortem needs a finished incident |
| `IDEMPOTENCY_KEY_REUSED` | Same key, different body |
| `ESCALATION_POLICY_INVALID` | Malformed ladder |
| `LAST_OWNER` | An organization must keep at least one owner |

**400 / 413 / 429 / 503** — `VALIDATION_FAILED`, `IDEMPOTENCY_KEY_INVALID`, `UNSAFE_URL`,
`PAYLOAD_TOO_LARGE`, `RATE_LIMIT_EXCEEDED`, `SERVICE_UNAVAILABLE`.

**500** — always `INTERNAL_ERROR` with no detail. The detail is in our logs, keyed by the
`requestId` in the response.

---

## Idempotency

Supported on `POST /v1/incidents` and `POST /v1/alerts`.

```http
POST /v1/incidents
Idempotency-Key: 9f8e7d6c-5b4a-4938-8271-0a1b2c3d4e5f
```

| Situation | Result |
| --- | --- |
| First request | Processed normally |
| Repeat, same body | Original response, plus `Idempotent-Replay: true` |
| Repeat, different body | 422 `IDEMPOTENCY_KEY_REUSED` |
| Repeat while the original is running | 409 `IDEMPOTENCY_IN_PROGRESS` — retry shortly |
| Repeat after 24 hours | Treated as a new request |
| Original failed | Key is released; retry works |

Keys are 16–128 characters of `[A-Za-z0-9_.:-]`; a UUID is a good choice. They are scoped
to the organization *and* the endpoint, so the same key on a different operation is a
different record.

Key order in the body does not matter — the request hash is computed over canonicalised
JSON.

Alert ingestion is additionally deduplicated on its own terms: see
[Deduplication](#alert-deduplication).

---

## Pagination

Cursor-based, on every collection.

```http
GET /v1/incidents?limit=25&order=desc

{
  "data": [ ... ],
  "nextCursor": "MjAyNi0wMy0wMVQxMjowMDowMC4wMDBafGExYjJjM2Q0",
  "hasMore": true
}
```

Pass `nextCursor` back as `?cursor=`. When `hasMore` is false, `nextCursor` is null and you
have reached the end.

```bash
cursor=""
while :; do
  page=$(curl -s "$API/v1/incidents?limit=100&cursor=$cursor" -H "authorization: Bearer $TOKEN")
  echo "$page" | jq -c '.data[]'
  [ "$(echo "$page" | jq -r '.hasMore')" = "true" ] || break
  cursor=$(echo "$page" | jq -r '.nextCursor')
done
```

Cursors are opaque — do not construct or parse them. `limit` is 1–100, default 25; `order`
is `asc` or `desc` on creation time, default `desc`.

There is no total count and no jump-to-page. Both require `OFFSET`, which on a feed that
changes while you read it produces duplicates and gaps. See
[ADR-0005](DECISIONS.md#adr-0005-keyset-pagination-not-offset).

---

## Rate limits

| Policy | Default | Window | Keyed by |
| --- | --- | --- | --- |
| Login / register | 10 | 5 min | IP + email |
| Password reset | 5 | 15 min | IP + email |
| Alert ingestion | 600 | 1 min | API key |
| Everything else | 300 | 1 min | Principal |

```
RateLimit-Limit: 300
RateLimit-Remaining: 287
RateLimit-Reset: 42          # seconds
Retry-After: 17              # on 429 only
```

---

## Incidents

### Lifecycle

```
  TRIGGERED ──▶ INVESTIGATING ──▶ IDENTIFIED ──▶ MITIGATING ──▶ RESOLVED ──▶ CLOSED
                      ▲                 │              │             │
                      └─────────────────┘              │             │
                                        └──────────────┘             │
                     any active state may resolve directly ──────────┘
```

Backward moves within the active phase are allowed — a failed mitigation genuinely returns
to `IDENTIFIED`. Reopening a resolved incident is not: a condition that recurs is a new
incident, which keeps MTTR honest and leaves the old timeline finished.

An illegal transition returns 422 with `details.allowed`, so you never have to read our
source to find out what to do instead.

### Concurrency

Every incident carries a `version`. Pass the one you read as `expectedVersion` and the
write is rejected with 409 `CONCURRENT_MODIFICATION` if anyone else changed it since.

```http
PATCH /v1/incidents/{id}
{ "status": "MITIGATING", "expectedVersion": 3 }
```

Omitting it is allowed — a one-off correction should not require a read first — but during
an incident, two responders editing the same record is the normal case, not the exception.

### Acknowledgement

`POST /v1/incidents/{id}/acknowledge` stops the escalation ladder, records the responder,
and moves `TRIGGERED` to `INVESTIGATING`. Acknowledging twice returns 409 rather than
silently succeeding, because the second responder needs to know somebody is already on it.

---

## Alert ingestion

```http
POST /v1/alerts
X-API-Key: so_...

{
  "source": "prometheus",
  "externalId": "alert-991",
  "serviceKey": "api-gateway",
  "severity": "SEV1",
  "title": "HTTP 5xx rate above 2% for 5 minutes",
  "labels": { "alertname": "GatewayErrorRate", "env": "production" }
}

202 Accepted
{ "alertId": "...", "incidentId": "...", "outcome": "created" }
```

`serviceId` or `serviceKey` — integrations usually know services by key.

### Alert deduplication

| `outcome` | Meaning |
| --- | --- |
| `created` | A new condition; an incident was opened |
| `deduplicated` | Joined the open incident for the same condition |
| `duplicate` | This exact delivery was already ingested; nothing changed |

Two independent mechanisms, because monitoring systems fail in two unrelated ways:

- **`externalId`** catches transport replay — the identical delivery arriving twice because
  our response was slow. Send it if your system has a stable id; it makes ingestion safe
  for at-least-once senders.
- **`fingerprint`** catches condition repetition — "disk still full", every thirty seconds
  for an hour. Repeats sharing a fingerprint join the same open incident.

Omit `fingerprint` and one is derived from the service, source and labels. The title is
deliberately excluded: monitoring tools decorate titles with current values
(`latency 812ms`) that change on every evaluation, which would make every repeat look like
a new problem.

Resolving the incident releases the fingerprint, so a later recurrence opens a fresh one.

---

## Webhooks

Subscribe to `incident.created`, `incident.updated`, `incident.acknowledged`,
`incident.escalated`, `incident.resolved`, `incident.closed`, `alert.created`,
`postmortem.published`.

```http
POST /v1/webhooks
{ "url": "https://hooks.example.com/sentinelops", "events": ["incident.created"] }

201 Created
{ "id": "...", "url": "...", "secret": "whsec_...", "events": [...] }
```

**The secret is returned once.** It is encrypted at rest and no later response will include
it. Lost it? `POST /v1/webhooks/{id}/rotate-secret`.

URLs that resolve to private, loopback or link-local addresses are rejected with
`UNSAFE_URL`.

### Verifying a delivery

```
POST /your/endpoint
X-SentinelOps-Signature: v1,t=1772000000,s=<hex>
X-SentinelOps-Timestamp: 1772000000
X-SentinelOps-Event-Id:  <uuid>
X-SentinelOps-Event:     incident.created
X-SentinelOps-Delivery-Id: <uuid>
X-SentinelOps-Attempt:   1
```

```json
{
  "id": "<event id>",
  "type": "incident.created",
  "createdAt": "2026-03-01T12:00:00.000Z",
  "organizationId": "...",
  "data": { "id": "...", "number": 42, "severity": "SEV1", "status": "TRIGGERED" }
}
```

Verify over the **raw body**, before any JSON parsing:

```js
const crypto = require('node:crypto');

function verify(rawBody, headers, secret) {
  const [scheme, t, s] = headers['x-sentinelops-signature'].split(',');
  if (scheme !== 'v1') return false;              // unknown scheme: fail closed

  const timestamp = Number(t.slice(2));
  if (Math.abs(Date.now() / 1000 - timestamp) > 300) return false;   // replay window

  const eventId = headers['x-sentinelops-event-id'];
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`v1:${timestamp}:${eventId}:${rawBody}`, 'utf8')
    .digest();

  const presented = Buffer.from(s.slice(2), 'hex');
  return (
    presented.length === expected.length && crypto.timingSafeEqual(presented, expected)
  );
}
```

Also **deduplicate on `X-SentinelOps-Event-Id`**. Delivery is at-least-once, so the same
event id genuinely does arrive twice sometimes.

### Delivery behaviour

| Your response | What we do |
| --- | --- |
| 2xx | Delivered |
| 5xx, 408, 429 | Retried with exponential backoff, up to 6 attempts |
| Other 4xx | Not retried — you understood us and refused |
| Timeout (5s) | Retried |

Consecutive failures past the threshold auto-disable the endpoint. Re-enable it by setting
`status` back to `ACTIVE`, which also clears the failure counter.

Inspect attempts at `GET /v1/webhooks/{id}/deliveries`.

---

## Health and metrics

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /health/live` | none | Process liveness. Touches nothing external. |
| `GET /health/ready` | none | 200 when Postgres and Redis answer, 503 otherwise |
| `GET /metrics` | optional bearer | Prometheus exposition |

Point your liveness probe at `/health/live` and your readiness probe at `/health/ready`. A
liveness probe that checks the database turns a brief database blip into a rolling restart
of every instance.
