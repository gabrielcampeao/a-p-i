# Security

## Threat model

What this system holds that is worth stealing:

- **Incident data** — an outage timeline reveals what is broken, when, and often why. For
  a competitor or an attacker, an organization's incident feed is reconnaissance.
- **Credentials** — password hashes, refresh tokens, API keys and webhook signing secrets.
- **The audit trail** — worth *altering* rather than reading, to hide an intrusion.
- **The network the API sits in** — the webhook feature exists to fetch customer-supplied
  URLs, which makes this application a natural SSRF pivot.

Who we defend against:

| Actor | Capability |
| --- | --- |
| Anonymous | Can reach every public endpoint and guess ids |
| A legitimate user of tenant B | Has a valid token and knows ids from tenant A |
| A low-privilege member | Has a valid token and wants more authority |
| A leaked machine credential | Has an API key with some scope |
| Someone with a stolen refresh token | Has a token that is also still held by its owner |
| Someone with read access to a database dump | Has ciphertext and hashes |

Explicitly out of scope: a compromised host, a malicious operator with database superuser
access, and denial of service beyond per-caller rate limiting.

---

## Authentication

### Passwords

Argon2id at the OWASP baseline — 19 MiB of memory, 2 iterations, 1 degree of parallelism —
with a per-password salt. Memory-hard is the point: it is what makes GPU cracking
uneconomical, which bcrypt no longer achieves.

Policy is length over composition. NIST SP 800-63B deprecated forced symbol-and-digit
mixes because they produce `Password1!` and a sticky note. Twelve characters minimum, 128
maximum — the ceiling is a denial-of-service guard, since Argon2 cost scales with input and
unbounded input is a free CPU-burning primitive.

### Account enumeration

Both places where it would leak are closed:

- **Login.** A nonexistent account still verifies the submitted password against a real
  precomputed Argon2 hash, so the response takes the same time. A unit test asserts that
  this path does measurable work — if the dummy hash were malformed, `verify` would fail
  instantly and the side channel this exists to close would be wide open.
- **Password reset.** Always returns 202, whether or not the address is registered.

### Tokens

| | Access | Refresh |
| --- | --- | --- |
| Format | JWT, HS256 | JWT, HS256 |
| Key | `JWT_SECRET` | `JWT_REFRESH_SECRET` (must differ) |
| Lifetime | 15 minutes | 30 days |
| Carries | user, org, role, session | user, session, family |
| Stored server-side | no | SHA-256 of the token |

Three things make this safe rather than merely conventional:

**The algorithm is pinned.** `algorithms: ['HS256']` on verification closes the `alg: none`
and RS256-to-HS256 confusion families. Without it, the library trusts the token's own
header — which is attacker-controlled.

**The two token types cannot be confused.** Different signing keys *and* a checked `typ`
claim. Either alone would stop a refresh token being replayed as an access token; having
both means a mistake in one does not become a vulnerability.

**The role in the token is not trusted.** Authentication re-reads the membership on every
request. A demotion or removal takes effect on the very next call rather than lingering for
the remainder of the token's lifetime.

### Refresh-token rotation and reuse detection

Each login starts a session *family*. Each refresh marks the current row rotated and
appends a child:

```
  login ──▶ [session A] ──rotate──▶ [session B] ──rotate──▶ [session C]
             rotated                 rotated                 current
                │
                └── presenting A again means a copy exists somewhere it should not
                    ⇒ revoke A, B and C
```

We cannot tell which holder is the thief, so neither is allowed to continue and the user
re-authenticates. That is the intended behaviour, not collateral damage.

The detector is the conditional `UPDATE`, not the read that precedes it:

```sql
UPDATE sessions SET rotated_at = now()
 WHERE id = $1 AND rotated_at IS NULL AND revoked_at IS NULL
```

Two concurrent refreshes with the same token both pass a read; exactly one wins this
update. The loser is treated as replay, which is correct.

A validly signed token whose session row no longer exists is treated the same way — the
only way to hold one is to have captured it.

### Immediate revocation without a blocklist

`users.tokens_valid_from` is moved forward on password reset and on "sign out everywhere".
Any access token whose `iat` predates it is rejected. This gives immediate revocation
without maintaining a token blocklist that every request would have to consult.

---

## Authorization

A permission matrix, in one file: [`src/auth/rbac/permissions.ts`](../src/auth/rbac/permissions.ts).

```
  VIEWER      ⊂  RESPONDER  ⊂  ADMIN  ⊂  OWNER
  read-only      + work        + manage   + manage
                   incidents     config     people
```

Controllers declare what they need (`@RequirePermissions(Permission.IncidentResolve)`); the
role-to-permission mapping lives nowhere else. Scattered `if (user.role !== 'ADMIN')`
checks are how authorization drifts — someone adds an endpoint, copies the check from a
neighbour, and the neighbour turns out to have been wrong.

Unit tests assert the *properties* rather than restating the table: that roles nest
strictly, that every declared permission is reachable, that no API key scope grants
anything a RESPONDER lacks.

**Deny by default.** `AuthenticationGuard` and `PermissionsGuard` are registered globally.
A new controller is protected the moment it is written; opting out takes an explicit
`@Public()`. An E2E test asserts every domain route answers 401 to an anonymous caller — so
the day that stops being true, a test fails.

### Privilege escalation

Three rules, enforced in `OrganizationsService`:

- Nobody may grant a role above their own.
- Nobody may modify or remove a member who outranks them — an ADMIN cannot demote an OWNER.
- The last OWNER cannot be demoted or removed; an organization with no owner is
  unadministrable and unrecoverable.

ADMIN deliberately cannot manage members. An operator manages services; an owner manages
people.

---

## Tenant isolation

The single rule: **the tenant comes from the verified principal, never from the request.**

No endpoint accepts an organization id as a parameter — there is deliberately no
`GET /organizations/:id`. `@CurrentOrg()` reads it from the authenticated principal, and
every service method takes it and puts it in the `WHERE` clause. There is no code path
that reaches a row by id alone.

**Foreign resources return 404, never 403.** A 403 confirms the id is real, which turns
the API into an enumeration oracle — slower than a listing endpoint, and just as effective.

**Referenced ids are checked too.** Assigning an incident to a user, attaching a service to
a team, naming an escalation target: each verifies the referenced row belongs to the
caller's tenant. The foreign key alone would happily allow a cross-tenant reference, and
an escalation policy naming a stranger would page them about another company's outage.

`test/e2e/tenant-isolation.spec.ts` enumerates everything one organization owns and points
a second organization at every id, on every endpoint that accepts one.

---

## API keys

```
  so_a1b2c3d4e5f6_<43 characters of base64url>
  └── public prefix ──┘└────── secret ────────┘
```

The prefix is stored in the clear and indexed, so authentication is one indexed read
rather than hashing a candidate against every key in the table. Only a SHA-256 digest of
the full key is stored, so a database dump does not hand out working credentials. The raw
key is returned exactly once.

SHA-256 rather than Argon2 is deliberate, and it is not the same trade-off as passwords: an
API key is 256 bits of our own randomness, so there is no dictionary to run against it, and
ingestion authenticates on every alert — a deliberately slow KDF would turn the hot path
into a CPU bottleneck.

Machine credentials are **rejected everywhere by default**. Only routes carrying
`@AllowApiKey()` accept one, so a leaked ingestion key cannot wander into account
management. Scopes are narrower still: an `alerts:ingest` key can create noise and nothing
else.

---

## SSRF

The webhook feature exists to fetch URLs the customer chose, which makes this the most
exposed surface in the codebase.

Hostname checks alone are useless. An attacker controls DNS for their own domain and points
`evil.example.com` at `169.254.169.254`. So:

1. **Protocol** must be `http:` or `https:`. Embedded credentials are refused.
2. **Hostname** is checked against an infrastructure list (`localhost`, `*.internal`,
   `metadata.google.internal`, …) before any lookup happens.
3. **Every resolved address** is checked, not just the first. `dns.lookup` is called with
   `all: true` — round-robin DNS returning one public and one private address must not
   pass, because which one we would connect to is not ours to decide.
4. **The connection is pinned** to the address that was validated, via a custom `lookup`
   passed to the request. A second DNS query would let the attacker answer "public" for the
   check and "metadata" for the connection — classic DNS rebinding.
5. **Redirects are not followed.** A 302 is an attacker-controlled second URL, and
   re-validating it correctly is harder than refusing.
6. **Responses are capped** at 8 KiB, so a misbehaving endpoint cannot fill the database.

Blocked ranges include loopback, RFC 1918 private space, link-local (169.254/16, which is
where cloud metadata lives), carrier-grade NAT, multicast, reserved space, and the IPv6
equivalents — including IPv4-mapped forms like `::ffff:127.0.0.1`, which are a standard way
to smuggle a blocked IPv4 address past a naive IPv6 check.

`ALLOW_PRIVATE_WEBHOOK_TARGETS` exists so a local webhook receiver works during
development. The configuration schema **refuses to start in production** with it enabled.

---

## Webhook signatures

```
  X-SentinelOps-Signature: v1,t=1772000000,s=<hmac-sha256 hex>

  signed material:  v1:<timestamp>:<eventId>:<raw body>
```

Signing the body alone would let anyone who captured one delivery replay it forever.
Binding the timestamp and event id into the signed material means a captured request is
valid only inside a five-minute window, and only once — the receiver rejects an event id it
has already processed.

Comparison is constant time. A byte-by-byte compare that returns early leaks how much of a
forged signature was correct, which is enough to forge the rest one byte at a time.

The `v1` prefix exists so a future scheme can roll out without receivers having to guess
which format they are looking at. An unknown scheme fails closed.

Endpoint secrets are encrypted at rest with AES-256-GCM under a key derived from
`WEBHOOK_SIGNING_SECRET` via HKDF with a purpose string. The purpose binding matters:
without it, ciphertext from one feature could be decrypted by another, turning any
decrypting endpoint into an oracle for all of them.

---

## Rate limiting

Redis sorted sets, sliding window, one atomic Lua script. A fixed-window counter is cheaper
and lets a caller spend the whole budget in the last millisecond of one window and again in
the first of the next — twice the intended rate across a boundary, which matters for a
login endpoint.

Buckets:

| Policy | Keyed by |
| --- | --- |
| `login`, `passwordReset` | IP **and** a hash of the submitted email |
| `alertIngest` | API key id |
| `global` | Principal (user or key), falling back to IP |

Login is keyed on both IP and email deliberately. By email alone, an attacker could lock a
victim out by spending their budget. By IP alone, a distributed spray gets a fresh budget
per source address. The email is hashed so an address never lands in a Redis key, where it
would show up in `SCAN` output and slow logs.

### The limiter fails open

If Redis is unreachable, requests are allowed, an error is logged, and
`sentinelops_rate_limited_total` stops moving.

This is a deliberate trade-off. Failing closed would convert a cache outage into a total
authentication outage, which is the larger incident — and the instance is already failing
its readiness probe and being drained. The alternative is defensible for a system where
brute-force resistance outranks availability; that is not this one, and the choice is
metered and logged rather than silent.

---

## Input handling

**Mass assignment.** The global `ValidationPipe` runs with `whitelist` and
`forbidNonWhitelisted`, so a body may only contain properties the DTO declares. Anything
else is a 400 rather than being quietly stripped. Failing loudly tells an integrator they
are sending something we ignore — and tells us when someone is probing for a field that
used to exist.

**Prototype pollution.** `forbidUnknownValues` refuses a body carrying `__proto__` or
`constructor` rather than merging it into an object.

**SQL injection.** Every query goes through Prisma's parameterised client. The three raw
queries in the codebase (`SELECT 1`, `next_incident_number($1)`, the outbox claim) use
tagged templates, which parameterise. There is no string concatenation into SQL anywhere.

**Command injection.** Nothing in this application executes a shell. Runbook `command`
fields are reference text shown to a responder and are never run — a platform that executes
operator-supplied shell commands is a remote code execution feature.

**Payload size** is capped at 256 KiB, well below the Express default. An oversized or
malformed body is rejected by the parser and mapped to a proper 413 or 400 rather than
surfacing as an opaque 500.

**Log injection.** Client-supplied request ids must match `[A-Za-z0-9_-]{8,64}` or they are
replaced. An unbounded header would end up in logs, metric labels and error bodies.

---

## Secrets and disclosure

| Value | Handling |
| --- | --- |
| Passwords | Argon2id, never logged, never returned |
| Refresh tokens | SHA-256 stored, raw value only in the response that mints it |
| API keys | SHA-256 stored, returned once |
| Webhook secrets | AES-256-GCM at rest, returned once, excluded from every serialisation |
| JWT keys | Environment only, length-validated, placeholder-checked in production |
| Database URL | Environment only, never in an error body |

The webhook service has a single `toPublic` mapper, and it is the only serialisation that
leaves the service. A field added to the model cannot leak through a controller by accident.

**Error responses** carry a status, a stable `code`, a human message and the request id —
nothing else. Anything that is not a deliberate `AppError` is reported as an opaque 500,
because we cannot vouch for what its message contains. Stack traces go to the log, where
they are useful, not to the caller.

**Logs** use explicit pino serialisers — an allow-list, so a field that is not named cannot
be emitted — plus a redaction list covering authorization headers, cookies, tokens and
secrets.

**Dead-letter payloads** are redacted on the way in. A DLQ is read by operators during an
incident and often pasted into a chat channel.

---

## Operator surfaces

`GET /metrics` and `/docs` are infrastructure, not customer API, and each is guarded by its
own bearer token (`METRICS_TOKEN`, `DOCS_TOKEN`). Three properties matter:

- **Fail closed at configuration.** With `NODE_ENV=production`, enabling either surface
  without its token stops the process from starting. Leaving the protection optional was
  the original defect: a deployment that set only the variables the README marked as
  required came up with both surfaces publicly readable.
- **Fail closed at the code.** The metrics handler and `setupSwagger` each refuse to serve
  in production with no token configured, so a future change to the configuration schema
  cannot quietly republish them.
- **Separate credentials.** A scrape token handed to a monitoring system does not also
  unlock the API schema, and neither may reuse a signing secret.

`/metrics` is served as `text/plain; version=0.0.4` with `nosniff`. Prometheus exposition
does not escape `<` or `>`, so declaring the response as HTML — which is what Express does
for a bare string return — made a metric label a potential HTML sink. The content type now
comes from the prom-client registry itself.

## Metric cardinality as an availability control

Every distinct label value is a time series held in the process for its lifetime, so a
user-controlled label is an unbounded memory allocation with extra steps. The alert
`source` is free text from the ingestion endpoint; it is normalised to a fixed set before
it reaches a label, with everything unrecognised collapsing to `other`. The original value
is still persisted on `alerts.source`, so nothing is lost for querying.

## Review findings

A review pass over the finished code found four defects, all fixed and covered by tests.

**API key parsing rejected most valid keys.** `rawKey.split('_')` expected exactly three
parts, but the secret half is base64url, which legitimately contains underscores. Roughly
half of all generated keys would have failed authentication, and the failure would have
looked like "the key is wrong" rather than like a bug. Parsing now splits on the first two
separators only. *Not a vulnerability — it failed closed — but a correctness defect in the
authentication path, which is where they matter most.* Covered by
`test/unit/api-key-format.spec.ts`.

**Incident updates used a relation operation with `updateMany`.** Reassigning an incident
built `{ assignee: { connect: ... } }` and passed it to `updateMany`, which does not
support relation operations and would have failed at runtime. The scalar foreign key is now
set directly.

**Oversized bodies surfaced as 500.** body-parser throws a plain `Error` carrying a status
rather than an `HttpException`, so it fell through to the generic handler. It is now mapped
to 413 `PAYLOAD_TOO_LARGE`, with malformed JSON mapped to 400 — and deliberately not using
the parser's own message, which can echo body content back to the caller.

**An unreachable `catch` around cursor decoding.** `Buffer.from(…, 'base64url')` does not
throw on invalid input; it ignores characters outside the alphabet. The branch was removed
rather than covered by a test that could never fail.

### Reviewed and found sound

IDOR (404 everywhere, verified per endpoint by E2E tests) · broken access control
(deny-by-default, permission matrix) · SQL injection (parameterised throughout) · command
injection (no shell execution) · SSRF (validate-and-pin) · JWT handling (pinned algorithm,
distinct keys, `typ` claim) · refresh reuse (conditional update, family revocation) ·
credential leakage (single serialisation boundary per resource) · race conditions
(unique-index arbitration, advisory locks, optimistic concurrency) · idempotency
(database-arbitrated, concurrency tested) · webhook replay (timestamp and event id in the
signed material) · privilege escalation (rank checks, last-owner protection) · rate-limit
bypass (atomic Lua, per-principal keys) · mass assignment (`forbidNonWhitelisted`) ·
prototype pollution (`forbidUnknownValues`).

XSS and CSRF are largely out of scope: this is a JSON API with no cookie authentication and
no server-rendered HTML. A restrictive CSP and `nosniff` are set regardless, so that a
payload which does end up rendered somewhere downstream is inert.

---

## Reporting

For a real deployment this section would name a security contact and a disclosure process.
This is a portfolio project; open an issue.
