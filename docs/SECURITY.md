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

Closed:

- **Login.** A nonexistent account still verifies the submitted password against a real
  precomputed Argon2 hash, so the response takes the same time. A unit test asserts that
  this path does measurable work — if the dummy hash were malformed, `verify` would fail
  instantly and the side channel this exists to close would be wide open.
- **Password reset.** Always returns 202, whether or not the address is registered.

Not closed, deliberately — **an accepted risk, mitigated by rate limiting**:

- **Registration** answers `409 EMAIL_ALREADY_REGISTERED`.
- **Inviting a member** creates an account (and returns a one-time password) for a new
  address, but only a pending invitation for an existing one. Anyone can reach this by
  creating an organization.

Making either response uniform needs a channel to the address itself — "check your email" —
and this project has no email transport. Without one, a uniform registration response
would leave the person with the taken address unable to find out why sign-up did nothing,
and a uniform invite response could not hand over a one-time password. So the responses stay
honest and the volume is bounded instead: registration has its own rate-limit policy
**bucketed by client IP alone** (`RATE_LIMIT_REGISTRATION`, default 10 per hour), and inviting
is limited **per inviting user** (`RATE_LIMIT_MEMBER_INVITE`, default 30 per hour).
Registration used to share the login policy, whose bucket includes the submitted email, so a
script changing the address on every request got a fresh budget each time;
`test/integration/enumeration-limits.spec.ts` fails with that bucketing, even at the same
limit. With an email transport, both flows should move to a uniform response.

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

**Rotation and revocation are serialised per user.** Under `READ COMMITTED`, an `UPDATE`
does not see a row inserted by a transaction that commits after the update's snapshot was
taken. A logout racing a refresh could therefore revoke the chain and still leave the child
the refresh had just appended live. Rotation now takes `SELECT … FROM users … FOR SHARE`
and every revocation takes `FOR UPDATE` before running its `UPDATE` as a fresh statement.
`test/integration/auth-sessions.spec.ts` races the two; with the lock removed the test fails
on every run.

`test/integration/session-races.spec.ts` forces these interleavings rather than hoping for
them: a separate connection holds a lock on the session row, the refresh and the revocation
queue behind it in a known order, `pg_stat_activity` confirms both are waiting, and only
then is the lock released. The logout, logout-all and password-reset races each fail with
`lockUser` turned into a no-op; the refresh-versus-refresh race fails without the
conditional claim. An earlier version fired requests with `Promise.all` and passed with the
lock removed.

### Logout only revokes the caller's own sessions

`POST /v1/auth/logout` takes a refresh token in the body. Ownership comes from the
authenticated principal, never from that token: the signed `sub` claim and the stored
session row must both belong to the caller, and the revoking `UPDATE` carries `user_id` in
its `WHERE` clause as well. A token that is malformed, expired, already revoked or someone
else's gets the same `204` and changes nothing — the response must not become an oracle for
whether another user's token is live — and only a real revocation is audited. Before this
was fixed, any signed-in user holding another user's refresh token could end that user's
session, across organizations (finding F8).

### Immediate revocation without a blocklist

Every access token carries the id of the session that issued it (`sid`), and the
authentication guard reads that session on every request — one primary-key lookup,
alongside the membership read it already did. A revoked session, a session belonging to a
different user, or a session signed into a different organization than the token names is
rejected. Logout, "sign out everywhere", password reset and refresh-reuse detection
therefore take effect on access tokens immediately and exactly.

`users.tokens_valid_from` is kept as a second, independent check. On its own it was not
exact: `iat` has whole-second resolution, and the second of slack it needs let a token
issued in the ~2 seconds before a revocation outlive it for its whole lifetime. The
integration tests caught that the first time they ran against a real database.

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

**Joining an organization requires the account holder's consent.** Inviting an address
that has no account creates one and returns a one-time password. Inviting an address that
already has an account creates a pending invitation, which only that person can accept or
decline, signed in as themselves (`/v1/invitations`). It used to create the membership
immediately, so any admin could attach any account they could name by email, learn its user
id, and page it through an escalation policy.

**A session stays in the organization it was signed into.** `sessions.organization_id`
records it, refresh keeps issuing tokens for it, and removal from that organization ends
the session on its next refresh. Refresh used to re-select the user's oldest membership,
silently moving anyone signed into a second organization back into their first.

`test/e2e/tenant-isolation.spec.ts` enumerates everything one organization owns and points
a second organization at every id, on every endpoint that accepts one.
`test/integration/memberships.spec.ts` and `test/integration/failed-jobs.spec.ts` cover
invitations, multi-organization sessions, the dead-letter API and the audit trail.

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

7. **Every request has an overall deadline**, not only a socket idle timeout. A receiver
   that trickles one byte every few seconds never trips an idle timeout and would otherwise
   hold a worker for as long as it liked.

**Addresses are classified by numeric value, never by spelling.** An IPv6 address has many
textual forms, and the WHATWG URL parser rewrites them before validation runs:
`http://[::ffff:127.0.0.1]/` reaches the check as `::ffff:7f00:1`. The first implementation
pattern-matched the dotted spelling of an IPv4-mapped address, so loopback, cloud metadata
and private IPv4 targets were reachable through webhook URLs (finding F9, High). The
validator now parses every address to its 128-bit value.

IPv4 blocks: this-network, RFC 1918, carrier-grade NAT, loopback, link-local
(169.254/16, cloud metadata), IETF protocol assignments, documentation ranges, the 6to4
relay anycast range, benchmarking, multicast and reserved/broadcast.

IPv6 blocks: loopback, unspecified, IPv4-mapped addresses judged as the IPv4 address they
carry, IPv4-compatible (`::/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), discard, Teredo,
IETF protocol assignments, documentation (`2001:db8::/32`, `3fff::/20`), 6to4 (`2002::/16`),
SRv6 SIDs, unique-local, link-local, site-local and multicast — and anything outside global
unicast (`2000::/3`). The transition prefixes are refused outright: depending on the network
they route straight to the IPv4 address embedded in them.

Alternate IPv4 notations (`http://2130706433/`, `http://0x7f.1/`, `http://0177.0.0.1/`,
percent-encoded octets) need no special handling: the URL parser canonicalises them to
dotted decimal, and the canonical form is what is classified and what is dialled.
A trailing dot (`localhost.`) is stripped before the hostname blocklist is consulted.
`test/unit/url-safety.spec.ts` feeds every one of these through `assertSafeUrl` as raw URLs.

**Pinning works on current Node.** Since Node 20, sockets default to `autoSelectFamily`,
which calls the custom `lookup` with `{ all: true }` and expects an array. The pinned
lookup answered with the single-address form, so every delivery to a hostname URL failed
with `Invalid IP address: undefined`. `test/unit/pinned-http-client.spec.ts` opens real
sockets so that cannot regress silently.

`ALLOW_PRIVATE_WEBHOOK_TARGETS` exists so a local webhook receiver works during
development. It skips the range checks, not resolution, so connections are pinned in every
mode. The configuration schema **refuses to start in production** with it enabled.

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

### The limiter fails open — a design decision

If Redis is unreachable, requests are allowed without a rate-limit check.

Failing closed would turn a cache outage into a total authentication and ingestion outage —
the larger incident, for a system whose job is to keep paging people while other things
are broken. The instance is already failing its readiness probe and being drained, and
Postgres, the source of truth, is unaffected. The alternative is defensible for a system
where brute-force resistance outranks availability; that is not this one.

What makes the decision acceptable is that the degraded mode is visible:

- `sentinelops_rate_limiter_fail_open_total` counts every request allowed unchecked —
  alert on any increase;
- one error line at most every 10 seconds, with a count of the lines it suppressed, and
  without the rate-limit key (which identifies the caller) — a log line per request would
  bury everything else during exactly the incident an operator is trying to read;
- readiness reports Redis down.

Recovery needs no restart. `test/integration/rate-limit-outage.spec.ts` puts Redis behind a
TCP proxy it controls: limits are enforced, the proxy is cut and requests past the limit are
served while the counter moves and readiness fails, then the proxy returns and limits are
enforced again.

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
| JWT keys | Environment only, length-validated, placeholder- and entropy-checked in production |
| Database URL | Environment only, never in an error body; default credentials refused in production |

### Rotating secrets

| Secret | What rotation does | Procedure |
| --- | --- | --- |
| `WEBHOOK_SIGNING_SECRET` (encrypts endpoint secrets) | Nothing breaks if the old key is listed | Deploy the new value with the old one in `WEBHOOK_SIGNING_SECRET_PREVIOUS`. A secret read with a retired key is re-encrypted under the current key, and the hourly maintenance sweep migrates endpoints that deliver nothing; it logs any secret no configured key can decrypt. Once the sweep reports nothing left, remove the old key. Customers' endpoint secrets do not change. |
| `JWT_SECRET` | Every access token stops verifying | Accepted: access tokens live 15 minutes and clients refresh. |
| `JWT_REFRESH_SECRET` | Every refresh token stops verifying; everyone signs in again | There is deliberately no previous-key acceptance: a rotation of this key is usually a response to its compromise, where forcing re-authentication is the point. |
| `METRICS_TOKEN`, `DOCS_TOKEN` | Scrapers and doc readers with the old token get 403/401 | Update the scraper configuration in the same change. |

`test/integration/webhook-secret-rotation.spec.ts` rotates through three keys against a real
receiver: deliveries keep verifying with the customer's unchanged secret, ciphertexts are
migrated, and a key rotated without listing the old one fails the delivery visibly — with
the reason recorded on the delivery — rather than leaving it stuck.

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

### 2026-09 remediation review

The first review below ran without executing the integration and end-to-end suites. The
second pass ran all of them against real PostgreSQL 16 and Redis 7, and that found defects
the first pass had marked sound — including in areas listed under "reviewed and found
sound". Every one is fixed and covered by a test that fails on the old code. The full
write-up, with evidence and remaining risks, is in
[`docs/security-audit/relatorio-remediacao-seguranca.md`](security-audit/relatorio-remediacao-seguranca.md) (pt-BR, with a PDF rendering); the
original audit report is kept unchanged alongside it.

A final hardening pass then ran the main security and reliability fixes against their
regression tests with the protection removed (each listed in the remediation report), replaced timing-based race tests with forced interleavings, ran the
production build, and probed the SSRF validator with 48 hostile URLs against real DNS (no
bypass found). It found and fixed further defects: the production build could not start
(`dist/main.js` missing), a worker started through `main.js` wrote no logs, `.env.test` was
loaded in production, default database credentials and low-entropy secrets were accepted in
production, registration's rate-limit bucket let enumeration scripts reset their budget,
concurrent runs of one webhook delivery both sent, duplicate notifications depended on
BullMQ job retention, webhook key rotation made every endpoint secret unreadable, and the
rate limiter's fail-open mode had no metric.

Earlier in the review: SSRF bypass through normalised IPv6 forms (F9, High); logout revoking sessions
it did not own (F8); access tokens surviving revocation by up to their full lifetime; a
logout/refresh race leaving a live session; non-consensual organization membership.

Correctness and reliability: every escalation, escalation notification and relay-driven
webhook enqueue threw on an invalid BullMQ job id; webhook delivery to hostnames failed on
Node 24; an outbox lock-wait stall; exhausted deliveries retried forever; dead letters
invisible to their tenant; escalation lost after a partial failure; incident creation
answering 500 after committing; requests and shutdown hanging while Redis was unreachable;
refresh switching organizations; duplicate failed-job replays; a Redis command client that
rejected its first command after every boot; resources closed before workers drained.

### Initial review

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

### Reviewed and found sound (initial review)

This list is kept as it was written. Two entries in it — SSRF and refresh reuse — were
later found to have real gaps; see the remediation review above.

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
