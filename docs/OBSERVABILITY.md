# Observability

The test of whether a system is observable is not how many metrics it emits. It is whether,
at 3am, you can answer "what is broken and who is affected" without attaching a debugger.

---

## Request correlation

Every request gets an id, and the same id appears in the response header, every log line,
the error body and any audit row written during it.

```
  X-Request-Id: 3f9a2c7e-11b4-4a6d-9c08-5d2e7a1b3c4f
```

A client may supply its own, so a trace can span services. It is accepted only if it
matches `[A-Za-z0-9_-]{8,64}` and replaced otherwise — an unbounded header would end up in
logs, metric labels and error bodies, which is a log-injection and cardinality hazard.

The id lives in `AsyncLocalStorage` for the duration of the request, so audit writes and
log lines pick it up without every service method having to take it as a parameter.
Background jobs get one derived from the job id (`job-<id>`), which is what lets a webhook
delivery be traced back to the HTTP request that caused it.

Debugging a customer report starts with their request id:

```bash
kubectl logs -l app=sentinelops --since=1h | jq 'select(.reqId == "3f9a2c7e-...")'
```

---

## Logging

Structured JSON via pino. One line per request, plus whatever the handler logs.

```json
{
  "level": 30,
  "time": 1772000000123,
  "reqId": "3f9a2c7e-11b4-4a6d-9c08-5d2e7a1b3c4f",
  "organizationId": "8a2c...",
  "userId": "4f1b...",
  "req": { "method": "POST", "url": "/v1/incidents" },
  "res": { "statusCode": 201 },
  "responseTime": 34,
  "msg": "POST /v1/incidents 201 34ms"
}
```

Two things keep secrets out:

**Explicit serialisers.** `req`, `res` and `err` each have a serialiser that emits a
handful of named fields. A field that is not named cannot be emitted, which is stronger
than trying to enumerate everything that must not be.

**A redaction list** on top, covering authorization headers, cookies, `password`, `token`,
`refreshToken`, `secret`, `apiKey`, `keyHash`, `signature` and their nested forms. Belt and
braces: the serialisers already prevent this, but a future contributor adding
`log.info({ req })` should not be one keystroke away from writing an `Authorization` header
into the log pipeline.

Query strings are stripped from logged URLs — they carry cursors and filters, and one day
they will carry something else.

Health and metrics endpoints are excluded from request logging; a scrape every fifteen
seconds would otherwise dominate the volume.

`LOG_LEVEL` controls verbosity; `LOG_PRETTY` is for local development and is refused in
production, because log collectors need JSON.

---

## Metrics

`GET /metrics`, Prometheus exposition, served as `text/plain; version=0.0.4` with
`X-Content-Type-Options: nosniff`. The content type comes from the prom-client registry
rather than a literal, and it matters: returning a bare string let Express default to
`text/html`, which made the response a document a browser would render.

`METRICS_TOKEN` requires `Authorization: Bearer <token>`. It is optional in development and
**mandatory in production** — the process refuses to start with metrics enabled and no
token. When `METRICS_ENABLED=false` the endpoint returns 404 rather than 403, so it does
not advertise that it exists.

### HTTP

```
sentinelops_http_requests_total{method,route,status}
sentinelops_http_request_duration_seconds_bucket{method,route,status,le}
sentinelops_http_errors_total{route,status,code}
```

Route labels are **templates** (`/v1/incidents/:id`), never resolved paths. A label
containing an incident id creates one time series per incident and eventually takes the
scrape down. Unmatched paths are bucketed as `unmatched`, so a scanner probing random URLs
cannot blow up cardinality either.

These are recorded by middleware rather than by an interceptor, which matters more than it
sounds. Guards run before interceptors, so an interceptor never sees a request rejected by
authentication — every 401 would be missing from the request counter, which is exactly the
traffic you most want during an incident. Unmatched paths never reach an interceptor
either, so 404s would be invisible too.

Measurement is taken on the response's `finish` event rather than when the handler
returns, because Nest applies the route's status code after interceptors complete: reading
it any earlier reports 200 for every 201 and 204. Errors are counted separately by the
exception filter, which is the only place that knows the machine-readable error code.

### Domain

```
sentinelops_incidents_active{severity}                  gauge
sentinelops_incidents_created_total{severity,origin}
sentinelops_incident_transitions_total{from,to}
sentinelops_alerts_ingested_total{source,outcome}       source normalised to a fixed set
sentinelops_escalations_total{level}
sentinelops_escalation_schedule_failures_total          incident committed without a job
```

`source` is normalised to `prometheus | alertmanager | datadog | grafana | cloudwatch |
sentry | newrelic | manual | other` before it becomes a label. The raw value stays in the
database; the label is bounded because it is attacker-controlled and every distinct value
would otherwise be a permanent time series.

`alerts_ingested_total` is the most informative single metric here. The ratio of
`deduplicated` to `created` is the deduplication system working; if `created` starts
tracking `deduplicated`, deduplication has broken and a pager storm is minutes away.

### Queues and delivery

```
sentinelops_queue_depth{queue,state}                    state: waiting|active|delayed|failed
sentinelops_jobs_processed_total{queue,job,outcome}
sentinelops_job_duration_seconds_bucket{queue,job,le}
sentinelops_dead_letter_jobs_total{queue,job}
sentinelops_webhook_deliveries_total{outcome}           delivered|retry|rejected|blocked|error
sentinelops_notifications_total{reason,outcome}         sent|duplicate|failed
sentinelops_webhook_duration_seconds_bucket{le}
```

### Security and dependencies

```
sentinelops_auth_failures_total{reason}
sentinelops_rate_limited_total{policy}
sentinelops_rate_limiter_fail_open_total                allowed unchecked: Redis unavailable
sentinelops_dependency_up{dependency}                   1 healthy, 0 unhealthy
sentinelops_database_query_duration_seconds_bucket{operation,le}   readiness probes only
```

`reason` is a fixed set chosen in code, including `session_revoked` (an access token whose
session was revoked), `token_superseded`, `refresh_reuse`, `refresh_unknown` and
`logout_foreign_token` (an authenticated user presented someone else's refresh token to
logout - worth investigating, since it means that token was obtained somehow).

`auth_failures_total{reason="refresh_reuse"}` deserves its own alert. It fires when a
refresh token is replayed after rotation, which means a token leaked. It should normally be
flat at zero.

Default Node.js process metrics (heap, event loop lag, GC, file descriptors) are collected
under the same `sentinelops_` prefix.

---

## Health checks

| Endpoint | Checks | Use for |
| --- | --- | --- |
| `/health/live` | Nothing external | Liveness probe |
| `/health/ready` | Postgres, Redis | Readiness probe, load balancer |

```json
// GET /health/ready
{
  "status": "ok",
  "uptimeSeconds": 8412,
  "dependencies": {
    "database": { "status": "up", "latencyMs": 1.42 },
    "redis": { "status": "up", "latencyMs": 0.31 }
  }
}
```

503 when either is down, with the body naming which and why.

**Liveness deliberately checks nothing.** A liveness probe that touches the database turns
a brief database blip into a rolling restart of every instance at once — which is how a
thirty-second outage becomes a thirty-minute one. Only a hung or broken process should fail
liveness; a process that cannot reach its datastore should be *drained*, which is what
readiness is for.

---

## What to alert on

Symptoms, not causes. These are the ones worth waking someone for.

| Alert | Expression sketch | Why |
| --- | --- | --- |
| API error rate | `rate(http_requests_total{status=~"5.."}[5m]) / rate(http_requests_total[5m]) > 0.01` | Users are seeing failures |
| API latency | `histogram_quantile(0.99, ...) > 1` | Degradation before it becomes an outage |
| Refresh token reuse | `increase(auth_failures_total{reason="refresh_reuse"}[15m]) > 0` | A token leaked. Page. |
| Dependency down | `dependency_up == 0 for 2m` | Postgres or Redis unreachable |
| Queue backlog | `queue_depth{state="waiting"} > 1000 for 10m` | Workers are not keeping up |
| Escalation backlog | `queue_depth{queue="escalation",state="waiting"} > 50` | **Nobody is being paged.** Page. |
| Escalation not scheduled | `increase(escalation_schedule_failures_total[5m]) > 0` | Redis refused the job; the sweep re-arms it within a minute or two, but a sustained rate means paging is degraded |
| Escalation dead letters | `increase(dead_letter_jobs_total{queue=~"escalation\|notifications"}[15m]) > 0` | A page was permanently lost. Page. |
| Dead letters | `increase(dead_letter_jobs_total[1h]) > 0` | Work was permanently lost |
| Rate limiter degraded | `increase(rate_limiter_fail_open_total[5m]) > 0` | Requests are being served without rate limiting |
| Notifications failing | `rate(notifications_total{outcome="failed"}[10m]) > 0` | The paging transport is refusing messages |
| Webhook failures | `rate(webhook_deliveries_total{outcome!="delivered"}[10m]) > 0.5` | Customers are not being notified |
| Deduplication broken | `rate(alerts_ingested_total{outcome="created"}[10m])` spiking | A pager storm is starting |
| Outbox stalled | `pg_query: count(*) FROM outbox_events WHERE published_at IS NULL AND occurred_at < now() - interval '5 minutes'` | The relay has stopped |

The escalation backlog alert is the one that matters most. If that queue is not draining,
the system is silently failing at its only real job.

---

## Dashboard sketch

Four rows, in the order you would read them during an incident:

1. **Is the API healthy?** Request rate, error rate, p50/p95/p99 latency,
   `dependency_up` per dependency.
2. **Is the product working?** Active incidents by severity, incidents created, alert
   ingestion split by outcome, escalations fired.
3. **Is asynchronous work keeping up?** Queue depth by queue and state, job throughput and
   failures, webhook outcomes, dead letters.
4. **Is anything being attacked?** Auth failures by reason, rate-limited requests by
   policy.

All of it is standard Prometheus exposition, so any Grafana instance can scrape it with no
adapter.

---

## Tracing

Not implemented. It would be the next addition: OpenTelemetry auto-instrumentation for
HTTP and Postgres, with the existing request id propagated as the trace id so the
correlation already in the logs carries over.

The groundwork is in place — one request id, threaded through HTTP and into background jobs
— so adding spans would not require restructuring anything.
