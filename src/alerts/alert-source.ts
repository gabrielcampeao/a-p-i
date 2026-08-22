/**
 * Normalisation of the alert `source` before it is used as a Prometheus label.
 *
 * `source` is a free-text field on the ingestion endpoint, so it is attacker-controlled
 * by any tenant holding an `alerts:ingest` key. Every distinct label value creates a new
 * time series that lives in the process for its whole lifetime, so passing the raw value
 * through lets a client grow the registry without bound - memory pressure on an API
 * process whose heap is capped at 384 MiB in the production image, and eventually a
 * scrape that times out. The blast radius is the whole deployment, not just the tenant
 * that sent the alerts.
 *
 * The original value is still persisted on `alerts.source`; only the metric label is
 * collapsed. That keeps the data useful for querying while making the label set finite.
 */

/**
 * The integrations this platform recognises. Keep this list short and deliberate: it is
 * the cardinality budget for the `source` dimension, and every entry added here is a
 * time series multiplied across every value of `outcome`.
 */
export const KNOWN_ALERT_SOURCES = [
  'prometheus',
  'alertmanager',
  'datadog',
  'grafana',
  'cloudwatch',
  'sentry',
  'newrelic',
  'manual',
] as const;

export type KnownAlertSource = (typeof KNOWN_ALERT_SOURCES)[number];

/** Everything unrecognised collapses here, so the label set can never grow. */
export const OTHER_ALERT_SOURCE = 'other';

export type AlertSourceLabel = KnownAlertSource | typeof OTHER_ALERT_SOURCE;

/** Membership test on a Set, so adding integrations does not make ingestion slower. */
const KNOWN = new Set<string>(KNOWN_ALERT_SOURCES);

/**
 * Maps a user-supplied source onto the bounded label set.
 *
 * Case and surrounding whitespace are ignored, so `Prometheus` and `prometheus ` are the
 * same series rather than two. Anything else - including an empty string, a random
 * value, or an injection attempt - becomes `other`.
 */
export function toAlertSourceLabel(source: string): AlertSourceLabel {
  const normalized = source.trim().toLowerCase();
  return KNOWN.has(normalized) ? (normalized as KnownAlertSource) : OTHER_ALERT_SOURCE;
}
