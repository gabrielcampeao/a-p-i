const UNIT_MS: Record<string, number> = {
  ms: 1,
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
};

/**
 * Parses the compact duration strings used in configuration ("15m", "30d") into
 * milliseconds. The same strings are handed to jsonwebtoken for expiry, so parsing them
 * the same way here keeps the JWT exp claim and the database expires_at in agreement.
 */
export function parseDuration(value: string): number {
  const match = /^(\d+)(ms|s|m|h|d)$/.exec(value.trim());
  if (!match?.[1] || !match[2]) {
    throw new Error(`Cannot parse duration "${value}"; expected a form like 15m or 30d`);
  }
  return Number(match[1]) * (UNIT_MS[match[2]] ?? 0);
}

export function addDuration(from: Date, value: string): Date {
  return new Date(from.getTime() + parseDuration(value));
}
