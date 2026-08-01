import { isIP } from 'node:net';
import { promises as dns } from 'node:dns';

export class UnsafeUrlError extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = 'UnsafeUrlError';
  }
}

/**
 * Hostnames that resolve to infrastructure rather than to a customer endpoint. Checked
 * before DNS so an obvious attempt never even generates a lookup.
 */
const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  // Cloud instance metadata. Reaching any of these from a user-supplied URL is the
  // classic path from "webhook feature" to "stolen IAM credentials".
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

/** Suffixes that only ever name something inside the deployment. */
const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.localdomain', '.cluster.local'];

function ipv4ToInt(address: string): number | null {
  const octets = address.split('.');
  if (octets.length !== 4) return null;

  let value = 0;
  for (const octet of octets) {
    if (!/^\d{1,3}$/.test(octet)) return null;
    const parsed = Number(octet);
    if (parsed > 255) return null;
    value = value * 256 + parsed;
  }
  return value;
}

/** [first, last] inclusive, as 32-bit integers. */
const BLOCKED_IPV4_RANGES: ReadonlyArray<readonly [string, string, string]> = [
  ['0.0.0.0', '0.255.255.255', 'this-network'],
  ['10.0.0.0', '10.255.255.255', 'private'],
  ['100.64.0.0', '100.127.255.255', 'carrier-grade NAT'],
  ['127.0.0.0', '127.255.255.255', 'loopback'],
  ['169.254.0.0', '169.254.255.255', 'link-local (includes cloud metadata)'],
  ['172.16.0.0', '172.31.255.255', 'private'],
  ['192.0.0.0', '192.0.0.255', 'IETF protocol assignments'],
  ['192.0.2.0', '192.0.2.255', 'documentation'],
  ['192.168.0.0', '192.168.255.255', 'private'],
  ['198.18.0.0', '198.19.255.255', 'benchmarking'],
  ['198.51.100.0', '198.51.100.255', 'documentation'],
  ['203.0.113.0', '203.0.113.255', 'documentation'],
  ['224.0.0.0', '239.255.255.255', 'multicast'],
  ['240.0.0.0', '255.255.255.255', 'reserved / broadcast'],
];

function classifyIpv4(address: string): string | null {
  const value = ipv4ToInt(address);
  if (value === null) return 'malformed IPv4 address';

  for (const [first, last, label] of BLOCKED_IPV4_RANGES) {
    const start = ipv4ToInt(first);
    const end = ipv4ToInt(last);
    if (start !== null && end !== null && value >= start && value <= end) return label;
  }
  return null;
}

function expandIpv6(address: string): string[] {
  const zoneless = address.split('%')[0] ?? address;
  const [head = '', tail = ''] = zoneless.split('::');
  const headGroups = head ? head.split(':') : [];
  const tailGroups = tail ? tail.split(':') : [];

  if (!zoneless.includes('::')) return zoneless.split(':');

  const missing = Math.max(0, 8 - headGroups.length - tailGroups.length);
  const fill = Array.from({ length: missing }, () => '0');
  return [...headGroups, ...fill, ...tailGroups];
}

function classifyIpv6(address: string): string | null {
  const normalized = (address.split('%')[0] ?? address).toLowerCase();

  if (normalized === '::1') return 'IPv6 loopback';
  if (normalized === '::') return 'unspecified address';

  // IPv4-mapped (::ffff:127.0.0.1) and IPv4-compatible forms are a standard way to
  // smuggle a blocked IPv4 address past a naive IPv6 check.
  const mapped = /^::(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/.exec(normalized);
  if (mapped?.[1]) return classifyIpv4(mapped[1]) ?? null;

  const groups = expandIpv6(normalized);
  const first = parseInt(groups[0] ?? '0', 16);

  if ((first & 0xfe00) === 0xfc00) return 'IPv6 unique local address';
  if ((first & 0xffc0) === 0xfe80) return 'IPv6 link-local';
  if ((first & 0xff00) === 0xff00) return 'IPv6 multicast';
  // NAT64 well-known prefix, which can translate straight back to a private IPv4.
  if (normalized.startsWith('64:ff9b:')) return 'NAT64 prefix';

  return null;
}

/**
 * Returns a human-readable reason when the literal IP must not be contacted, or null
 * when it is a routable public address.
 */
export function classifyBlockedIp(address: string): string | null {
  const version = isIP(address);
  if (version === 4) return classifyIpv4(address);
  if (version === 6) return classifyIpv6(address);
  return 'not an IP address';
}

export interface UrlSafetyOptions {
  /** Escape hatch for local development, where webhook receivers live on localhost. */
  allowPrivateTargets?: boolean;
  /** Injected in tests so the checks can be exercised without real DNS. */
  resolve?: (hostname: string) => Promise<string[]>;
}

export interface SafeUrl {
  url: URL;
  /** Every address the hostname resolved to; all of them passed the range checks. */
  addresses: string[];
}

async function defaultResolve(hostname: string): Promise<string[]> {
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  return records.map((record) => record.address);
}

/**
 * Validates a user-supplied URL before the application will fetch it.
 *
 * Hostname checks alone are not enough: an attacker controls DNS for their own domain
 * and can point it at 169.254.169.254. So every resolved address is checked too, and
 * the caller is handed the addresses back - see PinnedHttpClient, which connects to the
 * address that was validated rather than resolving a second time. Without that pinning,
 * the window between check and connect is a DNS-rebinding hole.
 */
export async function assertSafeUrl(
  candidate: string,
  options: UrlSafetyOptions = {},
): Promise<SafeUrl> {
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    throw new UnsafeUrlError('URL is malformed');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new UnsafeUrlError(`Unsupported protocol "${url.protocol}"`);
  }
  // Credentials in the URL end up in logs and in the Host header of the outbound
  // request; there is no legitimate reason for a webhook target to carry them.
  if (url.username || url.password) {
    throw new UnsafeUrlError('URL must not contain embedded credentials');
  }

  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) throw new UnsafeUrlError('URL has no host');

  if (options.allowPrivateTargets) {
    return { url, addresses: isIP(hostname) ? [hostname] : [] };
  }

  if (BLOCKED_HOSTNAMES.has(hostname)) {
    throw new UnsafeUrlError(`Host "${hostname}" is not an allowed target`);
  }
  if (BLOCKED_SUFFIXES.some((suffix) => hostname.endsWith(suffix))) {
    throw new UnsafeUrlError(`Host "${hostname}" resolves inside the private network`);
  }

  if (isIP(hostname)) {
    const reason = classifyBlockedIp(hostname);
    if (reason) throw new UnsafeUrlError(`Address ${hostname} is not routable (${reason})`);
    return { url, addresses: [hostname] };
  }

  let addresses: string[];
  try {
    addresses = await (options.resolve ?? defaultResolve)(hostname);
  } catch {
    throw new UnsafeUrlError(`Host "${hostname}" could not be resolved`);
  }

  if (addresses.length === 0) {
    throw new UnsafeUrlError(`Host "${hostname}" did not resolve to any address`);
  }

  for (const address of addresses) {
    const reason = classifyBlockedIp(address);
    if (reason) {
      throw new UnsafeUrlError(`Host "${hostname}" resolves to a blocked address (${reason})`);
    }
  }

  return { url, addresses };
}
