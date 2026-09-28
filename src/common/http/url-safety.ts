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

/** [network, prefix length, reason]. */
const BLOCKED_IPV4_RANGES: ReadonlyArray<readonly [string, number, string]> = [
  ['0.0.0.0', 8, 'this-network'],
  ['10.0.0.0', 8, 'private'],
  ['100.64.0.0', 10, 'carrier-grade NAT'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local (includes cloud metadata)'],
  ['172.16.0.0', 12, 'private'],
  ['192.0.0.0', 24, 'IETF protocol assignments'],
  ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, '6to4 relay anycast'],
  ['192.168.0.0', 16, 'private'],
  ['198.18.0.0', 15, 'benchmarking'],
  ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved / broadcast'],
];

function classifyIpv4Int(value: number): string | null {
  for (const [network, prefix, label] of BLOCKED_IPV4_RANGES) {
    const start = ipv4ToInt(network) ?? 0;
    if (value >= start && value < start + 2 ** (32 - prefix)) return label;
  }
  return null;
}

function classifyIpv4(address: string): string | null {
  const value = ipv4ToInt(address);
  if (value === null) return 'malformed IPv4 address';
  return classifyIpv4Int(value);
}

/**
 * Parses an IPv6 address into its 128-bit value, or null when it is not well formed (the
 * caller then refuses it rather than guessing).
 *
 * Classification works on the numeric value, never on the text. The textual form of an
 * IPv6 address is not unique - `::ffff:127.0.0.1`, `::ffff:7f00:1` and
 * `0:0:0:0:0:ffff:7f00:0001` are the same address - and the WHATWG URL parser rewrites
 * `[::ffff:127.0.0.1]` to `[::ffff:7f00:1]` before this code sees it. The previous check
 * pattern-matched the dotted spelling and was bypassable from any URL.
 *
 * Exported for tests: classifyBlockedIp only calls it after isIP() has accepted the input,
 * so its refusal paths are otherwise unreachable - and they are exactly the paths that
 * must not quietly produce a number.
 */
export function ipv6ToBigInt(address: string): bigint | null {
  let text = (address.split('%')[0] ?? '').toLowerCase();

  // A trailing dotted quad occupies the last two groups.
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (dotted) {
    const value = ipv4ToInt(dotted[2] ?? '');
    if (value === null) return null;
    text = `${dotted[1]}${Math.floor(value / 65536).toString(16)}:${(value % 65536).toString(16)}`;
  }

  const halves = text.split('::');
  if (halves.length > 2) return null;

  const parseGroups = (part: string): string[] | null => {
    if (part === '') return [];
    const groups = part.split(':');
    return groups.every((group) => /^[0-9a-f]{1,4}$/.test(group)) ? groups : null;
  };

  const head = parseGroups(halves[0] ?? '');
  const tail = halves.length === 2 ? parseGroups(halves[1] ?? '') : [];
  if (!head || !tail) return null;

  let groups = head;
  if (halves.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...Array.from({ length: missing }, () => '0'), ...tail];
  }
  if (groups.length !== 8) return null;

  return groups.reduce((acc, group) => (acc << 16n) | BigInt(parseInt(group, 16)), 0n);
}

function inIpv6Prefix(value: bigint, network: bigint, prefix: number): boolean {
  const shift = BigInt(128 - prefix);
  return value >> shift === network >> shift;
}

function v6(address: string): bigint {
  const value = ipv6ToBigInt(address);
  if (value === null) throw new Error(`Invalid IPv6 constant ${address}`);
  return value;
}

/**
 * Prefixes that must never be contacted, whatever follows them.
 *
 * Several are transition mechanisms that carry an IPv4 address inside the IPv6 one
 * (IPv4-compatible, NAT64, Teredo, 6to4). Depending on the network they are routed
 * straight to that embedded address, so they are refused outright: a legitimate webhook
 * receiver is never reachable only through a tunnelling prefix. Checked in order, so the
 * more specific label wins.
 */
const BLOCKED_IPV6_PREFIXES: ReadonlyArray<readonly [bigint, number, string]> = [
  [v6('::'), 96, 'IPv4-compatible IPv6 (deprecated)'],
  [v6('64:ff9b::'), 96, 'NAT64 prefix'],
  [v6('64:ff9b:1::'), 48, 'NAT64 local-use prefix'],
  [v6('100::'), 64, 'IPv6 discard prefix'],
  [v6('2001::'), 32, 'Teredo tunnelling'],
  [v6('2001:db8::'), 32, 'IPv6 documentation'],
  [v6('2001::'), 23, 'IETF protocol assignments'],
  [v6('2002::'), 16, '6to4 tunnelling'],
  [v6('3fff::'), 20, 'IPv6 documentation'],
  [v6('5f00::'), 16, 'SRv6 SIDs'],
  [v6('fc00::'), 7, 'IPv6 unique local address'],
  [v6('fe80::'), 10, 'IPv6 link-local'],
  [v6('fec0::'), 10, 'IPv6 site-local (deprecated)'],
  [v6('ff00::'), 8, 'IPv6 multicast'],
];

const IPV4_MAPPED_PREFIX = v6('::ffff:0:0');
const GLOBAL_UNICAST_PREFIX = v6('2000::');

function classifyIpv6(address: string): string | null {
  const value = ipv6ToBigInt(address);
  if (value === null) return 'malformed IPv6 address';

  if (value === 1n) return 'IPv6 loopback';
  if (value === 0n) return 'unspecified address';

  // IPv4-mapped: the socket really connects to the embedded IPv4 address, so it is
  // judged exactly as that address would be - public ones included, which are fine.
  if (inIpv6Prefix(value, IPV4_MAPPED_PREFIX, 96)) {
    return classifyIpv4Int(Number(value & 0xffffffffn));
  }

  for (const [network, prefix, label] of BLOCKED_IPV6_PREFIXES) {
    if (inIpv6Prefix(value, network, prefix)) return label;
  }

  // Only global unicast (2000::/3) is routable on the public internet. The rest is
  // unassigned or reserved, and refusing it costs nothing.
  if (!inIpv6Prefix(value, GLOBAL_UNICAST_PREFIX, 3)) return 'IPv6 reserved range';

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
 *
 * Alternate IPv4 spellings (`http://2130706433/`, `http://0x7f.1/`, `http://017700000001/`)
 * need no special handling here: the WHATWG URL parser canonicalises them to dotted
 * decimal, and the canonical form is what gets classified and what gets dialled.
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

  // A trailing dot makes a name fully qualified without changing what it resolves to,
  // so `localhost.` and `metadata.google.internal.` must hit the same blocklist.
  const hostname = url.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');
  if (!hostname) throw new UnsafeUrlError('URL has no host');

  // The development escape hatch skips the range checks but not resolution, so the
  // connection is pinned to a looked-up address in every mode.
  const allowPrivate = options.allowPrivateTargets === true;

  if (!allowPrivate) {
    if (BLOCKED_HOSTNAMES.has(hostname)) {
      throw new UnsafeUrlError(`Host "${hostname}" is not an allowed target`);
    }
    if (BLOCKED_SUFFIXES.some((suffix) => hostname.endsWith(suffix))) {
      throw new UnsafeUrlError(`Host "${hostname}" resolves inside the private network`);
    }
  }

  if (isIP(hostname)) {
    const reason = allowPrivate ? null : classifyBlockedIp(hostname);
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

  if (!allowPrivate) {
    for (const address of addresses) {
      const reason = classifyBlockedIp(address);
      if (reason) {
        throw new UnsafeUrlError(`Host "${hostname}" resolves to a blocked address (${reason})`);
      }
    }
  }

  return { url, addresses };
}
