import { promises as dns } from 'node:dns';
import {
  assertSafeUrl,
  classifyBlockedIp,
  ipv6ToBigInt,
  UnsafeUrlError,
} from '../../src/common/http/url-safety';

jest.mock('node:dns', () => ({
  promises: { lookup: jest.fn() },
}));

const lookup = dns.lookup as unknown as jest.Mock;

/**
 * SSRF is the vulnerability this codebase is most exposed to: the webhook feature exists
 * specifically to fetch URLs the customer chose. These tests are written as the attacks
 * they are meant to stop, not as coverage of the implementation.
 */
describe('URL safety', () => {
  const resolveTo =
    (...addresses: string[]) =>
    () =>
      Promise.resolve(addresses);

  describe('classifyBlockedIp', () => {
    it.each([
      ['127.0.0.1', 'loopback'],
      ['127.1.2.3', 'loopback'],
      ['169.254.169.254', 'link-local'],
      ['10.1.2.3', 'private'],
      ['172.16.0.1', 'private'],
      ['172.31.255.254', 'private'],
      ['192.168.1.1', 'private'],
      ['100.64.0.1', 'carrier-grade NAT'],
      ['0.0.0.0', 'this-network'],
      ['224.0.0.1', 'multicast'],
      ['255.255.255.255', 'reserved'],
    ])('blocks %s', (address, expectedReason) => {
      expect(classifyBlockedIp(address)).toContain(expectedReason);
    });

    it.each([['8.8.8.8'], ['1.1.1.1'], ['93.184.216.34'], ['172.32.0.1'], ['172.15.255.255']])(
      'allows the routable address %s',
      (address) => {
        expect(classifyBlockedIp(address)).toBeNull();
      },
    );

    it('does not mistake 172.32.x for the 172.16/12 private block', () => {
      // A very common off-by-one in hand-rolled range checks: the private range ends at
      // 172.31, not 172.255.
      expect(classifyBlockedIp('172.32.0.1')).toBeNull();
      expect(classifyBlockedIp('172.15.0.1')).toBeNull();
    });

    describe('IPv6', () => {
      it.each([
        ['::1', 'IPv6 loopback'],
        ['::', 'unspecified'],
        ['fe80::1', 'IPv6 link-local'],
        ['fd00::1', 'IPv6 unique local'],
        ['ff02::1', 'IPv6 multicast'],
      ])('blocks %s', (address, expectedReason) => {
        expect(classifyBlockedIp(address)).toContain(expectedReason);
      });

      it('sees through IPv4-mapped addresses', () => {
        // ::ffff:127.0.0.1 is a loopback address wearing an IPv6 costume, and a check
        // that only looks at the IPv6 prefix would wave it through.
        expect(classifyBlockedIp('::ffff:127.0.0.1')).toContain('loopback');
        expect(classifyBlockedIp('::ffff:169.254.169.254')).toContain('link-local');
        expect(classifyBlockedIp('::ffff:10.0.0.1')).toContain('private');
      });

      it('blocks the NAT64 well-known prefix', () => {
        expect(classifyBlockedIp('64:ff9b::1')).toContain('NAT64');
      });

      it('ignores a zone index when classifying', () => {
        expect(classifyBlockedIp('fe80::1%eth0')).toContain('link-local');
      });

      it('allows a routable IPv6 address', () => {
        expect(classifyBlockedIp('2606:4700:4700::1111')).toBeNull();
      });

      it('classifies a fully expanded address, not only the compressed form', () => {
        expect(classifyBlockedIp('fe80:0:0:0:0:0:0:1')).toContain('link-local');
        expect(classifyBlockedIp('2606:4700:4700:0000:0000:0000:0000:1111')).toBeNull();
      });

      it('expands an address with groups on both sides of the elision', () => {
        expect(classifyBlockedIp('2a00:1450::200e')).toBeNull();
        expect(classifyBlockedIp('fd12:3456::7:8')).toContain('unique local');
      });

      it('allows an IPv4-mapped public address', () => {
        expect(classifyBlockedIp('::ffff:93.184.216.34')).toBeNull();
      });

      it.each([
        // The same loopback address in every spelling. The WHATWG URL parser emits the
        // hex form, so a check that only understood the dotted one was bypassable.
        ['::ffff:7f00:1', 'loopback'],
        ['0:0:0:0:0:ffff:7f00:0001', 'loopback'],
        ['::FFFF:127.0.0.1', 'loopback'],
        ['::ffff:a9fe:a9fe', 'link-local'],
        ['::ffff:a00:1', 'private'],
        ['::ffff:c0a8:101', 'private'],
      ])('sees through the IPv4-mapped spelling %s', (address, reason) => {
        expect(classifyBlockedIp(address)).toContain(reason);
      });

      it.each([
        ['::127.0.0.1', 'IPv4-compatible'],
        ['::7f00:1', 'IPv4-compatible'],
        ['::a9fe:a9fe', 'IPv4-compatible'],
        ['64:ff9b::a9fe:a9fe', 'NAT64'],
        ['64:ff9b:1::1', 'NAT64'],
        ['2002:7f00:1::', '6to4'],
        ['2002:a9fe:a9fe::1', '6to4'],
        ['2001:0:4136:e378:8000:63bf:3fff:fdd2', 'Teredo'],
        ['fec0::1', 'site-local'],
        ['2001:db8::1', 'documentation'],
        ['3fff::1', 'documentation'],
        ['100::1', 'discard'],
        ['::2', 'IPv4-compatible'],
        ['4000::1', 'reserved'],
        ['fe80::1%25eth0', 'link-local'],
      ])('blocks the tunnelling or reserved address %s', (address, reason) => {
        expect(classifyBlockedIp(address)).toContain(reason);
      });

      it.each([['192.88.99.1'], ['198.19.0.1']])('blocks the special IPv4 range %s', (address) => {
        expect(classifyBlockedIp(address)).not.toBeNull();
      });

      it('refuses an IPv4-mapped form with an out-of-range octet', () => {
        // ::ffff:999.1.1.1 is not a valid address at all. What matters is that it is
        // refused rather than parsed leniently into something routable.
        expect(classifyBlockedIp('::ffff:999.1.1.1')).not.toBeNull();
      });
    });

    it('reports a non-address as not an IP', () => {
      expect(classifyBlockedIp('hooks.example.com')).toBe('not an IP address');
      expect(classifyBlockedIp('')).toBe('not an IP address');
    });
  });

  describe('ipv6ToBigInt', () => {
    it.each([
      ['::', 0n],
      ['::1', 1n],
      ['::ffff:127.0.0.1', 0xffff7f000001n],
      ['::ffff:7f00:1', 0xffff7f000001n],
      ['0:0:0:0:0:ffff:7f00:0001', 0xffff7f000001n],
      ['FE80::1%eth0', 0xfe800000000000000000000000000001n],
      ['1:2:3:4:5:6:7:8', 0x00010002000300040005000600070008n],
    ])('parses %s to its numeric value', (address, expected) => {
      expect(ipv6ToBigInt(address)).toBe(expected);
    });

    it.each([
      ['more than one elision', '1::2::3'],
      ['an elision with nothing to elide', '1:2:3:4::5:6:7:8'],
      ['too few groups', '1:2:3:4:5:6:7'],
      ['too many groups', '1:2:3:4:5:6:7:8:9'],
      ['a group that is not hex', '::g'],
      ['a group that is too long', '::12345'],
      ['an out-of-range embedded IPv4 octet', '::ffff:256.0.0.1'],
      ['an empty string', ''],
    ])('refuses %s rather than guessing', (_label, address) => {
      expect(ipv6ToBigInt(address)).toBeNull();
    });
  });

  describe('assertSafeUrl', () => {
    it('accepts a public https URL and returns the address it validated', async () => {
      const result = await assertSafeUrl('https://hooks.example.com/sentinelops', {
        resolve: resolveTo('93.184.216.34'),
      });

      expect(result.url.hostname).toBe('hooks.example.com');
      // The caller pins the connection to this address; without it, the check would be
      // decorative.
      expect(result.addresses).toEqual(['93.184.216.34']);
    });

    it.each([
      ['file:///etc/passwd', 'Unsupported protocol'],
      ['gopher://example.com/', 'Unsupported protocol'],
      ['ftp://example.com/', 'Unsupported protocol'],
      ['not a url', 'malformed'],
    ])('rejects %s', async (candidate, expected) => {
      await expect(assertSafeUrl(candidate)).rejects.toThrow(expected);
    });

    it.each([
      'http://localhost/hook',
      'http://LOCALHOST/hook',
      'http://service.internal/hook',
      'http://db.cluster.local/hook',
      'http://metadata.google.internal/computeMetadata/v1/',
    ])('rejects the infrastructure hostname %s before doing any lookup', async (candidate) => {
      const resolve = jest.fn();
      await expect(assertSafeUrl(candidate, { resolve })).rejects.toThrow(UnsafeUrlError);
      expect(resolve).not.toHaveBeenCalled();
    });

    it.each([
      'http://127.0.0.1:8080/hook',
      'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      'http://[::1]:3000/hook',
      'http://192.168.0.5/hook',
    ])('rejects the literal address in %s', async (candidate) => {
      await expect(assertSafeUrl(candidate)).rejects.toThrow(UnsafeUrlError);
    });

    it.each([
      // Every one of these is written the way an attacker would put it in a webhook URL.
      // The URL parser rewrites them before classification, which is exactly the path
      // that was bypassable.
      'http://[::ffff:127.0.0.1]/hook',
      'http://[::ffff:7f00:1]/hook',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://[0:0:0:0:0:ffff:a9fe:a9fe]/',
      'http://[::127.0.0.1]/',
      'http://[64:ff9b::169.254.169.254]/',
      'http://[2002:a9fe:a9fe::]/',
      'http://[fec0::1]/',
      'http://[fe80::1%25eth0]/',
      'http://[::]/',
      'http://[0:0:0:0:0:0:0:1]/',
      // Alternate IPv4 notations, canonicalised by the URL parser to 127.0.0.1 etc.
      'http://2130706433/',
      'http://0x7f000001/',
      'http://0x7f.0.0.1/',
      'http://017700000001/',
      'http://0177.0.0.1/',
      'http://127.1/',
      'http://0/',
      'http://169.254.43518/',
      'http://%31%32%37.0.0.1/',
      'http://127.0.0.1.:8080/',
      // Found in the second adversarial pass - all already blocked, pinned here:
      // IDNA maps ideographic full stops, circled and fullwidth digits to ASCII.
      'http://127\u30020\u30020\u30021/',
      'http://\u2460\u2461\u2466.0.0.1/',
      'http://\uff10x7f.1/',
      // SIIT "IPv4-translated" form, which is not IPv4-mapped and must still be refused.
      'http://[::ffff:0:127.0.0.1]/',
      // Parser confusion: backslash is a path separator for special schemes.
      'http://127.0.0.1\\@evil.example/',
      'http:\\\\127.0.0.1\\',
      'http:///127.0.0.1/',
      'http://localhost%2e/',
      'http://metadata.google.internal./',
    ])('rejects the encoded or alternate address form %s without resolving', async (candidate) => {
      const resolve = jest.fn().mockResolvedValue(['93.184.216.34']);
      await expect(assertSafeUrl(candidate, { resolve })).rejects.toThrow(UnsafeUrlError);
    });

    it('rejects a trailing-dot localhost and an uppercase metadata hostname', async () => {
      // A resolver answering with a public address proves the hostname rule caught these,
      // not the address check.
      const resolve = jest.fn().mockResolvedValue(['93.184.216.34']);
      await expect(assertSafeUrl('http://localhost./', { resolve })).rejects.toThrow(
        UnsafeUrlError,
      );
      await expect(assertSafeUrl('http://METADATA.GOOGLE.INTERNAL./', { resolve })).rejects.toThrow(
        UnsafeUrlError,
      );
      expect(resolve).not.toHaveBeenCalled();
    });

    it('rejects a hostname resolving to an IPv4-mapped loopback in hex form', async () => {
      await expect(
        assertSafeUrl('https://rebind.example.com/', { resolve: resolveTo('::ffff:7f00:1') }),
      ).rejects.toThrow(/blocked address/);
    });

    it('rejects a public hostname that resolves to a private address', async () => {
      // The core attack: the attacker owns evil.example.com and points its A record at
      // the cloud metadata service. Hostname allow-listing alone would not catch this.
      await expect(
        assertSafeUrl('https://evil.example.com/hook', {
          resolve: resolveTo('169.254.169.254'),
        }),
      ).rejects.toThrow(/blocked address/);
    });

    it('rejects when only one of several resolved addresses is private', async () => {
      // Round-robin DNS returning one public and one private address must not pass:
      // which one we would connect to is not ours to decide.
      await expect(
        assertSafeUrl('https://mixed.example.com/hook', {
          resolve: resolveTo('93.184.216.34', '10.0.0.5'),
        }),
      ).rejects.toThrow(/blocked address/);
    });

    it('rejects a hostname that resolves to nothing', async () => {
      await expect(
        assertSafeUrl('https://empty.example.com/hook', { resolve: resolveTo() }),
      ).rejects.toThrow(/did not resolve/);
    });

    it('rejects a hostname whose lookup fails', async () => {
      await expect(
        assertSafeUrl('https://broken.example.com/hook', {
          resolve: () => Promise.reject(new Error('ENOTFOUND')),
        }),
      ).rejects.toThrow(/could not be resolved/);
    });

    it('rejects embedded credentials', async () => {
      // They would leak into logs and into the outbound request, and no legitimate
      // webhook target needs them.
      await expect(
        assertSafeUrl('https://user:secret@hooks.example.com/hook', {
          resolve: resolveTo('93.184.216.34'),
        }),
      ).rejects.toThrow(/credentials/);
    });

    it('allows private targets only when explicitly opted in', async () => {
      // The escape hatch exists for local development, and the configuration schema
      // refuses to enable it in production.
      await expect(assertSafeUrl('http://127.0.0.1:9000/hook')).rejects.toThrow(UnsafeUrlError);

      const result = await assertSafeUrl('http://127.0.0.1:9000/hook', {
        allowPrivateTargets: true,
      });
      expect(result.url.port).toBe('9000');
    });

    it('still resolves, so the connection can be pinned, when private targets are allowed', async () => {
      // The escape hatch skips the range checks, not the lookup. An empty address list
      // used to disable pinning entirely in that mode.
      const resolve = jest.fn().mockResolvedValue(['172.18.0.4']);
      const result = await assertSafeUrl('http://webhook-receiver:9000/hook', {
        allowPrivateTargets: true,
        resolve,
      });

      expect(result.addresses).toEqual(['172.18.0.4']);
      expect(resolve).toHaveBeenCalledWith('webhook-receiver');
    });

    it('accepts a routable IP literal without performing a lookup', async () => {
      const resolve = jest.fn();
      const result = await assertSafeUrl('https://93.184.216.34/hook', { resolve });

      expect(result.addresses).toEqual(['93.184.216.34']);
      expect(resolve).not.toHaveBeenCalled();
    });

    it('reports a reason that names the problem', async () => {
      expect.assertions(2);
      try {
        await assertSafeUrl('http://169.254.169.254/latest/meta-data/');
      } catch (error) {
        expect(error).toBeInstanceOf(UnsafeUrlError);
        expect((error as UnsafeUrlError).reason).toContain('link-local');
      }
    });
  });

  describe('the default resolver', () => {
    // Exercised through assertSafeUrl with node:dns mocked, because the injectable
    // resolver used elsewhere in this file bypasses it entirely.

    it('asks for every address, not just the first', async () => {
      // `all: true` is the whole point. Without it, a hostname with one public and one
      // private A record would be validated on whichever address happened to come back.
      lookup.mockResolvedValueOnce([{ address: '93.184.216.34', family: 4 }]);

      const result = await assertSafeUrl('https://hooks.example.com/hook');

      expect(lookup).toHaveBeenCalledWith('hooks.example.com', { all: true, verbatim: true });
      expect(result.addresses).toEqual(['93.184.216.34']);
    });

    it('checks every address the resolver returns', async () => {
      lookup.mockResolvedValueOnce([
        { address: '93.184.216.34', family: 4 },
        { address: '127.0.0.1', family: 4 },
      ]);

      await expect(assertSafeUrl('https://hooks.example.com/hook')).rejects.toThrow(
        /blocked address/,
      );
    });

    it('turns a lookup failure into an UnsafeUrlError rather than leaking it', async () => {
      lookup.mockRejectedValueOnce(new Error('EAI_AGAIN'));

      await expect(assertSafeUrl('https://hooks.example.com/hook')).rejects.toThrow(
        /could not be resolved/,
      );
    });
  });
});
