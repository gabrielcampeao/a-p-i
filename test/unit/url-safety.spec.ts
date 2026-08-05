import { promises as dns } from 'node:dns';
import { assertSafeUrl, classifyBlockedIp, UnsafeUrlError } from '../../src/common/http/url-safety';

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
        expect(classifyBlockedIp('2001:0db8:0000:0000:0000:0000:0000:0001')).toBeNull();
      });

      it('expands an address with groups on both sides of the elision', () => {
        expect(classifyBlockedIp('2001:db8::1')).toBeNull();
        expect(classifyBlockedIp('fd12:3456::7:8')).toContain('unique local');
      });

      it('allows an IPv4-mapped public address', () => {
        expect(classifyBlockedIp('::ffff:93.184.216.34')).toBeNull();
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

    it('skips resolution entirely for a hostname when private targets are allowed', async () => {
      // The development escape hatch short-circuits before DNS, so a local receiver that
      // only resolves through /etc/hosts still works.
      const resolve = jest.fn();
      const result = await assertSafeUrl('http://webhook-receiver:9000/hook', {
        allowPrivateTargets: true,
        resolve,
      });

      expect(result.addresses).toEqual([]);
      expect(resolve).not.toHaveBeenCalled();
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
