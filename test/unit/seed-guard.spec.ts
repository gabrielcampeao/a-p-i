import {
  assertSeedTargetAllowed,
  classifyDatabaseTarget,
  isSeedConfirmed,
  SEED_CONFIRM_VALUE,
} from '../../prisma/seed-guard';

/**
 * The seed is destructive and plants accounts whose password is published in this
 * repository, so the only thing standing between it and a real database is this guard.
 *
 * The rule under test: NODE_ENV is never sufficient on its own - the guard inspects the
 * connection target, because NODE_ENV usually lives inside the container rather than in
 * the shell of whoever is running a maintenance command.
 */
describe('seed safety guard', () => {
  const url = (host: string) => `postgresql://user:pass@${host}:5432/sentinelops?schema=public`;
  const allow = (over: Partial<Parameters<typeof assertSeedTargetAllowed>[0]> = {}) =>
    assertSeedTargetAllowed({
      databaseUrl: url('localhost'),
      nodeEnv: 'development',
      confirm: undefined,
      ...over,
    });

  describe('target classification', () => {
    it.each([
      ['localhost', 'loopback'],
      ['LOCALHOST', 'loopback'],
      ['localhost.localdomain', 'loopback'],
      ['127.0.0.1', 'loopback'],
      // The whole 127/8 block, not only .1 - some setups use 127.0.0.2 for a second cluster.
      ['127.0.0.2', 'loopback'],
      ['127.255.255.254', 'loopback'],
      ['[::1]', 'loopback'],
    ])('treats %s as %s', (host, kind) => {
      expect(classifyDatabaseTarget(url(host)).kind).toBe(kind);
    });

    it.each([
      ['db.internal.example.com'],
      ['10.0.0.5'],
      ['192.168.1.20'],
      // A Docker or Kubernetes service name is indistinguishable from a production one.
      ['postgres'],
      ['host.docker.internal'],
      // 0.0.0.0 is a bind address, not a connect target; refusing is the safe reading.
      ['0.0.0.0'],
    ])('treats %s as remote', (host) => {
      expect(classifyDatabaseTarget(url(host)).kind).toBe('remote');
    });

    it('treats a unix socket URL as local', () => {
      // A socket path cannot reach another machine.
      const target = classifyDatabaseTarget('postgresql:///sentinelops?host=/var/run/postgresql');
      expect(target.kind).toBe('loopback');
      expect(target.host).toBe('');
    });

    it.each([[undefined], [''], ['not a url'], ['://broken']])(
      'reports %p as unknown rather than assuming it is safe',
      (candidate) => {
        expect(classifyDatabaseTarget(candidate).kind).toBe('unknown');
      },
    );
  });

  describe('confirmation parsing', () => {
    it.each([['yes'], ['YES'], [' Yes '], [SEED_CONFIRM_VALUE]])('accepts %p', (value) => {
      expect(isSeedConfirmed(value)).toBe(true);
    });

    it.each([[undefined], [''], ['y'], ['true'], ['1'], ['no']])('rejects %p', (value) => {
      expect(isSeedConfirmed(value)).toBe(false);
    });
  });

  describe('assertSeedTargetAllowed', () => {
    it('allows a localhost database with no confirmation', () => {
      expect(allow({ databaseUrl: url('localhost') }).kind).toBe('loopback');
    });

    it('allows 127.0.0.1 with no confirmation', () => {
      expect(allow({ databaseUrl: url('127.0.0.1') }).kind).toBe('loopback');
    });

    it('allows IPv6 loopback with no confirmation', () => {
      expect(allow({ databaseUrl: url('[::1]') }).kind).toBe('loopback');
    });

    it('refuses a remote host without confirmation, naming the host', () => {
      expect(() => allow({ databaseUrl: url('db.production.example.com') })).toThrow(
        /db\.production\.example\.com/,
      );
      expect(() => allow({ databaseUrl: url('db.production.example.com') })).toThrow(
        /SEED_CONFIRM=yes/,
      );
    });

    it('allows a remote host once confirmation is explicit', () => {
      const target = allow({ databaseUrl: url('db.staging.example.com'), confirm: 'yes' });
      expect(target).toEqual({ host: 'db.staging.example.com', kind: 'remote' });
    });

    it('refuses NODE_ENV=production even with confirmation', () => {
      // Confirmation covers "this remote database is disposable". It does not cover
      // "this is production", which is never a thing the seed should do.
      expect(() =>
        allow({ nodeEnv: 'production', databaseUrl: url('localhost'), confirm: 'yes' }),
      ).toThrow(/NODE_ENV=production/);
    });

    it('refuses when DATABASE_URL is missing or unparseable', () => {
      expect(() => allow({ databaseUrl: undefined })).toThrow(/cannot be verified/);
      expect(() => allow({ databaseUrl: 'garbage' })).toThrow(/cannot be verified/);
    });
  });
});
