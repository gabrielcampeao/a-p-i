import { ApiKeysService } from '../../src/api-keys/api-keys.service';
import { sha256 } from '../../src/common/crypto/crypto.util';
import type { PrismaService } from '../../src/database/prisma.service';

/**
 * API key parsing and verification, with the database faked.
 *
 * The parsing is worth isolating because it has a trap in it: the secret half of a key is
 * base64url, which legitimately contains underscores, while the separator is also an
 * underscore. Splitting naively on every underscore rejects a large fraction of valid
 * keys - and the failure looks like "the key is wrong" rather than like a bug.
 */
describe('API key format', () => {
  const organizationId = '11111111-1111-4111-8111-111111111111';

  function serviceWith(rows: Array<Record<string, unknown>>) {
    const prisma = {
      apiKey: {
        create: ({ data }: { data: Record<string, unknown> }) => {
          rows.push(data);
          return Promise.resolve({
            ...data,
            id: 'generated-id',
            revokedAt: null,
            lastUsedAt: null,
            createdAt: new Date(),
            expiresAt: data['expiresAt'] ?? null,
          });
        },
        findUnique: ({ where }: { where: { prefix: string } }) =>
          Promise.resolve(rows.find((row) => row['prefix'] === where.prefix) ?? null),
        update: () => Promise.resolve(null),
      },
    } as unknown as PrismaService;

    return new ApiKeysService(prisma);
  }

  const create = async () => {
    const rows: Array<Record<string, unknown>> = [];
    const service = serviceWith(rows);
    const created = await service.create({
      organizationId,
      name: 'test',
      scopes: ['alerts:ingest'],
      createdById: '22222222-2222-4222-8222-222222222222',
    });
    return { service, created, rows };
  };

  it('issues a key shaped so_<prefix>_<secret>', async () => {
    const { created } = await create();

    expect(created.key.startsWith(`${created.prefix}_`)).toBe(true);
    expect(created.prefix).toMatch(/^so_[0-9a-f]{12}$/);
  });

  it('stores only a SHA-256 digest of the key', async () => {
    const { created, rows } = await create();

    expect(rows[0]?.['keyHash']).toBe(sha256(created.key));
    expect(rows[0]?.['keyHash']).not.toBe(created.key);
    expect(JSON.stringify(rows[0])).not.toContain(created.key);
  });

  it('authenticates a key it just issued', async () => {
    const { service, created } = await create();
    await expect(service.authenticate(created.key)).resolves.not.toBeNull();
  });

  it('authenticates a key whose secret contains underscores', async () => {
    // The regression this test exists for. base64url includes '_', so a generated secret
    // frequently contains one; the separator is also '_'. Parsing must split on the first
    // two separators only.
    const rows: Array<Record<string, unknown>> = [];
    const service = serviceWith(rows);

    const prefix = 'so_abcdef012345';
    const key = `${prefix}_secret_with_many_underscores_in_it`;
    rows.push({
      prefix,
      keyHash: sha256(key),
      organizationId,
      scopes: ['alerts:ingest'],
      revokedAt: null,
      expiresAt: null,
    });

    await expect(service.authenticate(key)).resolves.toMatchObject({ prefix });
  });

  it('issues a different key every time', async () => {
    const keys = new Set<string>();
    for (let i = 0; i < 20; i += 1) {
      const { created } = await create();
      keys.add(created.key);
    }
    expect(keys.size).toBe(20);
  });

  describe('rejects', () => {
    it.each([
      ['an unknown prefix', 'so_ffffffffffff_some-secret-value'],
      ['the wrong product prefix', 'xx_abcdef012345_some-secret-value'],
      ['no separators at all', 'sonotakeyatall'],
      ['only one separator', 'so_abcdef012345'],
      ['an empty secret', 'so_abcdef012345_'],
      ['an empty string', ''],
    ])('%s', async (_label, candidate) => {
      const { service } = await create();
      await expect(service.authenticate(candidate)).resolves.toBeNull();
    });

    it('a correct prefix with the wrong secret', async () => {
      // The prefix is public and only used for lookup; it must not be sufficient on its
      // own to authenticate.
      const { service, created } = await create();
      await expect(service.authenticate(`${created.prefix}_wrong-secret`)).resolves.toBeNull();
    });

    it('a revoked key', async () => {
      const rows: Array<Record<string, unknown>> = [];
      const service = serviceWith(rows);
      const key = 'so_abcdef012345_a-valid-looking-secret';

      rows.push({
        prefix: 'so_abcdef012345',
        keyHash: sha256(key),
        revokedAt: new Date(),
        expiresAt: null,
      });

      await expect(service.authenticate(key)).resolves.toBeNull();
    });

    it('an expired key', async () => {
      const rows: Array<Record<string, unknown>> = [];
      const service = serviceWith(rows);
      const key = 'so_abcdef012345_a-valid-looking-secret';

      rows.push({
        prefix: 'so_abcdef012345',
        keyHash: sha256(key),
        revokedAt: null,
        expiresAt: new Date(Date.now() - 1000),
      });

      await expect(service.authenticate(key)).resolves.toBeNull();
    });
  });

  it('refuses to issue a key with an unknown scope', async () => {
    const { service } = await create();

    await expect(
      service.create({
        organizationId,
        name: 'overreaching',
        scopes: ['admin:everything'],
        createdById: '22222222-2222-4222-8222-222222222222',
      }),
    ).rejects.toThrow(/Unknown API key scope/);
  });

  it('refuses to issue a key with no scopes', async () => {
    const { service } = await create();

    await expect(
      service.create({
        organizationId,
        name: 'scopeless',
        scopes: [],
        createdById: '22222222-2222-4222-8222-222222222222',
      }),
    ).rejects.toThrow(/at least one scope/);
  });
});
