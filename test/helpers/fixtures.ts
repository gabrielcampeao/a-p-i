import request from 'supertest';
import type { Role } from '@prisma/client';
import type { TestContext } from './test-app';

export interface TenantFixture {
  organizationId: string;
  slug: string;
  owner: Actor;
  /** Raw refresh token for the owner, for session tests. */
  ownerRefreshToken: string;
}

export interface Actor {
  userId: string;
  email: string;
  accessToken: string;
  role: Role;
}

let counter = 0;
/** Unique per call, so tests never collide on the global unique index on email. */
const unique = (prefix: string) => `${prefix}-${Date.now().toString(36)}-${++counter}`;

export const TEST_PASSWORD = 'a-sufficiently-long-test-password';

export function http(context: TestContext) {
  return request(context.app.getHttpServer());
}

/**
 * Registers a fresh organization through the real API rather than by inserting rows.
 *
 * Going through the endpoint means fixtures exercise the same validation, hashing and
 * transaction boundaries as production, so a test never sets up a state the application
 * itself could not produce.
 */
export async function createTenant(context: TestContext, label = 'acme'): Promise<TenantFixture> {
  const slug = unique(label);
  const email = `owner@${slug}.local`;

  const response = await http(context)
    .post('/v1/auth/register')
    .send({
      email,
      password: TEST_PASSWORD,
      name: 'Test Owner',
      organizationName: `${label} test organization`,
      organizationSlug: slug,
    })
    .expect(201);

  const body = response.body as {
    accessToken: string;
    refreshToken: string;
    organizationId: string;
    userId: string;
    role: Role;
  };

  return {
    organizationId: body.organizationId,
    slug,
    ownerRefreshToken: body.refreshToken,
    owner: {
      userId: body.userId,
      email,
      accessToken: body.accessToken,
      role: body.role,
    },
  };
}

/** Adds a member with a given role and signs them in. */
export async function addMember(
  context: TestContext,
  tenant: TenantFixture,
  role: Role,
): Promise<Actor> {
  const email = `${role.toLowerCase()}-${unique('member')}@${tenant.slug}.local`;

  const invite = await http(context)
    .post('/v1/organization/members')
    .set('authorization', `Bearer ${tenant.owner.accessToken}`)
    .send({ email, name: `Test ${role}`, role })
    .expect(201);

  const { userId, temporaryPassword } = invite.body as {
    userId: string;
    temporaryPassword: string;
  };

  const login = await http(context)
    .post('/v1/auth/login')
    .send({ email, password: temporaryPassword, organizationSlug: tenant.slug })
    .expect(200);

  return {
    userId,
    email,
    role,
    accessToken: (login.body as { accessToken: string }).accessToken,
  };
}

export async function createService(
  context: TestContext,
  actor: Actor,
  overrides: Partial<{ key: string; name: string; escalationPolicyId: string }> = {},
): Promise<{ id: string; key: string }> {
  const key = overrides.key ?? unique('svc');

  const response = await http(context)
    .post('/v1/services')
    .set('authorization', `Bearer ${actor.accessToken}`)
    .send({
      key,
      name: overrides.name ?? 'Test Service',
      tier: 'TIER1',
      ...(overrides.escalationPolicyId ? { escalationPolicyId: overrides.escalationPolicyId } : {}),
    })
    .expect(201);

  return { id: (response.body as { id: string }).id, key };
}

export async function createIncident(
  context: TestContext,
  actor: Actor,
  serviceId: string,
  overrides: Partial<{ title: string; severity: string }> = {},
): Promise<{ id: string; number: number; version: number }> {
  const response = await http(context)
    .post('/v1/incidents')
    .set('authorization', `Bearer ${actor.accessToken}`)
    .send({
      title: overrides.title ?? 'Test incident',
      severity: overrides.severity ?? 'SEV3',
      serviceId,
    })
    .expect(201);

  return response.body as { id: string; number: number; version: number };
}

export async function createApiKey(
  context: TestContext,
  actor: Actor,
  scopes: string[] = ['alerts:ingest'],
): Promise<string> {
  const response = await http(context)
    .post('/v1/api-keys')
    .set('authorization', `Bearer ${actor.accessToken}`)
    .send({ name: 'test key', scopes })
    .expect(201);

  return (response.body as { key: string }).key;
}
