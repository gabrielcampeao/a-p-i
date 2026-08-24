/**
 * Local development seed.
 *
 * Produces an organization that already looks like a week into production: services with
 * real dependencies, an on-call rota, incidents spread across the lifecycle, a published
 * runbook with history, and a postmortem. The point is that `docker compose up` followed
 * by `npm run db:seed` gives something worth clicking through, rather than empty lists.
 *
 * DEMO CREDENTIALS ONLY. These passwords are printed to the console on purpose and are
 * safe precisely because they are public, local and worthless. Nothing here may ever run
 * against a real database - see the production guard below.
 */
import 'dotenv/config';
import { randomUUID } from 'node:crypto';
import { hash } from '@node-rs/argon2';
import { PrismaPg } from '@prisma/adapter-pg';
import {
  ActorType,
  AlertStatus,
  EscalationTargetType,
  IncidentSeverity,
  IncidentStatus,
  PostmortemStatus,
  PrismaClient,
  Role,
  RunbookStatus,
  ServiceStatus,
  ServiceTier,
  TimelineEventType,
} from '@prisma/client';
import { generateApiKey } from '../src/api-keys/api-key.format';
import { assertSeedTargetAllowed } from './seed-guard';

const DEMO_PASSWORD = 'sentinelops-demo-2026';
const ORG_SLUG = 'acme-engineering';

const adapter = new PrismaPg({ connectionString: process.env.DATABASE_URL });
const prisma = new PrismaClient({ adapter });

const minutesAgo = (minutes: number) => new Date(Date.now() - minutes * 60_000);
const hoursAgo = (hours: number) => minutesAgo(hours * 60);
const daysAgo = (days: number) => hoursAgo(days * 24);

async function main(): Promise<void> {
  // Refuses outright on NODE_ENV=production, and refuses on any non-loopback database
  // unless SEED_CONFIRM=yes is set. See prisma/seed-guard.ts for why the connection
  // target is checked rather than only the environment name.
  const target = assertSeedTargetAllowed({
    databaseUrl: process.env.DATABASE_URL,
    nodeEnv: process.env.NODE_ENV,
    confirm: process.env.SEED_CONFIRM,
  });

  console.log(
    `Seeding SentinelOps demo data into "${target.host || 'unix socket'}" (${target.kind})...`,
  );

  // Idempotent: re-running the seed rebuilds the demo organization from scratch rather
  // than accumulating duplicates. Cascades take the rest of the tree with it.
  await prisma.organization.deleteMany({ where: { slug: ORG_SLUG } });

  const organization = await prisma.organization.create({
    data: { name: 'Acme Engineering', slug: ORG_SLUG, plan: 'enterprise' },
  });

  const passwordHash = await hash(DEMO_PASSWORD, {
    algorithm: 2,
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
  });

  const people = [
    { email: 'owner@acme.local', name: 'Dana Okafor', role: Role.OWNER },
    { email: 'admin@acme.local', name: 'Priya Raman', role: Role.ADMIN },
    { email: 'responder@acme.local', name: 'Tomas Lindqvist', role: Role.RESPONDER },
    { email: 'responder2@acme.local', name: 'Yuki Tanaka', role: Role.RESPONDER },
    { email: 'viewer@acme.local', name: 'Sam Beaumont', role: Role.VIEWER },
  ];

  const users: Record<string, string> = {};
  for (const person of people) {
    const user = await prisma.user.upsert({
      where: { email: person.email },
      create: {
        email: person.email,
        name: person.name,
        passwordHash,
        emailVerifiedAt: new Date(),
      },
      update: { passwordHash, name: person.name },
    });
    users[person.email] = user.id;

    await prisma.membership.create({
      data: { organizationId: organization.id, userId: user.id, role: person.role },
    });
  }

  const owner = users['owner@acme.local'] as string;
  const admin = users['admin@acme.local'] as string;
  const responder = users['responder@acme.local'] as string;
  const responder2 = users['responder2@acme.local'] as string;

  // --- Teams ---------------------------------------------------------------

  const platform = await prisma.team.create({
    data: {
      organizationId: organization.id,
      key: 'platform',
      name: 'Platform Engineering',
      description: 'Owns the gateway, the data stores and the deployment pipeline.',
      members: { create: [{ userId: responder }, { userId: admin }] },
    },
  });

  const payments = await prisma.team.create({
    data: {
      organizationId: organization.id,
      key: 'payments',
      name: 'Payments',
      description: 'Owns checkout, the payment provider integration and reconciliation.',
      members: { create: [{ userId: responder2 }] },
    },
  });

  const leadership = await prisma.team.create({
    data: {
      organizationId: organization.id,
      key: 'engineering-leadership',
      name: 'Engineering Leadership',
      description: 'Final escalation target for customer-facing outages.',
      members: { create: [{ userId: owner }] },
    },
  });

  // --- Escalation policies -------------------------------------------------

  const criticalPolicy = await prisma.escalationPolicy.create({
    data: {
      organizationId: organization.id,
      name: 'Critical path',
      description: 'For anything a customer can see. Walks the ladder twice before giving up.',
      repeatCount: 1,
      levels: {
        create: [
          {
            position: 1,
            delayMinutes: 5,
            targets: { create: [{ type: EscalationTargetType.TEAM, teamId: platform.id }] },
          },
          {
            position: 2,
            delayMinutes: 10,
            targets: { create: [{ type: EscalationTargetType.TEAM, teamId: payments.id }] },
          },
          {
            position: 3,
            delayMinutes: 15,
            targets: {
              create: [
                { type: EscalationTargetType.TEAM, teamId: leadership.id },
                { type: EscalationTargetType.USER, userId: owner },
              ],
            },
          },
        ],
      },
    },
  });

  const standardPolicy = await prisma.escalationPolicy.create({
    data: {
      organizationId: organization.id,
      name: 'Business hours',
      description: 'For internal tooling, where a slower response is acceptable.',
      levels: {
        create: [
          {
            position: 1,
            delayMinutes: 30,
            targets: { create: [{ type: EscalationTargetType.TEAM, teamId: platform.id }] },
          },
        ],
      },
    },
  });

  // --- Services ------------------------------------------------------------

  const serviceSpecs = [
    {
      key: 'api-gateway',
      name: 'API Gateway',
      tier: ServiceTier.TIER1,
      team: platform.id,
      policy: criticalPolicy.id,
      status: ServiceStatus.OPERATIONAL,
      description: 'Edge routing, TLS termination and request authentication.',
    },
    {
      key: 'payments-service',
      name: 'Payments Service',
      tier: ServiceTier.TIER1,
      team: payments.id,
      policy: criticalPolicy.id,
      status: ServiceStatus.DEGRADED,
      description: 'Card authorisation and capture via the upstream provider.',
    },
    {
      key: 'auth-service',
      name: 'Authentication Service',
      tier: ServiceTier.TIER1,
      team: platform.id,
      policy: criticalPolicy.id,
      status: ServiceStatus.OPERATIONAL,
      description: 'Sessions, tokens and single sign-on.',
    },
    {
      key: 'primary-database',
      name: 'Primary Database',
      tier: ServiceTier.TIER1,
      team: platform.id,
      policy: criticalPolicy.id,
      status: ServiceStatus.OPERATIONAL,
      description: 'PostgreSQL cluster backing every transactional service.',
    },
    {
      key: 'mobile-app',
      name: 'Mobile App',
      tier: ServiceTier.TIER2,
      team: payments.id,
      policy: standardPolicy.id,
      status: ServiceStatus.OPERATIONAL,
      description: 'iOS and Android clients.',
    },
    {
      key: 'notification-service',
      name: 'Notification Service',
      tier: ServiceTier.TIER3,
      team: platform.id,
      policy: standardPolicy.id,
      status: ServiceStatus.OPERATIONAL,
      description: 'Transactional email and push delivery.',
    },
  ];

  const services: Record<string, string> = {};
  for (const spec of serviceSpecs) {
    const service = await prisma.service.create({
      data: {
        organizationId: organization.id,
        key: spec.key,
        name: spec.name,
        description: spec.description,
        tier: spec.tier,
        status: spec.status,
        ownerTeamId: spec.team,
        escalationPolicyId: spec.policy,
      },
    });
    services[spec.key] = service.id;
  }

  // --- Incidents -----------------------------------------------------------

  let incidentNumber = 0;

  const openSev1 = await prisma.incident.create({
    data: {
      organizationId: organization.id,
      number: ++incidentNumber,
      title: 'Card authorisations failing for EU customers',
      description:
        'Authorisation success rate dropped from 98% to 41% for EU-issued cards. The ' +
        'provider status page reports elevated errors in their Frankfurt region.',
      severity: IncidentSeverity.SEV1,
      status: IncidentStatus.MITIGATING,
      serviceId: services['payments-service'] as string,
      reporterId: responder2,
      assigneeId: responder2,
      escalationPolicyId: criticalPolicy.id,
      escalationLevel: 2,
      activeDedupKey: 'seed-payments-auth-failure',
      triggeredAt: minutesAgo(48),
      acknowledgedAt: minutesAgo(44),
      responders: {
        create: [
          { userId: responder2, role: 'incident_commander' },
          { userId: responder, role: 'responder' },
        ],
      },
      timeline: {
        create: [
          {
            type: TimelineEventType.CREATED,
            actorType: ActorType.API_KEY,
            actorLabel: 'api-key:prometheus',
            message: 'Incident opened at SEV1',
            createdAt: minutesAgo(48),
          },
          {
            type: TimelineEventType.ACKNOWLEDGED,
            actorType: ActorType.USER,
            actorId: responder2,
            actorLabel: 'responder2@acme.local',
            message: 'Acknowledged by responder2@acme.local',
            metadata: { secondsToAcknowledge: 240 },
            createdAt: minutesAgo(44),
          },
          {
            type: TimelineEventType.ESCALATED,
            actorType: ActorType.SYSTEM,
            actorLabel: 'escalation-policy',
            message: 'Escalated to level 2',
            metadata: { level: 2, round: 0, notified: 1 },
            createdAt: minutesAgo(38),
          },
          {
            type: TimelineEventType.STATUS_CHANGED,
            actorType: ActorType.USER,
            actorId: responder2,
            actorLabel: 'responder2@acme.local',
            message: 'Status changed from INVESTIGATING to IDENTIFIED',
            metadata: { from: 'INVESTIGATING', to: 'IDENTIFIED' },
            createdAt: minutesAgo(30),
          },
          {
            type: TimelineEventType.NOTE_ADDED,
            actorType: ActorType.USER,
            actorId: responder2,
            actorLabel: 'responder2@acme.local',
            message: 'Failing over EU traffic to the secondary provider.',
            createdAt: minutesAgo(22),
          },
          {
            type: TimelineEventType.STATUS_CHANGED,
            actorType: ActorType.USER,
            actorId: responder2,
            actorLabel: 'responder2@acme.local',
            message: 'Status changed from IDENTIFIED to MITIGATING',
            metadata: { from: 'IDENTIFIED', to: 'MITIGATING' },
            createdAt: minutesAgo(20),
          },
        ],
      },
    },
  });

  // Unacknowledged on purpose: this is the one the escalation worker will pick up and
  // walk, so the background machinery is visible within a minute of seeding.
  const triggeredSev2 = await prisma.incident.create({
    data: {
      organizationId: organization.id,
      number: ++incidentNumber,
      title: 'Elevated 5xx rate on /v1/checkout',
      description: 'Error rate above the 1% SLO for 5 consecutive minutes.',
      severity: IncidentSeverity.SEV2,
      status: IncidentStatus.TRIGGERED,
      serviceId: services['api-gateway'] as string,
      reporterId: null,
      escalationPolicyId: criticalPolicy.id,
      activeDedupKey: 'seed-gateway-5xx',
      triggeredAt: minutesAgo(3),
      timeline: {
        create: [
          {
            type: TimelineEventType.CREATED,
            actorType: ActorType.API_KEY,
            actorLabel: 'api-key:prometheus',
            message: 'Incident opened at SEV2',
            createdAt: minutesAgo(3),
          },
        ],
      },
    },
  });

  const investigating = await prisma.incident.create({
    data: {
      organizationId: organization.id,
      number: ++incidentNumber,
      title: 'Push notifications delayed by up to 20 minutes',
      severity: IncidentSeverity.SEV3,
      status: IncidentStatus.INVESTIGATING,
      serviceId: services['notification-service'] as string,
      reporterId: admin,
      assigneeId: responder,
      escalationPolicyId: standardPolicy.id,
      activeDedupKey: 'seed-notification-backlog',
      triggeredAt: hoursAgo(5),
      acknowledgedAt: new Date(hoursAgo(5).getTime() + 600_000),
      timeline: {
        create: [
          {
            type: TimelineEventType.CREATED,
            actorType: ActorType.USER,
            actorId: admin,
            actorLabel: 'admin@acme.local',
            message: 'Incident opened at SEV3',
            createdAt: hoursAgo(5),
          },
        ],
      },
    },
  });

  const resolvedIncident = await prisma.incident.create({
    data: {
      organizationId: organization.id,
      number: ++incidentNumber,
      title: 'Login failures after auth service deploy',
      description: 'Deploy 4f21ac shipped a misconfigured token audience.',
      severity: IncidentSeverity.SEV1,
      status: IncidentStatus.RESOLVED,
      serviceId: services['auth-service'] as string,
      reporterId: responder,
      assigneeId: responder,
      escalationPolicyId: criticalPolicy.id,
      escalationLevel: 1,
      triggeredAt: daysAgo(3),
      acknowledgedAt: new Date(daysAgo(3).getTime() + 120_000),
      resolvedAt: new Date(daysAgo(3).getTime() + 2_520_000),
      timeline: {
        create: [
          {
            type: TimelineEventType.CREATED,
            actorType: ActorType.API_KEY,
            actorLabel: 'api-key:prometheus',
            message: 'Incident opened at SEV1',
            createdAt: daysAgo(3),
          },
          {
            type: TimelineEventType.RESOLVED,
            actorType: ActorType.USER,
            actorId: responder,
            actorLabel: 'responder@acme.local',
            message: 'Status changed from MITIGATING to RESOLVED',
            metadata: { from: 'MITIGATING', to: 'RESOLVED', secondsToResolve: 2520 },
            createdAt: new Date(daysAgo(3).getTime() + 2_520_000),
          },
        ],
      },
    },
  });

  const closedIncident = await prisma.incident.create({
    data: {
      organizationId: organization.id,
      number: ++incidentNumber,
      title: 'Read replica lag above 30 seconds',
      severity: IncidentSeverity.SEV3,
      status: IncidentStatus.CLOSED,
      serviceId: services['primary-database'] as string,
      reporterId: admin,
      assigneeId: admin,
      triggeredAt: daysAgo(9),
      acknowledgedAt: new Date(daysAgo(9).getTime() + 300_000),
      resolvedAt: new Date(daysAgo(9).getTime() + 4_200_000),
      closedAt: daysAgo(8),
      timeline: {
        create: [
          {
            type: TimelineEventType.CREATED,
            actorType: ActorType.USER,
            actorId: admin,
            actorLabel: 'admin@acme.local',
            message: 'Incident opened at SEV3',
            createdAt: daysAgo(9),
          },
          {
            type: TimelineEventType.CLOSED,
            actorType: ActorType.USER,
            actorId: admin,
            actorLabel: 'admin@acme.local',
            message: 'Status changed from RESOLVED to CLOSED',
            metadata: { from: 'RESOLVED', to: 'CLOSED' },
            createdAt: daysAgo(8),
          },
        ],
      },
    },
  });

  // --- Alerts --------------------------------------------------------------

  await prisma.alert.createMany({
    data: [
      {
        organizationId: organization.id,
        source: 'prometheus',
        externalId: 'seed-alert-0001',
        fingerprint: 'seed-payments-auth-failure',
        severity: IncidentSeverity.SEV1,
        title: 'PaymentAuthorisationFailureRate > 50%',
        labels: { alertname: 'PaymentAuthFailure', region: 'eu-central-1', env: 'production' },
        serviceId: services['payments-service'] as string,
        incidentId: openSev1.id,
        receivedAt: minutesAgo(48),
      },
      // A repeat of the same condition: same fingerprint, deduplicated into the incident
      // above rather than opening a second one.
      {
        organizationId: organization.id,
        source: 'prometheus',
        externalId: 'seed-alert-0002',
        fingerprint: 'seed-payments-auth-failure',
        severity: IncidentSeverity.SEV1,
        title: 'PaymentAuthorisationFailureRate > 50%',
        labels: { alertname: 'PaymentAuthFailure', region: 'eu-central-1', env: 'production' },
        serviceId: services['payments-service'] as string,
        incidentId: openSev1.id,
        status: AlertStatus.DEDUPED,
        receivedAt: minutesAgo(46),
      },
      {
        organizationId: organization.id,
        source: 'prometheus',
        externalId: 'seed-alert-0003',
        fingerprint: 'seed-gateway-5xx',
        severity: IncidentSeverity.SEV2,
        title: 'GatewayErrorRate > 1%',
        labels: { alertname: 'GatewayErrorRate', route: '/v1/checkout', env: 'production' },
        serviceId: services['api-gateway'] as string,
        incidentId: triggeredSev2.id,
        receivedAt: minutesAgo(3),
      },
      {
        organizationId: organization.id,
        source: 'datadog',
        externalId: 'seed-alert-0004',
        fingerprint: 'seed-notification-backlog',
        severity: IncidentSeverity.SEV3,
        title: 'Notification queue depth above 10k',
        labels: { monitor: 'notification-queue-depth', env: 'production' },
        serviceId: services['notification-service'] as string,
        incidentId: investigating.id,
        receivedAt: hoursAgo(5),
      },
      {
        organizationId: organization.id,
        source: 'prometheus',
        externalId: 'seed-alert-0005',
        fingerprint: 'seed-auth-token-audience',
        severity: IncidentSeverity.SEV1,
        title: 'AuthTokenRejectionRate > 20%',
        labels: { alertname: 'AuthTokenRejection', env: 'production' },
        serviceId: services['auth-service'] as string,
        incidentId: resolvedIncident.id,
        status: AlertStatus.RESOLVED,
        receivedAt: daysAgo(3),
        resolvedAt: new Date(daysAgo(3).getTime() + 2_520_000),
      },
    ],
  });

  // --- Runbooks ------------------------------------------------------------

  const gatewayRunbook = await prisma.runbook.create({
    data: {
      organizationId: organization.id,
      name: 'API Gateway failure',
      description: 'First response for elevated error rates or latency at the edge.',
      ownerTeamId: platform.id,
      status: RunbookStatus.PUBLISHED,
      publishedVersion: 2,
      versions: {
        create: [
          {
            version: 1,
            status: RunbookStatus.PUBLISHED,
            publishedAt: daysAgo(30),
            createdById: admin,
            changelog: 'Initial version.',
            steps: [
              {
                title: 'Check the gateway health endpoint',
                command: 'curl -sf https://api.internal/health',
              },
              {
                title: 'Check recent deployments',
                description: 'Anything shipped in the last hour is the first suspect.',
              },
              {
                title: 'Check the error rate by route',
                command: 'sum by (route) (rate(http_requests_total{status=~"5.."}[5m]))',
              },
            ],
          },
          {
            version: 2,
            status: RunbookStatus.PUBLISHED,
            publishedAt: daysAgo(2),
            createdById: responder,
            changelog: 'Added database connectivity and rollback steps after INC-4.',
            steps: [
              {
                title: 'Check the gateway health endpoint',
                command: 'curl -sf https://api.internal/health',
              },
              {
                title: 'Check recent deployments',
                description: 'Anything shipped in the last hour is the first suspect.',
              },
              {
                title: 'Check the error rate by route',
                command: 'sum by (route) (rate(http_requests_total{status=~"5.."}[5m]))',
              },
              {
                title: 'Check database connectivity from a gateway pod',
                command: 'kubectl exec deploy/api-gateway -- pg_isready -h $DB_HOST',
              },
              {
                title: 'Roll back the most recent deployment if the correlation is clear',
                command: 'kubectl rollout undo deploy/api-gateway',
              },
            ],
          },
          {
            // A draft on top of a published version: the immutability rule in the data.
            version: 3,
            status: RunbookStatus.DRAFT,
            createdById: responder,
            changelog: 'Work in progress: add the CDN cache-purge step.',
            steps: [
              {
                title: 'Check the gateway health endpoint',
                command: 'curl -sf https://api.internal/health',
              },
              { title: 'Check recent deployments' },
              { title: 'Check the error rate by route' },
              { title: 'Check database connectivity from a gateway pod' },
              {
                title: 'Purge the CDN cache',
                description: 'Only if stale error pages are being served.',
              },
              { title: 'Roll back the most recent deployment if the correlation is clear' },
            ],
          },
        ],
      },
    },
  });

  await prisma.runbook.create({
    data: {
      organizationId: organization.id,
      name: 'Payment provider degradation',
      description: 'Failing over card processing to the secondary provider.',
      ownerTeamId: payments.id,
      status: RunbookStatus.PUBLISHED,
      publishedVersion: 1,
      versions: {
        create: [
          {
            version: 1,
            status: RunbookStatus.PUBLISHED,
            publishedAt: daysAgo(14),
            createdById: responder2,
            steps: [
              { title: 'Confirm the provider status page' },
              { title: 'Check the authorisation success rate by issuing region' },
              {
                title: 'Enable the secondary provider for the affected region',
                command: 'flagctl set payments.secondary_provider=true --region eu',
              },
              { title: 'Announce degraded capture times in the status page' },
              { title: 'Reconcile pending authorisations once the primary recovers' },
            ],
          },
        ],
      },
    },
  });

  // --- Postmortem ----------------------------------------------------------

  await prisma.postmortem.create({
    data: {
      organizationId: organization.id,
      incidentId: resolvedIncident.id,
      title: 'Login failures after auth service deploy',
      summary:
        'A configuration change shipped with deploy 4f21ac set the JWT audience claim to ' +
        'the staging value. Every token minted for 42 minutes was rejected by the API ' +
        'gateway, so no user could sign in, though existing sessions were unaffected.',
      impact:
        'Roughly 12,000 sign-in attempts failed between 09:14 and 09:56 UTC. No data was ' +
        'lost and no incorrect authorisation decision was made - the failure was closed.',
      rootCause:
        'The audience value was read from an environment variable that is set in staging ' +
        'and absent in production, and the deploy pipeline had no check that the resulting ' +
        'configuration was complete. The service started successfully with an empty value.',
      resolution:
        'Rolled back to the previous release, then re-deployed with the variable set ' +
        'explicitly in the production manifest.',
      actionItems: [
        {
          description:
            'Validate required configuration at process start and refuse to boot without it',
          owner: 'Platform Engineering',
          status: 'done',
        },
        {
          description: 'Add a synthetic login check to the post-deploy smoke test',
          owner: 'Platform Engineering',
          status: 'in_progress',
        },
        {
          description: 'Alert on authentication success rate rather than only on error rate',
          owner: 'Platform Engineering',
          status: 'open',
        },
      ],
      status: PostmortemStatus.PUBLISHED,
      authorId: responder,
      publishedAt: daysAgo(2),
      createdAt: daysAgo(3),
    },
  });

  // --- API key -------------------------------------------------------------

  // Generated fresh on every run rather than committed. A key whose value lives in the
  // repository is a working credential for anybody who has read it, and the previous
  // fixed key would have been planted verbatim in whatever database the seed reached.
  // Only the hash is stored; the raw key is printed once, below.
  const demoKey = generateApiKey();
  await prisma.apiKey.create({
    data: {
      organizationId: organization.id,
      name: 'prometheus (demo)',
      prefix: demoKey.prefix,
      keyHash: demoKey.keyHash,
      scopes: ['alerts:ingest', 'services:read'],
      createdById: admin,
    },
  });

  // --- Audit trail ---------------------------------------------------------

  await prisma.auditLog.createMany({
    data: [
      {
        organizationId: organization.id,
        actorType: ActorType.USER,
        actorId: owner,
        actorLabel: 'owner@acme.local',
        action: 'organization.created',
        resourceType: 'organization',
        resourceId: organization.id,
        createdAt: daysAgo(60),
      },
      {
        organizationId: organization.id,
        actorType: ActorType.USER,
        actorId: owner,
        actorLabel: 'owner@acme.local',
        action: 'member.invited',
        resourceType: 'membership',
        resourceId: responder,
        metadata: { role: 'RESPONDER' },
        createdAt: daysAgo(59),
      },
      {
        organizationId: organization.id,
        actorType: ActorType.USER,
        actorId: responder,
        actorLabel: 'responder@acme.local',
        action: 'incident.resolved',
        resourceType: 'incident',
        resourceId: resolvedIncident.id,
        createdAt: new Date(daysAgo(3).getTime() + 2_520_000),
      },
      {
        organizationId: organization.id,
        actorType: ActorType.USER,
        actorId: responder,
        actorLabel: 'responder@acme.local',
        action: 'runbook.published',
        resourceType: 'runbook',
        resourceId: gatewayRunbook.id,
        metadata: { version: 2 },
        createdAt: daysAgo(2),
      },
    ],
  });

  // --- Outbox ---------------------------------------------------------------

  // A committed-but-unpublished event, so the relay has something to do on first start.
  await prisma.outboxEvent.create({
    data: {
      id: randomUUID(),
      organizationId: organization.id,
      eventType: 'incident.created',
      aggregateType: 'incident',
      aggregateId: triggeredSev2.id,
      payload: {
        id: triggeredSev2.id,
        number: triggeredSev2.number,
        title: triggeredSev2.title,
        severity: triggeredSev2.severity,
        status: triggeredSev2.status,
      },
      occurredAt: minutesAgo(3),
    },
  });

  console.log(`
SentinelOps demo data ready.

  Organization   Acme Engineering (${ORG_SLUG})
  Services       ${serviceSpecs.length}
  Teams          3
  Incidents      ${incidentNumber} (INC-2 is unacknowledged and will escalate)
  Runbooks       2 (one with a published v1, v2 and a draft v3)
  Postmortems    1 published

  DEMO LOGINS - local development only, never reuse these anywhere real:

    owner@acme.local       ${DEMO_PASSWORD}   OWNER
    admin@acme.local       ${DEMO_PASSWORD}   ADMIN
    responder@acme.local   ${DEMO_PASSWORD}   RESPONDER
    responder2@acme.local  ${DEMO_PASSWORD}   RESPONDER
    viewer@acme.local      ${DEMO_PASSWORD}   VIEWER

  Sign in:

    curl -s localhost:3000/v1/auth/login -H 'content-type: application/json' \\
      -d '{"email":"responder@acme.local","password":"${DEMO_PASSWORD}"}'

  DEMO API KEY - shown once, regenerated on every seed run:

    ${demoKey.key}

  Ingest an alert with it:

    curl -s localhost:3000/v1/alerts \
      -H 'content-type: application/json' \
      -H 'x-api-key: ${demoKey.key}' \
      -d '{"source":"prometheus","externalId":"demo-1","serviceKey":"api-gateway",
           "severity":"SEV2","title":"Synthetic check failing"}'

  Closed incident kept for history: INC-${closedIncident.number}
`);
}

main()
  .catch((error: unknown) => {
    console.error('Seed failed:', error);
    process.exitCode = 1;
  })
  .finally(() => {
    void prisma.$disconnect();
  });
