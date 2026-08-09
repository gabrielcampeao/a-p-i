import { Controller, Get, VERSION_NEUTRAL } from '@nestjs/common';
import { ApiExcludeController } from '@nestjs/swagger';
import { PrismaService } from '../database/prisma.service';
import { RedisService } from '../common/redis/redis.service';
import { MetricsService } from '../metrics/metrics.service';
import { Public } from '../auth/decorators/public.decorator';
import { ServiceUnavailableError } from '../common/errors/app-error';

interface DependencyStatus {
  status: 'up' | 'down';
  latencyMs?: number;
  error?: string;
}

interface ReadinessResponse {
  status: 'ok' | 'degraded';
  uptimeSeconds: number;
  dependencies: Record<string, DependencyStatus>;
}

@ApiExcludeController()
// Version-neutral: probes are infrastructure, and an orchestrator's health check URL
// must not move when the API contract version does.
@Controller({ path: 'health', version: VERSION_NEUTRAL })
export class HealthController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly metrics: MetricsService,
  ) {}

  /**
   * Liveness: is this process still able to serve at all?
   *
   * Deliberately checks nothing external. A liveness probe that touches the database
   * turns a database blip into a rolling restart of every instance, which is how a brief
   * outage becomes a long one. Only a hung or broken process should fail this.
   */
  @Public()
  @Get('live')
  live(): { status: string; uptimeSeconds: number } {
    return { status: 'ok', uptimeSeconds: Math.floor(process.uptime()) };
  }

  /**
   * Readiness: should this instance receive traffic right now?
   *
   * This one does check dependencies, because an instance that cannot reach Postgres
   * should be taken out of the load balancer rather than serving 500s.
   */
  @Public()
  @Get('ready')
  async ready(): Promise<ReadinessResponse> {
    const [database, redis] = await Promise.all([
      this.probe('database', () => this.prisma.ping()),
      this.probe('redis', () => this.redis.ping()),
    ]);

    const response: ReadinessResponse = {
      status: database.status === 'up' && redis.status === 'up' ? 'ok' : 'degraded',
      uptimeSeconds: Math.floor(process.uptime()),
      dependencies: { database, redis },
    };

    // 503 is what an orchestrator acts on; the details name the dependency at fault for
    // the human reading the probe output.
    if (response.status !== 'ok') {
      throw new ServiceUnavailableError('One or more dependencies are unavailable', {
        details: { dependencies: response.dependencies },
      });
    }
    return response;
  }

  private async probe(name: string, check: () => Promise<void>): Promise<DependencyStatus> {
    const startedAt = process.hrtime.bigint();
    try {
      await check();
      const latencyMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
      this.metrics.dependencyUp.set({ dependency: name }, 1);
      this.metrics.databaseDuration.observe({ operation: `${name}_ping` }, latencyMs / 1000);
      return { status: 'up', latencyMs: Math.round(latencyMs * 100) / 100 };
    } catch (error) {
      this.metrics.dependencyUp.set({ dependency: name }, 0);
      return {
        status: 'down',
        // The message is safe - a connection error, not a query or credential - and an
        // operator staring at a failing probe needs it.
        error: error instanceof Error ? error.message.slice(0, 200) : 'unknown error',
      };
    }
  }
}
