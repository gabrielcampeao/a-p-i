/**
 * Writes the OpenAPI document to openapi.json without starting a server.
 *
 * Useful for generating clients and for diffing the contract in review. It runs in CI so
 * that a decorator mistake which breaks document generation is caught there rather than
 * when someone opens /docs - and because it needs no database, it runs in the fast
 * static-analysis job alongside lint and typecheck.
 *
 * Run with ts-node rather than tsx: esbuild does not emit decorator metadata, and
 * without that metadata Nest cannot resolve the provider graph.
 */
import 'reflect-metadata';
import { writeFileSync } from 'node:fs';
import { Test } from '@nestjs/testing';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { SwaggerModule } from '@nestjs/swagger';
import { AppModule } from '../src/app.module';
import { AppConfigService } from '../src/config/app-config.service';
import { PrismaService } from '../src/database/prisma.service';
import { RedisService } from '../src/common/redis/redis.service';
import { QueueService } from '../src/jobs/queue.service';
import { configureApp } from '../src/bootstrap';
import { buildOpenApiConfig } from '../src/swagger';

async function main(): Promise<void> {
  // The document is built purely from decorator metadata, so the infrastructure
  // dependencies are stubbed rather than connected.
  const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(PrismaService)
    .useValue({ $connect: () => Promise.resolve(), $disconnect: () => Promise.resolve() })
    .overrideProvider(RedisService)
    .useValue({ client: {}, createQueueConnection: () => ({ on: () => undefined }) })
    .overrideProvider(QueueService)
    .useValue({ registerRepeatableJobs: () => Promise.resolve() })
    .compile();

  const app = moduleRef.createNestApplication<NestExpressApplication>({ logger: false });
  const config = app.get(AppConfigService);

  // The same configuration main.ts applies, so the documented paths carry the /v1
  // prefix the running API actually serves.
  configureApp(app, config);
  await app.init();

  const document = SwaggerModule.createDocument(app, buildOpenApiConfig());

  writeFileSync('openapi.json', `${JSON.stringify(document, null, 2)}\n`);
  console.log(`Wrote openapi.json with ${Object.keys(document.paths ?? {}).length} paths`);

  await app.close();
}

main().catch((error: unknown) => {
  console.error('Failed to export the OpenAPI document:', error);
  process.exit(1);
});
