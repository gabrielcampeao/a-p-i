import 'reflect-metadata';
import { Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { Logger as PinoLogger } from 'nestjs-pino';
import { AppModule } from './app.module';
import { attachLogger } from './bootstrap';

/**
 * Worker entrypoint.
 *
 * Same container image and same code as the API - only the entrypoint and APP_ROLE
 * differ. Running the workers as their own deployment means a burst of webhook retries
 * cannot compete with request handling for CPU, and each half scales on its own signal.
 */
async function bootstrap(): Promise<void> {
  process.env.APP_ROLE ??= 'worker';

  const app = await NestFactory.createApplicationContext(AppModule, { bufferLogs: true });
  attachLogger(app, app.get(PinoLogger));
  app.enableShutdownHooks();

  new Logger('Worker').log('SentinelOps worker started');
}

bootstrap().catch((error: unknown) => {
  console.error('Failed to start SentinelOps worker:', error);
  process.exit(1);
});
