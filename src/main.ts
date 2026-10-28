import 'reflect-metadata';
import { Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Logger as PinoLogger } from 'nestjs-pino';
import { AppModule } from './app.module';
import { AppConfigService } from './config/app-config.service';
import { attachLogger, configureApp } from './bootstrap';
import { setupSwagger } from './swagger';

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    // The real logger is pino, installed a few lines down. Buffering means log lines
    // emitted during module initialisation are not lost before it is ready.
    bufferLogs: true,
  });

  const config = app.get(AppConfigService);
  attachLogger(app, app.get(PinoLogger));
  const logger = new Logger('Bootstrap');

  configureApp(app, config);
  if (config.swaggerEnabled) setupSwagger(app, config);

  if (config.servesHttp) {
    await app.listen(config.port, '0.0.0.0');
    logger.log(
      `SentinelOps listening on port ${config.port} (role=${config.appRole}, env=${config.nodeEnv})`,
    );
    if (config.swaggerEnabled) logger.log('API documentation at /docs');
  } else {
    // Worker-only: bring up the container and the queue consumers without binding a port.
    await app.init();
    logger.log(`SentinelOps worker started (env=${config.nodeEnv})`);
  }
}

bootstrap().catch((error: unknown) => {
  // Nothing is listening yet, so there is no logger to route this through, and the
  // process must exit non-zero for the orchestrator to notice.
  console.error('Failed to start SentinelOps:', error);
  process.exit(1);
});
