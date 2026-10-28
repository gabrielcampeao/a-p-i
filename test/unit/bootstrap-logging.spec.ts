import { Logger, type LoggerService, Module } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { attachLogger } from '../../src/bootstrap';

@Module({})
class EmptyModule {}

/**
 * The worker role builds an HTTP application but never calls listen(), and with
 * bufferLogs Nest only flushes on listen(). A production worker wrote no logs at all.
 */
describe('attachLogger', () => {
  const recorder = (): LoggerService & { lines: string[] } => {
    const lines: string[] = [];
    const record = (message: unknown) => {
      lines.push(String(message));
    };
    return { lines, log: record, error: record, warn: record, debug: record, verbose: record };
  };

  it('delivers startup and later log lines without the HTTP server ever listening', async () => {
    const app = await NestFactory.create(EmptyModule, { bufferLogs: true });
    const logger = recorder();
    try {
      attachLogger(app, logger);
      await app.init();
      new Logger('Probe').log('logged after init, as a worker would');

      // Startup lines buffered before the logger existed have been released...
      expect(logger.lines.some((line) => line.includes('Starting Nest application'))).toBe(true);
      // ...and later lines are no longer buffered.
      expect(logger.lines).toContain('logged after init, as a worker would');
    } finally {
      await app.close();
    }
  });
});
