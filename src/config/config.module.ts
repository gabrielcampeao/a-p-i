import { Global, Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { AppConfigService } from './app-config.service';
import { validateEnv } from './env.validation';

/**
 * Which dotenv files may supply values. Real environment variables always win; files only
 * fill gaps, which is exactly why the list matters.
 *
 * `.env.test` holds deliberately unsafe values - rate limits of 100000 and private
 * webhook targets allowed - and is committed. It used to be loaded in every mode, so a
 * production process started from a checkout silently took any variable it had not set
 * from the test file. It is now loaded only under NODE_ENV=test.
 *
 * Exported for tests.
 */
export function envFilesFor(nodeEnv: string | undefined): string[] {
  return nodeEnv === 'test' ? ['.env.test'] : ['.env'];
}

@Global()
@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      cache: true,
      // Read at module-definition time: NODE_ENV has to come from the real environment,
      // since it decides which file to read.
      envFilePath: envFilesFor(process.env.NODE_ENV),
      validate: validateEnv,
    }),
  ],
  providers: [AppConfigService],
  exports: [AppConfigService],
})
export class AppConfigModule {}
