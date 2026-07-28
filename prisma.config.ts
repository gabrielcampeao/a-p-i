// Prisma 7 no longer reads .env implicitly; loading it here keeps the CLI and the
// application reading the same file during local development.
import 'dotenv/config';
import { defineConfig, env } from 'prisma/config';

/**
 * Prisma 7 keeps connection details out of schema.prisma: the CLI reads them from here,
 * and the runtime client gets an explicit pg pool through a driver adapter
 * (src/database/prisma.service.ts). One less place where a URL can drift.
 */
export default defineConfig({
  schema: 'prisma/schema.prisma',
  datasource: {
    url: env('DATABASE_URL'),
  },
  migrations: {
    path: 'prisma/migrations',
    seed: 'tsx prisma/seed.ts',
  },
});
