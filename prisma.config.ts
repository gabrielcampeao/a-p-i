// Prisma 7 no longer reads .env implicitly; loading it here keeps the CLI and the
// application reading the same file during local development.
import 'dotenv/config';
import { defineConfig } from 'prisma/config';

/**
 * Prisma 7 keeps connection details out of schema.prisma: the CLI reads them from here,
 * and the runtime client gets an explicit pg pool through a driver adapter
 * (src/database/prisma.service.ts). One less place where a URL can drift.
 */
const connectionString = process.env.DATABASE_URL;

export default defineConfig({
  schema: 'prisma/schema.prisma',

  // Only migration and introspection commands open a connection; `prisma generate` does
  // not. Declaring the datasource conditionally means a build image or a CI lint job can
  // generate the client with no database configured, instead of failing on a URL it was
  // never going to use. Commands that genuinely need one fail with Prisma's own message.
  ...(connectionString ? { datasource: { url: connectionString } } : {}),

  migrations: {
    path: 'prisma/migrations',
    seed: 'tsx prisma/seed.ts',
  },
});
