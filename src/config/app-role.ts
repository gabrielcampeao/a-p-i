export type AppRole = 'api' | 'worker' | 'all';

/**
 * Reads APP_ROLE before the Nest container exists.
 *
 * AppModule has to decide whether to import WorkersModule at module-definition time,
 * which is strictly before any provider - including AppConfigService - can be injected.
 * This is the one place a direct environment read is unavoidable; the value is validated
 * properly a moment later when the Zod schema runs, and an invalid value falls back to
 * the safe default rather than silently disabling the workers.
 */
export function appRoleFromEnv(): AppRole {
  const raw = process.env.APP_ROLE;
  return raw === 'api' || raw === 'worker' ? raw : 'all';
}
