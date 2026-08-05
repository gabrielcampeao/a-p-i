/**
 * Guarantees a deterministic environment before the application module is imported.
 *
 * .env.test is committed and loaded by the config module, but CI supplies real
 * environment variables which take precedence. The only thing forced here is NODE_ENV,
 * because a suite that accidentally ran as `development` would enable pretty logging and
 * relax the production guards.
 */
process.env.NODE_ENV = 'test';
process.env.APP_ROLE = 'api';
