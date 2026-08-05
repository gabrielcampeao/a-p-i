import type { Config } from 'jest';

/**
 * Integration tests: the real application against a real Postgres and Redis.
 *
 * These are the tests that catch what unit tests structurally cannot - constraint
 * violations, transaction boundaries, advisory locks, Lua scripts, and the races that
 * only appear when two statements genuinely commit.
 *
 * runInBand, not parallel: several suites assert on unique-constraint races and rate
 * limiter state, and parallel workers sharing one database would make those
 * nondeterministic.
 */
const config: Config = {
  rootDir: '.',
  testEnvironment: 'node',
  roots: ['<rootDir>/test/integration'],
  testMatch: ['**/*.spec.ts'],
  transform: {
    '^.+\.ts$': ['ts-jest', { tsconfig: '<rootDir>/tsconfig.json' }],
  },
  setupFiles: ['<rootDir>/test/helpers/setup-env.ts'],
  testTimeout: 30_000,
  maxWorkers: 1,
  clearMocks: true,
  coverageDirectory: 'coverage/integration',
  coverageReporters: ['text-summary', 'lcov'],
};

export default config;
