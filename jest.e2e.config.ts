import type { Config } from 'jest';

/**
 * End-to-end tests: complete user journeys and the negative cases that matter most -
 * cross-tenant access, privilege escalation, and replayed credentials.
 */
const config: Config = {
  rootDir: '.',
  testEnvironment: 'node',
  roots: ['<rootDir>/test/e2e'],
  testMatch: ['**/*.spec.ts'],
  transform: {
    '^.+\.ts$': ['ts-jest', { tsconfig: '<rootDir>/tsconfig.json' }],
  },
  setupFiles: ['<rootDir>/test/helpers/setup-env.ts'],
  testTimeout: 30_000,
  maxWorkers: 1,
  clearMocks: true,
  coverageDirectory: 'coverage/e2e',
  coverageReporters: ['text-summary', 'lcov'],
};

export default config;
