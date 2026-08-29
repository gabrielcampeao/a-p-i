import type { Config } from 'jest';

/**
 * Unit tests: pure domain logic and collaborators that can be faked. No database, no
 * Redis, no network - so this suite runs in a couple of seconds and is the one a
 * developer keeps in watch mode.
 *
 * Coverage thresholds are scoped to the modules this suite is actually responsible for.
 * A single global threshold across the whole codebase would be satisfied by controllers
 * that integration tests already cover, and would say nothing about whether the rules
 * that matter - the state machine, the permission matrix, SSRF validation - are tested.
 */
const config: Config = {
  rootDir: '.',
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/test/unit'],
  testMatch: ['**/*.spec.ts'],
  transform: {
    '^.+\\.ts$': ['ts-jest', { tsconfig: '<rootDir>/tsconfig.json' }],
  },
  clearMocks: true,
  restoreMocks: true,
  collectCoverageFrom: [
    'src/**/*.ts',
    'prisma/seed-guard.ts',
    '!src/**/*.spec.ts',
    '!src/**/*.module.ts',
    '!src/**/index.ts',
    '!src/main.ts',
    '!src/worker.ts',
    '!src/**/dto/**',
    // DTOs are declarative; class-validator behaviour is asserted over HTTP instead.
    '!src/**/*.dto.ts',
  ],
  coverageDirectory: 'coverage/unit',
  coverageReporters: ['text-summary', 'lcov', 'json-summary'],
  coverageThreshold: {
    // Logic that decides who may do what, and what an incident is allowed to do next.
    // These are the files where a regression is a security or correctness incident.
    './src/incidents/domain/': { statements: 95, branches: 90, functions: 95, lines: 95 },
    './src/auth/rbac/': { statements: 95, branches: 90, functions: 95, lines: 95 },
    './src/common/http/url-safety.ts': { statements: 90, branches: 85, functions: 90, lines: 90 },
    './src/common/crypto/': { statements: 85, branches: 75, functions: 85, lines: 85 },
    './src/common/pagination/cursor.ts': {
      statements: 90,
      branches: 85,
      functions: 90,
      lines: 90,
    },
    // Normalisation is the only thing standing between a tenant and unbounded metric
    // cardinality, and the seed guard is the only thing standing between a careless
    // command and a real database.
    './src/alerts/alert-source.ts': { statements: 100, branches: 100, functions: 100, lines: 100 },
    './prisma/seed-guard.ts': { statements: 95, branches: 90, functions: 95, lines: 95 },
    './src/webhooks/webhook-signature.ts': {
      statements: 95,
      branches: 90,
      functions: 95,
      lines: 95,
    },
  },
};

export default config;
