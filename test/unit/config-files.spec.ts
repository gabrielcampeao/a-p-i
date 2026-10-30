import { envFilesFor } from '../../src/config/config.module';

/**
 * .env.test is committed and deliberately unsafe (rate limits of 100000, private webhook
 * targets allowed). Loaded in every mode, it filled any variable a production process had
 * not set - a production build run locally inherited ALLOW_PRIVATE_WEBHOOK_TARGETS=true.
 */
describe('envFilesFor', () => {
  it('reads .env.test only under test', () => {
    expect(envFilesFor('test')).toEqual(['.env.test']);
  });

  it.each([['production'], ['development'], [undefined]])(
    'never reads .env.test for NODE_ENV=%p',
    (nodeEnv) => {
      expect(envFilesFor(nodeEnv)).not.toContain('.env.test');
    },
  );
});
