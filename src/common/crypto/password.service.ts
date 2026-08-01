import { Injectable } from '@nestjs/common';
import { hash, verify } from '@node-rs/argon2';

/**
 * @node-rs/argon2 declares Algorithm as an ambient const enum, which has no runtime
 * representation under isolatedModules. The numeric value is part of the library's
 * published API: 0 = Argon2d, 1 = Argon2i, 2 = Argon2id.
 */
const ARGON2ID = 2;

/**
 * Argon2id, the memory-hard construction OWASP recommends for password storage. The
 * parameters follow the OWASP cheat-sheet baseline - 19 MiB, 2 iterations, 1 degree of
 * parallelism - which makes GPU cracking uneconomical without pricing out a small
 * container.
 *
 * @node-rs/argon2 ships prebuilt binaries, so a fresh clone needs no C toolchain.
 */
const ARGON2_OPTIONS = {
  algorithm: ARGON2ID,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
} as const;

/**
 * A real Argon2id hash of a throwaway string, verified against when the account does not
 * exist. It has to be a genuine hash rather than a placeholder: a malformed one would
 * make verify() fail instantly, which is precisely the timing difference this exists to
 * remove. Covered by a unit test that asserts it still parses.
 */
const DUMMY_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$MYx5gR24ghWD19lT10pSHA$hsgAKIefgBd8brtOWYAgQWBUHj3L+RUbaybrur1W8wg';

@Injectable()
export class PasswordService {
  hash(plaintext: string): Promise<string> {
    return hash(plaintext, ARGON2_OPTIONS);
  }

  async verify(storedHash: string, plaintext: string): Promise<boolean> {
    try {
      return await verify(storedHash, plaintext, ARGON2_OPTIONS);
    } catch {
      // A malformed or truncated hash in the database is a corrupted row, not a valid
      // login. Fail closed rather than letting the exception escape as a 500.
      return false;
    }
  }

  /**
   * Call on the "user does not exist" path to equalise response time. Without it, login
   * latency alone tells an attacker which email addresses are registered.
   */
  async burnTime(plaintext: string): Promise<void> {
    await this.verify(DUMMY_HASH, plaintext);
  }
}
