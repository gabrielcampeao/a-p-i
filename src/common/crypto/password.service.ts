import { Injectable } from '@nestjs/common';
import { Algorithm, hash, verify } from '@node-rs/argon2';

/**
 * Argon2id, the memory-hard construction OWASP recommends for password storage. The
 * parameters follow the OWASP cheat-sheet baseline (19 MiB, 2 iterations, 1 degree of
 * parallelism): enough to make GPU cracking uneconomical without pricing out a small
 * container.
 *
 * @node-rs/argon2 ships prebuilt binaries, so a fresh clone does not need a C toolchain.
 */
const ARGON2_OPTIONS = {
  algorithm: Algorithm.Argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
} as const;

/**
 * A precomputed hash of a value nobody knows. Verifying against it on a nonexistent
 * account burns the same CPU time as a real check, so login timing does not reveal
 * whether an email is registered.
 */
const DUMMY_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$c2VudGluZWxvcHNkdW1teXNhbHQ$0lE5cFmxV8Tt4GYHb8OKTCnFrJ7hiJmLDfAZIvSHQ8A';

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

  /** Call on the "user does not exist" path to equalise response time. */
  async burnTime(plaintext: string): Promise<void> {
    await this.verify(DUMMY_HASH, plaintext);
  }
}
