import { verifyPassword as verifyScrypt } from "better-auth/crypto";
import { argon2id, argon2Verify } from "hash-wasm";

const ARGON_PREFIX = "$argon2id$";

/**
 * Argon2id (RFC 9106 second recommendation scaled to Convex's 64 MiB isolate:
 * 16 MiB, t=3, p=1). Measured at about 73 ms inside a Convex mutation, against
 * about 160 ms for Better Auth's default scrypt.
 */
export async function hashPassword(password: string): Promise<string> {
  return argon2id({
    password,
    salt: crypto.getRandomValues(new Uint8Array(16)),
    parallelism: 1,
    iterations: 3,
    memorySize: 16384,
    hashLength: 32,
    outputType: "encoded",
  });
}

/** Verifies Argon2id hashes, and Better Auth scrypt hashes from before ironlatch. */
export async function verifyPassword({
  hash,
  password,
}: {
  hash: string;
  password: string;
}): Promise<boolean> {
  if (hash.startsWith(ARGON_PREFIX)) return argon2Verify({ hash, password });
  return verifyScrypt({ hash, password });
}

export function needsRehash(hash: string) {
  return !hash.startsWith(ARGON_PREFIX);
}
