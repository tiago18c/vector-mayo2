import { PublicKey } from "@solana/web3.js";

import { verifierKey, type Key } from "@blueshift-gg/vector";

/** A copy of `bytes`, which came from the caller, if there are `length` of them. */
function exactly(length: number, bytes: Uint8Array, what: string): Uint8Array {
  if (bytes.length !== length) throw new Error(`${what} is ${length} bytes, got ${bytes.length}`);
  return Uint8Array.from(bytes);
}

/** Length of a MAYO-2 signature. */
export const MAYO2_SIGNATURE_LEN = 239;

/** Length of what the account stores: the public key, and the expansion its verifier adds. */
export const MAYO2_IDENTITY_LEN = 122640;

/** The MAYO-2 (NIST round 3) verifier. */
export const MAYO2 = new PublicKey("D6xQFYG6NXYwh5C3J7HfoQrezBbfe867PZivQHgPmGgW");

/** A 2,928-byte public key. Its private key signs the message it is given. */
export function mayo2(publicKey: Uint8Array): Key {
  return verifierKey({
    verifier: MAYO2,
    signatureLength: MAYO2_SIGNATURE_LEN,
    identity: exactly(2928, publicKey, "A MAYO-2 public key"),
    identityLength: MAYO2_IDENTITY_LEN,
  });
}
