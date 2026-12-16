# MAYO-2 for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by a [MAYO-2](https://pqmayo.org) key: a post-quantum signature of 239 bytes, a candidate in round 3 of NIST's additional signatures and not a standard yet. Verified onchain by [`solana-mayo2`](https://github.com/blueshift-gg/solana-mayo2).

> [!WARNING]
> Unaudited, and not deployed.

| | |
|---|---|
| Program ID | `D6xQFYG6NXYwh5C3J7HfoQrezBbfe867PZivQHgPmGgW` |
| Identity | the 2,928-byte public key, then 119,712 bytes prepared from it |
| Signature | 239 bytes |
| The key signs | `"vector:" \|\| digest` |
| Compute units | 429K, with the `Advance`; about 6.9M once, to register |
| Account | 122,752 bytes, 0.855 SOL of rent |

## Use it

```rust
use vector_signer::{execute, Options};

let mut signer = vector_mayo2::signer(&public_key, |bytes| {
    Ok(*mayo2::sign_with_randomness(&key, bytes, &randomness).as_bytes())
});
let executed = execute(
    &mut [signer.at(nonce)],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

In TypeScript there is no package for MAYO-2 yet. `vectorSigner` takes any implementation:

```ts
import { PublicKey } from "@solana/web3.js";
import { execute, signed, vectorSigner } from "@blueshift-gg/vector";

const signer = vectorSigner({
  verifier: new PublicKey("D6xQFYG6NXYwh5C3J7HfoQrezBbfe867PZivQHgPmGgW"),
  identity: publicKey,
  identityLength: 122_640,
  sign: (message) => mayo2.sign(signed(message), secretKey),
});
const { instructions } = await execute({
  signers: [{ signer, nonce }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

`initialize` is 13 instructions here, over 6 transactions. The first is 3,220 bytes, so it needs the V1 format.

`initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## The prepared key

Verifying against the public key expands it first, at about 5.5 million compute units: more than a transaction gets. So it is done once. As Vector creates the account, this program returns the expanded key 1,024 bytes at a time, and Vector stores it after the public key. `Verify` reads it there.

Nobody can store a wrong one. Every byte after the public key is this program's answer, computed onchain from the public key in the account. Anyone can send the `Initialize`s, and the account acts for no one until the last.

It has no account of its own, so it refuses a `Verify` with any account after the digest.

## This repository

```text
program/    the verifier: `verify` and `expand` on vector-interface
sdk/        vector-mayo2: its address, lengths and signer. The program takes its ID from here
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
