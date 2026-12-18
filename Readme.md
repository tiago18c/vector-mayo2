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
| Compute units | 433K, with the `Advance`; about 6.9M once, to register |
| Account | 122,752 bytes, 0.855 SOL of rent |

## Use it

```rust
use vector_mayo2::Mayo2;
use vector_signer::{execute, Account, Options};

let account = Account::new(Mayo2::new(public_key));
let executed = execute(
    &mut [account.at(nonce, ()).sign_with(|message| {
        Ok(mayo2::sign_with_randomness(&key, message, &randomness).as_bytes().to_vec())
    })],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

```ts
import { execute, vector } from "@blueshift-gg/vector";
import { mayo2 } from "@blueshift-gg/vector-mayo2";

const account = vector(mayo2(publicKey));
const { instructions } = await execute({
  signers: [{ ...account.at(nonce), sign: (message) => mayo2Sign(message, secretKey) }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

The SDK hands your function exactly the bytes the key signs, and never sees the key. `account.initialize` is 13 instructions here, over several transactions. The first carries the 2,928-byte key, so it needs the V1 format.

`account.initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## The prepared key

Verifying against the public key expands it first, at about 5.5 million compute units: more than a transaction gets. So it is done once. As Vector creates the account, this program returns the expanded key 1,024 bytes at a time, and Vector stores it after the public key. `Verify` reads it there.

Nobody can store a wrong one. Every byte after the public key is this program's answer, computed onchain from the public key in the account. Anyone can send the `Initialize`s, and the account acts for no one until the last.

The key never changes: the account has no state, and its `Verify` is the signature alone.

## This repository

```text
program/    the verifier: `verify` and `expand` on vector-interface
sdk/        vector-mayo2: its address, lengths and key. The program takes its ID from here
sdk/ts/     @blueshift-gg/vector-mayo2, the same in TypeScript
fixtures/   sdk.json: what both SDKs build for one key, byte for byte
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
