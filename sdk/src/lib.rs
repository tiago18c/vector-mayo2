//! The SDK of the MAYO-2 (NIST round 3) verifier for Vector accounts.
//!
//! An account is created with the public key, and the verifier adds the key
//! expanded: [`IDENTITY_LEN`] bytes in all. A signature is over
//! `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;
#[cfg(feature = "client")]
use vector_signer::{signed, SignError, VectorSigner};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-mayo2");
declare_id!("D6xQFYG6NXYwh5C3J7HfoQrezBbfe867PZivQHgPmGgW");

/// Length of a public key: what an account is created with.
pub const PUBLIC_KEY_LEN: usize = 2_928;

/// Length of the identity: the public key, then the prepared key.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN + 119_712;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 239;

/// The signer of a public key, for everything in `vector-signer`. `sign`
/// signs the bytes it is given.
#[cfg(feature = "client")]
pub fn signer<'a>(
    public_key: &[u8; PUBLIC_KEY_LEN],
    mut sign: impl FnMut(&[u8]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(ID, public_key, SIGNATURE_LEN, move |digest| {
        Ok(sign(&signed(digest))?.to_vec())
    })
    .with_identity_len(IDENTITY_LEN)
}

/// `Verify`, the program's one instruction, as the IDL has it:
/// `vector_signer::execute` builds it. Check that the account's key signed
/// `digest`. Vector's `Advance`, later in the transaction, checks that the
/// digest is that transaction. The data is the signature alone.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(name = "vector", docs = "The vector account, which stores the key")),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there",
        display(skip = always)
    )),
    codama(display(
        intent = "Verify MAYO-2 signature",
        interpolated_intent = "Verify MAYO-2 signature by vector ${accounts.vector}"
    ))
)]
struct Verify {
    signature: [u8; 239],
}
const _: () = assert!(size_of::<Verify>() == SIGNATURE_LEN);
