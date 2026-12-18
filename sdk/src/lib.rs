//! The SDK of the MAYO-2 (NIST round 3) verifier for Vector accounts.
//!
//! An account is created with the public key, and the verifier adds the key
//! expanded: [`IDENTITY_LEN`] bytes in all. A signature is over
//! `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;
#[cfg(feature = "client")]
use solana_address::Address;

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-mayo2");
declare_id!("D6xQFYG6NXYwh5C3J7HfoQrezBbfe867PZivQHgPmGgW");

/// Length of a public key: what an account is created with.
pub const PUBLIC_KEY_LEN: usize = 2_928;

/// Length of the identity: the public key, then the prepared key.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN + 119_712;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 239;

/// A MAYO-2 public key, for everything in `vector-signer`. Its private key
/// signs the message it is given.
#[cfg(feature = "client")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mayo2 {
    public_key: [u8; PUBLIC_KEY_LEN],
}

#[cfg(feature = "client")]
impl Mayo2 {
    /// The key of `public_key`.
    pub fn new(public_key: [u8; PUBLIC_KEY_LEN]) -> Self {
        Self { public_key }
    }
}

#[cfg(feature = "client")]
impl vector_signer::Key for Mayo2 {
    type Update = ();

    fn verifier(&self) -> Address {
        ID
    }

    fn identity(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    fn identity_len(&self) -> usize {
        IDENTITY_LEN
    }

    fn update(&self, _: &()) -> Result<Vec<u8>, vector_signer::SignError> {
        Ok(Vec::new())
    }

    fn signature_len(&self) -> usize {
        SIGNATURE_LEN
    }
}

/// `Verify`, the program's one instruction, as the IDL has it:
/// `vector_signer::execute` builds it. Check that the account's key signed
/// `digest`. Vector's `Advance`, later in the transaction, checks that the
/// digest is that transaction. The data is the signature alone: the key never
/// changes, so the account's `state_len` is 0 and it has no state.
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
