//! The MAYO-2 (NIST round 3) verifier for Vector accounts.
//! See [`vector_interface`].
//!
//! Verifying against the 2,928-byte public key expands it first, at about
//! 5.5 million compute units. So the identity is the public key and then
//! the key already expanded, its prepared form: 122,640 bytes.
//!
//! # Expand
//!
//! See [`vector_interface`]. Returns the next 1,024 bytes of the prepared
//! key (the last piece is 928), computed from the public key in the
//! account, then nothing.
//!
//! # Verify
//!
//! See [`vector_interface::verify`]. A signature is 239 bytes, over
//! `"vector:" || digest`.
#![no_std]

use pinocchio::{cpi::set_return_data, error::ProgramError, AccountView, Address, ProgramResult};
use solana_mayo2::{
    Mayo2PreparedPubkey, Mayo2Pubkey, Mayo2Signature, MAYO2_PREPARED_PUBKEY_LEN, MAYO2_PUBKEY_LEN,
};
use vector_interface::{key_and_added, signed, Entry, EXPAND_LEN, IDENTITY};

pinocchio::program_entrypoint_with_r2!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use vector_mayo2::ID;
use vector_mayo2::{IDENTITY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};

// The lengths clients build with are the keys' own.
const _: () = assert!(PUBLIC_KEY_LEN == MAYO2_PUBKEY_LEN);
const _: () = assert!(IDENTITY_LEN == PUBLIC_KEY_LEN + MAYO2_PREPARED_PUBKEY_LEN);
const _: () = assert!(SIGNATURE_LEN == size_of::<Mayo2Signature>());
// The prepared key is read in place, as 64-bit words, so it starts at a
// multiple of 8 in the account.
const _: () = assert!((IDENTITY + PUBLIC_KEY_LEN).is_multiple_of(8));

/// One `Expand`'s worth of the prepared key, aligned as it is written.
#[repr(align(8))]
struct Piece([u8; EXPAND_LEN]);

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match accounts {
        [vector] => expand(vector),
        _ => vector_interface::verify(program_id, accounts, instruction_data, verify),
    }
}

/// `Expand`: return what follows the identity `vector` holds so far.
fn expand(vector: &AccountView) -> ProgramResult {
    let account = vector.try_borrow()?;
    let (public_key, prepared) = key_and_added(&account).ok_or(ProgramError::InvalidAccountData)?;
    let public_key =
        Mayo2Pubkey::try_from_slice(public_key).map_err(|_| ProgramError::InvalidAccountData)?;

    // Vector appends exactly what this returns, so the prepared key so far
    // is whole pieces.
    let left = MAYO2_PREPARED_PUBKEY_LEN
        .checked_sub(prepared.len())
        .ok_or(ProgramError::InvalidAccountData)?;
    if left == 0 {
        return Ok(());
    }
    let mut piece = Piece([0; EXPAND_LEN]);
    let piece = &mut piece.0[..left.min(EXPAND_LEN)];
    public_key
        .prepare_range_into(prepared.len(), piece)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    set_return_data(piece);
    Ok(())
}

/// Check that the key `identity` signed `entry`'s digest.
pub fn verify(identity: &[u8], entry: Entry) -> ProgramResult {
    // Read in place, as 64-bit words, after the public key.
    let key = identity
        .get(PUBLIC_KEY_LEN..)
        .and_then(|prepared| Mayo2PreparedPubkey::try_from_slice(prepared).ok())
        .ok_or(ProgramError::InvalidAccountData)?;
    let signature = Mayo2Signature::try_from_slice(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    match signature.verify_with_prepared(&signed(entry.digest), key) {
        true => Ok(()),
        false => Err(ProgramError::MissingRequiredSignature),
    }
}
