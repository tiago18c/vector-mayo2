//! MAYO-2: what every verifier has to support, registration, and the
//! signatures, keys and accounts that are refused.
//!
//! The account of a key is created with the 2,928-byte public key, and its
//! verifier adds the key prepared, 119,712 bytes, 1,024 at a time as
//! `Initialize` asks for them. Every `Verify` reads the prepared key in
//! the account.

use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program},
    result::{
        types::{TransactionProgramResult, TransactionResult},
        Check, ProgramResult,
    },
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_mayo2::{Mayo2Pubkey, MAYO2_PREPARED_PUBKEY_LEN};
use solana_program_error::ProgramError;
use vector_mayo2::{signer, ID as MAYO2, IDENTITY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use vector_signer::{execute, find_vector_pda, signed, Options, Prepared, VectorAccount};
use vector_testing::{
    account_len, build_vector_account, load_vector, process_transaction, stored, unsigned, Key,
    NONCE,
};

type PublicKey = [u8; PUBLIC_KEY_LEN];
type Signature = [u8; SIGNATURE_LEN];

/// Vector and this verifier, as built.
fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&MAYO2, "../target/deploy/vector_mayo2_program");
    load_vector(&mut mollusk);
    mollusk
}

/// The key pair of a seed.
fn keypair(seed: u8) -> (PublicKey, mayo2::SecretKey) {
    let (sk, pk) = mayo2::keypair_from_seed(&[seed; mayo2::SECRET_KEY_BYTES]);
    (*pk.as_bytes(), sk)
}

fn sign(message: &[u8; 32], sk: &mayo2::SecretKey) -> Signature {
    sign_bytes(&signed(message), sk)
}

fn sign_bytes(bytes: &[u8], sk: &mayo2::SecretKey) -> Signature {
    *mayo2::sign_with_randomness(sk, bytes, &[9; mayo2::R_BYTES]).as_bytes()
}

// What every verifier has to support.

fn with_key(run: impl FnOnce(Key)) {
    let (pk, sk) = keypair(1);
    run(Key {
        name: "mayo2",
        signer: signer(&pk, |bytes| Ok(sign_bytes(bytes, &sk))),
        mollusk,
    });
}

#[test]
fn initialize() {
    with_key(|key| key.initialize());
}

#[test]
fn advance_empty() {
    with_key(|key| key.advance_empty());
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    with_key(|key| key.round_trip_spl());
}

#[test]
fn close_via_advance() {
    with_key(|key| key.close_via_advance());
}

#[test]
fn withdraw_via_advance() {
    with_key(|key| key.withdraw_via_advance());
}

#[test]
fn refusals() {
    with_key(|key| key.refusals());
}

// Registration.

/// What each payer of a registration starts with.
const FUNDS: u64 = 10_000_000_000;

/// Where the accounts of a [`Registration`] are.
const PAYER: usize = 0;
const OTHER_PAYER: usize = 1;
const VECTOR: usize = 2;

/// The registration of a key, not yet sent: its `Initialize` calls, and the
/// accounts as they are before them.
struct Registration {
    mollusk: Mollusk,
    pk: PublicKey,
    sk: mayo2::SecretKey,
    instructions: Vec<Instruction>,
    accounts: Vec<(Address, Account)>,
}

impl Registration {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let (pk, sk) = keypair(7);
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let payer = Address::new_unique();
        let funded = Account::new(FUNDS, 0, &system_program);
        Self {
            instructions: signer(&pk, |_| Err("no key".into())).initialize(&payer),
            accounts: vec![
                (payer, funded.clone()),
                (Address::new_unique(), funded),
                (find_vector_pda(&MAYO2, &pk).0, Account::default()),
                (system_program, system_program_account),
                (MAYO2, create_program_account_loader_v3(&MAYO2)),
            ],
            mollusk,
            pk,
            sk,
        }
    }

    fn vector(&self) -> &Account {
        &self.accounts[VECTOR].1
    }

    /// Run one instruction, with all the compute units of a transaction. One
    /// that fails changes nothing.
    fn send(&mut self, instruction: &Instruction) -> (ProgramResult, u64) {
        let result = self
            .mollusk
            .process_instruction(instruction, &self.accounts);
        if result.program_result.is_err() {
            assert_eq!(result.resulting_accounts, self.accounts);
        }
        self.accounts = result.resulting_accounts;
        (result.program_result, result.compute_units_consumed)
    }

    /// An advance of the account as it is, signed by its key. While it is
    /// unfinished its nonce is zero, at which the client signs nothing: one
    /// signed at another is as good, as its `Verify` is what refuses.
    fn advance(&self) -> TransactionProgramResult {
        let mut nonce: [u8; 32] = self.vector().data[..32].try_into().unwrap();
        if nonce == [0; 32] {
            nonce = NONCE;
        }
        let prepared = unsigned(&MAYO2, &self.pk, SIGNATURE_LEN, None, nonce, &[]);
        let signature = sign(&prepared.digest, &self.sk);
        process_transaction(
            &self.mollusk,
            &prepared.finish(&[signature]).unwrap(),
            &self.accounts[VECTOR..=VECTOR],
            &[],
        )
        .program_result
    }

    /// The account holds the public key, and the key prepared as
    /// `solana-mayo2` prepares it off chain.
    fn assert_holds_its_key(&self) {
        // Aligned as `prepare_into` writes it.
        let mut prepared = vec![0u64; MAYO2_PREPARED_PUBKEY_LEN / 8];
        // SAFETY: a `u64` is eight bytes, and any bytes are one.
        let prepared = unsafe {
            core::slice::from_raw_parts_mut(
                prepared.as_mut_ptr().cast::<u8>(),
                MAYO2_PREPARED_PUBKEY_LEN,
            )
        };
        Mayo2Pubkey::from_ref(&self.pk)
            .prepare_into(prepared.try_into().unwrap())
            .unwrap();
        assert!(
            self.vector().data[VectorAccount::HEADER_LEN..] == [&self.pk[..], prepared].concat()
        );
    }
}

/// `Initialize` until the account is whole. It pays its rent at each step,
/// and has no nonce, so nothing acts for it, until the last. Then its key
/// advances it, and more calls change nothing.
#[test]
fn an_account_is_unfinished_until_the_last_initialize() {
    let mut registration = Registration::new();
    let calls = registration.instructions.clone();
    let mut units = 0;
    for (landed, call) in calls.iter().enumerate() {
        let (result, consumed) = registration.send(call);
        assert_eq!(result, ProgramResult::Success);
        println!("mayo2 initialize {landed}: {consumed} CUs");
        units += consumed;

        let account = registration.vector();
        let rent = registration
            .mollusk
            .sysvars
            .rent
            .minimum_balance(account.data.len());
        assert_eq!(account.lamports, rent);
        let complete = landed + 1 == calls.len();
        assert_eq!(account.data[..32] != [0; 32], complete);
        assert_eq!(
            registration.advance() == TransactionProgramResult::Success,
            complete
        );
    }
    println!("mayo2 registration: {} calls, {units} CUs", calls.len());
    assert_eq!(
        registration.vector().data.len(),
        VectorAccount::HEADER_LEN + IDENTITY_LEN
    );
    registration.assert_holds_its_key();

    let complete = registration.accounts.clone();
    for call in [&calls[0], &calls[1]] {
        assert_eq!(registration.send(call).0, ProgramResult::Success);
        assert_eq!(registration.accounts, complete);
    }
}

/// Anyone can open the account of a known public key. Whoever sends which
/// calls, it ends with the key prepared as its owner would have, and the
/// owner's own calls still land.
#[test]
fn an_account_opened_by_someone_else_holds_its_owners_key() {
    let mut registration = Registration::new();
    let stranger = registration.accounts[OTHER_PAYER].0;
    let calls = registration.instructions.clone();
    for call in &calls[..5] {
        let mut call = call.clone();
        call.accounts[0] = AccountMeta::new(stranger, true);
        assert_eq!(registration.send(&call).0, ProgramResult::Success);
    }
    assert_eq!(registration.accounts[PAYER].1.lamports, FUNDS);

    // Another key is no continuation of this account.
    let mut foreign = calls[0].clone();
    foreign.data = [&foreign.data[..1], &keypair(8).0[..]].concat();
    assert_eq!(
        registration.send(&foreign).0,
        ProgramResult::Failure(ProgramError::InvalidInstructionData)
    );

    for call in &calls {
        assert_eq!(registration.send(call).0, ProgramResult::Success);
    }
    registration.assert_holds_its_key();
    assert_eq!(registration.advance(), TransactionProgramResult::Success);
}

/// An account is created only with a whole public key.
#[test]
fn initialize_refuses_a_key_of_another_length() {
    for len in [0, 32, PUBLIC_KEY_LEN - 1] {
        let mut registration = Registration::new();
        let mut initialize = registration.instructions[0].clone();
        initialize.data.truncate(1 + len);
        let vector = find_vector_pda(&MAYO2, &registration.pk[..len]).0;
        initialize.accounts[1].pubkey = vector;
        registration.accounts[VECTOR].0 = vector;
        assert_eq!(
            registration.send(&initialize).0,
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
}

/// A first `Initialize` stores whatever it carries. One carrying the public
/// key and then bytes of the caller's choosing would read as a prepared key
/// under way. The verifier expands only an account created with exactly the
/// public key, so such an account never gets a nonce. 7,200 more bytes are
/// the most a first call can carry.
#[test]
fn an_account_created_with_more_than_the_public_key_never_completes() {
    for extra in [1, 1_024, 7_200] {
        let mut registration = Registration::new();
        let mut key = registration.pk.to_vec();
        key.resize(key.len() + extra, 0);
        let vector = find_vector_pda(&MAYO2, &key).0;
        registration.accounts[VECTOR].0 = vector;
        let [mut first, mut later] = [0, 1].map(|i| registration.instructions[i].clone());
        first.accounts[1].pubkey = vector;
        later.accounts[1].pubkey = vector;
        first.data = [&first.data[..1], &key].concat();

        // With no room left for an `Expand`, the first call succeeds, and
        // every later one refuses.
        let mut result = registration.send(&first).0;
        assert_eq!(result.is_ok(), extra == 7_200);
        if result.is_ok() {
            assert_eq!(registration.vector().data[..32], [0; 32]);
            result = registration.send(&later).0;
        }
        assert_eq!(
            result,
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
}

/// An account migrates to another MAYO-2 key: the old key signs the first
/// call, and the same calls as a registration's complete it. Its address
/// stays, and the new key acts.
#[test]
fn an_account_migrates_to_another_key() {
    let (old_pk, old_sk) = keypair(1);
    let mut old = signer(&old_pk, |bytes| Ok(sign_bytes(bytes, &old_sk)));
    let vector = old.address();

    // The registration of key 7, at the address of key 1.
    let mut registration = Registration::new();
    let payer = registration.accounts[PAYER].0;
    let new = signer(&registration.pk, |_| Err("no key".into())).with_address(vector);
    let stored = stored(mollusk(), &old);
    let rent = &registration.mollusk.sysvars.rent;
    let lamports = rent.minimum_balance(account_len(&stored));
    let account = build_vector_account(NONCE, &MAYO2, &old_pk, lamports, &stored);
    registration.accounts[VECTOR] = (vector, account);
    registration.mollusk.warp_to_slot(5);

    let calls = new.migrate(&payer);
    let first = execute(
        &mut [old.at(NONCE)],
        &payer,
        &calls[..1],
        &Options::default(),
    )
    .unwrap();
    let result = process_transaction(
        &registration.mollusk,
        &first.instructions,
        &registration.accounts,
        &[Check::success()],
    );
    registration.accounts = result.resulting_accounts;
    for call in &calls[1..] {
        assert_eq!(registration.vector().data[..32], [0; 32]);
        assert_eq!(registration.send(call).0, ProgramResult::Success);
    }
    registration.assert_holds_its_key();

    let nonce = registration.vector().data[..32].try_into().unwrap();
    let mut new = signer(&registration.pk, |bytes| {
        Ok(sign_bytes(bytes, &registration.sk))
    })
    .with_address(vector);
    let advance = execute(&mut [new.at(nonce)], &payer, &[], &Options::default()).unwrap();
    process_transaction(
        &registration.mollusk,
        &advance.instructions,
        &registration.accounts,
        &[Check::success()],
    );
}

// What `Verify` refuses.

/// An account at `NONCE`, and the message of an empty advance on it.
struct World {
    mollusk: Mollusk,
    sk: mayo2::SecretKey,
    accounts: [(Address, Account); 1],
    message: [u8; 32],
    prepared: Prepared,
}

impl World {
    fn new() -> Self {
        let stored = stored(mollusk(), &signer(&keypair(1).0, |_| Err("no key".into())));
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let (pk, sk) = keypair(1);
        let rent = mollusk.sysvars.rent.minimum_balance(account_len(&stored));
        let account = build_vector_account(NONCE, &MAYO2, &pk, rent, &stored);
        let prepared = unsigned(&MAYO2, &pk, SIGNATURE_LEN, None, NONCE, &[]);
        Self {
            mollusk,
            sk,
            accounts: [(find_vector_pda(&MAYO2, &pk).0, account)],
            message: prepared.digest,
            prepared,
        }
    }

    fn run(&self, prepared: &Prepared, signature: &[u8]) -> TransactionResult {
        let transaction = prepared.clone().finish(&[signature]).unwrap();
        process_transaction(&self.mollusk, &transaction, &self.accounts, &[])
    }

    /// The `Verify` fails with `error`, and changes nothing.
    fn refuses(&self, signature: &[u8], error: ProgramError) {
        let result = self.run(&self.prepared, signature);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(0, error)
        );
        assert_eq!(result.resulting_accounts, self.accounts);
    }
}

/// Every byte of a signature counts.
#[test]
fn a_flipped_bit_anywhere_is_refused() {
    let world = World::new();
    let signature = sign(&world.message, &world.sk);
    for at in 0..SIGNATURE_LEN {
        for bit in [0, 7] {
            let mut signature = signature;
            signature[at] ^= 1 << bit;
            world.refuses(&signature, ProgramError::MissingRequiredSignature);
        }
    }
}

#[test]
fn a_signature_of_another_message_or_key_is_refused() {
    let world = World::new();
    for signature in [
        sign(&[7; 32], &world.sk),
        sign(&world.message, &keypair(2).1),
        [0; SIGNATURE_LEN],
    ] {
        world.refuses(&signature, ProgramError::MissingRequiredSignature);
    }
}

/// The key signs the prefix and the message, never the message alone.
#[test]
fn a_signature_of_the_bare_message_is_refused() {
    let world = World::new();
    let bare = mayo2::sign_with_randomness(&world.sk, &world.message, &[9; mayo2::R_BYTES]);
    world.refuses(bare.as_bytes(), ProgramError::MissingRequiredSignature);
}

#[test]
fn a_signature_of_another_length_is_refused() {
    let world = World::new();
    let signature = sign(&world.message, &world.sk);
    for signature in [
        &[][..],
        &signature[..SIGNATURE_LEN - 1],
        &[&signature[..], &[0]].concat(),
    ] {
        world.refuses(signature, ProgramError::InvalidInstructionData);
    }
}

/// Anything but a whole prepared key after the public key verifies nothing.
#[test]
fn an_identity_of_another_length_is_refused() {
    let mut world = World::new();
    let whole = world.accounts[0].1.data.len();
    let signature = sign(&world.message, &world.sk);
    for len in [VectorAccount::HEADER_LEN, whole - 8, whole + 8] {
        world.accounts[0].1.data.resize(len, 0);
        world.refuses(&signature, ProgramError::InvalidAccountData);
    }
}
