extern crate std;

use std::string::ToString as _;
use std::vec::Vec as StdVec;

use ed25519_dalek::Signer as _;
use hybrid_array::Array;
use ml_dsa::{
    signature::Keypair as _, EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey,
};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    testutils::Ledger as _,
    xdr::{Limits, ScVal, WriteXdr},
    Address, BytesN, Env, IntoVal, String, TryFromVal, Val,
};

use crate::{
    AegisFleet, AegisFleetClient, ClassicalKey, ClassicalSignature, Error, MlDsaPublicKey,
    MlDsaSignature, RootProof, OP_DEPLOY, OP_EXECUTE, OP_EXTEND, OP_PROPOSE, OP_REGISTER,
    PROTOCOL_TAG,
};

const NETWORK_ID: [u8; 32] = [2u8; 32];
const TIMELOCK: u64 = 3_600;
const START: u64 = 1_700_000_000;

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn seed(domain: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = domain.wrapping_mul(53).wrapping_add(i as u8);
    }
    out
}

fn bytes_n<const N: usize>(env: &Env, slice: &[u8]) -> BytesN<N> {
    let mut arr = [0u8; N];
    assert_eq!(slice.len(), N, "encoded material has the wrong length");
    arr.copy_from_slice(slice);
    BytesN::from_array(env, &arr)
}

struct Owner {
    ml: SigningKey<MlDsa65>,
    classical: ed25519_dalek::SigningKey,
}

impl Owner {
    fn new() -> Self {
        let ml_seed: [u8; 32] = seed(101);
        Owner {
            ml: SigningKey::from_seed(&Array::try_from(&ml_seed[..]).unwrap()),
            classical: ed25519_dalek::SigningKey::from_bytes(&seed(102)),
        }
    }

    fn public(&self, env: &Env) -> MlDsaPublicKey {
        let enc: EncodedVerifyingKey<MlDsa65> = self.ml.verifying_key().encode();
        MlDsaPublicKey::Dsa65(bytes_n(env, enc.as_slice()))
    }

    fn classical_public(&self, env: &Env) -> ClassicalKey {
        ClassicalKey::Ed25519(BytesN::from_array(
            env,
            &self.classical.verifying_key().to_bytes(),
        ))
    }

    /// Signs one fleet operation message with both factors, bound to `nonce` and `expiry_ledger`.
    fn proof(
        &self,
        env: &Env,
        fleet: &Address,
        payload: &[u8],
        nonce: u64,
        expiry_ledger: u32,
    ) -> RootProof {
        let mut full = StdVec::from(payload);
        full.extend_from_slice(&nonce.to_be_bytes());
        full.extend_from_slice(&expiry_ledger.to_be_bytes());
        let context = domain_context(env, fleet);
        let sig: Signature<MlDsa65> = self
            .ml
            .expanded_key()
            .sign_deterministic(&full, &context)
            .expect("ml-dsa signing");
        let enc: EncodedSignature<MlDsa65> = sig.encode();
        let classical = ClassicalSignature::Ed25519(BytesN::from_array(
            env,
            &self.classical.sign(&full).to_bytes(),
        ));
        RootProof {
            ml_dsa: MlDsaSignature::Dsa65(bytes_n(env, enc.as_slice())),
            classical,
            nonce,
            expiry_ledger,
        }
    }

    /// A structurally valid proof that is missing the classical factor.
    fn ml_only_proof(
        &self,
        env: &Env,
        fleet: &Address,
        payload: &[u8],
        nonce: u64,
        expiry_ledger: u32,
    ) -> RootProof {
        let mut proof = self.proof(env, fleet, payload, nonce, expiry_ledger);
        proof.classical = ClassicalSignature::None;
        proof
    }
}

/// The fleet's domain separation context, recomputed off-chain.
fn domain_context(env: &Env, fleet: &Address) -> StdVec<u8> {
    let mut buf = StdVec::new();
    buf.extend_from_slice(&env.ledger().network_id().to_array());
    let address_val: Val = fleet.clone().into_val(env);
    let address_scval: ScVal = ScVal::try_from_val(env, &address_val).expect("address scval");
    buf.extend_from_slice(&address_scval.to_xdr(Limits::none()).expect("address xdr"));
    buf.extend_from_slice(PROTOCOL_TAG);
    sha256(&buf).to_vec()
}

fn operation_prefix(op: u8) -> StdVec<u8> {
    let mut message = StdVec::from(*b"AegisPQ:fleet:v1:");
    message.push(op);
    message
}

fn register_message(tag: &str, wasm_hash: &[u8; 32]) -> StdVec<u8> {
    let mut message = operation_prefix(OP_REGISTER);
    message.extend_from_slice(tag.as_bytes());
    message.extend_from_slice(wasm_hash);
    message
}

fn propose_message(tag: &str, wasm_hash: &[u8; 32]) -> StdVec<u8> {
    let mut message = operation_prefix(OP_PROPOSE);
    message.extend_from_slice(tag.as_bytes());
    message.extend_from_slice(wasm_hash);
    message
}

fn execute_message(tag: &str, wasm_hash: &[u8; 32], proposed_at: u64) -> StdVec<u8> {
    let mut message = operation_prefix(OP_EXECUTE);
    message.extend_from_slice(tag.as_bytes());
    message.extend_from_slice(wasm_hash);
    message.extend_from_slice(&proposed_at.to_be_bytes());
    message
}

fn extend_message(tag: &str, threshold: u32, extend_to: u32) -> StdVec<u8> {
    let mut message = operation_prefix(OP_EXTEND);
    message.extend_from_slice(tag.as_bytes());
    message.extend_from_slice(&threshold.to_be_bytes());
    message.extend_from_slice(&extend_to.to_be_bytes());
    message
}

fn deploy_message(env: &Env, salt: &[u8; 32], args: &soroban_sdk::Vec<Val>) -> StdVec<u8> {
    let xdr_bytes = soroban_sdk::xdr::ToXdr::to_xdr(args.clone(), env);
    let raw: StdVec<u8> = xdr_bytes.iter().collect();
    let args_hash = sha256(&raw);
    let mut message = operation_prefix(OP_DEPLOY);
    message.extend_from_slice(salt);
    message.extend_from_slice(&args_hash);
    message
}

struct Fixture {
    env: Env,
    fleet: Address,
    owner: Owner,
}

impl Fixture {
    fn new() -> Self {
        let env = Env::default();
        env.ledger().set_network_id(NETWORK_ID);
        env.ledger().set_timestamp(START);
        env.ledger().set_sequence_number(100);
        let owner = Owner::new();
        let fleet = env.register(
            AegisFleet,
            (
                owner.public(&env),
                owner.classical_public(&env),
                TIMELOCK,
                String::from_str(&env, "aegis-vault-v1"),
            ),
        );
        Fixture { env, fleet, owner }
    }

    fn client(&self) -> AegisFleetClient<'_> {
        AegisFleetClient::new(&self.env, &self.fleet)
    }

    fn tag(&self) -> String {
        String::from_str(&self.env, "aegis-vault-v1")
    }

    fn sign(&self, payload: &[u8]) -> RootProof {
        let nonce = self.client().nonce();
        let expiry = self.env.ledger().sequence() + 100;
        self.owner
            .proof(&self.env, &self.fleet, payload, nonce, expiry)
    }

    fn register(&self, tag: &str, hash: &Wasm) -> TryOut {
        let message = register_message(tag, &hash.bytes);
        let proof = self.sign(&message);
        self.client()
            .try_register_executable(&proof, &String::from_str(&self.env, tag), &hash.hash)
    }

    fn propose(&self, tag: &str, hash: &Wasm) -> TryOut {
        let message = propose_message(tag, &hash.bytes);
        let proof = self.sign(&message);
        self.client()
            .try_propose_upgrade(&proof, &String::from_str(&self.env, tag), &hash.hash)
    }

    /// Upload a distinct, valid wasm module and return both its hash and the raw
    /// hash bytes used to build the signed message.
    ///
    /// `executable_refs().set` refuses a hash with no uploaded code behind it,
    /// exactly as the real network does, so tests cannot use made-up hashes.
    fn wasm(&self, seed: u8) -> Wasm {
        // A minimal module carrying the `contractenvmetav0` section that the
        // host requires before it will store a wasm blob. Its interface version
        // is the protocol 30 / pre-release 0 pair, encoded as an XDR
        // `ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion`.
        let mut bytes: StdVec<u8> = StdVec::from(*b"\0asm\x01\0\0\0");
        bytes.push(0x00); // custom section
        bytes.push(31); // payload length: name length byte + 17 + 12 + seed
        bytes.push(17); // name length
        bytes.extend_from_slice(b"contractenvmetav0");
        bytes.extend_from_slice(&[0, 0, 0, 0]); // ScEnvMetaKindInterfaceVersion
        bytes.extend_from_slice(&30u32.to_be_bytes()); // ledger protocol
        bytes.extend_from_slice(&0u32.to_be_bytes()); // pre-release
        bytes.push(seed); // keeps every test blob distinct
        let hash = self
            .env
            .deployer()
            .upload_contract_wasm(soroban_sdk::Bytes::from_slice(&self.env, &bytes));
        Wasm {
            bytes: hash.to_array(),
            hash,
        }
    }

    fn execute(&self) -> TryOut {
        let proposal = self.client().proposal().expect("a proposal exists");
        let message = execute_message(
            proposal.tag.to_string().as_str(),
            &proposal.wasm_hash.to_array(),
            proposal.proposed_at,
        );
        let proof = self.sign(&message);
        self.client().try_execute_upgrade(&proof)
    }

    fn ref_ttl(&self, tag: &str) -> u32 {
        let key = String::from_str(&self.env, tag);
        self.env
            .as_contract(&self.fleet, || self.env.executable_refs().get_ttl(&key))
    }
}

/// An uploaded wasm module and the hash that identifies it.
struct Wasm {
    hash: BytesN<32>,
    bytes: [u8; 32],
}

/// The `try_` shape of a client method whose success type is `()`.
type TryOut = Result<
    Result<(), <() as TryFromVal<Env, Val>>::Error>,
    Result<Error, soroban_sdk::InvokeError>,
>;

fn contract_error(result: TryOut) -> Option<Error> {
    match result {
        Err(Ok(error)) => Some(error),
        _ => None,
    }
}

#[test]
fn test_register_and_rotate_requires_both_factors() {
    let f = Fixture::new();
    let hash = f.wasm(1);

    // ML-DSA alone is refused before anything is written.
    let message = register_message("aegis-vault-v1", &hash.bytes);
    let expiry = f.env.ledger().sequence() + 100;
    let ml_only = f.owner.ml_only_proof(&f.env, &f.fleet, &message, 0, expiry);
    let refused = f
        .client()
        .try_register_executable(&ml_only, &f.tag(), &hash.hash);
    assert_eq!(
        contract_error(refused),
        Some(Error::ClassicalSignatureRequired)
    );
    assert!(!f.client().has_executable_ref(&f.tag()));
    assert_eq!(f.client().nonce(), 0);

    // Both factors: the tag is registered and nonce advances.
    f.register("aegis-vault-v1", &hash).unwrap().unwrap();
    assert!(f.client().has_executable_ref(&f.tag()));
    assert_eq!(f.client().executable_ref(&f.tag()), Some(hash.hash.clone()));
    assert_eq!(f.client().nonce(), 1);

    // A stale proof for another hash cannot rotate even on another tag.
    let new_hash = f.wasm(2);
    let stale = register_message("other-tag", &hash.bytes);
    let stale_proof = f.owner.proof(&f.env, &f.fleet, &stale, 1, expiry);
    let replay = f.client().try_register_executable(
        &stale_proof,
        &String::from_str(&f.env, "other-tag"),
        &new_hash.hash,
    );
    assert!(
        replay.is_err(),
        "a proof for another hash must not register"
    );
    assert_eq!(f.client().executable_ref(&f.tag()), Some(hash.hash.clone()));
}

#[test]
fn test_forced_upgrade_rejected() {
    let f = Fixture::new();
    let hash = f.wasm(4);
    f.register("aegis-vault-v1", &hash).unwrap().unwrap();

    // Without a proposal there is nothing to execute. The contract loads the
    // proposal before verifying any proof, so any well-formed proof will do.
    let no_proposal_proof = f.sign(&execute_message("none", &[0u8; 32], 0));
    let no_proposal = f.client().try_execute_upgrade(&no_proposal_proof);
    assert_eq!(contract_error(no_proposal), Some(Error::NoProposal));

    // A proposal does not change the shared executable on its own: an attached
    // vault keeps running the reviewed code until the timelock has elapsed and
    // the owner signs again.
    let next = f.wasm(5);
    f.propose("aegis-vault-v1", &next).unwrap().unwrap();
    assert_eq!(f.client().executable_ref(&f.tag()), Some(hash.hash.clone()));

    // `deploy_vault` only creates new instances from `(fleet, salt)` and cannot target
    // or overwrite an existing contract (like a pinned vault). Calling it with a valid
    // owner proof deploys a fresh contract address != fleet, and a second deploy on the
    // same salt fails even with a fresh owner proof.
    let salt = [7u8; 32];
    let args = soroban_sdk::Vec::new(&f.env);
    let message = deploy_message(&f.env, &salt, &args);
    let proof = f.sign(&message);
    let deployed = f
        .client()
        .try_deploy_vault(&proof, &BytesN::from_array(&f.env, &salt), &args)
        .expect("deploy_vault with valid proof must succeed")
        .expect("deploy_vault must return contract address");
    assert_ne!(deployed, f.fleet);
    assert_eq!(f.client().nonce(), 3);

    // Re-deploying at the same salt with a fresh valid proof cannot overwrite.
    let repeat_proof = f.sign(&message);
    let repeat = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        f.client()
            .try_deploy_vault(&repeat_proof, &BytesN::from_array(&f.env, &salt), &args)
    }));
    assert!(
        !matches!(repeat, Ok(Ok(Ok(_)))),
        "deploy_vault must not overwrite an existing deployed instance"
    );

    let unproven_salt = [8u8; 32];
    // A proof over a different salt is not a proof for this deployment.
    let unproven_message = deploy_message(&f.env, &[9u8; 32], &args);
    let wrong = f.sign(&unproven_message);
    let nonce_before = f.client().nonce();
    let refused =
        f.client()
            .try_deploy_vault(&wrong, &BytesN::from_array(&f.env, &unproven_salt), &args);
    assert!(refused.is_err(), "a deploy must carry the owner's proof");
    assert_eq!(f.client().nonce(), nonce_before);
}

#[test]
fn test_early_upgrade_execute_rejected() {
    let f = Fixture::new();
    let first = f.wasm(1);
    let second = f.wasm(2);
    f.register("aegis-vault-v1", &first).unwrap().unwrap();
    f.propose("aegis-vault-v1", &second).unwrap().unwrap();

    // One second before the timelock elapses.
    f.env.ledger().set_timestamp(START + TIMELOCK - 1);
    assert_eq!(contract_error(f.execute()), Some(Error::TimelockNotElapsed));
    assert_eq!(
        f.client().executable_ref(&f.tag()),
        Some(first.hash.clone())
    );

    // Exactly at the boundary the upgrade is allowed.
    f.env.ledger().set_timestamp(START + TIMELOCK);
    f.execute().unwrap().unwrap();
    assert_eq!(
        f.client().executable_ref(&f.tag()),
        Some(second.hash.clone())
    );
    assert!(f.client().proposal().unwrap().executed);

    // And it cannot be executed twice.
    assert_eq!(
        contract_error(f.execute()),
        Some(Error::ProposalAlreadyExecuted)
    );
}

#[test]
fn test_executable_ref_archive_requires_and_mode() {
    let f = Fixture::new();
    let hash = f.wasm(9);
    f.register("aegis-vault-v1", &hash).unwrap().unwrap();

    // Reference entries cannot be deleted, only left to expire by TTL inaction,
    // so the lifecycle control is TTL management. Extending requires both factors.
    let message = extend_message("aegis-vault-v1", 1_000, 500_000);
    let expiry = f.env.ledger().sequence() + 100;
    let nonce = f.client().nonce();
    let ml_only = f
        .owner
        .ml_only_proof(&f.env, &f.fleet, &message, nonce, expiry);
    let refused =
        f.client()
            .try_extend_executable_ref_ttl(&ml_only, &f.tag(), &1_000u32, &500_000u32);
    assert_eq!(
        contract_error(refused),
        Some(Error::ClassicalSignatureRequired)
    );

    let proof = f.sign(&message);
    f.client()
        .try_extend_executable_ref_ttl(&proof, &f.tag(), &1_000u32, &500_000u32)
        .unwrap()
        .unwrap();
    let extended = f.ref_ttl("aegis-vault-v1");
    assert!(
        extended >= 1_000,
        "the reference TTL must be extended, got {extended}"
    );

    // Rotating an active tag via register_executable is rejected; upgrades must
    // go through propose_upgrade -> timelock -> execute_upgrade.
    assert_eq!(f.client().executable_ref(&f.tag()), Some(hash.hash.clone()));
    let rotated = f.wasm(10);
    assert_eq!(
        contract_error(f.register("aegis-vault-v1", &rotated)),
        Some(Error::TagAlreadyExists)
    );
    f.propose("aegis-vault-v1", &rotated).unwrap().unwrap();
    f.env.ledger().set_timestamp(START + TIMELOCK);
    f.execute().unwrap().unwrap();
    assert_eq!(
        f.client().executable_ref(&f.tag()),
        Some(rotated.hash.clone())
    );

    // Extending an unregistered tag is refused rather than silently creating one.
    let unknown_tag = String::from_str(&f.env, "does-not-exist");
    let message = extend_message("does-not-exist", 1_000, 500_000);
    let proof = f.sign(&message);
    let unknown =
        f.client()
            .try_extend_executable_ref_ttl(&proof, &unknown_tag, &1_000u32, &500_000u32);
    assert_eq!(contract_error(unknown), Some(Error::UnknownTag));
}

#[test]
fn test_propose_upgrade_requires_fresh_owner_proof() {
    let f = Fixture::new();
    let current = f.wasm(1);
    f.register("aegis-vault-v1", &current).unwrap().unwrap();

    // A proof for one hash cannot stage a different hash, and proposed_at is
    // recorded from the ledger timestamp rather than guessed in the signature.
    let proposed = f.wasm(2);
    let different = f.wasm(3);
    let message = propose_message("aegis-vault-v1", &proposed.bytes);
    let proof = f.sign(&message);
    let mismatched = f
        .client()
        .try_propose_upgrade(&proof, &f.tag(), &different.hash);
    assert!(mismatched.is_err(), "the proposal hash is signed");

    f.propose("aegis-vault-v1", &proposed).unwrap().unwrap();
    let proposal = f.client().proposal().unwrap();
    assert_eq!(proposal.wasm_hash, proposed.hash);
    assert_eq!(proposal.proposed_at, START);
    assert!(!proposal.executed);
    assert_eq!(f.client().timelock_secs(), TIMELOCK);
}

#[test]
fn test_fleet_replay_and_expiry_rejected() {
    let f = Fixture::new();
    let v1 = f.wasm(11);
    f.register("aegis-vault-v1", &v1).unwrap().unwrap();
    assert_eq!(f.client().nonce(), 1);

    // Replaying an earlier proof with stale nonce 0 fails with InvalidNonce.
    let stale_msg = extend_message("aegis-vault-v1", 1_000, 500_000);
    let expiry = f.env.ledger().sequence() + 50;
    let stale_proof = f.owner.proof(&f.env, &f.fleet, &stale_msg, 0, expiry);
    let replay =
        f.client()
            .try_extend_executable_ref_ttl(&stale_proof, &f.tag(), &1_000u32, &500_000u32);
    assert_eq!(contract_error(replay), Some(Error::InvalidNonce));
    assert_eq!(f.client().nonce(), 1);

    // A valid proof bound to a past expiry_ledger fails with ProofExpired.
    let valid_nonce_msg = extend_message("aegis-vault-v1", 1_000, 500_000);
    let expired_ledger = f.env.ledger().sequence();
    let expiring_proof = f
        .owner
        .proof(&f.env, &f.fleet, &valid_nonce_msg, 1, expired_ledger);
    f.env.ledger().set_sequence_number(expired_ledger + 1);
    let expired =
        f.client()
            .try_extend_executable_ref_ttl(&expiring_proof, &f.tag(), &1_000u32, &500_000u32);
    assert_eq!(contract_error(expired), Some(Error::ProofExpired));
    assert_eq!(f.client().nonce(), 1);
}

#[test]
fn test_register_over_existing_tag_rejected() {
    let f = Fixture::new();
    let v1 = f.wasm(21);
    let v2 = f.wasm(22);
    f.register("aegis-vault-v1", &v1).unwrap().unwrap();

    // Once registered, the same tag cannot be overwritten immediately via register_executable.
    let overwrite = f.register("aegis-vault-v1", &v2);
    assert_eq!(contract_error(overwrite), Some(Error::TagAlreadyExists));
    assert_eq!(f.client().executable_ref(&f.tag()), Some(v1.hash.clone()));

    // Rotation still works cleanly through the timelocked propose/execute path.
    f.propose("aegis-vault-v1", &v2).unwrap().unwrap();
    f.env.ledger().set_timestamp(START + TIMELOCK);
    f.execute().unwrap().unwrap();
    assert_eq!(f.client().executable_ref(&f.tag()), Some(v2.hash));
}

#[test]
fn test_deploy_constructor_args_substitution_rejected() {
    let f = Fixture::new();
    let v1 = f.wasm(31);
    f.register("aegis-vault-v1", &v1).unwrap().unwrap();

    let salt = [42u8; 32];
    let mut signed_args = soroban_sdk::Vec::new(&f.env);
    signed_args.push_back(50_000_000i128.into_val(&f.env));
    let mut substituted_args = soroban_sdk::Vec::new(&f.env);
    substituted_args.push_back(999_999_999i128.into_val(&f.env));

    let msg = deploy_message(&f.env, &salt, &signed_args);
    let proof = f.sign(&msg);
    let nonce_before = f.client().nonce();

    // End-to-end call with substituted args fails and leaves nonce unchanged.
    let substituted = f.client().try_deploy_vault(
        &proof,
        &BytesN::from_array(&f.env, &salt),
        &substituted_args,
    );
    assert!(
        substituted.is_err(),
        "substituting constructor_args must invalidate the deploy_vault proof"
    );
    assert_eq!(f.client().nonce(), nonce_before);

    // Positive control: the exact same proof passes verify_root cleanly when
    // paired with the signed constructor_args and increments the fleet nonce.
    let good_deploy_msg = soroban_sdk::Bytes::from_slice(&f.env, &msg);
    let good_auth = f.env.as_contract(&f.fleet, || {
        AegisFleet::verify_root(&f.env, &proof, &good_deploy_msg)
    });
    assert_eq!(good_auth, Ok(()));
    assert_eq!(f.client().nonce(), nonce_before + 1);

    // Discriminating negative check in an isolated host instance: verify_root
    // aborts inside ML_DSA_65 verification on substituted constructor_args
    // before deploy_contract is ever reached.
    let f_bad = Fixture::new();
    let v1_bad = f_bad.wasm(31);
    f_bad.register("aegis-vault-v1", &v1_bad).unwrap().unwrap();
    let mut bad_signed_args = soroban_sdk::Vec::new(&f_bad.env);
    bad_signed_args.push_back(50_000_000i128.into_val(&f_bad.env));
    let mut bad_substituted_args = soroban_sdk::Vec::new(&f_bad.env);
    bad_substituted_args.push_back(999_999_999i128.into_val(&f_bad.env));
    let bad_proof = f_bad.sign(&deploy_message(&f_bad.env, &salt, &bad_signed_args));
    let bad_msg = soroban_sdk::Bytes::from_slice(
        &f_bad.env,
        &deploy_message(&f_bad.env, &salt, &bad_substituted_args),
    );
    let bad_auth = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        f_bad.env.as_contract(&f_bad.fleet, || {
            AegisFleet::verify_root(&f_bad.env, &bad_proof, &bad_msg)
        })
    }));
    assert!(
        bad_auth.is_err(),
        "verify_root must abort inside ML-DSA verification for substituted constructor_args"
    );
}
