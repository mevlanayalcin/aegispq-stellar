#![no_std]

//! AegisPQ fleet manager.
//!
//! The fleet owns a shared executable reference (CAP-85). Vaults deployed by the
//! fleet are instantiated from `ContractExecutable::ExternalRef` pointing at a
//! tag this contract owns, so rotating the tag moves every attached vault.
//!
//! Two guarantees matter here:
//!
//! * An upgrade needs the owner's ML-DSA signature **and** the classical
//!   co-signature, plus a timelock that has actually elapsed. There is no
//!   single-factor path and no way to shorten the wait.
//! * A vault can leave the fleet on its own, because only a contract may change
//!   its own executable. The fleet therefore cannot force a pinned vault onto a
//!   new tag, and this contract deliberately exposes no entrypoint that takes
//!   another contract's address and rewrites its executable.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, xdr::ToXdr, Address, Bytes,
    BytesN, ContractExecutable, ContractExecutableRef, Env, String, Val, Vec,
};

#[cfg(test)]
mod test;

pub const PROTOCOL_TAG: &[u8; 10] = b"AegisPQ:v1";
pub const MESSAGE_PREFIX: &[u8; 17] = b"AegisPQ:fleet:v1:";

const INSTANCE_TTL_THRESHOLD: u32 = 480;
const INSTANCE_TTL_EXTEND: u32 = 518_400;
const REF_TTL_THRESHOLD: u32 = 480;
const REF_TTL_EXTEND: u32 = 518_400;

/// Operation discriminants. Each one is mixed into the signed message, so a
/// signature for one operation cannot be replayed as another.
pub const OP_REGISTER: u8 = 1;
pub const OP_EXTEND: u8 = 2;
pub const OP_PROPOSE: u8 = 3;
pub const OP_EXECUTE: u8 = 4;
pub const OP_DEPLOY: u8 = 5;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// The fleet root key is not configured.
    RootNotConfigured = 1,
    /// The signature variant does not match the stored parameter set.
    LevelMismatch = 2,
    /// A classical co-signature is mandatory and was not supplied.
    ClassicalSignatureRequired = 3,
    /// No classical key is registered.
    ClassicalNotConfigured = 4,
    /// The co-signature kind does not match the registered verifier.
    ClassicalVerifierMismatch = 5,
    /// The proposal timelock has not elapsed.
    TimelockNotElapsed = 6,
    /// No upgrade has been proposed.
    NoProposal = 7,
    /// The proposal has already been executed.
    ProposalAlreadyExecuted = 8,
    /// The executable reference tag is not registered.
    UnknownTag = 9,
    /// The requested TTL bounds are not usable.
    InvalidTtl = 10,
    /// The proof nonce does not match the fleet's expected monotonic nonce.
    InvalidNonce = 11,
    /// The proof expiry ledger has passed.
    ProofExpired = 12,
    /// This tag is already registered; upgrades must use propose_upgrade / execute_upgrade.
    TagAlreadyExists = 13,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum MlDsaLevel {
    Dsa44 = 0,
    Dsa65 = 1,
    Dsa87 = 2,
}

impl MlDsaLevel {
    pub fn tag(self) -> u8 {
        match self {
            MlDsaLevel::Dsa44 => 0x44,
            MlDsaLevel::Dsa65 => 0x65,
            MlDsaLevel::Dsa87 => 0x87,
        }
    }
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MlDsaPublicKey {
    Dsa44(BytesN<1312>),
    Dsa65(BytesN<1952>),
    Dsa87(BytesN<2592>),
}

impl MlDsaPublicKey {
    pub fn level(&self) -> MlDsaLevel {
        match self {
            MlDsaPublicKey::Dsa44(_) => MlDsaLevel::Dsa44,
            MlDsaPublicKey::Dsa65(_) => MlDsaLevel::Dsa65,
            MlDsaPublicKey::Dsa87(_) => MlDsaLevel::Dsa87,
        }
    }
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MlDsaSignature {
    Dsa44(BytesN<2420>),
    Dsa65(BytesN<3309>),
    Dsa87(BytesN<4627>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClassicalKey {
    Ed25519(BytesN<32>),
    Secp256r1(BytesN<65>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClassicalSignature {
    None,
    Ed25519(BytesN<64>),
    Secp256r1(BytesN<64>),
}

/// Owner proof for every fleet operation: both factors, bound to a monotonic
/// fleet nonce and an expiry ledger to prevent replay.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootProof {
    pub ml_dsa: MlDsaSignature,
    pub classical: ClassicalSignature,
    pub nonce: u64,
    pub expiry_ledger: u32,
}

/// A staged, timelocked upgrade.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub tag: String,
    pub wasm_hash: BytesN<32>,
    pub proposed_at: u64,
    pub executed: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    RootKey,
    RootLevel,
    ClassicalKey,
    TimelockSecs,
    VaultTag,
    Proposal,
    Nonce,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutableRegistered {
    #[topic]
    pub tag: String,
    pub wasm_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeProposed {
    #[topic]
    pub tag: String,
    pub wasm_hash: BytesN<32>,
    pub proposed_at: u64,
    pub executable_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeExecuted {
    #[topic]
    pub tag: String,
    pub wasm_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultDeployed {
    pub vault: Address,
    pub tag: String,
    pub salt: BytesN<32>,
}

#[contract]
pub struct AegisFleet;

#[contractimpl]
impl AegisFleet {
    pub fn __constructor(
        env: Env,
        root_key: MlDsaPublicKey,
        classical_key: ClassicalKey,
        timelock_secs: u64,
        vault_tag: String,
    ) {
        env.storage()
            .instance()
            .set(&DataKey::RootLevel, &root_key.level());
        env.storage().instance().set(&DataKey::RootKey, &root_key);
        env.storage()
            .instance()
            .set(&DataKey::ClassicalKey, &classical_key);
        env.storage()
            .instance()
            .set(&DataKey::TimelockSecs, &timelock_secs);
        env.storage().instance().set(&DataKey::VaultTag, &vault_tag);
        env.storage().instance().set(&DataKey::Nonce, &0u64);
        Self::bump_instance(&env);
    }

    /// Register the initial wasm hash behind a tag.
    ///
    /// Fails with [`Error::TagAlreadyExists`] if the tag already exists so an
    /// active tag can only be rotated through the timelocked
    /// `propose_upgrade` -> `execute_upgrade` flow. Always needs both factors.
    pub fn register_executable(
        env: Env,
        proof: RootProof,
        tag: String,
        wasm_hash: BytesN<32>,
    ) -> Result<(), Error> {
        if env.executable_refs().has(&tag) {
            return Err(Error::TagAlreadyExists);
        }
        let mut message = Self::operation_prefix(&env, OP_REGISTER);
        message.append(&tag.to_bytes());
        message.extend_from_array(&wasm_hash.to_array());
        Self::verify_root(&env, &proof, &message)?;

        env.executable_refs().set(&tag, &wasm_hash);
        env.executable_refs()
            .extend_ttl(&tag, REF_TTL_THRESHOLD, REF_TTL_EXTEND);
        Self::bump_instance(&env);
        ExecutableRegistered { tag, wasm_hash }.publish(&env);
        Ok(())
    }

    /// Keep an executable reference alive.
    ///
    /// Reference entries cannot be deleted, only left to expire, so this is the
    /// archive/restore control surface: expiring a tag away is a consequence of
    /// inaction, and bringing it back is another `register_executable`. Extending
    /// is an owner action with both factors.
    pub fn extend_executable_ref_ttl(
        env: Env,
        proof: RootProof,
        tag: String,
        threshold: u32,
        extend_to: u32,
    ) -> Result<(), Error> {
        if extend_to < threshold || threshold == 0 {
            return Err(Error::InvalidTtl);
        }
        let mut message = Self::operation_prefix(&env, OP_EXTEND);
        message.append(&tag.to_bytes());
        message.extend_from_array(&threshold.to_be_bytes());
        message.extend_from_array(&extend_to.to_be_bytes());
        Self::verify_root(&env, &proof, &message)?;

        if !env.executable_refs().has(&tag) {
            return Err(Error::UnknownTag);
        }
        env.executable_refs().extend_ttl(&tag, threshold, extend_to);
        Self::bump_instance(&env);
        Ok(())
    }

    /// Stage an upgrade. Nothing changes yet; the timestamp is recorded on-chain
    /// and the owner has to sign `execute_upgrade` after the timelock elapses.
    pub fn propose_upgrade(
        env: Env,
        proof: RootProof,
        tag: String,
        wasm_hash: BytesN<32>,
    ) -> Result<(), Error> {
        let mut message = Self::operation_prefix(&env, OP_PROPOSE);
        message.append(&tag.to_bytes());
        message.extend_from_array(&wasm_hash.to_array());
        Self::verify_root(&env, &proof, &message)?;

        let proposed_at = env.ledger().timestamp();
        let timelock: u64 = env
            .storage()
            .instance()
            .get(&DataKey::TimelockSecs)
            .unwrap_or(0);
        let proposal = Proposal {
            tag: tag.clone(),
            wasm_hash: wasm_hash.clone(),
            proposed_at,
            executed: false,
        };
        env.storage().instance().set(&DataKey::Proposal, &proposal);
        Self::bump_instance(&env);
        UpgradeProposed {
            tag,
            wasm_hash,
            proposed_at,
            executable_at: proposed_at.saturating_add(timelock),
        }
        .publish(&env);
        Ok(())
    }

    /// Execute the staged upgrade, once the timelock has elapsed and with a fresh
    /// owner proof over the exact proposal.
    pub fn execute_upgrade(env: Env, proof: RootProof) -> Result<(), Error> {
        let proposal: Proposal = env
            .storage()
            .instance()
            .get(&DataKey::Proposal)
            .ok_or(Error::NoProposal)?;
        if proposal.executed {
            return Err(Error::ProposalAlreadyExecuted);
        }
        let mut message = Self::operation_prefix(&env, OP_EXECUTE);
        message.append(&proposal.tag.to_bytes());
        message.extend_from_array(&proposal.wasm_hash.to_array());
        message.extend_from_array(&proposal.proposed_at.to_be_bytes());
        Self::verify_root(&env, &proof, &message)?;

        let timelock: u64 = env
            .storage()
            .instance()
            .get(&DataKey::TimelockSecs)
            .unwrap_or(0);
        let executable_at = proposal.proposed_at.saturating_add(timelock);
        if env.ledger().timestamp() < executable_at {
            return Err(Error::TimelockNotElapsed);
        }

        env.executable_refs()
            .set(&proposal.tag, &proposal.wasm_hash);
        env.executable_refs()
            .extend_ttl(&proposal.tag, REF_TTL_THRESHOLD, REF_TTL_EXTEND);
        let updated = Proposal {
            tag: proposal.tag.clone(),
            wasm_hash: proposal.wasm_hash.clone(),
            proposed_at: proposal.proposed_at,
            executed: true,
        };
        env.storage().instance().set(&DataKey::Proposal, &updated);
        Self::bump_instance(&env);
        UpgradeExecuted {
            tag: proposal.tag,
            wasm_hash: proposal.wasm_hash,
        }
        .publish(&env);
        Ok(())
    }

    /// Deploy a vault that follows this fleet's executable tag.
    ///
    /// The deployed instance is created from `ExternalRef { owner: this fleet,
    /// tag }`, so it always resolves to whatever hash the tag points at when it
    /// runs. A vault that wants out calls its own `detach_to_pinned_wasm`.
    pub fn deploy_vault(
        env: Env,
        proof: RootProof,
        salt: BytesN<32>,
        constructor_args: Vec<Val>,
    ) -> Result<Address, Error> {
        let args_hash = env.crypto().sha256(&constructor_args.clone().to_xdr(&env));
        let mut message = Self::operation_prefix(&env, OP_DEPLOY);
        message.extend_from_array(&salt.to_array());
        message.extend_from_array(&args_hash.to_array());
        Self::verify_root(&env, &proof, &message)?;

        let tag: String = env
            .storage()
            .instance()
            .get(&DataKey::VaultTag)
            .ok_or(Error::UnknownTag)?;
        if !env.executable_refs().has(&tag) {
            return Err(Error::UnknownTag);
        }
        let executable = ContractExecutable::ExternalRef(ContractExecutableRef {
            owner: env.current_contract_address(),
            tag: tag.clone(),
        });
        let vault = env
            .deployer()
            .with_current_contract(salt.clone())
            .deploy_contract(executable, constructor_args);
        Self::bump_instance(&env);
        VaultDeployed {
            vault: vault.clone(),
            tag,
            salt,
        }
        .publish(&env);
        Ok(vault)
    }

    // --- views ---

    pub fn vault_tag(env: Env) -> Option<String> {
        env.storage().instance().get(&DataKey::VaultTag)
    }

    pub fn timelock_secs(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&DataKey::TimelockSecs)
            .unwrap_or(0)
    }

    pub fn root_level(env: Env) -> Option<MlDsaLevel> {
        env.storage().instance().get(&DataKey::RootLevel)
    }

    pub fn proposal(env: Env) -> Option<Proposal> {
        env.storage().instance().get(&DataKey::Proposal)
    }

    pub fn has_executable_ref(env: Env, tag: String) -> bool {
        env.executable_refs().has(&tag)
    }

    pub fn executable_ref(env: Env, tag: String) -> Option<BytesN<32>> {
        env.executable_refs().get(&tag)
    }

    pub fn nonce(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::Nonce).unwrap_or(0)
    }

    // --- internals ---

    fn operation_prefix(env: &Env, op: u8) -> Bytes {
        let mut message = Bytes::new(env);
        message.extend_from_array(MESSAGE_PREFIX);
        message.push_back(op);
        message
    }

    /// The FIPS 204 context string: `sha256(network_id || address_xdr ||
    /// "AegisPQ:v1")`, the same construction the vault uses.
    fn domain_context(env: &Env) -> Bytes {
        let mut buf = Bytes::new(env);
        let network_id: Bytes = env.ledger().network_id().into();
        buf.append(&network_id);
        buf.append(&env.current_contract_address().to_xdr(env));
        buf.extend_from_array(PROTOCOL_TAG);
        env.crypto().sha256(&buf).to_bytes().into()
    }

    fn verify_root(env: &Env, proof: &RootProof, message: &Bytes) -> Result<(), Error> {
        if env.ledger().sequence() > proof.expiry_ledger {
            return Err(Error::ProofExpired);
        }
        let expected_nonce: u64 = env.storage().instance().get(&DataKey::Nonce).unwrap_or(0);
        if proof.nonce != expected_nonce {
            return Err(Error::InvalidNonce);
        }
        let mut full_message = message.clone();
        full_message.extend_from_array(&proof.nonce.to_be_bytes());
        full_message.extend_from_array(&proof.expiry_ledger.to_be_bytes());

        let level: MlDsaLevel = env
            .storage()
            .instance()
            .get(&DataKey::RootLevel)
            .ok_or(Error::RootNotConfigured)?;
        let root: MlDsaPublicKey = env
            .storage()
            .instance()
            .get(&DataKey::RootKey)
            .ok_or(Error::RootNotConfigured)?;
        let context = Self::domain_context(env);

        match (&root, &proof.ml_dsa) {
            (MlDsaPublicKey::Dsa44(pk), MlDsaSignature::Dsa44(sig))
                if level == MlDsaLevel::Dsa44 =>
            {
                env.crypto()
                    .ml_dsa_44_verify(pk, &full_message, sig, &context)
            }
            (MlDsaPublicKey::Dsa65(pk), MlDsaSignature::Dsa65(sig))
                if level == MlDsaLevel::Dsa65 =>
            {
                env.crypto()
                    .ml_dsa_65_verify(pk, &full_message, sig, &context)
            }
            (MlDsaPublicKey::Dsa87(pk), MlDsaSignature::Dsa87(sig))
                if level == MlDsaLevel::Dsa87 =>
            {
                env.crypto()
                    .ml_dsa_87_verify(pk, &full_message, sig, &context)
            }
            _ => return Err(Error::LevelMismatch),
        }

        let classical: ClassicalKey = env
            .storage()
            .instance()
            .get(&DataKey::ClassicalKey)
            .ok_or(Error::ClassicalNotConfigured)?;
        match (&classical, &proof.classical) {
            (ClassicalKey::Ed25519(pk), ClassicalSignature::Ed25519(sig)) => {
                env.crypto().ed25519_verify(pk, &full_message, sig)
            }
            (ClassicalKey::Secp256r1(pk), ClassicalSignature::Secp256r1(sig)) => {
                let digest = env.crypto().sha256(&full_message);
                env.crypto().secp256r1_verify(pk, &digest, sig)
            }
            (_, ClassicalSignature::None) => return Err(Error::ClassicalSignatureRequired),
            _ => return Err(Error::ClassicalVerifierMismatch),
        }
        let next_nonce = expected_nonce.checked_add(1).ok_or(Error::InvalidNonce)?;
        env.storage().instance().set(&DataKey::Nonce, &next_nonce);
        Ok(())
    }

    fn bump_instance(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
    }
}
