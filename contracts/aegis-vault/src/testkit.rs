//! Test-only helpers.
//!
//! Everything here exists so the tests can drive the *real* host authorization
//! machinery instead of mocking it:
//!
//! * ML-DSA keys are generated with the same `ml-dsa` crate revision the host
//!   uses, and signatures are produced with the FIPS 204 context string the
//!   contract passes to `ml_dsa_*_verify`.
//! * The authorization signature payload is reproduced exactly as the host
//!   computes it (`HashIdPreimage::SorobanAuthorization[WithAddress]` hashed
//!   with SHA-256), so a signature the test makes is accepted only if the
//!   contract's policy allows the call.
//! * The delegate stand-in is a contract account that verifies a real Ed25519
//!   signature over that payload, which is what the host does for a Stellar
//!   account delegate. The difference is only in how the key is bound.

extern crate std;

use std::vec::Vec as StdVec;

use ed25519_dalek::Signer as _;
use hybrid_array::Array;
use ml_dsa::{
    signature::Keypair as _, EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87,
    Signature, SigningKey,
};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl,
    crypto::Hash,
    xdr::{
        Hash as XdrHash, HashIdPreimage, HashIdPreimageSorobanAuthorization,
        HashIdPreimageSorobanAuthorizationWithAddress, InvokeContractArgs, Limits, ScAddress,
        ScSymbol, ScVal, SorobanAddressCredentials, SorobanAddressCredentialsWithDelegates,
        SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, SorobanDelegateSignature, StringM, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, TryFromVal, Val, Vec,
};

use crate::types::{
    ClassicalKey, ClassicalSignature, MlDsaLevel, MlDsaPublicKey, MlDsaSignature, VaultAuthProof,
};

/// A fixed network id used by every vault test, so payloads are reproducible.
pub const TEST_NETWORK_ID: [u8; 32] = [2u8; 32];
/// A second network id, for replay tests.
pub const OTHER_NETWORK_ID: [u8; 32] = [7u8; 32];

/// Deterministic seed so a failing test is reproducible.
pub fn seed(domain: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = domain.wrapping_mul(37).wrapping_add(i as u8);
    }
    out
}

/// An ML-DSA signing key for any of the three parameter sets.
pub enum MlSecret {
    D44(SigningKey<MlDsa44>),
    D65(SigningKey<MlDsa65>),
    D87(SigningKey<MlDsa87>),
}

impl MlSecret {
    pub fn from_seed(level: MlDsaLevel, bytes: [u8; 32]) -> Self {
        match level {
            MlDsaLevel::Dsa44 => {
                MlSecret::D44(SigningKey::from_seed(&Array::try_from(&bytes[..]).unwrap()))
            }
            MlDsaLevel::Dsa65 => {
                MlSecret::D65(SigningKey::from_seed(&Array::try_from(&bytes[..]).unwrap()))
            }
            MlDsaLevel::Dsa87 => {
                MlSecret::D87(SigningKey::from_seed(&Array::try_from(&bytes[..]).unwrap()))
            }
        }
    }

    pub fn public(&self, env: &Env) -> MlDsaPublicKey {
        match self {
            MlSecret::D44(sk) => {
                let enc: EncodedVerifyingKey<MlDsa44> = sk.verifying_key().encode();
                MlDsaPublicKey::Dsa44(bytes_n(env, enc.as_slice()))
            }
            MlSecret::D65(sk) => {
                let enc: EncodedVerifyingKey<MlDsa65> = sk.verifying_key().encode();
                MlDsaPublicKey::Dsa65(bytes_n(env, enc.as_slice()))
            }
            MlSecret::D87(sk) => {
                let enc: EncodedVerifyingKey<MlDsa87> = sk.verifying_key().encode();
                MlDsaPublicKey::Dsa87(bytes_n(env, enc.as_slice()))
            }
        }
    }

    /// Signs `msg` under the FIPS 204 context `ctx`.
    pub fn sign(&self, env: &Env, msg: &[u8], ctx: &[u8]) -> MlDsaSignature {
        match self {
            MlSecret::D44(sk) => {
                let sig: Signature<MlDsa44> = sk
                    .expanded_key()
                    .sign_deterministic(msg, ctx)
                    .expect("ml-dsa-44 signing");
                let enc: EncodedSignature<MlDsa44> = sig.encode();
                MlDsaSignature::Dsa44(bytes_n(env, enc.as_slice()))
            }
            MlSecret::D65(sk) => {
                let sig: Signature<MlDsa65> = sk
                    .expanded_key()
                    .sign_deterministic(msg, ctx)
                    .expect("ml-dsa-65 signing");
                let enc: EncodedSignature<MlDsa65> = sig.encode();
                MlDsaSignature::Dsa65(bytes_n(env, enc.as_slice()))
            }
            MlSecret::D87(sk) => {
                let sig: Signature<MlDsa87> = sk
                    .expanded_key()
                    .sign_deterministic(msg, ctx)
                    .expect("ml-dsa-87 signing");
                let enc: EncodedSignature<MlDsa87> = sig.encode();
                MlDsaSignature::Dsa87(bytes_n(env, enc.as_slice()))
            }
        }
    }
}

fn bytes_n<const N: usize>(env: &Env, slice: &[u8]) -> BytesN<N> {
    let mut arr = [0u8; N];
    assert_eq!(
        slice.len(),
        N,
        "encoded key or signature has the wrong length"
    );
    arr.copy_from_slice(slice);
    BytesN::from_array(env, &arr)
}

pub fn scval<T: IntoVal<Env, Val>>(env: &Env, value: T) -> ScVal {
    ScVal::try_from_val(env, &value.into_val(env)).expect("value converts to ScVal")
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Builds the invocation an auth entry authorizes.
pub fn invocation(
    env: &Env,
    contract: &Address,
    fn_name: &str,
    args: StdVec<ScVal>,
) -> SorobanAuthorizedInvocation {
    let _ = env;
    let args: VecM<ScVal> = args.try_into().expect("argument vector");
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::from(contract.clone()),
            function_name: ScSymbol(StringM::<32>::try_from(fn_name).expect("function name fits")),
            args,
        }),
        sub_invocations: VecM::default(),
    }
}

/// Reproduces the host's `signature_payload` and returns its 32 raw bytes.
pub fn payload_for(
    env: &Env,
    address: &Address,
    nonce: i64,
    expiration: u32,
    invocation: &SorobanAuthorizedInvocation,
    with_address_preimage: bool,
) -> [u8; 32] {
    let network_id = XdrHash(env.ledger().network_id().to_array());
    let preimage = if with_address_preimage {
        HashIdPreimage::SorobanAuthorizationWithAddress(
            HashIdPreimageSorobanAuthorizationWithAddress {
                network_id,
                address: ScAddress::from(address.clone()),
                nonce,
                signature_expiration_ledger: expiration,
                invocation: invocation.clone(),
            },
        )
    } else {
        HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id,
            nonce,
            signature_expiration_ledger: expiration,
            invocation: invocation.clone(),
        })
    };
    let bytes = preimage.to_xdr(Limits::none()).expect("preimage xdr");
    sha256(&bytes)
}

/// The message the vault root signs: `"AegisPQ:auth:v1" || level || payload`.
pub fn root_message(level: MlDsaLevel, payload: &[u8; 32]) -> StdVec<u8> {
    let mut msg = StdVec::from(*b"AegisPQ:auth:v1");
    msg.push(level.tag());
    msg.extend_from_slice(payload);
    msg
}

/// The domain separation context, recomputed off-chain exactly as the contract
/// derives it: `sha256(network_id || address_to_xdr || "AegisPQ:v1")`, where
/// `address_to_xdr` is the value XDR the SDK's `ToXdr` produces.
pub fn domain_context_with(env: &Env, network_id: &[u8; 32], contract: &Address) -> StdVec<u8> {
    let mut buf = StdVec::new();
    buf.extend_from_slice(network_id);
    let address_val: Val = contract.clone().into_val(env);
    let address_scval: ScVal = ScVal::try_from_val(env, &address_val).expect("address scval");
    buf.extend_from_slice(&address_scval.to_xdr(Limits::none()).expect("address xdr"));
    buf.extend_from_slice(b"AegisPQ:v1");
    sha256(&buf).to_vec()
}

pub fn domain_context(env: &Env, contract: &Address) -> StdVec<u8> {
    domain_context_with(env, &env.ledger().network_id().to_array(), contract)
}

/// Ed25519 key material, used both as the vault co-signer and as a delegate
/// signer in the tests.
pub struct ClassicalSecret {
    pub signing: ed25519_dalek::SigningKey,
}

impl ClassicalSecret {
    pub fn from_seed(bytes: [u8; 32]) -> Self {
        ClassicalSecret {
            signing: ed25519_dalek::SigningKey::from_bytes(&bytes),
        }
    }

    pub fn public(&self, env: &Env) -> ClassicalKey {
        ClassicalKey::Ed25519(BytesN::from_array(
            env,
            &self.signing.verifying_key().to_bytes(),
        ))
    }

    /// Raw key, for tests that register a delegate account holding it.
    pub fn public_bytes(&self, env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &self.signing.verifying_key().to_bytes())
    }

    pub fn sign(&self, env: &Env, msg: &[u8]) -> ClassicalSignature {
        let sig = self.signing.sign(msg);
        ClassicalSignature::Ed25519(BytesN::from_array(env, &sig.to_bytes()))
    }

    pub fn sign_raw(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }
}

/// Knobs for building a root proof. Defaults produce a valid AND-mode proof.
pub struct RootProofSpec<'a> {
    /// Address whose authorization entry this proof is for.
    pub address: Address,
    /// Contract address mixed into the domain separation context. Differs from
    /// `address` only in the cross-vault replay test.
    pub context_contract: Address,
    /// Network id mixed into the domain separation context.
    pub network_id: [u8; 32],
    pub nonce: i64,
    pub expiration: u32,
    pub invocation: SorobanAuthorizedInvocation,
    pub ml: &'a MlSecret,
    pub level: MlDsaLevel,
    pub classical: Option<&'a ClassicalSecret>,
    /// Flip a byte of the ML-DSA signature after signing.
    pub tamper: bool,
}

/// Produces the `VaultAuthProof` for a root action.
pub fn root_proof(env: &Env, spec: RootProofSpec<'_>) -> VaultAuthProof {
    let payload = payload_for(
        env,
        &spec.address,
        spec.nonce,
        spec.expiration,
        &spec.invocation,
        false,
    );
    let message = root_message(spec.level, &payload);
    let context = domain_context_with(env, &spec.network_id, &spec.context_contract);
    let mut ml_dsa = spec.ml.sign(env, &message, &context);
    if spec.tamper {
        ml_dsa = corrupt(env, ml_dsa);
    }
    let classical = match spec.classical {
        Some(key) => key.sign(env, &message),
        None => ClassicalSignature::None,
    };
    VaultAuthProof { ml_dsa, classical }
}

pub fn entry_with_proof(
    env: &Env,
    address: &Address,
    nonce: i64,
    expiration: u32,
    invocation: SorobanAuthorizedInvocation,
    proof: VaultAuthProof,
) -> SorobanAuthorizationEntry {
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::from(address.clone()),
            nonce,
            signature_expiration_ledger: expiration,
            signature: scval(env, proof),
        }),
        root_invocation: invocation,
    }
}

fn corrupt(env: &Env, sig: MlDsaSignature) -> MlDsaSignature {
    match sig {
        MlDsaSignature::Dsa44(b) => {
            let mut a = b.to_array();
            a[100] ^= 0xff;
            MlDsaSignature::Dsa44(BytesN::from_array(env, &a))
        }
        MlDsaSignature::Dsa65(b) => {
            let mut a = b.to_array();
            a[100] ^= 0xff;
            MlDsaSignature::Dsa65(BytesN::from_array(env, &a))
        }
        MlDsaSignature::Dsa87(b) => {
            let mut a = b.to_array();
            a[100] ^= 0xff;
            MlDsaSignature::Dsa87(BytesN::from_array(env, &a))
        }
    }
}

/// A proof value that decodes but is never verified: the vault reads no root
/// signature when the entry is delegated.
pub fn unverified_delegate_proof(env: &Env) -> VaultAuthProof {
    VaultAuthProof {
        ml_dsa: MlDsaSignature::Dsa65(BytesN::from_array(env, &[0u8; 3309])),
        classical: ClassicalSignature::None,
    }
}

/// Builds an `AddressWithDelegates` entry for the vault. The delegate signs the
/// payload the host forwards to it, which is the payload of the vault's own
/// entry.
pub fn delegate_entry(
    env: &Env,
    vault: &Address,
    delegates: &[Address],
    nonce: i64,
    expiration: u32,
    invocation: SorobanAuthorizedInvocation,
    signer: Option<&ClassicalSecret>,
) -> SorobanAuthorizationEntry {
    let payload = payload_for(env, vault, nonce, expiration, &invocation, true);
    let mut delegate_entries: StdVec<SorobanDelegateSignature> = StdVec::new();
    for address in delegates {
        let signature = match signer {
            Some(key) => {
                let raw = key.sign_raw(&payload);
                scval(env, BytesN::<64>::from_array(env, &raw))
            }
            None => ScVal::Void,
        };
        delegate_entries.push(SorobanDelegateSignature {
            address: ScAddress::from(address.clone()),
            signature,
            nested_delegates: VecM::default(),
        });
    }
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::AddressWithDelegates(
            SorobanAddressCredentialsWithDelegates {
                address_credentials: SorobanAddressCredentials {
                    address: ScAddress::from(vault.clone()),
                    nonce,
                    signature_expiration_ledger: expiration,
                    signature: scval(env, unverified_delegate_proof(env)),
                },
                delegates: delegate_entries.try_into().expect("delegate list"),
            },
        ),
        root_invocation: invocation,
    }
}

/// Error type of the delegate stand-in account.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum TestAccountError {
    MissingKey = 1,
}

/// A contract account that behaves like a Stellar account signer: it verifies a
/// real Ed25519 signature over the forwarded authorization payload.
#[contract]
pub struct TestSessionAccount;

#[contractimpl]
impl TestSessionAccount {
    pub fn __constructor(env: Env, key: BytesN<32>) {
        env.storage().instance().set(&0u32, &key);
    }

    pub fn signer_key(env: Env) -> Option<BytesN<32>> {
        env.storage().instance().get(&0u32)
    }
}

#[contractimpl]
impl CustomAccountInterface for TestSessionAccount {
    type Signature = BytesN<64>;
    type Error = TestAccountError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: BytesN<64>,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), TestAccountError> {
        let key: BytesN<32> = env
            .storage()
            .instance()
            .get(&0u32)
            .ok_or(TestAccountError::MissingKey)?;
        let message: Bytes = signature_payload.to_bytes().into();
        env.crypto().ed25519_verify(&key, &message, &signature);
        Ok(())
    }
}
