use soroban_sdk::{contracttype, Address, BytesN, String, Vec};

/// ML-DSA parameter set of the vault root key.
///
/// The level is stored next to the public key and is also mixed into every
/// signed message, so a signature produced for one parameter set can never be
/// replayed under another one.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum MlDsaLevel {
    Dsa44 = 0,
    Dsa65 = 1,
    Dsa87 = 2,
}

impl MlDsaLevel {
    /// Single byte mixed into the signed message and used to compare the stored
    /// level with the offered signature variant.
    pub fn tag(self) -> u8 {
        match self {
            MlDsaLevel::Dsa44 => 0x44,
            MlDsaLevel::Dsa65 => 0x65,
            MlDsaLevel::Dsa87 => 0x87,
        }
    }
}

/// Root verifying key, with its parameter set carried in the variant.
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

/// Root signature, with its parameter set carried in the variant.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MlDsaSignature {
    Dsa44(BytesN<2420>),
    Dsa65(BytesN<3309>),
    Dsa87(BytesN<4627>),
}

impl MlDsaSignature {
    pub fn level(&self) -> MlDsaLevel {
        match self {
            MlDsaSignature::Dsa44(_) => MlDsaLevel::Dsa44,
            MlDsaSignature::Dsa65(_) => MlDsaLevel::Dsa65,
            MlDsaSignature::Dsa87(_) => MlDsaLevel::Dsa87,
        }
    }
}

/// Classical co-signer accepted alongside the ML-DSA root key.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClassicalKey {
    Ed25519(BytesN<32>),
    Secp256r1(BytesN<65>),
}

/// Classical co-signature. Strict AND-mode: the root path never accepts an
/// ML-DSA signature on its own, so `None` is a recognized but insufficient
/// value rather than an absent field.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClassicalSignature {
    None,
    Ed25519(BytesN<64>),
    Secp256r1(BytesN<64>),
}

/// Signature payload carried by the vault's `SorobanCredentials::Address` entry.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultAuthProof {
    pub ml_dsa: MlDsaSignature,
    pub classical: ClassicalSignature,
}

/// Ledger key space. Everything in `Session`, `Invoice` and `Muxed` lives in
/// persistent storage; the rest is instance storage.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    RootKey,
    RootLevel,
    ClassicalKey,
    Token,
    Budget,
    Spent,
    HighValueThreshold,
    ExecutableMode,
    Session(Address),
    Invoice(Address, u64),
    Muxed(Address, u64),
}

/// Delegated session terms for one agent address.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    pub delegate: Address,
    /// Maximum amount settled in a single transfer.
    pub per_tx_cap: i128,
    /// Maximum amount settled within one fixed 24-hour epoch window.
    pub epoch_limit: i128,
    /// Start timestamp (whole seconds) of the current fixed 24-hour window.
    pub window_start: u64,
    /// Amount already settled in the current fixed 24-hour window.
    pub window_spent: i128,
    /// Tokens this delegate may move.
    pub allowed_tokens: Vec<Address>,
    /// Merchant addresses this delegate may pay.
    pub allowed_destinations: Vec<Address>,
    /// Last ledger sequence at which the session is valid.
    pub expiry_ledger: u32,
    pub frozen: bool,
    pub revoked: bool,
}

/// Fixed 24-hour epoch window length. A fixed (tumbling) window is not a
/// calendar-day reset or sliding buffer: it starts when the first settlement
/// after the previous 86,400-second window expires.
pub const EPOCH_WINDOW_SECS: u64 = 24 * 60 * 60;

/// Lifecycle of an approved invoice.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum InvoiceStatus {
    Approved = 0,
    Paid = 1,
    Revoked = 2,
}

/// An owner-approved order. Uniqueness is `(vault, merchant, invoice id)`: the
/// vault is the contract that stores this entry, so the pair below is the whole
/// identity. It is never keyed by amount, worker, nonce, transaction hash or
/// grant version.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Invoice {
    pub merchant: Address,
    pub invoice_id: u64,
    pub token: Address,
    pub amount: i128,
    /// Ledger timestamp after which the approval can no longer be settled.
    pub deadline: u64,
    /// Authorized agents. Empty means no delegated agent may settle it.
    pub agents: Vec<Address>,
    pub status: InvoiceStatus,
    /// Ledger timestamp of settlement; 0 while unpaid.
    pub paid_at: u64,
}

/// Which executable this vault instance currently follows.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutableMode {
    /// Follows an executable reference tag owned by a fleet contract.
    Attached(String),
    /// Pinned to one wasm hash, so a fleet tag rotation cannot change it.
    Pinned(BytesN<32>),
}

/// Machine readable result of a settlement.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Settlement {
    pub merchant: Address,
    pub invoice_id: u64,
    pub token: Address,
    pub amount: i128,
    pub paid_at: u64,
    pub spent_after: i128,
    pub budget: i128,
    /// `W...` form of the destination, so an operator can match the SAC event.
    pub destination: String,
}

impl Settlement {
    pub fn remaining(&self) -> i128 {
        self.budget - self.spent_after
    }
}

/// Everything an agent needs to know before it submits a payment.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultState {
    pub token: Address,
    pub budget: i128,
    pub spent: i128,
    pub high_value_threshold: i128,
    pub root_level: MlDsaLevel,
    pub ledger_sequence: u32,
    pub ledger_timestamp: u64,
}

/// Read-only description of a session, including its remaining capacity.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionView {
    pub session: Session,
    pub window_remaining: i128,
    pub is_active: bool,
}
