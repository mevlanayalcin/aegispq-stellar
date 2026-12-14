#![no_std]

//! AegisPQ invoice vault.
//!
//! An operator funds one vault, the owner approves a batch of fixed orders, and
//! workers settle them. The invariant this contract exists to hold is:
//!
//! > At most one settlement of one approved merchant invoice through this vault.
//!
//! Everything else on chain is in service of that sentence: the invoice is keyed
//! by `(vault, merchant, invoice id)`, a settlement flips it to `Paid` in the
//! same transaction that moves the money, and a second settlement of the same
//! invoice is refused regardless of which agent asks or how it was authorized.
//!
//! Two authorization paths reach the same settlement kernel:
//!
//! * [`AegisVault::settle_invoice`] - a registered agent calls the vault
//!   directly. The agent authorizes with its own account, the vault does the
//!   token transfer and then asks the merchant to write its receipt.
//! * `__check_auth` - a Stellar Asset Contract `transfer` is submitted directly
//!   against this vault as the sender, carrying CAP-71 delegated signers. The
//!   custom account validates the delegate and the exact transfer context, marks
//!   the invoice paid and forwards authorization to the delegate.
//!
//! The second path cannot write a merchant receipt, because a SAC credit to a
//! contract does not invoke it. That limitation is a property of the token
//! interface, not an omission, and it is documented in `docs/`.

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contractevent, contractimpl,
    crypto::Hash,
    token, Address, BytesN, Env, IntoVal, MuxedAddress, String, Symbol, TryFromVal, Val, Vec,
};

pub mod auth;
pub mod error;
pub mod types;

#[cfg(test)]
mod test;
#[cfg(test)]
mod testkit;

pub use crate::error::Error;
pub use crate::types::{
    ClassicalKey, ClassicalSignature, DataKey, ExecutableMode, Invoice, InvoiceStatus, MlDsaLevel,
    MlDsaPublicKey, MlDsaSignature, Session, SessionView, Settlement, VaultAuthProof, VaultState,
    EPOCH_WINDOW_SECS,
};

use crate::auth::{
    auth_message, domain_context, muxed_from_strkey, verify_classical, verify_ml_dsa,
};

/// Ledger TTL constants, in ledgers. Roughly 30 days for the extend target at
/// 5 second ledgers.
const INSTANCE_TTL_THRESHOLD: u32 = 480;
const INSTANCE_TTL_EXTEND: u32 = 518_400;
const PERSISTENT_TTL_THRESHOLD: u32 = 480;
const PERSISTENT_TTL_EXTEND: u32 = 518_400;

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvoiceSettled {
    #[topic]
    pub merchant: Address,
    #[topic]
    pub invoice_id: u64,
    pub amount: i128,
    pub token: Address,
    pub destination: String,
    pub spent_after: i128,
    pub budget: i128,
    pub paid_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvoiceApproved {
    #[topic]
    pub merchant: Address,
    #[topic]
    pub invoice_id: u64,
    pub amount: i128,
    pub token: Address,
    pub deadline: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionRegistered {
    #[topic]
    pub delegate: Address,
    pub per_tx_cap: i128,
    pub epoch_limit: i128,
    pub expiry_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionStatusChanged {
    #[topic]
    pub delegate: Address,
    pub frozen: bool,
    pub revoked: bool,
    pub ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxedDeposit {
    #[topic]
    pub to: String,
    #[topic]
    pub muxed_id: u64,
    pub from: Address,
    pub token: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutablePinned {
    pub wasm_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootRotated {
    pub level: MlDsaLevel,
}

#[contract]
pub struct AegisVault;

#[contractimpl]
impl AegisVault {
    pub fn __constructor(
        env: Env,
        root_key: MlDsaPublicKey,
        classical_key: ClassicalKey,
        token: Address,
        budget: i128,
        high_value_threshold: i128,
        executable_tag: String,
    ) {
        if budget < 0 || high_value_threshold < 0 {
            panic!("budget and high value threshold must be non-negative");
        }
        env.storage()
            .instance()
            .set(&DataKey::RootLevel, &root_key.level());
        env.storage().instance().set(&DataKey::RootKey, &root_key);
        env.storage()
            .instance()
            .set(&DataKey::ClassicalKey, &Some(classical_key));
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::Budget, &budget);
        env.storage().instance().set(&DataKey::Spent, &0i128);
        env.storage()
            .instance()
            .set(&DataKey::HighValueThreshold, &high_value_threshold);
        env.storage().instance().set(
            &DataKey::ExecutableMode,
            &ExecutableMode::Attached(executable_tag),
        );
        Self::bump_instance(&env);
    }

    // -----------------------------------------------------------------
    // Owner actions. Each one authorizes through the vault's own custom
    // account, so the host runs `__check_auth`, which requires an ML-DSA
    // signature AND an Ed25519 or secp256r1 co-signature over this exact
    // invocation. There is no code path that accepts one factor alone.
    // -----------------------------------------------------------------

    /// Approve one fixed order. Re-approving a paid invoice is refused, so a
    /// fresh authorization can never reset paid state.
    pub fn approve_invoice(
        env: Env,
        merchant: Address,
        invoice_id: u64,
        token: Address,
        amount: i128,
        deadline: u64,
        agents: Vec<Address>,
    ) -> Result<(), Error> {
        Self::require_root(&env);
        if amount <= 0 {
            return Err(Error::NonPositiveAmount);
        }
        if deadline <= env.ledger().timestamp() {
            return Err(Error::DeadlineInPast);
        }
        let configured_token: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(Error::RootNotConfigured)?;
        if token != configured_token {
            return Err(Error::WrongAsset);
        }
        let key = DataKey::Invoice(merchant.clone(), invoice_id);
        if let Some(existing) = env.storage().persistent().get::<DataKey, Invoice>(&key) {
            match existing.status {
                InvoiceStatus::Paid => return Err(Error::AlreadyPaid),
                InvoiceStatus::Approved | InvoiceStatus::Revoked => {}
            }
        }
        let invoice = Invoice {
            merchant: merchant.clone(),
            invoice_id,
            token: token.clone(),
            amount,
            deadline,
            agents,
            status: InvoiceStatus::Approved,
            paid_at: 0,
        };
        env.storage().persistent().set(&key, &invoice);
        Self::bump_persistent(&env, &key);
        Self::bump_instance(&env);
        InvoiceApproved {
            merchant,
            invoice_id,
            amount,
            token,
            deadline,
        }
        .publish(&env);
        Ok(())
    }

    /// Revoke an approved invoice that has not been paid yet.
    pub fn revoke_invoice(env: Env, merchant: Address, invoice_id: u64) -> Result<(), Error> {
        Self::require_root(&env);
        let key = DataKey::Invoice(merchant, invoice_id);
        let mut invoice: Invoice = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::InvoiceNotFound)?;
        match invoice.status {
            InvoiceStatus::Paid => return Err(Error::AlreadyPaid),
            InvoiceStatus::Revoked => return Err(Error::InvoiceRevoked),
            InvoiceStatus::Approved => {}
        }
        invoice.status = InvoiceStatus::Revoked;
        env.storage().persistent().set(&key, &invoice);
        Self::bump_persistent(&env, &key);
        Self::bump_instance(&env);
        Ok(())
    }

    /// Register an agent delegate with an explicit spending envelope.
    pub fn register_session(
        env: Env,
        delegate: Address,
        per_tx_cap: i128,
        epoch_limit: i128,
        allowed_tokens: Vec<Address>,
        allowed_destinations: Vec<Address>,
        expiry_ledger: u32,
    ) -> Result<(), Error> {
        Self::require_root(&env);
        if per_tx_cap <= 0
            || epoch_limit <= 0
            || per_tx_cap > epoch_limit
            || allowed_tokens.is_empty()
            || allowed_destinations.is_empty()
        {
            return Err(Error::InvalidSessionTerms);
        }
        if expiry_ledger <= env.ledger().sequence() {
            return Err(Error::SessionExpired);
        }
        let session = Session {
            delegate: delegate.clone(),
            per_tx_cap,
            epoch_limit,
            window_start: env.ledger().timestamp(),
            window_spent: 0,
            allowed_tokens,
            allowed_destinations,
            expiry_ledger,
            frozen: false,
            revoked: false,
        };
        let key = DataKey::Session(delegate.clone());
        env.storage().persistent().set(&key, &session);
        Self::bump_persistent(&env, &key);
        Self::bump_instance(&env);
        SessionRegistered {
            delegate,
            per_tx_cap,
            epoch_limit,
            expiry_ledger,
        }
        .publish(&env);
        Ok(())
    }

    /// Freeze or unfreeze a session. Takes effect in the same ledger, with no
    /// timelock: the next transaction sees the new state.
    pub fn freeze_session(env: Env, delegate: Address, frozen: bool) -> Result<(), Error> {
        Self::require_root(&env);
        let key = DataKey::Session(delegate.clone());
        let mut session: Session = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::SessionNotFound)?;
        session.frozen = frozen;
        env.storage().persistent().set(&key, &session);
        Self::bump_persistent(&env, &key);
        Self::bump_instance(&env);
        SessionStatusChanged {
            delegate,
            frozen,
            revoked: session.revoked,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);
        Ok(())
    }

    /// Revoke a session permanently. Also same-ledger.
    pub fn revoke_session(env: Env, delegate: Address) -> Result<(), Error> {
        Self::require_root(&env);
        let key = DataKey::Session(delegate.clone());
        let mut session: Session = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::SessionNotFound)?;
        session.revoked = true;
        env.storage().persistent().set(&key, &session);
        Self::bump_persistent(&env, &key);
        Self::bump_instance(&env);
        SessionStatusChanged {
            delegate,
            frozen: session.frozen,
            revoked: true,
            ledger: env.ledger().sequence(),
        }
        .publish(&env);
        Ok(())
    }

    /// Set the total vault budget. Cannot be lowered below what is already spent.
    pub fn set_budget(env: Env, budget: i128) -> Result<(), Error> {
        Self::require_root(&env);
        let spent: i128 = env.storage().instance().get(&DataKey::Spent).unwrap_or(0);
        if budget < spent {
            return Err(Error::InvalidBudget);
        }
        env.storage().instance().set(&DataKey::Budget, &budget);
        Self::bump_instance(&env);
        Ok(())
    }

    /// Set the single transfer ceiling for delegated settlement.
    pub fn set_high_value_threshold(env: Env, threshold: i128) -> Result<(), Error> {
        Self::require_root(&env);
        if threshold < 0 {
            return Err(Error::InvalidBudget);
        }
        env.storage()
            .instance()
            .set(&DataKey::HighValueThreshold, &threshold);
        Self::bump_instance(&env);
        Ok(())
    }

    /// Replace the root key and co-signer. Both factors authorize the rotation.
    pub fn rotate_root(
        env: Env,
        root_key: MlDsaPublicKey,
        classical_key: ClassicalKey,
    ) -> Result<(), Error> {
        Self::require_root(&env);
        env.storage()
            .instance()
            .set(&DataKey::RootLevel, &root_key.level());
        env.storage().instance().set(&DataKey::RootKey, &root_key);
        env.storage()
            .instance()
            .set(&DataKey::ClassicalKey, &Some(classical_key));
        Self::bump_instance(&env);
        RootRotated {
            level: root_key.level(),
        }
        .publish(&env);
        Ok(())
    }

    /// Detach this vault from the fleet's executable tag and pin it to one wasm
    /// hash. Only this contract can change its own executable, so a fleet
    /// rotation can never pull a vault that has detached.
    pub fn detach_to_pinned_wasm(env: Env, wasm_hash: BytesN<32>) -> Result<(), Error> {
        Self::require_root(&env);
        env.storage().instance().set(
            &DataKey::ExecutableMode,
            &ExecutableMode::Pinned(wasm_hash.clone()),
        );
        Self::bump_instance(&env);
        env.deployer()
            .update_current_contract(soroban_sdk::ContractExecutable::Wasm(wasm_hash.clone()));
        ExecutablePinned { wasm_hash }.publish(&env);
        Ok(())
    }

    // -----------------------------------------------------------------
    // Agent settlement path.
    // -----------------------------------------------------------------

    /// Settle one approved invoice from this vault to `merchant`, which is a
    /// muxed contract address whose id must equal `invoice_id`.
    ///
    /// All state changes happen before the token transfer and the merchant
    /// receipt write, and the whole invocation is atomic: if either of those
    /// fails, the paid flag, the budget and the session window all roll back.
    pub fn settle_invoice(
        env: Env,
        worker: Address,
        merchant: MuxedAddress,
        invoice_id: u64,
        amount: i128,
    ) -> Result<Settlement, Error> {
        worker.require_auth();
        let muxed_id = merchant.id().ok_or(Error::MuxedIdRequired)?;
        if muxed_id != invoice_id {
            return Err(Error::MuxedIdMismatch);
        }
        let merchant_address = merchant.address();
        let session = Self::load_active_session(&env, &worker)?;
        let (token, paid_at, spent_after, budget) = Self::apply_settlement(
            &env,
            &merchant_address,
            invoice_id,
            amount,
            Some(&session),
            Some(&worker),
        )?;

        let vault = env.current_contract_address();
        token::Client::new(&env, &token).transfer(&vault, &merchant, &amount);

        // The merchant keeps its own receipt book. A SAC credit to a contract
        // does not invoke it, so the vault asks explicitly, and the merchant
        // checks `payer_vault.require_auth()` (satisfied because the vault is
        // the direct invoker of this call).
        Self::record_merchant_receipt(&env, &merchant_address, &vault, invoice_id, &token, amount);

        InvoiceSettled {
            merchant: merchant_address.clone(),
            invoice_id,
            amount,
            token: token.clone(),
            destination: merchant.to_strkey(),
            spent_after,
            budget,
            paid_at,
        }
        .publish(&env);

        Ok(Settlement {
            merchant: merchant_address,
            invoice_id,
            token,
            amount,
            paid_at,
            spent_after,
            budget,
            destination: merchant.to_strkey(),
        })
    }

    // -----------------------------------------------------------------
    // CAP-84 muxed deposit router.
    // -----------------------------------------------------------------

    /// Credit a virtual sub-account by transferring tokens to `<vault, id>`.
    ///
    /// Accounting is keyed by `(address, id)`; a `MuxedAddress` is never used as
    /// a storage key.
    pub fn deposit_muxed(
        env: Env,
        from: Address,
        to: MuxedAddress,
        token: Address,
        amount: i128,
    ) -> Result<i128, Error> {
        from.require_auth();
        if amount <= 0 {
            return Err(Error::NonPositiveAmount);
        }
        let configured: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(Error::RootNotConfigured)?;
        if token != configured {
            return Err(Error::WrongAsset);
        }
        let vault = env.current_contract_address();
        if to.address() != vault {
            return Err(Error::MuxedDestinationNotThisVault);
        }
        let id = to.id().ok_or(Error::MuxedIdRequired)?;
        token::Client::new(&env, &token).transfer(&from, &to, &amount);
        let key = DataKey::Muxed(vault.clone(), id);
        let current: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let updated = current
            .checked_add(amount)
            .ok_or(Error::ArithmeticOverflow)?;
        env.storage().persistent().set(&key, &updated);
        Self::bump_persistent(&env, &key);
        Self::bump_instance(&env);
        MuxedDeposit {
            to: to.to_strkey(),
            muxed_id: id,
            from,
            token,
            amount,
        }
        .publish(&env);
        Ok(updated)
    }

    /// Same as [`AegisVault::deposit_muxed`] but the destination arrives as a
    /// `W...` strkey, which is what an operator copies out of a wallet or a
    /// receipt. Non `W` strkeys are refused rather than treated as "no id".
    pub fn deposit_muxed_strkey(
        env: Env,
        from: Address,
        to: String,
        token: Address,
        amount: i128,
    ) -> Result<i128, Error> {
        let muxed = muxed_from_strkey(&to)?;
        Self::deposit_muxed(env, from, muxed, token, amount)
    }

    // -----------------------------------------------------------------
    // Read-only views. None of these mutate state, so none extend TTL.
    // -----------------------------------------------------------------

    pub fn get_state(env: Env) -> VaultState {
        let token: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .expect("token configured in constructor");
        let budget: i128 = env.storage().instance().get(&DataKey::Budget).unwrap_or(0);
        let spent: i128 = env.storage().instance().get(&DataKey::Spent).unwrap_or(0);
        let high_value_threshold: i128 = env
            .storage()
            .instance()
            .get(&DataKey::HighValueThreshold)
            .unwrap_or(0);
        let root_level: MlDsaLevel = env
            .storage()
            .instance()
            .get(&DataKey::RootLevel)
            .expect("root configured in constructor");
        VaultState {
            token,
            budget,
            spent,
            high_value_threshold,
            root_level,
            ledger_sequence: env.ledger().sequence(),
            ledger_timestamp: env.ledger().timestamp(),
        }
    }

    pub fn get_budget(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::Budget).unwrap_or(0)
    }

    pub fn get_spent(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::Spent).unwrap_or(0)
    }

    pub fn get_remaining(env: Env) -> i128 {
        let budget: i128 = env.storage().instance().get(&DataKey::Budget).unwrap_or(0);
        let spent: i128 = env.storage().instance().get(&DataKey::Spent).unwrap_or(0);
        budget - spent
    }

    pub fn get_invoice(env: Env, merchant: Address, invoice_id: u64) -> Option<Invoice> {
        env.storage()
            .persistent()
            .get(&DataKey::Invoice(merchant, invoice_id))
    }

    pub fn is_paid(env: Env, merchant: Address, invoice_id: u64) -> bool {
        match env
            .storage()
            .persistent()
            .get::<DataKey, Invoice>(&DataKey::Invoice(merchant, invoice_id))
        {
            Some(invoice) => invoice.status == InvoiceStatus::Paid,
            None => false,
        }
    }

    pub fn get_session(env: Env, delegate: Address) -> Option<SessionView> {
        let session: Option<Session> = env.storage().persistent().get(&DataKey::Session(delegate));
        session.map(|session| {
            let now = env.ledger().timestamp();
            let window_spent = if now >= session.window_start + EPOCH_WINDOW_SECS {
                0
            } else {
                session.window_spent
            };
            SessionView {
                is_active: !session.revoked
                    && !session.frozen
                    && env.ledger().sequence() <= session.expiry_ledger,
                window_remaining: session.epoch_limit - window_spent,
                session,
            }
        })
    }

    pub fn muxed_balance(env: Env, address: Address, id: u64) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::Muxed(address, id))
            .unwrap_or(0)
    }

    pub fn get_executable_mode(env: Env) -> Option<ExecutableMode> {
        env.storage().instance().get(&DataKey::ExecutableMode)
    }

    // -----------------------------------------------------------------
    // Internals.
    // -----------------------------------------------------------------

    /// Asserts that the caller holds the root credential.
    ///
    /// The vault is a custom account, so `require_auth` on its own address is
    /// resolved by the host into a call to `__check_auth` with this exact
    /// invocation as context. Because the vault is the root invocation here and
    /// not the invoker of another contract, the host's "direct invoker is always
    /// authorized" shortcut does not apply, so the signature check really runs.
    fn require_root(env: &Env) {
        env.current_contract_address().require_auth();
    }

    fn load_active_session(env: &Env, delegate: &Address) -> Result<Session, Error> {
        let session: Session = env
            .storage()
            .persistent()
            .get(&DataKey::Session(delegate.clone()))
            .ok_or(Error::SessionNotFound)?;
        if session.revoked {
            return Err(Error::SessionRevoked);
        }
        if session.frozen {
            return Err(Error::SessionFrozen);
        }
        if env.ledger().sequence() > session.expiry_ledger {
            return Err(Error::SessionExpired);
        }
        Ok(session)
    }

    /// The single settlement kernel shared by both authorization paths.
    ///
    /// Performs every check first, then writes the paid flag, the vault spend
    /// counter and the session window. Returns the token, the paid timestamp,
    /// the spend after this settlement and the budget.
    fn apply_settlement(
        env: &Env,
        merchant: &Address,
        invoice_id: u64,
        amount: i128,
        session: Option<&Session>,
        worker: Option<&Address>,
    ) -> Result<(Address, u64, i128, i128), Error> {
        let key = DataKey::Invoice(merchant.clone(), invoice_id);
        let mut invoice: Invoice = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(Error::InvoiceNotFound)?;

        match invoice.status {
            InvoiceStatus::Paid => return Err(Error::AlreadyPaid),
            InvoiceStatus::Revoked => return Err(Error::InvoiceRevoked),
            InvoiceStatus::Approved => {}
        }
        let now = env.ledger().timestamp();
        if now > invoice.deadline {
            return Err(Error::InvoiceExpired);
        }
        if amount <= 0 {
            return Err(Error::NonPositiveAmount);
        }
        if amount != invoice.amount {
            return Err(Error::AmountMismatch);
        }

        let token: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(Error::RootNotConfigured)?;
        if invoice.token != token {
            return Err(Error::WrongAsset);
        }

        let threshold: i128 = env
            .storage()
            .instance()
            .get(&DataKey::HighValueThreshold)
            .unwrap_or(0);
        let spent: i128 = env.storage().instance().get(&DataKey::Spent).unwrap_or(0);
        let budget: i128 = env.storage().instance().get(&DataKey::Budget).unwrap_or(0);

        // Per-session envelope. The delegate may only pay listed destinations in
        // listed tokens, up to a per-transfer cap and a rolling window limit.
        let mut updated_session: Option<Session> = None;
        if let Some(s) = session {
            let delegate = worker.ok_or(Error::SessionNotFound)?;
            if !invoice.agents.iter().any(|a| a == *delegate) {
                return Err(Error::AgentNotAuthorizedForInvoice);
            }
            if !s.allowed_tokens.iter().any(|t| t == token) {
                return Err(Error::TokenNotAllowed);
            }
            if !s.allowed_destinations.iter().any(|d| d == *merchant) {
                return Err(Error::DestinationNotAllowed);
            }
            if amount > s.per_tx_cap {
                return Err(Error::PerTxCapExceeded);
            }
            if amount > threshold {
                return Err(Error::HighValueRequiresRoot);
            }
            let mut next = s.clone();
            if now >= next.window_start + EPOCH_WINDOW_SECS {
                next.window_start = now;
                next.window_spent = 0;
            }
            let window_after = next
                .window_spent
                .checked_add(amount)
                .ok_or(Error::ArithmeticOverflow)?;
            if window_after > next.epoch_limit {
                return Err(Error::EpochLimitExceeded);
            }
            next.window_spent = window_after;
            updated_session = Some(next);
        }

        let spent_after = spent.checked_add(amount).ok_or(Error::ArithmeticOverflow)?;
        if spent_after > budget {
            return Err(Error::BudgetExceeded);
        }

        // Past this point nothing can fail except the token transfer and the
        // merchant receipt call, and both are inside the same invocation, so a
        // failure reverts every write below.

        invoice.status = InvoiceStatus::Paid;
        invoice.paid_at = now;
        env.storage().persistent().set(&key, &invoice);
        Self::bump_persistent(env, &key);
        env.storage().instance().set(&DataKey::Spent, &spent_after);
        if let Some(next) = updated_session {
            let skey = DataKey::Session(next.delegate.clone());
            env.storage().persistent().set(&skey, &next);
            Self::bump_persistent(env, &skey);
        }
        Self::bump_instance(env);

        Ok((token, invoice.paid_at, spent_after, budget))
    }

    /// Asks the merchant to write its receipt for this settlement.
    ///
    /// Called through `invoke_contract` with an opaque return value so the vault
    /// does not depend on the merchant's return type. A failure inside the
    /// merchant reverts the whole settlement.
    fn record_merchant_receipt(
        env: &Env,
        merchant: &Address,
        vault: &Address,
        invoice_id: u64,
        token: &Address,
        amount: i128,
    ) {
        let mut args: Vec<Val> = Vec::new(env);
        args.push_back(vault.to_val());
        args.push_back(invoice_id.into_val(env));
        args.push_back(token.to_val());
        args.push_back(amount.into_val(env));
        let _: Val = env.invoke_contract(merchant, &Symbol::new(env, "record_receipt"), args);
    }

    /// Rejects any authorization context that is not an admin call on this vault
    /// or a token transfer out of it, and settles the invoice for a transfer.
    fn check_transfer_context(
        env: &Env,
        context: &ContractContext,
        delegate: Option<&Address>,
    ) -> Result<(), Error> {
        let token: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(Error::RootNotConfigured)?;
        if context.contract != token {
            return Err(Error::NotATransfer);
        }
        if context.fn_name != Symbol::new(env, "transfer") {
            return Err(Error::NotATransfer);
        }
        if context.args.len() != 3 {
            return Err(Error::MalformedTransferContext);
        }
        let arg0 = context.args.get(0).ok_or(Error::MalformedTransferContext)?;
        let arg1 = context.args.get(1).ok_or(Error::MalformedTransferContext)?;
        let arg2 = context.args.get(2).ok_or(Error::MalformedTransferContext)?;
        let from =
            Address::try_from_val(env, &arg0).map_err(|_| Error::MalformedTransferContext)?;
        let to =
            MuxedAddress::try_from_val(env, &arg1).map_err(|_| Error::MalformedTransferContext)?;
        let amount = i128::try_from_val(env, &arg2).map_err(|_| Error::MalformedTransferContext)?;

        if from != env.current_contract_address() {
            return Err(Error::NotVaultSender);
        }
        // `Some(0)` is a valid invoice id; `None` is not an invoice at all.
        let invoice_id = to.id().ok_or(Error::MuxedIdRequired)?;
        let merchant = to.address();
        let session = match delegate {
            Some(delegate) => Some(Self::load_active_session(env, delegate)?),
            None => None,
        };
        Self::apply_settlement(
            env,
            &merchant,
            invoice_id,
            amount,
            session.as_ref(),
            delegate,
        )?;
        Ok(())
    }

    fn is_admin_function(env: &Env, name: &Symbol) -> bool {
        const ADMIN: [&str; 10] = [
            "approve_invoice",
            "revoke_invoice",
            "register_session",
            "revoke_session",
            "freeze_session",
            "set_budget",
            "set_high_value_threshold",
            "rotate_root",
            "detach_to_pinned_wasm",
            "settle_invoice",
        ];
        for candidate in ADMIN {
            if *name == Symbol::new(env, candidate) {
                return true;
            }
        }
        false
    }

    fn bump_instance(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
    }

    fn bump_persistent(env: &Env, key: &DataKey) {
        env.storage()
            .persistent()
            .extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
    }
}

#[contractimpl]
impl CustomAccountInterface for AegisVault {
    type Signature = VaultAuthProof;
    type Error = Error;

    /// Verifies an authorization for this vault.
    ///
    /// Two mutually exclusive shapes:
    ///
    /// * **Root.** No delegated signers attached. The ML-DSA root signature and
    ///   the classical co-signature must both verify over
    ///   `"AegisPQ:auth:v1" || level || signature_payload`, under the domain
    ///   context that binds network, contract address and protocol version.
    ///   Contexts may be admin calls on this vault, token transfers out of it,
    ///   or contract creation.
    /// * **Delegated.** Exactly one delegated signer, which must be an active
    ///   registered session. Exactly one context, which must be a token
    ///   `transfer` from this vault to a muxed destination whose id is an
    ///   approved, unpaid invoice, for the approved amount, inside the session
    ///   envelope. Admin calls are refused before the delegate is consulted.
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: Self::Signature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let stored_level: MlDsaLevel = env
            .storage()
            .instance()
            .get(&DataKey::RootLevel)
            .ok_or(Error::RootNotConfigured)?;
        let delegates = env.custom_account().get_delegated_signers();

        if delegates.is_empty() {
            let root_key: MlDsaPublicKey = env
                .storage()
                .instance()
                .get(&DataKey::RootKey)
                .ok_or(Error::RootNotConfigured)?;
            if root_key.level() != stored_level {
                return Err(Error::LevelMismatch);
            }
            let message = auth_message(&env, stored_level, &signature_payload);
            let context = domain_context(&env);
            if !verify_ml_dsa(&env, &root_key, &signatures.ml_dsa, &message, &context) {
                return Err(Error::LevelMismatch);
            }
            let classical_key: Option<ClassicalKey> = env
                .storage()
                .instance()
                .get(&DataKey::ClassicalKey)
                .ok_or(Error::ClassicalNotConfigured)?;
            if let ClassicalSignature::None = signatures.classical {
                return Err(Error::ClassicalSignatureRequired);
            }
            let key = classical_key.ok_or(Error::ClassicalNotConfigured)?;
            if !verify_classical(&env, &key, &signatures.classical, &message) {
                return Err(Error::ClassicalVerifierMismatch);
            }

            let this = env.current_contract_address();
            for context in auth_contexts.iter() {
                match context {
                    Context::Contract(cc) => {
                        if cc.contract == this {
                            if !Self::is_admin_function(&env, &cc.fn_name) {
                                return Err(Error::UnknownAdminFunction);
                            }
                        } else {
                            Self::check_transfer_context(&env, &cc, None)?;
                        }
                    }
                    // Contract creation is allowed only under a fully verified
                    // root AND-mode proof, which is where we are.
                    Context::CreateContractHostFn(_) | Context::CreateContractWithCtorHostFn(_) => {
                    }
                }
            }
            Ok(())
        } else {
            // A root-only action must not carry delegates, and a delegated
            // action must carry exactly one. `get_delegated_signers` returns the
            // list as supplied by the transaction, so an exact length check is
            // what enforces sorted, unique, "exactly the registered set".
            if delegates.len() != 1 {
                return Err(Error::DelegateSetInvalid);
            }
            let delegate = delegates.get(0).ok_or(Error::DelegateSetInvalid)?;
            if auth_contexts.len() != 1 {
                return Err(Error::DelegateContextCountInvalid);
            }
            match auth_contexts.get(0) {
                Some(Context::Contract(cc)) => {
                    if cc.contract == env.current_contract_address() {
                        return Err(Error::DelegateAdminEscalationBlocked);
                    }
                    Self::check_transfer_context(&env, &cc, Some(&delegate))?;
                }
                Some(Context::CreateContractHostFn(_))
                | Some(Context::CreateContractWithCtorHostFn(_)) => {
                    return Err(Error::CreateContractContextNotAllowed)
                }
                None => return Err(Error::DelegateContextCountInvalid),
            }
            // Hand the same authorization to the delegate's own account, which
            // verifies its own signer. A failure here aborts the auth check.
            env.custom_account().delegate_auth(&delegate);
            Ok(())
        }
    }
}
