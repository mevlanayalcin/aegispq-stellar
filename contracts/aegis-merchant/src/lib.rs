#![no_std]

//! AegisPQ merchant.
//!
//! A controlled counterparty for the vault. It receives Stellar Asset Contract
//! tokens at its own contract address and keeps an independent receipt book
//! keyed by `(payer vault, invoice id)`.
//!
//! Two properties matter for the AegisPQ vertical slice:
//!
//! 1. A SAC credit to a contract address does **not** invoke any function on
//!    that contract. Funds arrive silently. The receipt book therefore has to
//!    be written by the payer, and the payer has to authorize that write.
//! 2. The merchant really controls the money: [`AegisMerchant::redeem`] moves
//!    the settled balance out to an arbitrary address under admin authority.
//!
//! A receipt is written only for a transfer the vault itself attests. A third
//! party cannot fabricate a receipt, because `payer_vault.require_auth()` is
//! enforced before the receipt is stored.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Env,
    MuxedAddress,
};

#[cfg(test)]
mod test;

/// Ledger TTL constants for merchant entries, in ledgers.
const INSTANCE_TTL_THRESHOLD: u32 = 480;
const INSTANCE_TTL_EXTEND: u32 = 518_400;
const PERSISTENT_TTL_THRESHOLD: u32 = 480;
const PERSISTENT_TTL_EXTEND: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// The token passed to a receipt write is not the token this merchant prices in.
    WrongToken = 1,
    /// A receipt already exists for `(vault, invoice id)`; receipts are write-once.
    ReceiptExists = 2,
    /// Amount must be strictly positive.
    NonPositiveAmount = 3,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    /// Admin that may redeem the settled balance.
    Admin,
    /// The single token this merchant prices in.
    Token,
    /// Independent receipt book, keyed by the paying vault and the invoice id.
    Receipt(Address, u64),
}

/// One settlement as observed by the merchant.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    /// Invoice id agreed with the operator. Also the muxed id of the transfer.
    pub invoice_id: u64,
    /// Token credited.
    pub token: Address,
    /// Total amount credited for this invoice.
    pub amount: i128,
    /// Ledger timestamp of the first receipt write.
    pub first_seen_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptRecorded {
    #[topic]
    pub payer_vault: Address,
    #[topic]
    pub invoice_id: u64,
    pub amount: i128,
    pub token: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Redeemed {
    #[topic]
    pub to: Address,
    pub amount: i128,
    pub token: Address,
}

#[contract]
pub struct AegisMerchant;

#[contractimpl]
impl AegisMerchant {
    /// `admin` is the address that may redeem settled funds; `token` is the
    /// only asset this merchant will accept a receipt for.
    pub fn __constructor(env: Env, admin: Address, token: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
        Self::bump_instance(&env);
    }

    /// Write the merchant-side receipt for one settled invoice.
    ///
    /// Authorization is `payer_vault.require_auth()`, not "anyone may write".
    /// When the vault calls this immediately after its own token transfer it is
    /// the direct invoker of this call, so the auth check passes without a
    /// separate transaction-level auth entry. Any other caller has to supply a
    /// real authorization entry for that vault.
    pub fn record_receipt(
        env: Env,
        payer_vault: Address,
        invoice_id: u64,
        token: Address,
        amount: i128,
    ) -> Result<Receipt, Error> {
        payer_vault.require_auth();
        if amount <= 0 {
            return Err(Error::NonPositiveAmount);
        }
        let priced_in: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .expect("token configured in constructor");
        if token != priced_in {
            return Err(Error::WrongToken);
        }
        let key = DataKey::Receipt(payer_vault.clone(), invoice_id);
        if env.storage().persistent().has(&key) {
            return Err(Error::ReceiptExists);
        }
        let receipt = Receipt {
            invoice_id,
            token: token.clone(),
            amount,
            first_seen_at: env.ledger().timestamp(),
        };
        env.storage().persistent().set(&key, &receipt);
        Self::bump_persistent(&env, &key);
        ReceiptRecorded {
            payer_vault,
            invoice_id,
            amount,
            token,
        }
        .publish(&env);
        Ok(receipt)
    }

    /// Independent receipt lookup by invoice id, readable by any agent.
    ///
    /// This is the path a replacement worker uses to recover the receipt of a
    /// settlement whose response was lost. It reads the merchant's own storage
    /// and never the vault's.
    pub fn get_receipt(env: Env, payer_vault: Address, invoice_id: u64) -> Option<Receipt> {
        let key = DataKey::Receipt(payer_vault, invoice_id);
        let receipt: Option<Receipt> = env.storage().persistent().get(&key);
        if receipt.is_some() {
            Self::bump_persistent(&env, &key);
        }
        receipt
    }

    /// Move settled funds out of this contract, proving the merchant really
    /// controls what the vault paid.
    pub fn redeem(env: Env, to: Address, token: Address, amount: i128) -> Result<(), Error> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .expect("admin configured in constructor");
        admin.require_auth();
        if amount <= 0 {
            return Err(Error::NonPositiveAmount);
        }
        Self::bump_instance(&env);
        token::Client::new(&env, &token).transfer(
            &env.current_contract_address(),
            MuxedAddress::from(to.clone()),
            &amount,
        );
        Redeemed { to, amount, token }.publish(&env);
        Ok(())
    }

    /// Balance of `token` held by this merchant contract.
    pub fn balance(env: Env, token: Address) -> i128 {
        token::Client::new(&env, &token).balance(&env.current_contract_address())
    }

    pub fn admin(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .expect("admin configured in constructor")
    }

    pub fn token(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Token)
            .expect("token configured in constructor")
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
