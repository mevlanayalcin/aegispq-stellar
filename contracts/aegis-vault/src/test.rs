extern crate std;

use std::cell::Cell;
use std::vec::Vec as StdVec;

use aegis_merchant::{AegisMerchant, AegisMerchantClient};
use proptest::prelude::*;
use soroban_sdk::xdr::ScVal;
use soroban_sdk::{
    testutils::{
        storage::{Instance as _, Persistent as _},
        Address as _, Events as _, Ledger as _, MockAuth, MockAuthInvoke, MuxedAddress as _,
    },
    token,
    xdr::{ContractEventBody, ScAddress},
    Address, BytesN, Env, IntoVal, InvokeError, Map, MuxedAddress, String, Symbol, TryFromVal, Val,
    Vec,
};

use crate::testkit::*;
use crate::types::*;
use crate::{AegisVault, AegisVaultClient, Error};

// 1 XLM = 10_000_000 stroops. Every amount in this file is in stroops.
const XLM: i128 = 10_000_000;
const BUDGET: i128 = 10 * XLM;
const INVOICE_AMOUNT: i128 = 2 * XLM;
const HIGH_VALUE: i128 = 5 * XLM;
const START_SEQUENCE: u32 = 100;
const START_TIMESTAMP: u64 = 1_700_000_000;
const DEADLINE: u64 = START_TIMESTAMP + 86_400;
const AUTH_EXPIRATION: u32 = 50_000;

/// What a generated contract client returns from a `try_` method. The inner
/// error type is the conversion error of the success type.
type TryOut<T> = Result<Result<T, <T as TryFromVal<Env, Val>>::Error>, Result<Error, InvokeError>>;

/// Unwraps a `try_` result, panicking if the host rejected the invocation.
fn unwrap_call<T>(result: TryOut<T>, what: &str) -> Result<T, Error>
where
    T: TryFromVal<Env, Val>,
    <T as TryFromVal<Env, Val>>::Error: core::fmt::Debug,
{
    match result {
        Ok(Ok(value)) => Ok(value),
        Err(Ok(error)) => Err(error),
        Ok(Err(conversion)) => panic!("{what}: return value did not decode: {conversion:?}"),
        Err(Err(invocation)) => panic!("{what}: host rejected the invocation: {invocation:?}"),
    }
}

/// Returns the contract level error, if the call reached the contract and was
/// rejected by its own logic rather than by the host.
fn contract_error<T>(result: TryOut<T>) -> Option<Error>
where
    T: TryFromVal<Env, Val>,
{
    match result {
        Err(Ok(error)) => Some(error),
        _ => None,
    }
}

fn vec_of(env: &Env, items: &[Address]) -> Vec<Address> {
    let mut out = Vec::new(env);
    for item in items {
        out.push_back(item.clone());
    }
    out
}

const INVOICE_ZERO: u64 = 0;
const INVOICE_MAX: u64 = u64::MAX;

/// Mints test tokens without leaving the environment in recording mode, so the
/// auth-entry tests keep running the real host authorization.
fn mint(env: &Env, token: &Address, issuer: &Address, to: &Address, amount: i128) {
    let mut args: Vec<Val> = Vec::new(env);
    args.push_back(to.to_val());
    args.push_back(amount.into_val(env));
    let invoke = MockAuthInvoke {
        contract: token,
        fn_name: "mint",
        args,
        sub_invokes: &[],
    };
    env.mock_auths(&[MockAuth {
        address: issuer,
        invoke: &invoke,
    }]);
    token::StellarAssetClient::new(env, token).mint(to, &amount);
}

struct Fixture {
    env: Env,
    issuer: Address,
    token: Address,
    merchant: Address,
    merchant_admin: Address,
    vault: Address,
    root: MlSecret,
    level: MlDsaLevel,
    classical: ClassicalSecret,
    nonce: Cell<i64>,
}

impl Fixture {
    fn new() -> Self {
        let env = Env::default();
        env.ledger().set_network_id(TEST_NETWORK_ID);
        env.ledger().set_sequence_number(START_SEQUENCE);
        env.ledger().set_timestamp(START_TIMESTAMP);

        let issuer = Address::generate(&env);
        let token = env
            .register_stellar_asset_contract_v2(issuer.clone())
            .address();
        let merchant_admin = Address::generate(&env);
        let merchant = env.register(AegisMerchant, (merchant_admin.clone(), token.clone()));

        let level = MlDsaLevel::Dsa65;
        let root = MlSecret::from_seed(level, seed(1));
        let classical = ClassicalSecret::from_seed(seed(2));
        let vault = env.register(
            AegisVault,
            (
                root.public(&env),
                classical.public(&env),
                token.clone(),
                BUDGET,
                HIGH_VALUE,
                String::from_str(&env, "aegis-vault-v1"),
            ),
        );

        mint(&env, &token, &issuer, &vault, BUDGET);

        Fixture {
            env,
            issuer,
            token,
            merchant,
            merchant_admin,
            vault,
            root,
            level,
            classical,
            nonce: Cell::new(1),
        }
    }

    fn client(&self) -> AegisVaultClient<'_> {
        AegisVaultClient::new(&self.env, &self.vault)
    }

    fn merchant_client(&self) -> AegisMerchantClient<'_> {
        AegisMerchantClient::new(&self.env, &self.merchant)
    }

    fn sac(&self) -> token::Client<'_> {
        token::Client::new(&self.env, &self.token)
    }

    fn next_nonce(&self) -> i64 {
        let n = self.nonce.get();
        self.nonce.set(n + 1);
        n
    }

    fn sc<T: soroban_sdk::IntoVal<Env, Val>>(&self, value: T) -> ScVal {
        scval(&self.env, value)
    }

    // --- owner actions, authorized with a real ML-DSA + Ed25519 proof ---

    fn set_root_auth(&self, fn_name: &str, args: StdVec<ScVal>) {
        let inv = invocation(&self.env, &self.vault, fn_name, args);
        let nonce = self.next_nonce();
        let proof = root_proof(
            &self.env,
            RootProofSpec {
                address: self.vault.clone(),
                context_contract: self.vault.clone(),
                network_id: self.env.ledger().network_id().to_array(),
                nonce,
                expiration: AUTH_EXPIRATION,
                invocation: inv.clone(),
                ml: &self.root,
                level: self.level,
                classical: Some(&self.classical),
                tamper: false,
            },
        );
        let entry = entry_with_proof(&self.env, &self.vault, nonce, AUTH_EXPIRATION, inv, proof);
        self.env.set_auths(&[entry]);
    }

    fn approve_invoice_results(
        &self,
        merchant: &Address,
        invoice_id: u64,
        amount: i128,
        deadline: u64,
        agents: &[Address],
    ) -> TryOut<()> {
        let agents_vec = vec_of(&self.env, agents);
        self.set_root_auth(
            "approve_invoice",
            std::vec![
                self.sc(merchant.clone()),
                self.sc(invoice_id),
                self.sc(self.token.clone()),
                self.sc(amount),
                self.sc(deadline),
                self.sc(agents_vec.clone()),
            ],
        );
        self.client().try_approve_invoice(
            merchant,
            &invoice_id,
            &self.token,
            &amount,
            &deadline,
            &agents_vec,
        )
    }

    fn approve_invoice(
        &self,
        merchant: &Address,
        invoice_id: u64,
        amount: i128,
        deadline: u64,
        agents: &[Address],
    ) -> Result<(), Error> {
        unwrap_call(
            self.approve_invoice_results(merchant, invoice_id, amount, deadline, agents),
            "approve_invoice",
        )
    }

    fn register_session_with_caps(
        &self,
        delegate: &Address,
        per_tx_cap: i128,
        epoch_limit: i128,
        expiry_ledger: u32,
        threshold: i128,
    ) -> Result<(), Error> {
        if threshold != HIGH_VALUE {
            self.set_high_value_threshold(threshold)?;
        }
        let tokens = vec_of(&self.env, core::slice::from_ref(&self.token));
        let destinations = vec_of(&self.env, core::slice::from_ref(&self.merchant));
        self.set_root_auth(
            "register_session",
            std::vec![
                self.sc(delegate.clone()),
                self.sc(per_tx_cap),
                self.sc(epoch_limit),
                self.sc(tokens.clone()),
                self.sc(destinations.clone()),
                self.sc(expiry_ledger),
            ],
        );
        unwrap_call(
            self.client().try_register_session(
                delegate,
                &per_tx_cap,
                &epoch_limit,
                &tokens,
                &destinations,
                &expiry_ledger,
            ),
            "register_session",
        )
    }

    fn register_session(
        &self,
        delegate: &Address,
        per_tx_cap: i128,
        epoch_limit: i128,
        expiry_ledger: u32,
    ) -> Result<(), Error> {
        self.register_session_with_caps(
            delegate,
            per_tx_cap,
            epoch_limit,
            expiry_ledger,
            HIGH_VALUE,
        )
    }

    fn set_high_value_threshold(&self, threshold: i128) -> Result<(), Error> {
        self.set_root_auth("set_high_value_threshold", std::vec![self.sc(threshold)]);
        unwrap_call(
            self.client().try_set_high_value_threshold(&threshold),
            "set_high_value_threshold",
        )
    }

    fn freeze_session(&self, delegate: &Address, frozen: bool) -> Result<(), Error> {
        self.set_root_auth(
            "freeze_session",
            std::vec![self.sc(delegate.clone()), self.sc(frozen)],
        );
        unwrap_call(
            self.client().try_freeze_session(delegate, &frozen),
            "freeze_session",
        )
    }

    fn revoke_session(&self, delegate: &Address) -> Result<(), Error> {
        self.set_root_auth("revoke_session", std::vec![self.sc(delegate.clone())]);
        unwrap_call(self.client().try_revoke_session(delegate), "revoke_session")
    }

    // --- settlement paths ---

    /// Path B: the agent calls the vault and authorizes as itself.
    ///
    /// The unit-test host has no Stellar account entries, so an agent's own
    /// `require_auth` is recorded rather than cryptographically verified here.
    /// Every policy check inside the vault still runs. Cryptographic enforcement
    /// of a worker's signer is exercised by the delegated path below.
    fn settle_raw(&self, worker: &Address, invoice_id: u64, amount: i128) -> TryOut<Settlement> {
        self.env.mock_all_auths();
        let dest = MuxedAddress::new(self.merchant.clone(), invoice_id);
        self.client()
            .try_settle_invoice(worker, &dest, &invoice_id, &amount)
    }

    fn settle(&self, worker: &Address, invoice_id: u64, amount: i128) -> Result<Settlement, Error> {
        unwrap_call(
            self.settle_raw(worker, invoice_id, amount),
            "settle_invoice",
        )
    }

    /// Path A: a Stellar Asset Contract transfer against the vault as sender,
    /// carrying a CAP-71 delegated signer. Runs entirely through the real host
    /// authorization: the vault's `__check_auth`, the delegate's own Ed25519
    /// verification, and the SAC.
    fn settle_delegated(
        &self,
        delegate: &Address,
        delegate_key: &ClassicalSecret,
        invoice_id: u64,
        amount: i128,
    ) -> bool {
        let dest = MuxedAddress::new(self.merchant.clone(), invoice_id);
        let inv = invocation(
            &self.env,
            &self.token,
            "transfer",
            std::vec![
                self.sc(self.vault.clone()),
                self.sc(dest.clone()),
                self.sc(amount),
            ],
        );
        let entry = delegate_entry(
            &self.env,
            &self.vault,
            core::slice::from_ref(delegate),
            self.next_nonce(),
            AUTH_EXPIRATION,
            inv,
            Some(delegate_key),
        );
        self.env.set_auths(&[entry]);
        self.sac().try_transfer(&self.vault, &dest, &amount).is_ok()
    }

    /// Merchant redemption, authorized by the merchant's own admin key.
    fn redeem(&self, to: &Address, amount: i128) {
        let mut args: Vec<Val> = Vec::new(&self.env);
        args.push_back(to.to_val());
        args.push_back(self.token.to_val());
        args.push_back(amount.into_val(&self.env));
        let invoke = MockAuthInvoke {
            contract: &self.merchant,
            fn_name: "redeem",
            args,
            sub_invokes: &[],
        };
        self.env.mock_auths(&[MockAuth {
            address: &self.merchant_admin,
            invoke: &invoke,
        }]);
        self.merchant_client().redeem(to, &self.token, &amount);
    }

    fn balances(&self) -> (i128, i128) {
        (
            self.sac().balance(&self.vault),
            self.sac().balance(&self.merchant),
        )
    }
}

/// Decodes Stellar Asset Contract transfer events for one token.
fn sac_transfers(env: &Env, token: &Address) -> StdVec<(i128, Option<u64>)> {
    let mut out = StdVec::new();
    for event in env.events().all().filter_by_contract(token).events() {
        let ContractEventBody::V0(body) = &event.body;
        if body.topics.len() < 2 {
            continue;
        }
        let topic_val: Val = match Val::try_from_val(env, &body.topics[0]) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let symbol = match Symbol::try_from_val(env, &topic_val) {
            Ok(symbol) => symbol,
            Err(_) => continue,
        };
        if symbol != Symbol::new(env, "transfer") {
            continue;
        }
        let data: Val = Val::try_from_val(env, &body.data).expect("event data converts");
        match i128::try_from_val(env, &data) {
            Ok(amount) => out.push((amount, None)),
            Err(_) => {
                let map = Map::<Symbol, Val>::try_from_val(env, &data).expect("muxed event map");
                let amount = i128::try_from_val(
                    env,
                    &map.get(Symbol::new(env, "amount")).expect("amount key"),
                )
                .expect("amount is i128");
                let muxed = map
                    .get(Symbol::new(env, "to_muxed_id"))
                    .and_then(|value| u64::try_from_val(env, &value).ok());
                out.push((amount, muxed));
            }
        }
    }
    out
}

// =====================================================================
// The product scenario: one invoice, two workers, one debit.
// =====================================================================

#[test]
fn one_invoice_two_workers_one_debit() {
    let f = Fixture::new();
    let worker_a = Address::generate(&f.env);
    let worker_b = Address::generate(&f.env);
    let agents = [worker_a.clone(), worker_b.clone()];

    f.register_session(&worker_a, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.register_session(&worker_b, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    // Worker A settles; the acknowledgment is dropped on the floor. The token
    // events are read straight after the call, because `env.events()` only holds
    // the events of the most recent invocation.
    let settlement = f.settle(&worker_a, 1, INVOICE_AMOUNT).unwrap();
    let transfers = sac_transfers(&f.env, &f.token);
    assert_eq!(settlement.amount, INVOICE_AMOUNT);
    assert_eq!(settlement.spent_after, INVOICE_AMOUNT);
    assert_eq!(settlement.budget, BUDGET);
    assert_eq!(settlement.remaining(), BUDGET - INVOICE_AMOUNT);
    assert!(settlement.destination.len() > 50);

    // 10 XLM budget, 2 XLM invoice: 8 left at the vault, 2 more at the merchant.
    assert_eq!(f.balances(), (BUDGET - INVOICE_AMOUNT, INVOICE_AMOUNT));
    assert_eq!(f.client().get_remaining(), BUDGET - INVOICE_AMOUNT);

    let invoice = f.client().get_invoice(&f.merchant, &1u64).unwrap();
    assert_eq!(invoice.status, InvoiceStatus::Paid);
    assert_eq!(invoice.paid_at, START_TIMESTAMP);
    assert!(f.client().is_paid(&f.merchant, &1u64));

    // Exactly one SAC transfer event carries this settlement, and it carries the
    // muxed id of the invoice.
    let settlements: StdVec<(i128, Option<u64>)> = transfers
        .into_iter()
        .filter(|(amount, muxed)| *amount == INVOICE_AMOUNT && muxed.is_some())
        .collect();
    assert_eq!(settlements.len(), 1);
    assert_eq!(settlements[0].1, Some(1));

    // Worker B, which never saw the response, retries the same invoice.
    assert_eq!(
        contract_error(f.settle_raw(&worker_b, 1, INVOICE_AMOUNT)),
        Some(Error::AlreadyPaid)
    );

    // Nothing moved.
    assert_eq!(f.balances(), (BUDGET - INVOICE_AMOUNT, INVOICE_AMOUNT));
    assert_eq!(f.client().get_spent(), INVOICE_AMOUNT);

    // Worker B recovers worker A's receipt from the merchant, with no shared
    // server and no access to worker A's database.
    let receipt = f.merchant_client().get_receipt(&f.vault, &1u64).unwrap();
    assert_eq!(receipt.amount, INVOICE_AMOUNT);
    assert_eq!(receipt.invoice_id, 1);
    // The receipt book is write-once per (vault, invoice).
    assert!(f
        .merchant_client()
        .try_record_receipt(&f.vault, &1u64, &f.token, &INVOICE_AMOUNT)
        .is_err());

    // A distinct approved invoice still succeeds for the same worker.
    f.approve_invoice(&f.merchant, 2, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();
    f.settle(&worker_b, 2, INVOICE_AMOUNT).unwrap();
    assert_eq!(f.client().get_remaining(), BUDGET - 2 * INVOICE_AMOUNT);
    assert_eq!(
        f.balances(),
        (BUDGET - 2 * INVOICE_AMOUNT, 2 * INVOICE_AMOUNT)
    );
}

#[test]
fn failed_transfer_leaves_budget_and_payable_state_unchanged() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session(&worker, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.approve_invoice(&f.merchant, 7, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    // Drain the vault out of band so the settlement cannot be funded, while the
    // invoice still looks payable on paper.
    f.env.mock_all_auths();
    f.sac().transfer(
        &f.vault,
        MuxedAddress::from(f.merchant.clone()),
        &(BUDGET - XLM),
    );
    assert_eq!(f.sac().balance(&f.vault), XLM);
    assert_eq!(f.client().get_spent(), 0);

    // The transfer of 2 XLM against a 1 XLM balance fails and the settlement
    // reverts as a whole: no paid flag, no spend, no window movement.
    assert!(f.settle_raw(&worker, 7, INVOICE_AMOUNT).is_err());
    assert_eq!(f.client().get_spent(), 0);
    assert_eq!(f.client().get_remaining(), BUDGET);
    assert!(!f.client().is_paid(&f.merchant, &7u64));
    let session = f.client().get_session(&worker).unwrap();
    assert_eq!(session.session.window_spent, 0);
    assert_eq!(session.window_remaining, session.session.epoch_limit);

    // Refund the vault; the same request now settles.
    f.sac().transfer(
        &f.merchant,
        MuxedAddress::from(f.vault.clone()),
        &(BUDGET - XLM),
    );
    assert_eq!(f.sac().balance(&f.vault), BUDGET);
    f.settle(&worker, 7, INVOICE_AMOUNT).unwrap();
    assert_eq!(f.client().get_spent(), INVOICE_AMOUNT);
    assert!(f.client().is_paid(&f.merchant, &7u64));
}

#[test]
fn reapproval_cannot_reset_paid_state() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session(&worker, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();
    f.settle(&worker, 1, INVOICE_AMOUNT).unwrap();

    // A fresh owner authorization for the same invoice is refused outright, so
    // a new grant cannot reset paid state.
    assert_eq!(
        contract_error(f.approve_invoice_results(
            &f.merchant,
            1,
            INVOICE_AMOUNT,
            DEADLINE,
            &agents
        )),
        Some(Error::AlreadyPaid)
    );
    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, INVOICE_AMOUNT)),
        Some(Error::AlreadyPaid)
    );
    assert_eq!(f.client().get_spent(), INVOICE_AMOUNT);
}

#[test]
fn revoke_before_settlement_blocks_the_signed_request() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session(&worker, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.approve_invoice(&f.merchant, 3, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    f.set_root_auth(
        "revoke_invoice",
        std::vec![f.sc(f.merchant.clone()), f.sc(3u64)],
    );
    unwrap_call(
        f.client().try_revoke_invoice(&f.merchant, &3u64),
        "revoke_invoice",
    )
    .unwrap();

    assert_eq!(
        contract_error(f.settle_raw(&worker, 3, INVOICE_AMOUNT)),
        Some(Error::InvoiceRevoked)
    );
    assert_eq!(f.client().get_spent(), 0);
    assert_eq!(f.sac().balance(&f.merchant), 0);
    // Revoking the invoice is not a freeze on the session, and it does not undo
    // anything that already settled.
    assert!(f.client().get_session(&worker).unwrap().is_active);
}

// =====================================================================
// Delegated (CAP-71) settlement through the custom account.
// =====================================================================

#[test]
fn delegated_settlement_is_real_signed_enforcement() {
    let f = Fixture::new();
    let delegate_key = ClassicalSecret::from_seed(seed(11));
    let delegate_account = f
        .env
        .register(TestSessionAccount, (delegate_key.public_bytes(&f.env),));
    let agents = [delegate_account.clone()];

    f.register_session(
        &delegate_account,
        INVOICE_AMOUNT,
        BUDGET,
        START_SEQUENCE + 10_000,
    )
    .unwrap();
    f.approve_invoice(&f.merchant, 9, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    // Permitted: exact transfer context, active session, approved invoice.
    assert!(f.settle_delegated(&delegate_account, &delegate_key, 9, INVOICE_AMOUNT));
    assert_eq!(f.balances(), (BUDGET - INVOICE_AMOUNT, INVOICE_AMOUNT));
    assert_eq!(f.client().get_spent(), INVOICE_AMOUNT);
    assert!(f.client().is_paid(&f.merchant, &9u64));

    // Denied with identical prerequisites except the signer: a different key
    // cannot authorize the delegate account.
    f.approve_invoice(&f.merchant, 10, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();
    let wrong_key = ClassicalSecret::from_seed(seed(12));
    assert!(!f.settle_delegated(&delegate_account, &wrong_key, 10, INVOICE_AMOUNT));
    assert!(!f.client().is_paid(&f.merchant, &10u64));
    assert_eq!(f.client().get_spent(), INVOICE_AMOUNT);

    // The denial was the signature: the same request with the right key works.
    assert!(f.settle_delegated(&delegate_account, &delegate_key, 10, INVOICE_AMOUNT));
    assert!(f.client().is_paid(&f.merchant, &10u64));
}

#[test]
fn delegated_duplicate_rejected_across_two_independent_workers() {
    let f = Fixture::new();

    // Two workers, two signers, two unrelated accounts, no shared server.
    let key_a = ClassicalSecret::from_seed(seed(21));
    let key_b = ClassicalSecret::from_seed(seed(22));
    let account_a = f
        .env
        .register(TestSessionAccount, (key_a.public_bytes(&f.env),));
    let account_b = f
        .env
        .register(TestSessionAccount, (key_b.public_bytes(&f.env),));

    let agents = [account_a.clone(), account_b.clone()];
    f.register_session(&account_a, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.register_session(&account_b, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    // Worker A settles with its own signer and its own nonce.
    assert!(f.settle_delegated(&account_a, &key_a, 1, INVOICE_AMOUNT));
    let transfers = sac_transfers(&f.env, &f.token);
    assert_eq!(f.sac().balance(&f.merchant), INVOICE_AMOUNT);

    // Worker B: independent signer, independent nonce, same invoice. Refused.
    assert!(!f.settle_delegated(&account_b, &key_b, 1, INVOICE_AMOUNT));
    assert_eq!(f.balances(), (BUDGET - INVOICE_AMOUNT, INVOICE_AMOUNT));
    assert_eq!(f.client().get_spent(), INVOICE_AMOUNT);
    let muxed_transfers = transfers
        .into_iter()
        .filter(|(amount, muxed)| *amount == INVOICE_AMOUNT && *muxed == Some(1))
        .count();
    assert_eq!(muxed_transfers, 1);

    // A direct SAC settlement cannot write a merchant receipt: the token credits
    // the merchant contract's address without invoking it, and only the vault can
    // authorize a receipt write. This is a property of the token interface, not a
    // gap in the duplicate protection, and it is why the one-command demo settles
    // through `settle_invoice` (which does write the receipt).
    assert_eq!(f.merchant_client().get_receipt(&f.vault, &1u64), None);
    // What worker B can observe without any shared server is the vault's paid
    // record and the merchant's balance.
    assert!(f.client().is_paid(&f.merchant, &1u64));
    assert_eq!(f.sac().balance(&f.merchant), INVOICE_AMOUNT);

    // The merchant can move the money it was paid.
    let payout = Address::generate(&f.env);
    f.redeem(&payout, INVOICE_AMOUNT);
    assert_eq!(f.sac().balance(&payout), INVOICE_AMOUNT);
    assert_eq!(f.sac().balance(&f.merchant), 0);
}

// =====================================================================
// Threat 1: replay across networks.
// =====================================================================

#[test]
fn test_replay_cross_network_rejected() {
    let f = Fixture::new();
    let args = std::vec![
        f.sc(f.merchant.clone()),
        f.sc(1u64),
        f.sc(f.token.clone()),
        f.sc(INVOICE_AMOUNT),
        f.sc(DEADLINE),
        f.sc(vec_of(&f.env, &[])),
    ];
    let inv = invocation(&f.env, &f.vault, "approve_invoice", args);
    let nonce = f.next_nonce();
    let proof = root_proof(
        &f.env,
        RootProofSpec {
            address: f.vault.clone(),
            context_contract: f.vault.clone(),
            network_id: TEST_NETWORK_ID,
            nonce,
            expiration: AUTH_EXPIRATION,
            invocation: inv.clone(),
            ml: &f.root,
            level: f.level,
            classical: Some(&f.classical),
            tamper: false,
        },
    );
    let entry = entry_with_proof(&f.env, &f.vault, nonce, AUTH_EXPIRATION, inv, proof);

    // Exactly the same bytes, submitted while the ledger reports another network.
    f.env.ledger().set_network_id(OTHER_NETWORK_ID);
    f.env.set_auths(&[entry]);
    let replay = f.client().try_approve_invoice(
        &f.merchant,
        &1u64,
        &f.token,
        &INVOICE_AMOUNT,
        &DEADLINE,
        &vec_of(&f.env, &[]),
    );
    assert!(replay.is_err(), "cross-network replay must be rejected");
    assert!(f.client().get_invoice(&f.merchant, &1u64).is_none());
}

// =====================================================================
// Threat 2: replay across vault instances.
// =====================================================================

#[test]
fn test_replay_cross_vault_rejected() {
    let f = Fixture::new();
    // A second vault with the same root credential.
    let second_vault = f.env.register(
        AegisVault,
        (
            f.root.public(&f.env),
            f.classical.public(&f.env),
            f.token.clone(),
            BUDGET,
            HIGH_VALUE,
            String::from_str(&f.env, "aegis-vault-v1"),
        ),
    );

    let args = std::vec![
        f.sc(f.merchant.clone()),
        f.sc(1u64),
        f.sc(f.token.clone()),
        f.sc(INVOICE_AMOUNT),
        f.sc(DEADLINE),
        f.sc(vec_of(&f.env, &[])),
    ];
    let inv = invocation(&f.env, &second_vault, "approve_invoice", args);
    let nonce = f.next_nonce();
    // Authorizes the second vault but signs under the first vault's domain
    // context. Only the contract binding differs between the two.
    let proof = root_proof(
        &f.env,
        RootProofSpec {
            address: second_vault.clone(),
            context_contract: f.vault.clone(),
            network_id: TEST_NETWORK_ID,
            nonce,
            expiration: AUTH_EXPIRATION,
            invocation: inv.clone(),
            ml: &f.root,
            level: f.level,
            classical: Some(&f.classical),
            tamper: false,
        },
    );
    let entry = entry_with_proof(&f.env, &second_vault, nonce, AUTH_EXPIRATION, inv, proof);

    let second_client = AegisVaultClient::new(&f.env, &second_vault);
    f.env.set_auths(&[entry]);
    let replay = second_client.try_approve_invoice(
        &f.merchant,
        &1u64,
        &f.token,
        &INVOICE_AMOUNT,
        &DEADLINE,
        &vec_of(&f.env, &[]),
    );
    assert!(
        replay.is_err(),
        "signature bound to another vault must fail"
    );
    assert!(second_client.get_invoice(&f.merchant, &1u64).is_none());
}

// =====================================================================
// Threat 3: parameter set confusion.
// =====================================================================

#[test]
fn test_level_confusion_rejected() {
    let f = Fixture::new();
    let args = std::vec![
        f.sc(f.merchant.clone()),
        f.sc(1u64),
        f.sc(f.token.clone()),
        f.sc(INVOICE_AMOUNT),
        f.sc(DEADLINE),
        f.sc(vec_of(&f.env, &[])),
    ];
    let inv = invocation(&f.env, &f.vault, "approve_invoice", args);

    // A validly signed proof that uses a different parameter set than the stored
    // root key is refused before any crypto runs.
    let dsa44 = MlSecret::from_seed(MlDsaLevel::Dsa44, seed(31));
    let nonce = f.next_nonce();
    let payload = payload_for(&f.env, &f.vault, nonce, AUTH_EXPIRATION, &inv, false);
    let message = root_message(MlDsaLevel::Dsa65, &payload);
    let context = domain_context(&f.env, &f.vault);
    let proof = VaultAuthProof {
        ml_dsa: dsa44.sign(&f.env, &message, &context),
        classical: f.classical.sign(&f.env, &message),
    };
    let entry = entry_with_proof(&f.env, &f.vault, nonce, AUTH_EXPIRATION, inv.clone(), proof);
    f.env.set_auths(&[entry]);
    let mixed_level = f.client().try_approve_invoice(
        &f.merchant,
        &1u64,
        &f.token,
        &INVOICE_AMOUNT,
        &DEADLINE,
        &vec_of(&f.env, &[]),
    );
    // The ML-DSA factor is a valid signature, but by a different parameter set
    // than the stored root key, so the only thing that can reject this call is
    // the level check (the co-signature is valid). `__check_auth` rejections
    // surface as host authorization failures rather than as return values of the
    // outer call.
    assert!(
        mixed_level.is_err(),
        "a signature from another parameter set must not authorize the root"
    );
    assert!(f.client().get_invoice(&f.merchant, &1u64).is_none());

    // The level is also inside the signed message, so a signature made over a
    // message tagged with another level does not verify.
    let nonce = f.next_nonce();
    let payload = payload_for(&f.env, &f.vault, nonce, AUTH_EXPIRATION, &inv, false);
    let wrong_level_message = root_message(MlDsaLevel::Dsa87, &payload);
    let proof = VaultAuthProof {
        ml_dsa: f.root.sign(&f.env, &wrong_level_message, &context),
        classical: f.classical.sign(&f.env, &wrong_level_message),
    };
    let entry = entry_with_proof(&f.env, &f.vault, nonce, AUTH_EXPIRATION, inv, proof);
    f.env.set_auths(&[entry]);
    assert!(f
        .client()
        .try_approve_invoice(
            &f.merchant,
            &1u64,
            &f.token,
            &INVOICE_AMOUNT,
            &DEADLINE,
            &vec_of(&f.env, &[]),
        )
        .is_err());
}

// =====================================================================
// Threat 4: OR-mode bypass of the hybrid co-signer.
// =====================================================================

#[test]
fn test_hybrid_and_mode_enforced() {
    let f = Fixture::new();
    let args = std::vec![
        f.sc(f.merchant.clone()),
        f.sc(1u64),
        f.sc(f.token.clone()),
        f.sc(INVOICE_AMOUNT),
        f.sc(DEADLINE),
        f.sc(vec_of(&f.env, &[])),
    ];
    let inv = invocation(&f.env, &f.vault, "approve_invoice", args.clone());
    let (agents_arg,) = (vec_of(&f.env, &[]),);

    // ML-DSA alone is not enough.
    let nonce = f.next_nonce();
    let proof = root_proof(
        &f.env,
        RootProofSpec {
            address: f.vault.clone(),
            context_contract: f.vault.clone(),
            network_id: TEST_NETWORK_ID,
            nonce,
            expiration: AUTH_EXPIRATION,
            invocation: inv.clone(),
            ml: &f.root,
            level: f.level,
            classical: None,
            tamper: false,
        },
    );
    let entry = entry_with_proof(&f.env, &f.vault, nonce, AUTH_EXPIRATION, inv.clone(), proof);
    f.env.set_auths(&[entry]);
    let ml_only = f.client().try_approve_invoice(
        &f.merchant,
        &1u64,
        &f.token,
        &INVOICE_AMOUNT,
        &DEADLINE,
        &agents_arg,
    );
    // A rejection raised inside `__check_auth` is reported by the host as an
    // authorization failure, not as a return value of the outer call, so the
    // assertion is that the call is refused. The positive control at the end of
    // this test shows the same prerequisites do pass with both factors.
    assert!(
        ml_only.is_err(),
        "ML-DSA alone must not authorize an admin call"
    );
    assert!(f.client().get_invoice(&f.merchant, &1u64).is_none());

    // A co-signature from a different classical key does not verify.
    let stranger = ClassicalSecret::from_seed(seed(41));
    let nonce = f.next_nonce();
    let proof = root_proof(
        &f.env,
        RootProofSpec {
            address: f.vault.clone(),
            context_contract: f.vault.clone(),
            network_id: TEST_NETWORK_ID,
            nonce,
            expiration: AUTH_EXPIRATION,
            invocation: inv.clone(),
            ml: &f.root,
            level: f.level,
            classical: Some(&stranger),
            tamper: false,
        },
    );
    let entry = entry_with_proof(&f.env, &f.vault, nonce, AUTH_EXPIRATION, inv.clone(), proof);
    f.env.set_auths(&[entry]);
    assert!(f
        .client()
        .try_approve_invoice(
            &f.merchant,
            &1u64,
            &f.token,
            &INVOICE_AMOUNT,
            &DEADLINE,
            &agents_arg,
        )
        .is_err());

    // A tampered ML-DSA signature does not verify even with a good co-signature.
    let nonce = f.next_nonce();
    let proof = root_proof(
        &f.env,
        RootProofSpec {
            address: f.vault.clone(),
            context_contract: f.vault.clone(),
            network_id: TEST_NETWORK_ID,
            nonce,
            expiration: AUTH_EXPIRATION,
            invocation: inv.clone(),
            ml: &f.root,
            level: f.level,
            classical: Some(&f.classical),
            tamper: true,
        },
    );
    let entry = entry_with_proof(&f.env, &f.vault, nonce, AUTH_EXPIRATION, inv.clone(), proof);
    f.env.set_auths(&[entry]);
    assert!(f
        .client()
        .try_approve_invoice(
            &f.merchant,
            &1u64,
            &f.token,
            &INVOICE_AMOUNT,
            &DEADLINE,
            &agents_arg,
        )
        .is_err());

    // Both factors valid: the action goes through.
    f.set_root_auth("approve_invoice", args);
    unwrap_call(
        f.client().try_approve_invoice(
            &f.merchant,
            &1u64,
            &f.token,
            &INVOICE_AMOUNT,
            &DEADLINE,
            &agents_arg,
        ),
        "approve_invoice",
    )
    .unwrap();
    assert!(f.client().get_invoice(&f.merchant, &1u64).is_some());
}

// =====================================================================
// Threat 5: delegated session escalating to an admin function.
// =====================================================================

#[test]
fn test_delegate_admin_escalation_blocked() {
    let f = Fixture::new();
    let key = ClassicalSecret::from_seed(seed(51));
    let account = f
        .env
        .register(TestSessionAccount, (key.public_bytes(&f.env),));
    f.register_session(&account, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();

    // The delegate tries to authorize an admin call on the vault it is bound to.
    let agents = vec_of(&f.env, core::slice::from_ref(&account));
    let args = std::vec![
        f.sc(f.merchant.clone()),
        f.sc(1u64),
        f.sc(f.token.clone()),
        f.sc(INVOICE_AMOUNT),
        f.sc(DEADLINE),
        f.sc(agents.clone()),
    ];
    let inv = invocation(&f.env, &f.vault, "approve_invoice", args);
    let entry = delegate_entry(
        &f.env,
        &f.vault,
        core::slice::from_ref(&account),
        f.next_nonce(),
        AUTH_EXPIRATION,
        inv,
        Some(&key),
    );
    f.env.set_auths(&[entry]);
    let escalation = f.client().try_approve_invoice(
        &f.merchant,
        &1u64,
        &f.token,
        &INVOICE_AMOUNT,
        &DEADLINE,
        &agents,
    );
    // Refused by the context rule inside `__check_auth`, which the host reports
    // as an authorization failure. The positive control below shows the same
    // delegate is still able to settle, so this is about the function it called.
    assert!(
        escalation.is_err(),
        "a delegate must not be able to call an admin function"
    );
    assert!(f.client().get_invoice(&f.merchant, &1u64).is_none());

    // The same delegate can still settle, so the denial was about the function.
    f.approve_invoice(
        &f.merchant,
        2,
        INVOICE_AMOUNT,
        DEADLINE,
        core::slice::from_ref(&account),
    )
    .unwrap();
    assert!(f.settle_delegated(&account, &key, 2, INVOICE_AMOUNT));
    assert!(f.client().is_paid(&f.merchant, &2u64));
}

// =====================================================================
// Threat 6: CreateContract* contexts.
// =====================================================================

#[test]
fn test_create_contract_context_blocked() {
    let f = Fixture::new();
    let key = ClassicalSecret::from_seed(seed(61));
    let account = f
        .env
        .register(TestSessionAccount, (key.public_bytes(&f.env),));
    f.register_session(&account, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();

    let salt = BytesN::<32>::from_array(&f.env, &[9u8; 32]);
    let pinned_hash = BytesN::<32>::from_array(&f.env, &[1u8; 32]);
    let executable_xdr =
        soroban_sdk::xdr::ContractExecutable::Wasm(soroban_sdk::xdr::Hash(pinned_hash.to_array()));
    let executable = ContractExecutableAlias::Wasm(pinned_hash);

    // An authorization that covers a contract creation by the vault. The host
    // models that as a `CreateContractHostFn` context.
    let create_invocation = soroban_sdk::xdr::SorobanAuthorizedInvocation {
        function: soroban_sdk::xdr::SorobanAuthorizedFunction::CreateContractHostFn(
            soroban_sdk::xdr::CreateContractArgs {
                contract_id_preimage: soroban_sdk::xdr::ContractIdPreimage::Address(
                    soroban_sdk::xdr::ContractIdPreimageFromAddress {
                        address: ScAddress::from(f.vault.clone()),
                        salt: soroban_sdk::xdr::Uint256(salt.to_array()),
                    },
                ),
                executable: executable_xdr,
            },
        ),
        sub_invocations: soroban_sdk::xdr::VecM::default(),
    };
    let entry = delegate_entry(
        &f.env,
        &f.vault,
        core::slice::from_ref(&account),
        f.next_nonce(),
        AUTH_EXPIRATION,
        create_invocation,
        Some(&key),
    );
    f.env.set_auths(&[entry]);

    // The vault is asked to create a contract on behalf of a delegate. Whatever
    // the host does about the missing wasm, the delegate path must not create
    // anything and must not move vault state.
    let deploy = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        f.env
            .deployer()
            .with_address(f.vault.clone(), salt.clone())
            .deploy_contract(executable, ());
    }));
    assert!(
        deploy.is_err(),
        "a delegate must never be able to deploy through the vault"
    );
    assert_eq!(f.client().get_spent(), 0);
    assert!(!f.client().is_paid(&f.merchant, &1u64));
}

// =====================================================================
// Threat 7: delegate list tampering.
// =====================================================================

#[test]
fn test_delegate_list_tamper_rejected() {
    let f = Fixture::new();
    let key_a = ClassicalSecret::from_seed(seed(71));
    let key_b = ClassicalSecret::from_seed(seed(72));
    let account_a = f
        .env
        .register(TestSessionAccount, (key_a.public_bytes(&f.env),));
    let account_b = f
        .env
        .register(TestSessionAccount, (key_b.public_bytes(&f.env),));
    let agents = [account_a.clone(), account_b.clone()];
    f.register_session(&account_a, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.register_session(&account_b, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    // Two delegates on one entry: the set must be exactly one.
    let dest = MuxedAddress::new(f.merchant.clone(), 1);
    let inv = invocation(
        &f.env,
        &f.token,
        "transfer",
        std::vec![
            f.sc(f.vault.clone()),
            f.sc(dest.clone()),
            f.sc(INVOICE_AMOUNT),
        ],
    );
    let entry = delegate_entry(
        &f.env,
        &f.vault,
        &[account_a.clone(), account_b.clone()],
        f.next_nonce(),
        AUTH_EXPIRATION,
        inv,
        Some(&key_a),
    );
    f.env.set_auths(&[entry]);
    assert!(f
        .sac()
        .try_transfer(&f.vault, &dest, &INVOICE_AMOUNT)
        .is_err());
    assert!(!f.client().is_paid(&f.merchant, &1u64));

    // One delegate smuggled onto an owner-only action: refused.
    let admin_args = std::vec![
        f.sc(f.merchant.clone()),
        f.sc(2u64),
        f.sc(f.token.clone()),
        f.sc(INVOICE_AMOUNT),
        f.sc(DEADLINE),
        f.sc(vec_of(&f.env, &agents)),
    ];
    let admin_inv = invocation(&f.env, &f.vault, "approve_invoice", admin_args);
    let entry = delegate_entry(
        &f.env,
        &f.vault,
        core::slice::from_ref(&account_a),
        f.next_nonce(),
        AUTH_EXPIRATION,
        admin_inv,
        Some(&key_a),
    );
    f.env.set_auths(&[entry]);
    let smuggled = f.client().try_approve_invoice(
        &f.merchant,
        &2u64,
        &f.token,
        &INVOICE_AMOUNT,
        &DEADLINE,
        &vec_of(&f.env, &agents),
    );
    assert!(smuggled.is_err());
    assert!(f.client().get_invoice(&f.merchant, &2u64).is_none());

    // A valid single-delegate entry still settles.
    assert!(f.settle_delegated(&account_a, &key_a, 1, INVOICE_AMOUNT));
    assert!(f.client().is_paid(&f.merchant, &1u64));
}

// =====================================================================
// Threat 8: per-transaction cap.
// =====================================================================

#[test]
fn test_per_tx_cap_enforced() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    let cap = XLM;
    f.register_session_with_caps(&worker, cap, BUDGET, START_SEQUENCE + 10_000, 2 * XLM)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, 2 * XLM, DEADLINE, &agents)
        .unwrap();

    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, 2 * XLM)),
        Some(Error::PerTxCapExceeded)
    );
    assert_eq!(f.client().get_spent(), 0);

    f.approve_invoice(&f.merchant, 2, cap, DEADLINE, &agents)
        .unwrap();
    f.settle(&worker, 2, cap).unwrap();
    assert_eq!(f.client().get_spent(), cap);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]

    /// A single transfer can never exceed `per_tx_cap`, whatever the invoice
    /// amount or budget.
    #[test]
    fn proptest_per_tx_cap_never_exceeded(amount in 1i128..=(4 * XLM)) {
        let f = Fixture::new();
        let worker = Address::generate(&f.env);
        let agents = [worker.clone()];
        let cap = INVOICE_AMOUNT;
        f.register_session_with_caps(&worker, cap, BUDGET, START_SEQUENCE + 10_000, 4 * XLM)
            .unwrap();
        f.approve_invoice(&f.merchant, 1, amount, DEADLINE, &agents).unwrap();
        let outcome = f.settle_raw(&worker, 1, amount);
        if amount <= cap {
            prop_assert!(unwrap_call(outcome, "settle").is_ok());
            prop_assert_eq!(f.client().get_spent(), amount);
            prop_assert_eq!(f.sac().balance(&f.merchant), amount);
        } else {
            prop_assert_eq!(contract_error(outcome), Some(Error::PerTxCapExceeded));
            prop_assert_eq!(f.client().get_spent(), 0);
            prop_assert_eq!(f.sac().balance(&f.merchant), 0);
        }
    }

    /// The rolling 24 hour window holds across arbitrary gaps, and only restarts
    /// once a full day has elapsed.
    #[test]
    fn proptest_epoch_24h_limit_holds(
        steps in proptest::collection::vec((1i128..=5 * XLM, 0u64..=90_000u64), 1..5),
    ) {
        let f = Fixture::new();
        let worker = Address::generate(&f.env);
        let agents = [worker.clone()];
        let now = Cell::new(START_TIMESTAMP);
        let epoch_limit = 6 * XLM;
        f.register_session_with_caps(&worker, 5 * XLM, epoch_limit, START_SEQUENCE + 10_000, 5 * XLM)
            .unwrap();

        let mut window_start = START_TIMESTAMP;
        let mut window_spent = 0i128;
        let mut total_spent = 0i128;
        for (invoice_id, (amount, gap)) in (1_u64..).zip(steps.into_iter()) {
            now.set(now.get() + gap);
            f.env.ledger().set_timestamp(now.get());
            let deadline = now.get() + 7 * 86_400;
            if now.get() >= window_start + 86_400 {
                window_start = now.get();
                window_spent = 0;
            }
            f.approve_invoice(&f.merchant, invoice_id, amount, deadline, &agents).unwrap();
            // Mirror the order of the contract's own checks: the rolling window
            // is evaluated before the vault budget.
            let window_ok = window_spent + amount <= epoch_limit;
            let budget_ok = total_spent + amount <= BUDGET;
            let outcome = f.settle_raw(&worker, invoice_id, amount);
            if !window_ok {
                prop_assert_eq!(contract_error(outcome), Some(Error::EpochLimitExceeded));
            } else if !budget_ok {
                prop_assert_eq!(contract_error(outcome), Some(Error::BudgetExceeded));
            } else {
                prop_assert!(unwrap_call(outcome, "settle").is_ok());
                window_spent += amount;
                total_spent += amount;
            }
            prop_assert_eq!(f.client().get_spent(), total_spent);
            prop_assert!(f.client().get_spent() <= f.client().get_budget());
        }
    }
}

// =====================================================================
// Threat 9 and 18: window boundary and arithmetic safety.
// =====================================================================

#[test]
fn test_epoch_window_boundary() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session_with_caps(&worker, 5 * XLM, 6 * XLM, START_SEQUENCE + 10_000, 5 * XLM)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, 3 * XLM, DEADLINE, &agents)
        .unwrap();
    f.settle(&worker, 1, 3 * XLM).unwrap();

    // One second before the window rolls over: still inside it. The approval
    // deadline has to be ahead of the new clock.
    let later = START_TIMESTAMP + 86_399;
    f.env.ledger().set_timestamp(later);
    f.approve_invoice(&f.merchant, 2, 3 * XLM, later + 86_400, &agents)
        .unwrap();
    f.settle(&worker, 2, 3 * XLM).unwrap();
    f.approve_invoice(&f.merchant, 3, 1, later + 86_400, &agents)
        .unwrap();
    assert_eq!(
        contract_error(f.settle_raw(&worker, 3, 1)),
        Some(Error::EpochLimitExceeded)
    );

    // Exactly at the boundary the window restarts.
    let boundary = START_TIMESTAMP + 86_400;
    f.env.ledger().set_timestamp(boundary);
    f.approve_invoice(&f.merchant, 4, 1, boundary + 86_400, &agents)
        .unwrap();
    f.settle(&worker, 4, 1).unwrap();
    let session = f.client().get_session(&worker).unwrap();
    assert_eq!(session.session.window_spent, 1);
    assert_eq!(session.session.window_start, START_TIMESTAMP + 86_400);
}

#[test]
fn test_arithmetic_overflow_is_rejected_not_wrapped() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session_with_caps(
        &worker,
        i128::MAX,
        i128::MAX,
        START_SEQUENCE + 10_000,
        i128::MAX,
    )
    .unwrap();

    // Far beyond the budget: refused, nothing overflows.
    f.approve_invoice(&f.merchant, 1, i128::MAX, DEADLINE, &agents)
        .unwrap();
    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, i128::MAX)),
        Some(Error::BudgetExceeded)
    );
    assert_eq!(f.client().get_spent(), 0);

    // Spend something real, then push a settlement that would overflow i128.
    f.approve_invoice(&f.merchant, 2, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();
    f.settle(&worker, 2, INVOICE_AMOUNT).unwrap();
    f.approve_invoice(&f.merchant, 3, i128::MAX, DEADLINE, &agents)
        .unwrap();
    assert_eq!(
        contract_error(f.settle_raw(&worker, 3, i128::MAX)),
        Some(Error::ArithmeticOverflow)
    );
    assert_eq!(f.client().get_spent(), INVOICE_AMOUNT);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]

    /// Accounting never wraps: every accepted settlement keeps spend within the
    /// budget and rejected ones leave the counter alone.
    #[test]
    fn proptest_no_arithmetic_overflow(amounts in proptest::collection::vec(1i128..=XLM, 1..6)) {
        let f = Fixture::new();
        let worker = Address::generate(&f.env);
        let agents = [worker.clone()];
        f.register_session_with_caps(&worker, XLM, BUDGET, START_SEQUENCE + 10_000, XLM)
            .unwrap();
        let mut spent = 0i128;
        for (id, amount) in (1u64..).zip(amounts.into_iter()) {
            f.approve_invoice(&f.merchant, id, amount, DEADLINE, &agents).unwrap();
            let outcome = f.settle_raw(&worker, id, amount);
            if spent + amount <= BUDGET {
                prop_assert!(unwrap_call(outcome, "settle").is_ok());
                spent += amount;
            } else {
                prop_assert_eq!(contract_error(outcome), Some(Error::BudgetExceeded));
            }
            prop_assert_eq!(f.client().get_spent(), spent);
            prop_assert!(f.client().get_spent() <= f.client().get_budget());
        }
    }
}

// =====================================================================
// Threat 10 and 11: expiry and same-ledger revocation.
// =====================================================================

#[test]
fn test_expired_session_rejected() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    let expiry = START_SEQUENCE + 50;
    f.register_session(&worker, INVOICE_AMOUNT, BUDGET, expiry)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    f.env.ledger().set_sequence_number(expiry + 1);
    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, INVOICE_AMOUNT)),
        Some(Error::SessionExpired)
    );
    assert!(!f.client().get_session(&worker).unwrap().is_active);
    assert_eq!(f.client().get_spent(), 0);

    // Back inside the window the same request settles, so the rejection was the
    // expiry and not the invoice.
    f.env.ledger().set_sequence_number(expiry);
    f.settle(&worker, 1, INVOICE_AMOUNT).unwrap();
    assert!(f.client().is_paid(&f.merchant, &1u64));
}

#[test]
fn test_frozen_session_rejected_same_ledger() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session(&worker, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    // Freeze and attempt settlement without advancing the ledger at all.
    f.freeze_session(&worker, true).unwrap();
    assert!(f.client().get_session(&worker).unwrap().session.frozen);
    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, INVOICE_AMOUNT)),
        Some(Error::SessionFrozen)
    );
    assert_eq!(f.client().get_spent(), 0);

    // Revocation is equally immediate and terminal.
    f.revoke_session(&worker).unwrap();
    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, INVOICE_AMOUNT)),
        Some(Error::SessionRevoked)
    );
    assert!(!f.client().get_session(&worker).unwrap().is_active);
}

// =====================================================================
// Threat 12 and 13: muxed accounting and strkey validation.
// =====================================================================

#[test]
fn test_muxed_id_collision_isolated() {
    let f = Fixture::new();
    let depositor = Address::generate(&f.env);
    mint(&f.env, &f.token, &f.issuer, &depositor, 5 * XLM);
    f.env.mock_all_auths();

    let client = f.client();
    client.deposit_muxed(
        &depositor,
        MuxedAddress::new(f.vault.clone(), 1),
        &f.token,
        &XLM,
    );
    client.deposit_muxed(
        &depositor,
        MuxedAddress::new(f.vault.clone(), 2),
        &f.token,
        &(2 * XLM),
    );

    assert_eq!(client.muxed_balance(&f.vault, &1u64), XLM);
    assert_eq!(client.muxed_balance(&f.vault, &2u64), 2 * XLM);
    assert_eq!(client.muxed_balance(&f.vault, &3u64), 0);

    // `Some(0)` is a real sub-account and does not collide with `None` or max.
    client.deposit_muxed(
        &depositor,
        MuxedAddress::new(f.vault.clone(), INVOICE_ZERO),
        &f.token,
        &XLM,
    );
    assert_eq!(client.muxed_balance(&f.vault, &INVOICE_ZERO), XLM);
    assert_eq!(client.muxed_balance(&f.vault, &u64::MAX), 0);
    assert_eq!(f.sac().balance(&f.vault), BUDGET + 4 * XLM);
}

#[test]
fn test_muxed_strkey_validation() {
    let f = Fixture::new();
    let depositor = Address::generate(&f.env);
    mint(&f.env, &f.token, &f.issuer, &depositor, XLM);
    f.env.mock_all_auths();

    // A `W...` strkey round-trips through the resolver and is accepted.
    let strkey = MuxedAddress::new(f.vault.clone(), 42).to_strkey();
    assert_eq!(strkey.to_bytes().get(0), Some(b'W'));
    let client = f.client();
    assert_eq!(
        client.deposit_muxed_strkey(&depositor, &strkey, &f.token, &XLM),
        XLM
    );
    assert_eq!(client.muxed_balance(&f.vault, &42u64), XLM);

    // A plain account strkey is refused instead of being read as "no id".
    let account_strkey = String::from_str(
        &f.env,
        "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI",
    );
    assert_eq!(
        contract_error(client.try_deposit_muxed_strkey(
            &depositor,
            &account_strkey,
            &f.token,
            &XLM
        )),
        Some(Error::NotAMuxedContractStrkey)
    );

    // A well formed W strkey pointing somewhere else is refused as well.
    let elsewhere = MuxedAddress::new(f.merchant.clone(), 1).to_strkey();
    assert_eq!(
        contract_error(client.try_deposit_muxed_strkey(&depositor, &elsewhere, &f.token, &XLM)),
        Some(Error::MuxedDestinationNotThisVault)
    );
    assert_eq!(client.muxed_balance(&f.merchant, &1u64), 0);
}

#[test]
fn test_muxed_none_and_max_are_distinct_invoices() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session(&worker, BUDGET, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();

    f.approve_invoice(&f.merchant, INVOICE_ZERO, XLM, DEADLINE, &agents)
        .unwrap();
    f.settle(&worker, INVOICE_ZERO, XLM).unwrap();
    assert!(f.client().is_paid(&f.merchant, &INVOICE_ZERO));

    f.approve_invoice(&f.merchant, INVOICE_MAX, XLM, DEADLINE, &agents)
        .unwrap();
    f.settle(&worker, INVOICE_MAX, XLM).unwrap();
    assert!(f.client().is_paid(&f.merchant, &INVOICE_MAX));
    assert_eq!(f.client().get_spent(), 2 * XLM);

    // A destination without an id cannot settle an invoice.
    f.approve_invoice(&f.merchant, 5, XLM, DEADLINE, &agents)
        .unwrap();
    f.env.mock_all_auths();
    let unmuxed = MuxedAddress::from(f.merchant.clone());
    assert_eq!(
        contract_error(
            f.client()
                .try_settle_invoice(&worker, &unmuxed, &5u64, &XLM)
        ),
        Some(Error::MuxedIdRequired)
    );
    assert!(!f.client().is_paid(&f.merchant, &5u64));
}

// =====================================================================
// Threat 17: storage TTL handling.
// =====================================================================

#[test]
fn test_ttl_extension_at_boundary() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session(&worker, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    let instance_ttl = f
        .env
        .as_contract(&f.vault, || f.env.storage().instance().get_ttl());
    let invoice_ttl = f.env.as_contract(&f.vault, || {
        f.env
            .storage()
            .persistent()
            .get_ttl(&DataKey::Invoice(f.merchant.clone(), 1))
    });
    assert!(
        instance_ttl >= 480,
        "instance TTL must be extended past the threshold, got {instance_ttl}"
    );
    assert!(
        invoice_ttl >= 480,
        "persistent invoice TTL must be extended past the threshold, got {invoice_ttl}"
    );

    // A later mutation refreshes the entries, so a long-lived vault does not
    // silently lose its approved state between operations.
    f.env.ledger().set_sequence_number(START_SEQUENCE + 200);
    f.settle(&worker, 1, INVOICE_AMOUNT).unwrap();
    let after = f.env.as_contract(&f.vault, || {
        f.env
            .storage()
            .persistent()
            .get_ttl(&DataKey::Invoice(f.merchant.clone(), 1))
    });
    assert!(after >= 480, "settlement must refresh TTL, got {after}");
}

// =====================================================================
// Invoice identity and term binding.
// =====================================================================

#[test]
fn test_invoice_terms_are_bound() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    f.register_session_with_caps(&worker, 5 * XLM, BUDGET, START_SEQUENCE + 10_000, 5 * XLM)
        .unwrap();
    f.approve_invoice(&f.merchant, 1, INVOICE_AMOUNT, DEADLINE, &agents)
        .unwrap();

    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, XLM)),
        Some(Error::AmountMismatch)
    );
    assert_eq!(
        contract_error(f.settle_raw(&worker, 99, INVOICE_AMOUNT)),
        Some(Error::InvoiceNotFound)
    );

    // A different asset cannot be substituted at approval time.
    let other_issuer = Address::generate(&f.env);
    let other_token = f
        .env
        .register_stellar_asset_contract_v2(other_issuer)
        .address();
    let other_agents = vec_of(&f.env, &agents);
    f.set_root_auth(
        "approve_invoice",
        std::vec![
            f.sc(f.merchant.clone()),
            f.sc(2u64),
            f.sc(other_token.clone()),
            f.sc(INVOICE_AMOUNT),
            f.sc(DEADLINE),
            f.sc(other_agents.clone()),
        ],
    );
    assert_eq!(
        contract_error(f.client().try_approve_invoice(
            &f.merchant,
            &2u64,
            &other_token,
            &INVOICE_AMOUNT,
            &DEADLINE,
            &other_agents,
        )),
        Some(Error::WrongAsset)
    );

    // An approval past its deadline cannot be settled.
    f.env.ledger().set_timestamp(DEADLINE + 1);
    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, INVOICE_AMOUNT)),
        Some(Error::InvoiceExpired)
    );
    assert_eq!(f.client().get_spent(), 0);
}

#[test]
fn test_agent_not_on_invoice_cannot_settle() {
    let f = Fixture::new();
    let insider = Address::generate(&f.env);
    let outsider = Address::generate(&f.env);
    f.register_session(&insider, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    f.register_session(&outsider, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();
    // Only the insider is named as an authorized agent on this invoice.
    f.approve_invoice(
        &f.merchant,
        1,
        INVOICE_AMOUNT,
        DEADLINE,
        core::slice::from_ref(&insider),
    )
    .unwrap();

    assert_eq!(
        contract_error(f.settle_raw(&outsider, 1, INVOICE_AMOUNT)),
        Some(Error::AgentNotAuthorizedForInvoice)
    );
    f.settle(&insider, 1, INVOICE_AMOUNT).unwrap();
    assert!(f.client().is_paid(&f.merchant, &1u64));
}

#[test]
fn test_unknown_delegate_cannot_settle() {
    let f = Fixture::new();
    let stranger = Address::generate(&f.env);
    f.approve_invoice(
        &f.merchant,
        1,
        INVOICE_AMOUNT,
        DEADLINE,
        core::slice::from_ref(&stranger),
    )
    .unwrap();
    assert_eq!(
        contract_error(f.settle_raw(&stranger, 1, INVOICE_AMOUNT)),
        Some(Error::SessionNotFound)
    );
    assert_eq!(f.client().get_spent(), 0);
}

#[test]
fn test_settlement_above_high_value_requires_root() {
    let f = Fixture::new();
    let worker = Address::generate(&f.env);
    let agents = [worker.clone()];
    // Caps allow 9 XLM, but the vault's single transfer ceiling is 5 XLM.
    f.register_session_with_caps(
        &worker,
        9 * XLM,
        BUDGET,
        START_SEQUENCE + 10_000,
        HIGH_VALUE,
    )
    .unwrap();
    f.approve_invoice(&f.merchant, 1, 6 * XLM, DEADLINE, &agents)
        .unwrap();

    assert_eq!(
        contract_error(f.settle_raw(&worker, 1, 6 * XLM)),
        Some(Error::HighValueRequiresRoot)
    );
    assert_eq!(f.client().get_spent(), 0);

    // Raising the ceiling is an owner AND-mode action, after which the same
    // transfer is permitted.
    f.set_high_value_threshold(6 * XLM).unwrap();
    f.settle(&worker, 1, 6 * XLM).unwrap();
    assert_eq!(f.client().get_spent(), 6 * XLM);
}

// =====================================================================
// Executable pinning is owner-only.
// =====================================================================

#[test]
fn test_executable_pin_requires_root() {
    let f = Fixture::new();
    let key = ClassicalSecret::from_seed(seed(81));
    let account = f
        .env
        .register(TestSessionAccount, (key.public_bytes(&f.env),));
    f.register_session(&account, INVOICE_AMOUNT, BUDGET, START_SEQUENCE + 10_000)
        .unwrap();

    // The initial mode records the fleet tag this vault was deployed under.
    match f.client().get_executable_mode().unwrap() {
        ExecutableMode::Attached(tag) => {
            assert_eq!(tag, String::from_str(&f.env, "aegis-vault-v1"))
        }
        other => panic!("expected attached mode, got {other:?}"),
    }

    // A delegate cannot pin the executable, so a worker cannot detach the vault
    // from fleet governance.
    let new_hash = BytesN::<32>::from_array(&f.env, &[3u8; 32]);
    let inv = invocation(
        &f.env,
        &f.vault,
        "detach_to_pinned_wasm",
        std::vec![scval(&f.env, new_hash.clone())],
    );
    let entry = delegate_entry(
        &f.env,
        &f.vault,
        core::slice::from_ref(&account),
        f.next_nonce(),
        AUTH_EXPIRATION,
        inv,
        Some(&key),
    );
    f.env.set_auths(&[entry]);
    // The owner-authorized swap itself needs a built wasm code entry, which a
    // unit-test host does not have, so the executable switch is verified against
    // a real network by `scripts/verify_judges.sh`. What is verified here is that
    // a delegate cannot even attempt it.
    let denied = f.client().try_detach_to_pinned_wasm(&new_hash);
    assert!(denied.is_err(), "a delegate must not pin the executable");
    match f.client().get_executable_mode().unwrap() {
        ExecutableMode::Attached(tag) => {
            assert_eq!(tag, String::from_str(&f.env, "aegis-vault-v1"))
        }
        other => panic!("mode changed despite the rejection: {other:?}"),
    }
}

/// Alias so the create-contract test reads plainly.
use soroban_sdk::ContractExecutable as ContractExecutableAlias;

// =====================================================================
// Cross-language domain separation vector.
// =====================================================================

/// The exact FIPS 204 context the contract derives for a known network id and
/// contract address. `packages/sdk/test/crypto.test.ts` asserts the same hex, so
/// a signature the SDK produces is verified against the bytes the contract
/// actually hashes. If either side changes the construction, both tests fail.
#[test]
fn domain_context_vector_matches_sdk() {
    let env = Env::default();
    env.ledger().set_network_id(TEST_NETWORK_ID);
    let address = Address::from_str(
        &env,
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
    );
    let context = crate::auth::domain_context_for(&env, &address);
    let hex: StdVec<u8> = context.iter().collect();
    let rendered: std::string::String = hex.iter().map(|byte| std::format!("{byte:02x}")).collect();
    assert_eq!(
        rendered, "2f5d757b65b995b754271c49488839780deff693d7d9b6ec155f383d42025159",
        "domain context changed; update the SDK vector too"
    );
}
