extern crate std;

use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    token, Address, Env, MuxedAddress,
};

// Brings `MuxedAddress::new` (the testutils constructor) into scope without
// shadowing the `MuxedAddress` type.
use soroban_sdk::testutils::MuxedAddress as _;

use crate::{AegisMerchant, AegisMerchantClient, Error};

struct Fixture {
    env: Env,
    token: Address,
    merchant: Address,
}

fn setup() -> Fixture {
    let env = Env::default();
    env.mock_all_auths();
    let issuer = Address::generate(&env);
    let token = env.register_stellar_asset_contract_v2(issuer).address();
    let admin = Address::generate(&env);
    let merchant = env.register(AegisMerchant, (admin.clone(), token.clone()));
    Fixture {
        env,
        token,
        merchant,
    }
}

fn fund(env: &Env, token: &Address, to: &Address, amount: i128) {
    token::StellarAssetClient::new(env, token).mint(to, &amount);
}

#[test]
fn receipt_is_written_once_and_readable_by_anyone() {
    let f = setup();
    let vault = Address::generate(&f.env);
    fund(&f.env, &f.token, &vault, 100);

    let client = AegisMerchantClient::new(&f.env, &f.merchant);
    // The token has to reach the merchant contract address for the balance to
    // back the receipt; a SAC credit to a contract does not invoke it.
    token::Client::new(&f.env, &f.token).transfer(
        &vault,
        MuxedAddress::new(f.merchant.clone(), 7),
        &25,
    );
    assert_eq!(client.balance(&f.token), 25);

    let receipt = client.record_receipt(&vault, &7u64, &f.token, &25);
    assert_eq!(receipt.invoice_id, 7);
    assert_eq!(receipt.amount, 25);
    assert_eq!(receipt.token, f.token);

    let read = client.get_receipt(&vault, &7u64).unwrap();
    assert_eq!(read, receipt);
    assert_eq!(client.get_receipt(&vault, &8u64), None);

    // A second write for the same (vault, invoice) is refused: the receipt book
    // is write-once, so a duplicate settlement cannot be hidden behind a fresh
    // receipt.
    assert_eq!(
        client.try_record_receipt(&vault, &7u64, &f.token, &25),
        Err(Ok(Error::ReceiptExists))
    );
}

#[test]
fn redeem_proves_the_merchant_controls_settled_funds() {
    let f = setup();
    let vault = Address::generate(&f.env);
    fund(&f.env, &f.token, &vault, 100);

    let client = AegisMerchantClient::new(&f.env, &f.merchant);
    token::Client::new(&f.env, &f.token).transfer(
        &vault,
        MuxedAddress::new(f.merchant.clone(), 1),
        &40,
    );
    client.record_receipt(&vault, &1u64, &f.token, &40);

    let destination = Address::generate(&f.env);
    client.redeem(&destination, &f.token, &40);

    let sac = token::Client::new(&f.env, &f.token);
    assert_eq!(sac.balance(&f.merchant), 0);
    assert_eq!(sac.balance(&destination), 40);
}

#[test]
fn receipt_requires_payer_vault_authorization() {
    let env = Env::default();
    let issuer = Address::generate(&env);
    let token = env.register_stellar_asset_contract_v2(issuer).address();
    let admin = Address::generate(&env);
    let merchant = env.register(AegisMerchant, (admin, token.clone()));
    let client = AegisMerchantClient::new(&env, &merchant);
    let vault = Address::generate(&env);

    // No authorization supplied at all: the write must fail.
    let res = client.try_record_receipt(&vault, &1u64, &token, &10);
    assert!(res.is_err());
    assert_eq!(client.get_receipt(&vault, &1u64), None);
}

#[test]
fn wrong_token_and_non_positive_amount_are_rejected() {
    let f = setup();
    let vault = Address::generate(&f.env);
    let other_issuer = Address::generate(&f.env);
    let other_token = f
        .env
        .register_stellar_asset_contract_v2(other_issuer)
        .address();
    let client = AegisMerchantClient::new(&f.env, &f.merchant);

    assert_eq!(
        client.try_record_receipt(&vault, &1u64, &other_token, &10),
        Err(Ok(Error::WrongToken))
    );
    assert_eq!(
        client.try_record_receipt(&vault, &1u64, &f.token, &0),
        Err(Ok(Error::NonPositiveAmount))
    );
    assert_eq!(
        client.try_record_receipt(&vault, &1u64, &f.token, &-5),
        Err(Ok(Error::NonPositiveAmount))
    );
}

#[test]
fn timestamps_are_recorded_from_the_ledger() {
    let f = setup();
    let vault = Address::generate(&f.env);
    f.env.ledger().set_timestamp(1_700_000_900);
    let client = AegisMerchantClient::new(&f.env, &f.merchant);
    let receipt = client.record_receipt(&vault, &3u64, &f.token, &5);
    assert_eq!(receipt.first_seen_at, 1_700_000_900);
}
