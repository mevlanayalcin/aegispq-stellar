use soroban_sdk::{crypto::Hash, xdr::ToXdr, Bytes, Env, MuxedAddress, String};

use crate::error::Error;
use crate::types::{ClassicalKey, ClassicalSignature, MlDsaLevel, MlDsaPublicKey, MlDsaSignature};

/// Protocol version mixed into every domain separation string. A signature made
/// for one protocol version cannot be replayed against another one.
pub const PROTOCOL_TAG: &[u8; 10] = b"AegisPQ:v1";

/// Prefix of the message that the root key signs.
pub const MESSAGE_TAG: &[u8; 15] = b"AegisPQ:auth:v1";

/// Builds the FIPS 204 context string used by every `ml_dsa_*_verify` call.
///
/// `sha256(network_id || contract_address_xdr || "AegisPQ:v1")`.
///
/// The result is 32 bytes, well inside the 255 byte FIPS 204 limit. Because both
/// the network id and the contract address are absorbed, a signature produced
/// for this vault on one network cannot be replayed against the same code
/// deployed on another network, nor against a second vault instance.
pub fn domain_context(env: &Env) -> Bytes {
    domain_context_for(env, &env.current_contract_address())
}

/// Same construction as [`domain_context`] for an explicit address.
///
/// Exists so a test can pin the exact bytes for a known address and network id,
/// which is the cross-language vector the TypeScript SDK asserts against.
pub fn domain_context_for(env: &Env, address: &soroban_sdk::Address) -> Bytes {
    let mut buf = Bytes::new(env);
    let network_id: Bytes = env.ledger().network_id().into();
    buf.append(&network_id);
    buf.append(&address.to_xdr(env));
    buf.extend_from_array(PROTOCOL_TAG);
    env.crypto().sha256(&buf).to_bytes().into()
}

/// The bytes the root key signs.
///
/// `"AegisPQ:auth:v1" || level_tag || signature_payload`
///
/// `signature_payload` is the host-computed hash of the authorization entry
/// (nonce, expiration and the full invocation tree), so it already commits to
/// the exact transfer context, amount and destination. The level tag is added
/// here so a signature made for one ML-DSA parameter set is not a valid
/// signature for another, even if the key material were somehow shared.
pub fn auth_message(env: &Env, level: MlDsaLevel, payload: &Hash<32>) -> Bytes {
    let mut buf = Bytes::new(env);
    buf.extend_from_array(MESSAGE_TAG);
    buf.push_back(level.tag());
    buf.extend_from_array(&payload.to_array());
    buf
}

/// Verifies an ML-DSA signature against a stored root key.
///
/// Returns `Err(Error::MlDsaVerifierMismatch)` when the offered signature variant
/// does not match the stored key variant, which is the level-confusion guard.
/// When the variants match, the host performs the real FIPS 204 verification and
/// aborts the invocation on failure, so `Ok(())` is only reached for a valid signature.
pub fn verify_ml_dsa(
    env: &Env,
    key: &MlDsaPublicKey,
    sig: &MlDsaSignature,
    msg: &Bytes,
    ctx: &Bytes,
) -> Result<(), Error> {
    match (key, sig) {
        (MlDsaPublicKey::Dsa44(pk), MlDsaSignature::Dsa44(s)) => {
            env.crypto().ml_dsa_44_verify(pk, msg, s, ctx);
            Ok(())
        }
        (MlDsaPublicKey::Dsa65(pk), MlDsaSignature::Dsa65(s)) => {
            env.crypto().ml_dsa_65_verify(pk, msg, s, ctx);
            Ok(())
        }
        (MlDsaPublicKey::Dsa87(pk), MlDsaSignature::Dsa87(s)) => {
            env.crypto().ml_dsa_87_verify(pk, msg, s, ctx);
            Ok(())
        }
        _ => Err(Error::MlDsaVerifierMismatch),
    }
}

/// Verifies the classical co-signature.
///
/// Same contract as [`verify_ml_dsa`]: a missing signature returns
/// `Err(Error::ClassicalSignatureRequired)`, a wrong verifier kind returns
/// `Err(Error::ClassicalVerifierMismatch)`, and a wrong signature aborts the
/// invocation inside the host. `secp256r1_verify` takes a SHA-256 digest, so
/// the message is hashed first.
pub fn verify_classical(
    env: &Env,
    key: &ClassicalKey,
    sig: &ClassicalSignature,
    msg: &Bytes,
) -> Result<(), Error> {
    match (key, sig) {
        (ClassicalKey::Ed25519(pk), ClassicalSignature::Ed25519(s)) => {
            env.crypto().ed25519_verify(pk, msg, s);
            Ok(())
        }
        (ClassicalKey::Secp256r1(pk), ClassicalSignature::Secp256r1(s)) => {
            let digest = env.crypto().sha256(msg);
            env.crypto().secp256r1_verify(pk, &digest, s);
            Ok(())
        }
        (_, ClassicalSignature::None) => Err(Error::ClassicalSignatureRequired),
        _ => Err(Error::ClassicalVerifierMismatch),
    }
}

/// Parses a destination strkey that must be a muxed contract address (`W...`).
///
/// `MuxedAddress::from_string` also accepts `G`, `M` and `C` forms, which decode
/// with `id() == None`. Requiring the `W` prefix here keeps a plain address from
/// being silently treated as "no invoice id".
pub fn muxed_from_strkey(strkey: &String) -> Result<MuxedAddress, Error> {
    let bytes = strkey.to_bytes();
    if bytes.get(0) != Some(b'W') {
        return Err(Error::NotAMuxedContractStrkey);
    }
    // A W strkey is at least a prefix plus enough base32 to carry a contract id
    // and a 64 bit multiplexing id.
    if strkey.len() < 56 {
        return Err(Error::NotAMuxedContractStrkey);
    }
    Ok(MuxedAddress::from_string(strkey))
}
