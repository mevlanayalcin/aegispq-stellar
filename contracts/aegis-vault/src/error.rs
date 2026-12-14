use soroban_sdk::contracterror;

/// Typed failures returned by the vault.
///
/// Cryptographic failures are deliberately *not* in this list. The host's
/// `ml_dsa_*_verify` and `ed25519_verify` functions abort the current
/// invocation when a signature does not verify, and the host reports that as an
/// authorization failure. Contract code never observes a "signature was wrong"
/// value it could accidentally branch on.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// No root key has been installed on this vault.
    RootNotConfigured = 1,
    /// The supplied signature variant does not match the stored root level.
    LevelMismatch = 2,
    /// A root action was submitted without the mandatory classical co-signature.
    ClassicalSignatureRequired = 3,
    /// A classical co-signature was supplied but no classical key is registered.
    ClassicalNotConfigured = 4,
    /// The stored verifier kind does not match the signature kind supplied.
    ClassicalVerifierMismatch = 5,
    /// A root-only action carried delegated signers.
    DelegatesNotAllowedOnRootAction = 6,
    /// The delegated signer set must contain exactly one registered delegate.
    DelegateSetInvalid = 7,
    /// The delegate sent more than one authorization context.
    DelegateContextCountInvalid = 8,
    /// A delegated session tried to call a vault function other than the token transfer.
    DelegateAdminEscalationBlocked = 9,
    /// The authorization context is neither an admin call on this vault nor a token transfer from it.
    UnsupportedAuthContext = 10,
    /// A `CreateContract*` context was submitted by a delegate.
    CreateContractContextNotAllowed = 11,
    /// An admin call was authorized by a name that is not a vault admin function.
    UnknownAdminFunction = 12,
    /// No session is registered for this delegate.
    SessionNotFound = 13,
    /// The session has been revoked.
    SessionRevoked = 14,
    /// The session is frozen.
    SessionFrozen = 15,
    /// The session expiry ledger has passed.
    SessionExpired = 16,
    /// The transfer exceeds the session per-transaction cap.
    PerTxCapExceeded = 17,
    /// The transfer would exceed the session fixed 24 hour epoch window limit.
    EpochLimitExceeded = 18,
    /// The token is not on the session allowlist.
    TokenNotAllowed = 19,
    /// The destination merchant is not on the session allowlist.
    DestinationNotAllowed = 20,
    /// No approved invoice exists for this `(merchant, invoice id)` pair.
    InvoiceNotFound = 21,
    /// The invoice has already been settled. This is the duplicate-payment rejection.
    AlreadyPaid = 22,
    /// The invoice was revoked before settlement.
    InvoiceRevoked = 23,
    /// The invoice deadline has passed.
    InvoiceExpired = 24,
    /// The requested amount does not equal the approved invoice amount.
    AmountMismatch = 25,
    /// The token does not match the invoice asset.
    WrongAsset = 26,
    /// The amount is not strictly positive.
    NonPositiveAmount = 27,
    /// The settlement destination does not encode this invoice id.
    MuxedIdMismatch = 28,
    /// A destination without a multiplexing id was supplied where one is required.
    MuxedIdRequired = 29,
    /// The worker is not named as an authorized agent on the invoice.
    AgentNotAuthorizedForInvoice = 30,
    /// The settlement would exceed the vault budget.
    BudgetExceeded = 31,
    /// Checked arithmetic failed.
    ArithmeticOverflow = 32,
    /// The authorization context was not a well formed token transfer.
    MalformedTransferContext = 33,
    /// The token transfer did not originate from this vault.
    NotVaultSender = 34,
    /// The authorization context was not a token transfer.
    NotATransfer = 35,
    /// The amount is above the high value threshold and needs root AND-mode authorization.
    HighValueRequiresRoot = 36,
    /// The budget is below the already spent amount.
    InvalidBudget = 37,
    /// The invoice deadline is in the past.
    DeadlineInPast = 38,
    /// The destination strkey is not a muxed contract (`W...`) address.
    NotAMuxedContractStrkey = 39,
    /// The muxed destination does not point at this vault.
    MuxedDestinationNotThisVault = 40,
    /// The delegate list supplied to the session registry is malformed.
    InvalidSessionTerms = 41,
    /// An executable pin was requested with the current executable.
    ExecutableAlreadyPinned = 42,
    /// The supplied ML-DSA signature variant does not match the stored root key variant.
    /// Cryptographic verification failures abort inside the host `ml_dsa_*_verify` call.
    MlDsaVerifierMismatch = 43,
}
