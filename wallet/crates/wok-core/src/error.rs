use thiserror::Error;

/// Every consensus refusal carries an explicit code, because §4.10 asks for reject codes rather
/// than a single "invalid" answer: a node operator must be able to tell a bad signature from a
/// policy refusal when a user calls.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    #[error("malformed address: {0}")]
    Address(String),
    #[error("unknown network id {0}")]
    UnknownNetwork(u8),
    #[error("amount out of range")]
    AmountRange,
    #[error("arithmetic overflow")]
    Overflow,
    #[error("unknown transaction kind {0}")]
    UnknownKind(u8),
    #[error("unsupported protocol version {0}")]
    Version(u16),
    #[error("signature invalid")]
    BadSignature,
    #[error("missing signature")]
    MissingSignature,
    #[error("public key does not match the address it spends")]
    KeyMismatch,
    #[error("input {0}: utxo not found")]
    UtxoNotFound(usize),
    #[error("utxo already spent")]
    AlreadySpent,
    #[error("output is escrowed until it unlocks")]
    StillEscrowed,
    #[error("payment above the spending threshold cannot be sent immediately to a Direct address that is not a trusted payee")]
    DirectAboveThreshold,
    #[error("an escrowed payment cannot be sent to a Direct address")]
    EscrowToDirect,
    #[error("fee reserve refused: {0}")]
    ReserveRefused(String),
    #[error("producer is not the leader for this height and round")]
    NotLeader,
    #[error("payee is not trusted (or still in its 48 h cool-off): above the threshold the payment must be escrowed")]
    PayeeCoolOff,
    #[error("key is frozen: the recovery key must sign this spend")]
    KeyFrozen,
    #[error("per-destination daily cap exceeded")]
    DestinationCap,
    #[error("global daily cap exceeded")]
    GlobalCap,
    #[error("transaction expired (valid_until_height)")]
    Expired,
    #[error("fee below the minimum for this transaction")]
    FeeTooLow,
    #[error("fee above the most the consensus rules allow for this transaction")]
    FeeTooHigh,
    #[error("the payee's address already holds the most coins an address may: its owner must merge them before it can be paid")]
    AddressFull,
    #[error("this address holds too many coins: the transaction must merge more of them")]
    MustMerge,
    #[error("inputs do not cover outputs and fee")]
    InsufficientInputs,
    #[error("supply would change: {0}")]
    SupplyChanged(String),
    #[error("block over the byte cap")]
    BlockTooLarge,
    #[error("quorum certificate invalid")]
    BadQuorum,
    #[error("producer is not in the committee")]
    NotProducer,
    #[error("two blocks at one height from the same producer")]
    DoubleProduce,
    #[error("block does not extend the head")]
    NotExtending,
    #[error("timestamp out of range")]
    Timestamp,
    #[error("bad genesis: {0}")]
    Genesis(String),
    #[error("vault: {0}")]
    Vault(String),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;
