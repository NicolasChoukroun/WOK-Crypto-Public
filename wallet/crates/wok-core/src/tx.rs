use serde::{Deserialize, Serialize};

use crate::address::Address;
use crate::amount::Amount;
use crate::error::{Error, Result};
use crate::hash::Hash32;
use crate::keys::{SignatureBytes, PublicKeyBundle};
use crate::{CTX_TX, PROTOCOL};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TxKind {
    /// Pay someone: the ordinary spend, signed with the spend key.
    Transfer = 0,
    /// Return an escrowed output to its sender before it unlocks. Signed with the recovery key,
    /// and freezes the key it protects.
    Reclaim = 1,
    /// Move outputs of an address to a fresh address and freeze the old one. Signed with the
    /// recovery key alone: this is the path back after a compromise. An address with more than
    /// `MAX_INPUTS` outputs is emptied by several rotations; the frozen key cannot spend what is
    /// still waiting.
    Rotate = 2,
    /// Stake or unstake. Signed with the spend key.
    Delegate = 3,
    /// A free message of a running node: a wallet's attestation (`Action::Attest`), a validator's
    /// enrolment of new wallets (`Action::Join`) or its heartbeat (`Action::Heartbeat`). No inputs,
    /// no fee. Finality votes still travel in the block's QC.
    Attest = 4,
    /// Change the trusted set or the daily caps. Signed with the recovery key. Added in v1 so the
    /// policy rules of §4.7 are reachable on chain at all (see docs/PROTOCOL.md).
    Policy = 5,
    /// An epoch STARK claiming its bounty (`Action::EpochProof`). No inputs, no keys, no fee:
    /// the proof itself is the credential, and the reward address is inside it.
    Prove = 6,
    /// A native NFT operation (protocol 4): one of the `CreateCollection` / `MintNft` /
    /// `TransferNft` / `ListNft` / `UnlistNft` / `BuyNft` / `UpdateNft` / `DestroyNft` actions.
    /// Inputs pay the fee (and any price), change returns to the sender. See `crate::nft`.
    Nft = 7,
}

impl TxKind {
    pub fn code(self) -> u8 {
        self as u8
    }
    pub fn from_code(b: u8) -> Result<Self> {
        Ok(match b {
            0 => TxKind::Transfer,
            1 => TxKind::Reclaim,
            2 => TxKind::Rotate,
            3 => TxKind::Delegate,
            4 => TxKind::Attest,
            5 => TxKind::Policy,
            6 => TxKind::Prove,
            7 => TxKind::Nft,
            other => return Err(Error::UnknownKind(other)),
        })
    }
}

/// Who pays the fee. `Liquid` is the ordinary case: the sender's inputs cover the outputs and the
/// fee. `Reserve` exists only for a sender with nothing liquid to spare: the inputs cover the
/// outputs exactly and the protocol fee reserve pays the fee, within the caps of `consensus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FeeSource {
    #[default]
    Liquid,
    Reserve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Release {
    Immediate,
    /// An escrowed output can be reclaimed by its sender until `unlock_time_ms`, and cannot be
    /// spent by the receiver before then.
    ///
    /// In a transaction the sender writes `unlock_time_ms: 0`: the chain assigns the unlock time as
    /// the including block's timestamp plus exactly `ESCROW_SECS`. A sender therefore cannot choose
    /// a shorter window (a 1 ms "escrow" would defeat the threshold).
    Escrowed { unlock_time_ms: u64 },
    /// A genesis vesting tranche: unspendable until `unlock_time_ms`, never reclaimable. Only
    /// genesis can create one; a transaction that tries is invalid.
    Locked { unlock_time_ms: u64 },
}

impl Release {
    pub fn is_escrowed(&self) -> bool {
        matches!(self, Release::Escrowed { .. })
    }
    pub fn unlock_time_ms(&self) -> Option<u64> {
        match self {
            Release::Immediate => None,
            Release::Escrowed { unlock_time_ms } | Release::Locked { unlock_time_ms } => Some(*unlock_time_ms),
        }
    }
    /// True when the output can be spent by its owner at `now_ms`.
    pub fn spendable_at(&self, now_ms: u64) -> bool {
        match self {
            Release::Immediate => true,
            Release::Escrowed { unlock_time_ms } | Release::Locked { unlock_time_ms } => now_ms >= *unlock_time_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Output {
    pub address: Address,
    pub amount: Amount,
    pub release: Release,
    /// For an escrowed output, the sender it goes back to on a Reclaim. Committed by the sender,
    /// so a thief cannot redirect the return path.
    pub from: Option<Address>,
    /// A short note. Public: any node reads it for the retention window. At most 64 bytes.
    pub memo: Option<Vec<u8>>,
    /// When the memo is encrypted: the ML-KEM ciphertext and nonce it was sealed to, for the
    /// payee's payment code (`crate::memo`). The chain copies these bytes and cannot read them.
    #[serde(default)]
    pub memo_kem: Option<Vec<u8>>,
}

impl Output {
    pub fn immediate(address: Address, amount: Amount) -> Self {
        Output { address, amount, release: Release::Immediate, from: None, memo: None, memo_kem: None }
    }

    /// An escrowed payment. The unlock time is assigned by the chain (see `Release::Escrowed`).
    pub fn escrowed(address: Address, amount: Amount, from: Address) -> Self {
        Output {
            address,
            amount,
            release: Release::Escrowed { unlock_time_ms: 0 },
            from: Some(from),
            memo: None,
            memo_kem: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    pub prev_tx: Hash32,
    pub index: u32,
}

impl Input {
    pub fn new(prev_tx: Hash32, index: u32) -> Self {
        Input { prev_tx, index }
    }
}

/// Payload for `Delegate` and `Policy`. Kept in one enum so the wire format stays five fields wide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Stake { validator: [u8; 32] },
    Unstake { validator: [u8; 32] },
    Trust { address: Address, daily_cap: Amount },
    Untrust { address: Address },
    SetGlobalCap { amount: Amount },
    /// Reserve the address in the trusted set from birth, with no cool-off. Allowed only for an
    /// address the sender provably controls: `keys[key_ref]` must hash to `address`, and `sig` is
    /// that address's *recovery* key signing this transaction. Without the proof any address could
    /// be called "own" and skip the 48 h cool-off.
    TrustSelf { address: Address, key_ref: u8, sig: Vec<u8> },
    /// Freeze an address: every later spend needs its recovery signature. Signed by the address's
    /// recovery key inside the action, so it can be pre-signed and handed to a watchtower. A Freeze
    /// may have no inputs; its fee is then paid by the protocol reserve.
    Freeze { address: Address, key_ref: u8, sig: Vec<u8> },
    /// Register a validator. The transaction's staked value (inputs − change − fee) is the
    /// operator's self-bond and must be at least `MIN_VALIDATOR_BOND`. `sig` is the validator
    /// key's own signature over this transaction: without it anyone could register somebody
    /// else's public key and own its record. While the chain has a registrar, the validator must
    /// have been admitted first (`Admit`).
    Register { pubkey: Vec<u8>, reward: Address, sig: Vec<u8> },
    /// Unstake part of a delegation. The amount enters the 30-day unbonding like a full unstake.
    UnstakePart { validator: [u8; 32], amount: Amount },
    /// Opt in or out of restaking: when on, every fee reward paid to this address (committee
    /// share and basic pool) is added to its stake instead of arriving liquid. On by default (the
    /// owner's decision of 2026-12-13, replacing handoff rule 12's opt-in); only the address's own
    /// signed transaction can change it.
    SetCompound { on: bool },
    /// A validator's liveness signal for `epoch`, in a `TxKind::Attest` with no inputs and no fee.
    /// Signed by the validator's identity key over the transaction id. Only a validator that sent
    /// one (or registered) during an epoch is paid its committee share in it.
    Heartbeat { validator: [u8; 32], epoch: u64, sig: Vec<u8> },
    /// Volunteer (or stop volunteering) as an epoch prover, in a `Delegate` signed by the
    /// address. Opting in earns nothing by itself: it only puts the address in the draw for the
    /// "prover of the day" head start (`PROVER_HEAD_START_MS`). A prover that misses its turn is
    /// dropped from the draw.
    ProverOptIn { on: bool },
    /// The epoch STARK for `claim.epoch`, claiming that epoch's bounty for `claim.reward_to`.
    /// `receipt` is the RISC Zero succinct receipt whose journal is `claim`.
    EpochProof { claim: crate::epoch_proof::EpochClaim, receipt: Vec<u8> },
    /// A staking action paid from stake, for an address whose coins are all bonded: without it,
    /// an address with nothing liquid could never unstake or turn restaking off. A `Delegate`
    /// with no inputs and no outputs, signed by `address` like any spend. `action` is an
    /// `Unstake`, `UnstakePart`, `Activate`, `SetCompound` or `ProverOptIn`. The fee comes out of the delegation to
    /// `fee_from` (for an unstake or an activation, out of the amount moved).
    ///
    /// It spends no output, so nothing else would stop it from being sent twice: `nonce` must
    /// equal the address's counter (`Stake::nonce`), which every such action raises by one.
    ///
    /// The inner action has its own non-recursive type ([`StakeAction`]): an `Action` holding
    /// another `Action` let a hostile frame nest to any depth and exhaust the decoder's stack
    /// while decoding, before any check ran (WOK-01).
    FromStake { address: Address, nonce: u64, fee_from: [u8; 32], action: StakeAction },
    /// Let a validator key register (or take the permission back before it has). Only the chain's
    /// registrar (`GenesisSpec::registrar`) may send it, in a `Policy` transaction.
    Admit { validator: [u8; 32], on: bool },
    /// End the admission phase for good: from then on anyone may register a validator. Only the
    /// registrar may send it, and it cannot be undone. It also happens by itself once
    /// `OPEN_REGISTRATION_AT` validators are eligible.
    OpenRegistration,
    /// Enrol new wallets as participants, in a `TxKind::Attest` with no inputs and no fee. `witness`
    /// is a validator on the committee, whose key signs the transaction id: it answers for the
    /// identities it lets in, within its quota for `epoch` (`consensus::JOINS_PER_EPOCH`). One
    /// signature covers the whole batch, so a million wallets cost the chain no million signatures.
    Join { witness: [u8; 32], epoch: u64, entries: Vec<JoinEntry>, sig: Vec<u8> },
    /// One wallet's attestation for `epoch`: "I am running, and I follow the chain that opened this
    /// epoch with `checkpoint`". Free, at most once per epoch, in a `TxKind::Attest`. `reveal` is the
    /// next value of the hash chain the wallet committed to when it enrolled (`crate::participation`):
    /// only that wallet could know it, it costs 32 bytes instead of a 2 420-byte signature, and it
    /// is as safe against a quantum computer as the hash. The payee was fixed at enrolment, so a
    /// copied attestation pays its owner.
    Attest { id: [u8; 32], epoch: u64, checkpoint: Hash32, reveal: Hash32 },
    /// Move `amount` of the sender's participation stake (which has no validator and no vote) into
    /// a delegation to `validator`, at once and without unbonding.
    Activate { validator: [u8; 32], amount: Amount },
    // ---- native NFTs (protocol 4, `crate::nft`). Only in a `TxKind::Nft` transaction.
    /// Create a collection. `open_mint`: anyone may mint at `mint_price` (paid to the creator);
    /// otherwise only the creator mints, and `mint_price` must be zero.
    CreateCollection {
        name: String,
        description: String,
        cover_hash: crate::hash::Hash32,
        max_supply: u64,
        open_mint: bool,
        mint_price: Amount,
    },
    /// Mint one token; its id is this transaction's id. `collection` names the series (if any).
    MintNft {
        title: String,
        description: String,
        pointer: String,
        content_hash: crate::hash::Hash32,
        content_size: u64,
        media_type: String,
        collection: Option<crate::hash::Hash32>,
        transferable: bool,
        royalty_bps: u16,
        royalty_to: Address,
    },
    /// Give the token to another address. Clears any listing.
    TransferNft { id: crate::hash::Hash32, to: Address },
    /// Offer the token at a fixed price until `expires_height` (0: no expiry).
    ListNft { id: crate::hash::Hash32, price: Amount, expires_height: u64 },
    /// Withdraw the listing.
    UnlistNft { id: crate::hash::Hash32 },
    /// Buy the listed token. The outputs pay the seller (price less royalty) and the royalty
    /// address; the rest is change. The price is final: no escrow, no reclaim.
    BuyNft { id: crate::hash::Hash32 },
    /// Creator only: replace the description and the pointer hint.
    UpdateNft { id: crate::hash::Hash32, description: String, pointer: String },
    /// Owner only: delete the record.
    DestroyNft { id: crate::hash::Hash32 },
    // ---- mint boxes (protocol 5, `crate::mintbox`). Transfer, listing, sale and destruction use the
    // actions above, with the token's id.
    /// Create a mint-box collection; its id is this transaction's id. Anyone may mint at `price`.
    CreateMintBox {
        name: String,
        kind: crate::mintbox::BoxKind,
        package_hash: crate::hash::Hash32,
        link: String,
        supply: u32,
        price: Amount,
        royalty_bps: u16,
    },
    /// Creator only: the folder moved to another address. Its content cannot change.
    SetBoxLink { id: crate::hash::Hash32, link: String },
    /// Mint the next token of a box. The next block decides its artwork.
    MintFromBox { id: crate::hash::Hash32 },
}

/// The actions a stake-paid `Action::FromStake` may carry. A separate, flat type: `Action` no
/// longer contains itself, so decoding a frame from anyone cannot recurse without bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StakeAction {
    Unstake { validator: [u8; 32] },
    UnstakePart { validator: [u8; 32], amount: Amount },
    Activate { validator: [u8; 32], amount: Amount },
    SetCompound { on: bool },
    ProverOptIn { on: bool },
}

impl StakeAction {
    /// The same action as a plain `Action`, for code that handles both forms.
    pub fn to_action(&self) -> Action {
        match self {
            StakeAction::Unstake { validator } => Action::Unstake { validator: *validator },
            StakeAction::UnstakePart { validator, amount } => Action::UnstakePart { validator: *validator, amount: *amount },
            StakeAction::Activate { validator, amount } => Action::Activate { validator: *validator, amount: *amount },
            StakeAction::SetCompound { on } => Action::SetCompound { on: *on },
            StakeAction::ProverOptIn { on } => Action::ProverOptIn { on: *on },
        }
    }

    /// The stake-paid form of `action`, when it is one of the actions that may be paid from stake.
    pub fn from_action(action: &Action) -> Option<StakeAction> {
        Some(match action {
            Action::Unstake { validator } => StakeAction::Unstake { validator: *validator },
            Action::UnstakePart { validator, amount } => StakeAction::UnstakePart { validator: *validator, amount: *amount },
            Action::Activate { validator, amount } => StakeAction::Activate { validator: *validator, amount: *amount },
            Action::SetCompound { on } => StakeAction::SetCompound { on: *on },
            Action::ProverOptIn { on } => StakeAction::ProverOptIn { on: *on },
            _ => return None,
        })
    }
}

/// One wallet being enrolled: where its rewards go, and the end of its hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinEntry {
    pub address: Address,
    pub tip: Hash32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tx {
    pub version: u16,
    pub kind: TxKind,
    /// The network the transaction is valid on. Signed, so a testnet transaction can never be
    /// replayed against the main network.
    pub network: u8,
    /// The chain's identity (`GenesisSpec::hash`), signed: a transaction signed on one chain is
    /// refused on another even when both use the same network number and keys (WOK-34). Matters
    /// for the transactions that spend no coin: a stake-paid action, a pre-signed freeze, an
    /// attestation.
    pub genesis: Hash32,
    /// `keys[0]` is the sender's key bundle: every input belongs to its address. A second bundle
    /// appears only when an action proves ownership of another address.
    pub keys: Vec<PublicKeyBundle>,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub fee: Amount,
    /// Default `Liquid`; `Reserve` must be set explicitly and is checked against its caps.
    #[serde(default)]
    pub fee_source: FeeSource,
    pub valid_until_height: u64,
    pub action: Option<Action>,
    /// The sender's spend signature over the transaction id. One signature covers every input:
    /// they all belong to one address. Empty where the recovery key alone signs.
    pub spend_sig: SignatureBytes,
    /// The sender's recovery signature: for a reclaim, a rotation and a policy change, and beside
    /// the spend signature when the address is frozen or inside a policy cool-off.
    pub recovery_sig: Option<SignatureBytes>,
}

impl Tx {
    pub fn new(kind: TxKind, network: u8) -> Self {
        Tx {
            version: PROTOCOL,
            kind,
            network,
            genesis: Hash32::ZERO,
            keys: Vec::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            fee: Amount::ZERO,
            fee_source: FeeSource::Liquid,
            valid_until_height: 0,
            action: None,
            spend_sig: Vec::new(),
            recovery_sig: None,
        }
    }

    /// The bytes that are signed. Signatures are cleared, so signing is idempotent and a
    /// transaction hash never depends on its own signatures.
    pub fn unsigned(&self) -> Tx {
        let mut copy = self.clone();
        copy.clear_signatures();
        copy
    }

    /// Drop every signature, those inside an action included, so they can sign the txid.
    pub fn clear_signatures(&mut self) {
        self.spend_sig.clear();
        self.recovery_sig = None;
        match &mut self.action {
            Some(Action::TrustSelf { sig, .. })
            | Some(Action::Freeze { sig, .. })
            | Some(Action::Heartbeat { sig, .. })
            | Some(Action::Join { sig, .. })
            | Some(Action::Register { sig, .. }) => sig.clear(),
            _ => {}
        }
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        bincode::serialize(&self.unsigned()).expect("transaction is serialisable")
    }

    pub fn txid(&self) -> Hash32 {
        Hash32::tagged(b"wok/tx/v1", &[&self.signing_bytes()])
    }

    /// Digest of the whole transaction, signatures included. The transaction id leaves them out
    /// (so it can be signed), but a block has to commit to them: otherwise a relay could swap a
    /// signature for garbage without changing the block's hash, and make honest validators refuse
    /// a good block.
    pub fn full_hash(&self) -> Hash32 {
        Hash32::tagged(b"wok/tx-full/v1", &[&bincode::serialize(self).expect("transaction is serialisable")])
    }

    pub fn size(&self) -> usize {
        bincode::serialized_size(self).unwrap_or(u64::MAX) as usize
    }

    /// Index of this key bundle in `keys`, adding it if needed. Call before computing the txid:
    /// the key list is part of the signed bytes.
    pub fn ensure_key(&mut self, keys: &crate::keys::WalletKeys) -> Result<u8> {
        let bundle = keys.public();
        match self.keys.iter().position(|k| *k == bundle) {
            Some(i) => Ok(i as u8),
            None => {
                if self.keys.len() >= 255 {
                    return Err(Error::Invalid("too many distinct keys in one transaction".into()));
                }
                self.keys.push(bundle);
                Ok((self.keys.len() - 1) as u8)
            }
        }
    }

    /// Make `keys` the sender: its bundle must be `keys[0]`. Call before computing the txid.
    pub fn set_sender(&mut self, keys: &crate::keys::WalletKeys) -> Result<()> {
        match self.ensure_key(keys)? {
            0 => Ok(()),
            _ => Err(Error::Invalid("the sender's key must be the first key of the transaction".into())),
        }
    }

    /// Sign with the sender's spend key. One signature covers every input.
    pub fn sign_spend(&mut self, keys: &crate::keys::WalletKeys) -> Result<()> {
        self.set_sender(keys)?;
        let msg = signing_message(&self.txid());
        self.spend_sig = keys.sign_spend(CTX_TX, &msg)?;
        self.recovery_sig = None;
        Ok(())
    }

    /// Sign with the sender's recovery key alone (a reclaim, a rotation, a policy change).
    pub fn sign_recovery(&mut self, keys: &crate::keys::WalletKeys) -> Result<()> {
        self.set_sender(keys)?;
        let msg = signing_message(&self.txid());
        self.spend_sig.clear();
        self.recovery_sig = Some(keys.sign_recovery(CTX_TX, &msg)?);
        Ok(())
    }

    /// Spend signature plus recovery co-signature: what a frozen key, or a spend inside a policy
    /// cool-off, requires.
    pub fn sign_both(&mut self, keys: &crate::keys::WalletKeys) -> Result<()> {
        self.set_sender(keys)?;
        let msg = signing_message(&self.txid());
        self.spend_sig = keys.sign_spend(CTX_TX, &msg)?;
        self.recovery_sig = Some(keys.sign_recovery(CTX_TX, &msg)?);
        Ok(())
    }

    /// Fill a `Register` action's signature with the validator's own key. Like every signature it
    /// covers the transaction id, so the sender's bundle must already be in `keys`.
    pub fn sign_register(&mut self, identity: &crate::keys::IdentityKey) -> Result<()> {
        let msg = signing_message(&self.txid());
        match &mut self.action {
            Some(Action::Register { pubkey, sig, .. }) if *pubkey == identity.public_bytes() => {
                *sig = identity.sign(crate::CTX_ATTEST, &msg)?;
                Ok(())
            }
            _ => Err(Error::Invalid("this transaction does not register this validator key".into())),
        }
    }

    /// Fill the signature inside a `TrustSelf` or `Freeze` action with `keys`' recovery key. The
    /// action's `key_ref` must already point at `keys` in `self.keys`.
    pub fn sign_action(&mut self, keys: &crate::keys::WalletKeys) -> Result<()> {
        let msg = signing_message(&self.txid());
        let sig = keys.sign_recovery(CTX_TX, &msg)?;
        match &mut self.action {
            Some(Action::TrustSelf { sig: s, .. }) | Some(Action::Freeze { sig: s, .. }) => {
                *s = sig;
                Ok(())
            }
            _ => Err(Error::Invalid("this action carries no signature".into())),
        }
    }

    /// The size the transaction will have once signed with `spend` and/or `recovery`. The
    /// sender's bundle must already be in `keys`.
    pub fn signed_size(&self, spend: bool, recovery: bool) -> usize {
        let mut copy = self.clone();
        copy.spend_sig = if spend { vec![0u8; SIGNATURE_BYTES] } else { Vec::new() };
        copy.recovery_sig = if recovery { Some(vec![0u8; SIGNATURE_BYTES]) } else { None };
        match &mut copy.action {
            Some(Action::TrustSelf { sig, .. })
            | Some(Action::Freeze { sig, .. })
            | Some(Action::Heartbeat { sig, .. })
            | Some(Action::Join { sig, .. })
            | Some(Action::Register { sig, .. }) => *sig = vec![0u8; SIGNATURE_BYTES],
            _ => {}
        }
        copy.size()
    }

    pub fn total_out(&self) -> Result<Amount> {
        let mut sum = Amount::ZERO;
        for o in &self.outputs {
            if o.memo.as_ref().map(|m| m.len() > crate::consensus::MAX_MEMO_BYTES).unwrap_or(false) {
                return Err(Error::Invalid("memo longer than 64 bytes".into()));
            }
            sum = sum.checked_add(o.amount)?;
        }
        Ok(sum)
    }

    pub fn escrowed(&self) -> bool {
        self.outputs.iter().any(|o| o.release.is_escrowed())
    }

    /// Sum of outputs that leave the sender (explicit outputs back to the sender are change).
    pub fn paid_out(&self, sender: &Address) -> u64 {
        self.outputs.iter().filter(|o| &o.address != sender).map(|o| o.amount.0).sum()
    }
}

/// Size of an ML-DSA-44 signature.
pub const SIGNATURE_BYTES: usize = 2_420;

/// What actually gets signed: the transaction id, with an explicit prefix so this signature can
/// never be confused with a peer handshake or an attestation.
pub fn signing_message(txid: &Hash32) -> Vec<u8> {
    let mut msg = b"WOK transaction\x00".to_vec();
    msg.extend_from_slice(txid.0.as_slice());
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::AddressKind;
    use crate::keys::WalletKeys;
    use crate::NETWORK_TEST;

    fn keys() -> WalletKeys {
        WalletKeys::from_seeds([11u8; 32], [12u8; 32])
    }

    #[test]
    fn txid_ignores_signatures() {
        let k = keys();
        let mut tx = Tx::new(TxKind::Transfer, NETWORK_TEST);
        tx.keys.push(k.public());
        tx.inputs.push(Input::new(Hash32::of(b"prev"), 0));
        tx.outputs.push(Output::immediate(k.address(NETWORK_TEST, AddressKind::Direct), Amount::from_wok(1)));
        let (id, full) = (tx.txid(), tx.full_hash());
        tx.spend_sig = vec![1, 2, 3];
        assert_eq!(tx.txid(), id);
        assert_ne!(tx.full_hash(), full, "a block commits to the signatures");
        tx.recovery_sig = Some(vec![9]);
        assert_eq!(tx.txid(), id);
    }

    #[test]
    fn the_signed_size_is_exact() {
        let k = keys();
        let mut tx = Tx::new(TxKind::Transfer, NETWORK_TEST);
        tx.set_sender(&k).unwrap();
        for i in 0..5 {
            tx.inputs.push(Input::new(Hash32::of(b"prev"), i));
        }
        let (one, both) = (tx.signed_size(true, false), tx.signed_size(true, true));
        tx.sign_spend(&k).unwrap();
        assert_eq!(tx.size(), one);
        tx.sign_both(&k).unwrap();
        assert_eq!(tx.size(), both);
    }

    #[test]
    fn signing_and_verifying_each_field() {
        let k = keys();
        let mut tx = Tx::new(TxKind::Transfer, NETWORK_TEST);
        tx.keys.push(k.public());
        tx.inputs.push(Input::new(Hash32::of(b"prev"), 0));
        tx.outputs.push(Output::immediate(k.address(NETWORK_TEST, AddressKind::Direct), Amount::from_wok(1)));
        tx.sign_spend(&k).unwrap();
        let msg = signing_message(&tx.txid());
        assert!(crate::keys::verify_with(&k.public().spend_pk, CTX_TX, &msg, &tx.spend_sig));

        let mut tampered = tx.clone();
        tampered.fee = Amount(1);
        let msg2 = signing_message(&tampered.txid());
        assert!(!crate::keys::verify_with(&k.public().spend_pk, CTX_TX, &msg2, &tx.spend_sig));
    }
}
