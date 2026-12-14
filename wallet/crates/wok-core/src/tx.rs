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
    /// Move every output of an address to a fresh address. Signed with the recovery key alone:
    /// this is the path back after a compromise.
    Rotate = 2,
    /// Stake or unstake. Signed with the spend key.
    Delegate = 3,
    /// A validator heartbeat (`Action::Heartbeat`). Finality attestations still travel in the
    /// block's QC.
    Attest = 4,
    /// Change the trusted set or the daily caps. Signed with the recovery key. Added in v1 so the
    /// policy rules of §4.7 are reachable on chain at all (see docs/PROTOCOL.md).
    Policy = 5,
    /// An epoch STARK claiming its bounty (`Action::EpochProof`). No inputs, no keys, no fee:
    /// the proof itself is the credential, and the reward address is inside it.
    Prove = 6,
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
    /// Index into `Tx::keys`.
    pub key_ref: u8,
    pub spend_sig: SignatureBytes,
    pub recovery_sig: Option<SignatureBytes>,
}

impl Input {
    pub fn new(prev_tx: Hash32, index: u32, key_ref: u8) -> Self {
        Input { prev_tx, index, key_ref, spend_sig: Vec::new(), recovery_sig: None }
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
    /// operator's self-bond and must be at least `MIN_VALIDATOR_BOND`.
    Register { pubkey: Vec<u8>, reward: Address },
    /// Unstake part of a delegation. The amount enters the 30-day unbonding like a full unstake.
    UnstakePart { validator: [u8; 32], amount: Amount },
    /// Opt in or out of restaking: when on, every fee reward paid to this address (committee
    /// share and base pool) is added to its stake instead of arriving liquid. On by default (the
    /// owner's decision of 2026-12-13, replacing handoff rule 12's opt-in); only the address's own
    /// signed transaction can change it.
    SetCompound { on: bool },
    /// A validator's liveness signal for `epoch`, in a `TxKind::Attest` with no inputs and no fee.
    /// Signed by the validator's identity key over the transaction id. Only a validator that sent
    /// one (or registered) during an epoch shares that epoch's base pool.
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
    /// with no inputs and no outputs; `keys[key_ref]` must hash to `address`, `sig` is that
    /// address's spend signature over the transaction id, and `recovery_sig` its recovery
    /// signature when the address is frozen or inside a policy cool-off. `action` is `Unstake`,
    /// `UnstakePart`, `SetCompound` or `ProverOptIn`. The fee comes out of the delegation to
    /// `fee_from` (for an unstake, out of the amount unstaked). Refused when the address holds
    /// enough liquid coin to pay the fee the ordinary way.
    FromStake {
        address: Address,
        key_ref: u8,
        sig: Vec<u8>,
        recovery_sig: Option<Vec<u8>>,
        fee_from: [u8; 32],
        action: Box<Action>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tx {
    pub version: u16,
    pub kind: TxKind,
    /// The network the transaction is valid on. Signed, so a testnet transaction can never be
    /// replayed against the main network.
    pub network: u8,
    pub keys: Vec<PublicKeyBundle>,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub fee: Amount,
    /// Default `Liquid`; `Reserve` must be set explicitly and is checked against its caps.
    #[serde(default)]
    pub fee_source: FeeSource,
    pub valid_until_height: u64,
    /// Anti-spam stamp. Not mining: WOK has no proof of work.
    pub pow_stamp: Option<[u8; 8]>,
    pub action: Option<Action>,
}

impl Tx {
    pub fn new(kind: TxKind, network: u8) -> Self {
        Tx {
            version: PROTOCOL,
            kind,
            network,
            keys: Vec::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            fee: Amount::ZERO,
            fee_source: FeeSource::Liquid,
            valid_until_height: 0,
            pow_stamp: None,
            action: None,
        }
    }

    /// The bytes that are signed. Signatures are cleared, so signing is idempotent and a
    /// transaction hash never depends on its own signatures.
    pub fn unsigned(&self) -> Tx {
        let mut copy = self.clone();
        for input in &mut copy.inputs {
            input.spend_sig.clear();
            input.recovery_sig = None;
        }
        // Signatures that live inside an action are cleared too, so they can sign the txid.
        match &mut copy.action {
            Some(Action::TrustSelf { sig, .. }) | Some(Action::Freeze { sig, .. }) | Some(Action::Heartbeat { sig, .. }) => {
                sig.clear()
            }
            Some(Action::FromStake { sig, recovery_sig, .. }) => {
                sig.clear();
                *recovery_sig = None;
            }
            _ => {}
        }
        copy
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        bincode::serialize(&self.unsigned()).expect("transaction is serialisable")
    }

    pub fn txid(&self) -> Hash32 {
        Hash32::tagged(b"wok/tx/v1", &[&self.signing_bytes()])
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

    /// Point every input at `key_ref` before signing. Must happen before the txid is computed.
    fn set_key_ref(&mut self, key_ref: u8) {
        for input in &mut self.inputs {
            input.key_ref = key_ref;
        }
    }

    /// Sign every input with the spend key of this address.
    pub fn sign_spend(&mut self, keys: &crate::keys::WalletKeys) -> Result<()> {
        let key_ref = self.ensure_key(keys)?;
        self.set_key_ref(key_ref);
        // The digest covers every input, so it is computed once and then written into each input.
        let digest = self.txid();
        let msg = signing_message(&digest);
        let sig = keys.sign_spend(CTX_TX, &msg)?;
        for input in &mut self.inputs {
            input.spend_sig = sig.clone();
        }
        Ok(())
    }

    pub fn sign_recovery_all(&mut self, keys: &crate::keys::WalletKeys) -> Result<()> {
        let key_ref = self.ensure_key(keys)?;
        self.set_key_ref(key_ref);
        let digest = self.txid();
        let msg = signing_message(&digest);
        let sig = keys.sign_recovery(CTX_TX, &msg)?;
        for input in &mut self.inputs {
            input.recovery_sig = Some(sig.clone());
        }
        Ok(())
    }

    /// Spend signature plus recovery co-signature on every input: what a frozen key, or a spend
    /// inside a policy cool-off, requires.
    pub fn sign_both(&mut self, keys: &crate::keys::WalletKeys) -> Result<()> {
        let key_ref = self.ensure_key(keys)?;
        self.set_key_ref(key_ref);
        let msg = signing_message(&self.txid());
        let spend = keys.sign_spend(CTX_TX, &msg)?;
        let recovery = keys.sign_recovery(CTX_TX, &msg)?;
        for input in &mut self.inputs {
            input.spend_sig = spend.clone();
            input.recovery_sig = Some(recovery.clone());
        }
        Ok(())
    }

    /// Sign a `FromStake` action with `keys`' spend key, and with its recovery key too when
    /// `with_recovery` (a frozen address, or one inside a policy cool-off).
    pub fn sign_from_stake(&mut self, keys: &crate::keys::WalletKeys, with_recovery: bool) -> Result<()> {
        let msg = signing_message(&self.txid());
        let spend = keys.sign_spend(CTX_TX, &msg)?;
        let recovery = if with_recovery { Some(keys.sign_recovery(CTX_TX, &msg)?) } else { None };
        match &mut self.action {
            Some(Action::FromStake { sig, recovery_sig, .. }) => {
                *sig = spend;
                *recovery_sig = recovery;
                Ok(())
            }
            _ => Err(Error::Invalid("this is not a stake-paid action".into())),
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

    /// Add a correctly-sized placeholder signature so the byte size used for the fee is the real
    /// one. The signature does not enter the transaction id, so this changes nothing afterwards.
    pub fn pad_for_size(&mut self) {
        for input in &mut self.inputs {
            if input.spend_sig.is_empty() {
                input.spend_sig = vec![0u8; 2420];
            }
        }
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
        tx.inputs.push(Input::new(Hash32::of(b"prev"), 0, 0));
        tx.outputs.push(Output::immediate(k.address(NETWORK_TEST, AddressKind::Direct), Amount::from_wok(1)));
        let id = tx.txid();
        tx.inputs[0].spend_sig = vec![1, 2, 3];
        assert_eq!(tx.txid(), id);
        tx.inputs[0].recovery_sig = Some(vec![9]);
        assert_eq!(tx.txid(), id);
    }

    #[test]
    fn signing_and_verifying_each_field() {
        let k = keys();
        let mut tx = Tx::new(TxKind::Transfer, NETWORK_TEST);
        tx.keys.push(k.public());
        tx.inputs.push(Input::new(Hash32::of(b"prev"), 0, 0));
        tx.outputs.push(Output::immediate(k.address(NETWORK_TEST, AddressKind::Direct), Amount::from_wok(1)));
        tx.sign_spend(&k).unwrap();
        let msg = signing_message(&tx.txid());
        assert!(crate::keys::verify_with(&k.public().spend_pk, CTX_TX, &msg, &tx.inputs[0].spend_sig));

        let mut tampered = tx.clone();
        tampered.fee = Amount(1);
        let msg2 = signing_message(&tampered.txid());
        assert!(!crate::keys::verify_with(&k.public().spend_pk, CTX_TX, &msg2, &tx.inputs[0].spend_sig));
    }
}
