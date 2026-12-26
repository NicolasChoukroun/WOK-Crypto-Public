//! Chain state: the UTXO set, the per-address policy records, the validator set and delegations,
//! the committee, and the rules that let a transaction into a block.
//!
//! Every field that a validation rule reads is committed by one of the header roots
//! (`utxo_root`, `key_state_root`, `validator_root`, `stake_root`, `globals_root`), so two nodes
//! cannot silently disagree, and a light client can be given an inclusion proof for any of it.
//!
//! `records` is the one exception: it is a node-local convenience index (what a wallet shows),
//! never read by a rule, never committed, and pruned after the 30-day body window together with
//! the bodies it describes.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::address::{Address, AddressKind};
use crate::amount::Amount;
use crate::consensus::{
    self, BODY_RETENTION_SECS, COOLOFF_SECS, DEST_CAP_MULT, ESCROW_SECS, GLOBAL_CAP_MULT,
    COMMITTEE_MAX, HIGH_CAP_MULT, MAX_INPUTS, MAX_OUTPUTS, MAX_STAKE_SHARE_BPS, MAX_TRUSTED,
    MAX_UNBONDING_ENTRIES, MIN_FEE_PER_BYTE, MIN_PROVER_STAKE, MIN_UNSTAKE, MIN_VALIDATOR_BOND,
    UNBONDING_SECS,
};
use crate::error::{Error, Result};
use crate::hash::Hash32;
use crate::mintbox::{self, BoxToken, MintBox};
use crate::nft::{self, Nft, NftCollection, NftOp};
use crate::state_hash;
use crate::keys::{verify_with, PublicKeyBundle};
use crate::participation::{leads_to, participant_id, EpochPayout, Participant, PARTICIPATION};
use crate::tx::{Action, FeeSource, Output, Release, StakeAction, Tx, TxKind};
use crate::CTX_TX;

const DAY_MS: u64 = 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash32,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub output: Output,
    pub created_height: u64,
    pub created_ms: u64,
}

fn is_pending_escrow(u: &Utxo, now_ms: u64) -> bool {
    matches!(u.output.release, Release::Escrowed { unlock_time_ms } if now_ms < unlock_time_ms)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEntry {
    pub since_ms: u64,
    pub daily_cap: Amount,
}

impl TrustEntry {
    pub fn mature(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.since_ms) >= COOLOFF_SECS * 1_000
    }
}

/// The rolling spend window, aggregated by hour. The caps are a rolling 24 h rather than a
/// calendar day (a calendar day lets a thief spend twice the cap across midnight). One entry per
/// payment does not survive adversarial use — a funded address making 1-unit payments would add
/// millions of records to consensus state — so the window is two bounded maps:
///
///  * `global`, one amount per hour (at most 25 entries);
///  * `by_dest`, one amount per (hour, trusted destination) (at most 25 × 32 entries, since the
///    trusted set is capped at 32). Only a trusted destination has a per-destination cap, so only
///    those are recorded.
///
/// Keep the partially overlapping hour too. Expiry is conservative by less than one hour.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendWindow {
    /// Each value is (sum, timestamp of last payment in this bucket).
    pub global: BTreeMap<u64, (u64, u64)>,
    pub by_dest: BTreeMap<(u64, Address), (u64, u64)>,
}

/// Bucket width: one hour. Not to be confused with `DAY_MS`.
pub const HOUR_MS: u64 = 3_600_000;

impl SpendWindow {
    /// Only expire a bucket when its last payment is at least 24 hours old.
    pub fn prune(&mut self, now_ms: u64) {
        self.global.retain(|_, (_, last)| now_ms.saturating_sub(*last) < DAY_MS);
        self.by_dest.retain(|_, (_, last)| now_ms.saturating_sub(*last) < DAY_MS);
    }

    pub fn add_global(&mut self, now_ms: u64, amount: Amount) {
        let e = self.global.entry(now_ms / HOUR_MS).or_default();
        e.0 = e.0.saturating_add(amount.0);
        e.1 = e.1.max(now_ms);
    }

    pub fn add_dest(&mut self, now_ms: u64, dest: Address, amount: Amount) {
        let e = self.by_dest.entry((now_ms / HOUR_MS, dest)).or_default();
        e.0 = e.0.saturating_add(amount.0);
        e.1 = e.1.max(now_ms);
    }

    pub fn spent_global(&self) -> u64 {
        self.global.values().map(|v| v.0).sum()
    }

    pub fn spent_to(&self, dest: &Address) -> u64 {
        self.by_dest.iter().filter(|((_, d), _)| d == dest).map(|(_, v)| v.0).sum()
    }

    /// Forget per-destination history for payees that are no longer trusted: only a trusted payee
    /// has a cap, so an entry for anyone else is dead weight. With the trusted set capped at 32,
    /// `by_dest` can never exceed 25 × 32 entries.
    pub fn retain_trusted(&mut self, keep: impl Fn(&Address) -> bool) {
        self.by_dest.retain(|(_, d), _| keep(d));
    }
}

/// Per-address policy, kept in consensus state rather than in the wallet: a wallet-side list is
/// worthless against someone who holds the key (§2.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPolicy {
    pub frozen: bool,
    /// Fully paid NFT royalties awaiting a free output slot. Committed by the policy leaf.
    #[serde(default)]
    pub pending_royalties: Amount,
    pub policy_change_ms: u64,
    pub trusted: BTreeMap<Address, TrustEntry>,
    pub global_cap: Amount,
    /// A raised cap waiting out the 48 h cool-off: `(amount, effective_ms)`.
    pub pending_cap: Option<(Amount, u64)>,
    pub spent: SpendWindow,
}

impl KeyPolicy {
    pub fn fresh() -> Self {
        Self::fresh_for(consensus::SPEND_THRESHOLD)
    }

    /// A policy record with caps expressed in multiples of *this chain's* threshold.
    pub fn fresh_for(threshold: Amount) -> Self {
        KeyPolicy {
            frozen: false,
            pending_royalties: Amount::ZERO,
            policy_change_ms: 0,
            trusted: BTreeMap::new(),
            global_cap: Amount(threshold.0.saturating_mul(GLOBAL_CAP_MULT)),
            pending_cap: None,
            spent: SpendWindow::default(),
        }
    }

    /// Drop buckets older than the window, forget history for payees that are no longer trusted,
    /// and apply a pending cap whose cool-off is over.
    pub fn roll(&mut self, now_ms: u64) {
        self.spent.prune(now_ms);
        let trusted: BTreeSet<Address> = self.trusted.keys().copied().collect();
        self.spent.retain_trusted(|d| trusted.contains(d));
        if let Some((amount, at)) = self.pending_cap {
            if now_ms >= at {
                self.global_cap = amount;
                self.pending_cap = None;
            }
        }
    }

    pub fn spent_global(&self, _now_ms: u64) -> u64 {
        self.spent.spent_global()
    }

    pub fn spent_to(&self, dest: &Address, _now_ms: u64) -> u64 {
        self.spent.spent_to(dest)
    }

    pub fn remaining_global(&self, now_ms: u64) -> Amount {
        Amount(self.global_cap.0.saturating_sub(self.spent_global(now_ms)))
    }

    pub fn remaining_destination(&self, dest: &Address, now_ms: u64) -> Option<Amount> {
        self.trusted.get(dest).map(|t| Amount(t.daily_cap.0.saturating_sub(self.spent_to(dest, now_ms))))
    }

    /// True when `dest` is trusted and past its 48 h cool-off, so an above-threshold payment to it
    /// may be immediate (`Transfer` validation uses exactly this test).
    pub fn destination_trusted(&self, dest: &Address, now_ms: u64) -> bool {
        self.trusted.get(dest).map(|t| t.mature(now_ms)).unwrap_or(false)
    }
}

impl Default for KeyPolicy {
    fn default() -> Self {
        KeyPolicy::fresh()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validator {
    pub id: [u8; 32],
    pub pubkey: Vec<u8>,
    pub reward_address: Address,
    /// The address that registered the validator and holds its self-bond.
    pub operator: Address,
    /// Total stake bonded to this validator: self-bond plus delegations.
    pub stake: Amount,
    /// The operator's own bond. Below `MIN_VALIDATOR_BOND` the validator is not eligible.
    pub self_bond: Amount,
    pub since_ms: u64,
    /// Set by a proven equivocation, for good: a key that signed two histories is never trusted
    /// again. Its stake can still be unstaked, and its operator can register a new key.
    pub jailed: bool,
    /// Entity label fixed at genesis (for example "founder"), for the published concentration
    /// figures only. Validators registered later cannot be labelled.
    pub entity: Option<String>,
    /// Last epoch in which this validator proved it was alive (a heartbeat, or registration).
    /// Genesis validators start active in epoch 0.
    #[serde(default)]
    pub active_epoch: u64,
    /// Delegators' part of this validator's committee fees, collected block by block and paid
    /// at the end of the epoch to every delegation but the operator's own, pro rata
    /// (`ChainState::distribute_delegator_pools`). Part of the supply.
    #[serde(default)]
    pub delegator_pool: Amount,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unbonding {
    pub amount: Amount,
    pub unlock_ms: u64,
    /// Which validator the stake was bonded to: unbonding stake is still slashable.
    pub validator: [u8; 32],
}

/// Everything one address has staked, per validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Stake {
    /// Total currently bonded (sum of `delegations`).
    pub amount: Amount,
    pub delegations: BTreeMap<[u8; 32], Amount>,
    pub unbonding: Vec<Unbonding>,
    /// Genesis vesting: a delegation that cannot be unstaked before this time.
    pub locked_until: BTreeMap<[u8; 32], u64>,
    /// Genesis vesting of a staked allocation (the founder's): the delegation earns from the
    /// first block, and only the tranches already released may be unstaked.
    #[serde(default)]
    pub vesting: BTreeMap<[u8; 32], StakeVesting>,
    /// Take fee rewards liquid instead of restaking them. Restaking is the default (the owner's
    /// decision of 2026-12-13); `Action::SetCompound { on: false }` opts out, `on: true` opts back in.
    #[serde(default)]
    pub liquid: bool,
    /// How many stake-paid actions (`Action::FromStake`) this address has made. The next one must
    /// carry this number, so none can be replayed. A record that has counted is never dropped.
    #[serde(default)]
    pub nonce: u64,
    /// Fee rewards taken liquid that are still under `MIN_LIQUID_PAYOUT`. They are paid in one output
    /// when they reach it, or with the last of the stake.
    #[serde(default)]
    pub owed: Amount,
}

impl Stake {
    /// Fee rewards paid to this address are restaked (the default) rather than paid liquid.
    pub fn compound(&self) -> bool {
        !self.liquid
    }

    /// How much of the delegation to `validator` may not be unstaked yet at `now_ms`.
    pub fn locked(&self, validator: &[u8; 32], now_ms: u64) -> Amount {
        let held = self.delegations.get(validator).copied().unwrap_or(Amount::ZERO);
        if self.locked_until.get(validator).map(|u| now_ms < *u).unwrap_or(false) {
            return held;
        }
        let vesting = self.vesting.get(validator).map(|v| v.locked_at(now_ms)).unwrap_or(Amount::ZERO);
        Amount(vesting.0.min(held.0))
    }
}

/// A staked genesis allocation released in tranches: tranche k (of `tranches`) becomes
/// unstakable at `first_unlock_ms + k × interval_ms`. Rewards restaked on top of it are never
/// locked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeVesting {
    pub amount: Amount,
    pub first_unlock_ms: u64,
    pub tranches: u32,
    pub interval_ms: u64,
}

impl StakeVesting {
    /// The part of `amount` still locked at `now_ms`.
    pub fn locked_at(&self, now_ms: u64) -> Amount {
        if self.tranches == 0 || now_ms < self.first_unlock_ms {
            return if self.tranches == 0 { Amount::ZERO } else { self.amount };
        }
        let released = ((now_ms - self.first_unlock_ms) / self.interval_ms.max(1) + 1).min(self.tranches as u64);
        let each = self.amount.0 / self.tranches as u64;
        let unlocked = if released == self.tranches as u64 { self.amount.0 } else { each * released };
        Amount(self.amount.0 - unlocked)
    }
}

/// A committee seat for one epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeMember {
    pub id: [u8; 32],
    pub pubkey: Vec<u8>,
    /// Fee and proposer weight: stake capped at `MAX_STAKE_SHARE_BPS` of all eligible stake.
    pub weight: u64,
    /// Voting power: the whole stake when the epoch began, uncapped. A quorum is more than two
    /// thirds of the committee's power (`consensus::has_quorum`).
    pub power: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxStatus {
    Confirmed,
    Pending,
    Reclaimed,
    Expired,
}

/// What a record describes: a transaction, or a fee reward the chain paid (no transaction of its
/// own; the id is derived from the block and the receiver).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RecordClass {
    #[default]
    Tx,
    /// A committee member's share of one block's fees.
    Fee,
    /// A wallet's share of an epoch's basic pool, for attesting in it.
    BaseFee,
    /// An epoch STARK bounty paid to its prover.
    ProverFee,
}

/// Node-local index entry. Not consensus, not committed, pruned with the bodies after 30 days.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxRecord {
    pub txid: Hash32,
    pub height: u64,
    pub kind: TxKind,
    pub amount: Amount,
    pub fee: Amount,
    pub time_ms: u64,
    /// Separate fee attribution from the displayed direction (especially unbonding).
    pub fee_payer: Option<Address>,
    pub fee_source: FeeSource,
    pub status: TxStatus,
    pub from: Option<Address>,
    pub to: Option<Address>,
    pub memo: Option<Vec<u8>>,
    /// Key material for an encrypted memo, copied so the wallet can open its own history after a
    /// restart without a body. It is ciphertext: useless to any other party.
    #[serde(default)]
    pub memo_kem: Option<Vec<u8>>,
    #[serde(default)]
    pub class: RecordClass,
    /// Escrowed transfer: when it stops being reversible.
    #[serde(default)]
    pub unlock_ms: Option<u64>,
    /// A reclaim and the transfer it reversed point at each other.
    #[serde(default)]
    pub related: Option<Hash32>,
    /// A fee reward that was restaked (compound on) rather than paid liquid.
    #[serde(default)]
    pub restaked: bool,
    /// Multi-output payment details. The node stores these in the chain file extension
    /// so old chain files and proof inputs keep their original record encoding.
    #[serde(skip)]
    pub payments: Vec<Payment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payment {
    pub index: u32,
    pub output: Output,
    pub reclaimed_by: Option<Hash32>,
}

impl Payment {
    pub fn from_outputs(outputs: &[Output], sender: Address) -> Vec<Self> {
        let external = outputs.iter().enumerate().filter(|(_, o)| o.address != sender);
        if external.clone().nth(1).is_none() {
            return Vec::new();
        }
        external.map(|(i, o)| Self { index: i as u32, output: o.clone(), reclaimed_by: None }).collect()
    }
}

impl TxRecord {
    pub fn recipients(&self) -> impl Iterator<Item = Address> + '_ {
        self.to.into_iter().filter(|_| self.payments.is_empty())
            .chain(self.payments.iter().map(|p| p.output.address))
    }

    /// Keep a single transaction identity and associate memos only with their output.
    pub fn summarize_payments(&mut self) {
        let Some(first) = self.payments.first() else { return };
        self.to = self.payments.iter().all(|p| p.output.address == first.output.address).then_some(first.output.address);
        self.amount = Amount(self.payments.iter().map(|p| p.output.amount.0).sum());
        self.memo = (self.payments.len() == 1).then(|| first.output.memo.clone()).flatten();
        self.memo_kem = (self.payments.len() == 1).then(|| first.output.memo_kem.clone()).flatten();
        self.unlock_ms = self.payments.iter().find_map(|p| match p.output.release {
            Release::Escrowed { unlock_time_ms } if p.reclaimed_by.is_none() && unlock_time_ms != 0 => Some(unlock_time_ms),
            _ => None,
        });
        if self.status != TxStatus::Pending {
            let reversed = self.payments.iter().all(|p| p.reclaimed_by.is_some());
            self.status = if reversed { TxStatus::Reclaimed } else { TxStatus::Confirmed };
            self.related = if reversed { first.reclaimed_by } else { None };
        }
    }

    pub fn for_recipients(&self, include: impl Fn(&Address) -> bool) -> Self {
        let mut row = self.clone();
        row.payments.retain(|p| include(&p.output.address));
        row.summarize_payments();
        row
    }
}

#[derive(Debug, Clone)]
pub enum StakeOp {
    Stake { validator: [u8; 32], amount: Amount },
    Register { validator: Validator },
    Unstake { validator: [u8; 32], amount: Amount },
    SetCompound(bool),
    Heartbeat { validator: [u8; 32], epoch: u64 },
    ProverOptIn(bool),
    ProofReward { epoch: u64, to: Address, proven_from: u64, origin: Hash32 },
    Admit { validator: [u8; 32], on: bool },
    OpenRegistration,
    /// The wallets a batch really adds (those already enrolled are skipped), and who vouched.
    Join { witness: [u8; 32], entries: Vec<crate::tx::JoinEntry> },
    Attest { id: [u8; 32], epoch: u64, reveal: Hash32 },
    Activate { validator: [u8; 32], amount: Amount },
}

/// What a validated transaction will do. Validation produces the plan and touches nothing; apply
/// consumes it. One code path, so the mempool and a block agree by construction.
#[derive(Debug, Clone)]
pub struct SpendPlan {
    pub sender: Address,
    pub spends: Vec<OutPoint>,
    pub created: Vec<Utxo>,
    pub freeze: Vec<Address>,
    pub policy_updates: Vec<(Address, KeyPolicy)>,
    pub stake_op: Option<StakeOp>,
    pub fee: Amount,
    pub fee_from_reserve: Amount,
    /// For a stake-paid action (`Action::FromStake`): the delegation the fee comes out of.
    pub fee_from_stake: Option<[u8; 32]>,
    pub input_total: Amount,
    pub output_total: Amount,
    /// The NFT records an `TxKind::Nft` transaction creates, changes or removes.
    pub nft_ops: Vec<NftOp>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ChainMetrics {
    pub eligible_validators: u64,
    pub top10_stake_share_bps: u64,
    /// Share of the current committee's voting power held by the ten largest validators.
    pub top10_seat_share_bps: u64,
    /// Bonded plus unbonding stake over total supply.
    pub staked_ratio_bps: u64,
    pub committee_size: u64,
    pub top10_seats: u64,
    /// Largest share of the committee's voting power held by one genesis-labelled entity (e.g. the
    /// founder). Above 6 667 that entity finalises blocks alone.
    pub largest_entity_seat_share_bps: u64,
    /// Largest share of eligible stake held by one genesis-labelled entity.
    pub largest_entity_stake_share_bps: u64,
    /// True while only validators admitted by the registrar may register.
    #[serde(default)]
    pub permissioned: bool,
    /// ASN / datacenter concentration needs an external dataset, so it is not computable on-chain.
    /// `None` means "not measured", never "zero".
    pub operator_concentration_bps: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddressInfo {
    pub address: String,
    pub kind: Option<AddressKind>,
    pub valid: bool,
    pub exists: bool,
    pub balance: Amount,
    pub locked: Amount,
    pub utxo_count: u64,
    pub first_seen_height: Option<u64>,
    pub frozen: bool,
    pub trusted_payees: usize,
    pub stake: Amount,
    #[serde(default)]
    pub error: Option<String>,
}

/// The set commitments: outputs, per-address policy, validators, delegations and participants.
///
/// Each is a keyed sparse Merkle tree ([`crate::sparse`]) rather than a hash over the map in order,
/// so a block that touches three outputs costs three paths, not a pass over the whole state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StateTrees {
    pub utxo: crate::sparse::SparseTree,
    pub policy: crate::sparse::SparseTree,
    pub validator: crate::sparse::SparseTree,
    pub stake: crate::sparse::SparseTree,
    /// The enrolled wallets. Its root is part of `globals_root`, so the header keeps five roots.
    pub participant: crate::sparse::SparseTree,
    /// The native NFT records and collections (protocol 4, `crate::nft`). Its root joins the other
    /// set roots in `globals_root` from protocol 4 on, so the header keeps five roots.
    #[serde(default)]
    pub nft: crate::sparse::SparseTree,
}

/// Keys and leaf digests. Each leaf commits to its full encoded record, exactly as the old
/// index-ordered tree did, so nothing about what is committed changes; only how it is arranged.
pub fn utxo_key(op: &OutPoint) -> [u8; 32] {
    Hash32::tagged(b"wok/utxo-key/v1", &[&op.txid.0, &op.index.to_le_bytes()]).0
}
pub fn utxo_leaf(u: &Utxo) -> Hash32 {
    state_hash::leaf(b"wok/utxo/v1", &bincode::serialize(u).expect("utxo"))
}
pub fn policy_key(a: &Address) -> [u8; 32] {
    let bytes = bincode::serialize(a).expect("address");
    Hash32::tagged(b"wok/policy-key/v1", &[&bytes]).0
}
pub fn policy_leaf(a: &Address, p: &KeyPolicy) -> Hash32 {
    state_hash::leaf(b"wok/keystate/v1", &bincode::serialize(&(a, p)).expect("policy"))
}
pub fn validator_key(id: &[u8; 32]) -> [u8; 32] {
    *id
}
pub fn validator_leaf(v: &Validator) -> Hash32 {
    state_hash::leaf(b"wok/validator/v1", &bincode::serialize(v).expect("validator"))
}
pub fn stake_key(a: &Address) -> [u8; 32] {
    let bytes = bincode::serialize(a).expect("address");
    Hash32::tagged(b"wok/stake-key/v1", &[&bytes]).0
}
pub fn stake_leaf(a: &Address, s: &Stake) -> Hash32 {
    state_hash::leaf(b"wok/stake/v1", &bincode::serialize(&(a, s)).expect("stake"))
}
/// With more wallets than this taking part, a node keeps records of its own basic rewards only.
pub const BASIC_RECORDS_MAX: usize = 5_000;

pub fn participant_leaf(p: &Participant) -> Hash32 {
    state_hash::leaf(b"wok/participant/v1", &bincode::serialize(p).expect("participant"))
}

impl StateTrees {
    /// Build all of them from the maps. Used for genesis, for a state that predates the trees, and by
    /// the debug check that keeps the incremental updates honest.
    pub fn rebuild(state: &ChainState) -> Self {
        StateTrees {
            utxo: crate::sparse::SparseTree::from_pairs(
                state.utxos.iter().map(|(op, u)| (utxo_key(op), utxo_leaf(u))),
            ),
            policy: crate::sparse::SparseTree::from_pairs(
                state.policies.iter().map(|(a, p)| (policy_key(a), policy_leaf(a, p))),
            ),
            validator: crate::sparse::SparseTree::from_pairs(
                state.validators.iter().map(|(id, v)| (validator_key(id), validator_leaf(v))),
            ),
            stake: crate::sparse::SparseTree::from_pairs(
                state.stakes.iter().map(|(a, s)| (stake_key(a), stake_leaf(a, s))),
            ),
            participant: crate::sparse::SparseTree::from_pairs(
                state.participants.iter().map(|(id, p)| (*id, participant_leaf(p))),
            ),
            nft: crate::sparse::SparseTree::from_pairs(
                state
                    .nfts
                    .iter()
                    .map(|(id, n)| (nft::nft_key(&id.0), nft::nft_leaf(n)))
                    .chain(state.collections.iter().map(|(id, c)| (nft::collection_key(&id.0), nft::collection_leaf(c))))
                    .chain(state.boxes.iter().map(|(id, b)| (mintbox::box_key(&id.0), mintbox::box_leaf(b))))
                    .chain(state.box_tokens.iter().map(|(id, t)| (mintbox::token_key(&id.0), mintbox::token_leaf(t)))),
            ),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.utxo.is_empty() && self.policy.is_empty() && self.validator.is_empty() && self.stake.is_empty() && self.participant.is_empty() && self.nft.is_empty()
    }
}

/// The entries of each committed map that changed while the trees were deferred.
#[derive(Debug, Clone, Default)]
struct Touched {
    utxos: BTreeSet<OutPoint>,
    policies: BTreeSet<Address>,
    validators: BTreeSet<[u8; 32]>,
    stakes: BTreeSet<Address>,
    participants: BTreeSet<[u8; 32]>,
    nfts: BTreeSet<Hash32>,
    collections: BTreeSet<Hash32>,
    boxes: BTreeSet<Hash32>,
    box_tokens: BTreeSet<Hash32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainState {
    pub network: u8,
    pub height: u64,
    pub head: Hash32,
    pub head_time_ms: u64,
    pub genesis_hash: Hash32,
    pub total_supply: Amount,
    pub utxos: BTreeMap<OutPoint, Utxo>,
    pub policies: BTreeMap<Address, KeyPolicy>,
    pub validators: BTreeMap<[u8; 32], Validator>,
    pub stakes: BTreeMap<Address, Stake>,
    /// Node-local, uncommitted, pruned after `BODY_RETENTION_SECS`.
    pub records: crate::history::History,
    pub fees_paid: Amount,
    pub escrow_threshold: Amount,
    pub fee_reserve_bps: u64,
    /// Operator commission on a committee seat's share (`GenesisSpec::commission_bps`).
    #[serde(default = "default_commission")]
    pub commission_bps: u64,
    /// The fee reserve starts with the genesis allocation and receives fees and slashing.
    pub reserve: Amount,
    pub reserve_day: u64,
    /// Reserve balance at the first draw of the day: the 1 %/day cap is taken against it.
    pub reserve_day_base: Amount,
    pub reserve_spent_today: Amount,
    pub reserve_block_height: u64,
    pub reserve_block_count: u32,
    // ---- epochs and committee
    pub epoch: u64,
    pub epoch_start_ms: u64,
    pub epoch_start_height: u64,
    pub epoch_tx_count: u64,
    pub last_epoch_tx_per_min: u64,
    /// Fixed one epoch in advance: leaders and the next committee derive from it.
    pub epoch_seed: Hash32,
    /// Hash of the first block of the current epoch; mixed into the next epoch's seed.
    pub epoch_first_block: Hash32,
    pub committee: Vec<CommitteeMember>,
    /// The seats that proved liveness in the epoch before this one, fixed when this epoch began
    /// (`ChainState::open_epoch_active`). The committee fee split reads this set, never the live
    /// heartbeats of the current epoch, so a block producer cannot narrow who is paid by leaving
    /// another seat's heartbeat out of its block. Empty: no seat proved liveness, everyone is paid.
    #[serde(default)]
    pub epoch_active: BTreeSet<[u8; 32]>,
    /// Evidence ids already punished, so one equivocation is slashed once.
    pub slashed: BTreeSet<Hash32>,
    /// The keyed commitments, maintained incrementally as the state changes. `globals` stays
    /// a single leaf (it is a tuple, not a set). Rebuilt from the maps when a state is created or
    /// loaded; `debug_assert_trees` proves the incremental form still equals a rebuild.
    pub trees: StateTrees,
    /// The basic pool: `BASIC_SHARE_BPS` of every fee, divided equally at the end of each epoch
    /// among the wallets that attested in it (`close_basic_pool`).
    #[serde(default)]
    pub base_pool: Amount,
    // ---- epoch STARK bounty (docs/EPOCH-PROOF.md §5)
    /// The current epoch's share of fees for its proof (`PROVER_SHARE_BPS`), still collecting.
    #[serde(default)]
    pub prover_pool: Amount,
    /// Closed epochs whose proof has not been paid yet, by epoch.
    #[serde(default)]
    pub prover_bounties: BTreeMap<u64, ProverBounty>,
    /// The header that opened the current epoch (genesis for epoch 0): a bounty's start header.
    #[serde(default)]
    pub epoch_opening: Hash32,
    /// The run of epochs the next proof must extend.
    #[serde(default)]
    pub proof_run: ProofRun,
    /// Addresses volunteering as prover of the day (`Action::ProverOptIn`).
    #[serde(default)]
    pub provers: BTreeSet<Address>,
    /// Guest image ids consensus accepts for an epoch proof (`GenesisSpec::proof_images`). Empty
    /// means "the verifier's compiled-in default". A new id arrives with a versioned upgrade, so
    /// a proof-program change is a scheduled fork rather than a silent disagreement.
    #[serde(default)]
    pub proof_images: BTreeSet<[u32; 8]>,
    /// The consensus protocol the chain runs (see `crate::PROTOCOL`).
    pub protocol: u16,
    /// Time of the block that moved the chain to `protocol` (0: the chain was born on it).
    pub protocol_since_ms: u64,
    /// While set, a validator may register only after this address admitted its key
    /// (`GenesisSpec::registrar`). It can admit and it can end the phase, nothing else: it cannot
    /// remove a validator, touch a stake or a vote.
    pub registrar: Option<Address>,
    /// Validator ids admitted and not registered yet.
    pub admitted: BTreeSet<[u8; 32]>,
    // ---- native NFTs (protocol 4, `crate::nft`)
    /// Every token, by id (the id of the minting transaction). Committed by `trees.nft`.
    #[serde(default)]
    pub nfts: BTreeMap<Hash32, Nft>,
    /// Every collection, by id (the id of the transaction that created it).
    #[serde(default)]
    pub collections: BTreeMap<Hash32, NftCollection>,
    /// Tokens minted per creator and not destroyed since, for the per-creator cap.
    #[serde(default)]
    pub nft_creators: BTreeMap<Address, u64>,
    /// Collections created per address.
    #[serde(default)]
    pub collection_creators: BTreeMap<Address, u64>,
    // ---- mint boxes (protocol 5, `crate::mintbox`)
    /// Every mint-box collection, by id. Committed by `trees.nft`, like their tokens.
    #[serde(default)]
    pub boxes: BTreeMap<Hash32, MintBox>,
    #[serde(default)]
    pub box_tokens: BTreeMap<Hash32, BoxToken>,
    /// Tokens minted in the latest block, in order: the next block decides their artwork.
    #[serde(default)]
    pub box_pending: Vec<Hash32>,
    // ---- participation (`crate::participation`)
    /// Every enrolled wallet, by participant id.
    pub participants: BTreeMap<[u8; 32], Participant>,
    /// Stake held under `PARTICIPATION`, over all addresses: part of the supply.
    pub participation_stake: Amount,
    /// Basic rewards allotted to attesters and not credited yet: every open share in `payouts` and
    /// every `Participant::owed`. Part of the supply.
    pub participation_ledger: Amount,
    /// Closed epochs whose shares are not all credited yet.
    pub payouts: BTreeMap<u64, EpochPayout>,
    /// Wallets that attested in the current epoch.
    pub attesters: u64,
    /// Tickets of every participant now, and when the current epoch began: the draw uses the latter.
    pub tickets: u64,
    pub epoch_tickets: u64,
    /// Wallets each validator enrolled in the current epoch, against its quota.
    pub joins: BTreeMap<[u8; 32], u64>,
    /// Length of an epoch (`GenesisSpec::epoch_blocks`, `epoch_ms`).
    pub epoch_blocks: u64,
    pub epoch_ms: u64,
    /// How many participants name each address. Derived from `participants`, never serialised.
    #[serde(skip)]
    payees: Option<BTreeMap<Address, u64>>,
    /// The address this node takes part with, whose basic rewards it always keeps a record of
    /// (`BASIC_RECORDS_MAX`). Node-local.
    #[serde(skip)]
    pub watched: Option<Address>,
    /// Which outputs each address owns. Node-local and rebuilt from `utxos` (`build_index`), never
    /// serialised or committed. Without it the lookups below scan every output.
    #[serde(skip)]
    by_address: Option<BTreeMap<Address, BTreeSet<OutPoint>>>,
    /// Derived only from live NFT listings. An address freeze revokes them together.
    #[serde(skip)]
    listings_by_owner: Option<BTreeMap<Address, BTreeSet<Hash32>>>,
    /// Set only by the epoch prover (`defer_trees`): what changed since the trees were last right.
    /// `None` on a node, whose trees follow every change.
    #[serde(skip)]
    touched: Option<Touched>,
}

fn default_commission() -> u64 {
    consensus::COMMISSION_BPS
}

/// What a valid proof of a closed epoch is paid, and which headers it must join.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProverBounty {
    pub amount: Amount,
    pub start_header: Hash32,
    pub end_header: Hash32,
    /// When the bounty opened (the first block of the next epoch).
    pub opened_ms: u64,
    /// Prover of the day: alone entitled to claim during `PROVER_HEAD_START_MS`.
    pub designated: Option<Address>,
}

/// The epochs one receipt covers so far. Every proof extends the one before it, so consensus pays
/// only a proof that belongs to this run; anybody could otherwise prove each epoch alone, collect,
/// and leave the chain without a proof from genesis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofRun {
    /// First epoch of the run: 0 unless a gap ended the first one.
    pub from: u64,
    /// Digest of the header that opened it: the genesis header for the first run.
    pub origin: Hash32,
    /// First epoch no paid proof covers.
    pub next: u64,
}

impl ChainState {
    /// A block of `protocol` at `time_ms`: if it is above the chain's, the chain moves to it for
    /// good. This is the hard fork.
    pub fn enter_protocol(&mut self, protocol: u16, time_ms: u64) {
        if protocol > self.protocol {
            self.protocol = protocol;
            self.protocol_since_ms = time_ms;
        }
    }

    pub fn new(network: u8) -> Self {
        ChainState {
            network,
            height: 0,
            head: Hash32::ZERO,
            head_time_ms: 0,
            genesis_hash: Hash32::ZERO,
            total_supply: Amount::ZERO,
            utxos: BTreeMap::new(),
            policies: BTreeMap::new(),
            validators: BTreeMap::new(),
            stakes: BTreeMap::new(),
            records: Default::default(),
            fees_paid: Amount::ZERO,
            escrow_threshold: consensus::SPEND_THRESHOLD,
            fee_reserve_bps: consensus::FEE_RESERVE_BPS,
            commission_bps: consensus::COMMISSION_BPS,
            reserve: Amount::ZERO,
            reserve_day: 0,
            reserve_day_base: Amount::ZERO,
            reserve_spent_today: Amount::ZERO,
            reserve_block_height: 0,
            reserve_block_count: 0,
            epoch: 0,
            epoch_start_ms: 0,
            epoch_start_height: 0,
            epoch_tx_count: 0,
            last_epoch_tx_per_min: 0,
            epoch_seed: Hash32::ZERO,
            epoch_first_block: Hash32::ZERO,
            committee: Vec::new(),
            epoch_active: BTreeSet::new(),
            slashed: BTreeSet::new(),
            trees: StateTrees::default(),
            base_pool: Amount::ZERO,
            prover_pool: Amount::ZERO,
            prover_bounties: BTreeMap::new(),
            epoch_opening: Hash32::ZERO,
            proof_run: ProofRun::default(),
            provers: BTreeSet::new(),
            proof_images: BTreeSet::new(),
            protocol: crate::PROTOCOL,
            protocol_since_ms: 0,
            registrar: None,
            admitted: BTreeSet::new(),
            nfts: BTreeMap::new(),
            collections: BTreeMap::new(),
            nft_creators: BTreeMap::new(),
            collection_creators: BTreeMap::new(),
            boxes: BTreeMap::new(),
            box_tokens: BTreeMap::new(),
            box_pending: Vec::new(),
            participants: BTreeMap::new(),
            participation_stake: Amount::ZERO,
            participation_ledger: Amount::ZERO,
            payouts: BTreeMap::new(),
            attesters: 0,
            tickets: 0,
            epoch_tickets: 0,
            joins: BTreeMap::new(),
            epoch_blocks: consensus::EPOCH_BLOCKS,
            epoch_ms: consensus::EPOCH_MAX_MS,
            payees: None,
            watched: None,
            by_address: None,
            listings_by_owner: None,
            touched: None,
        }
    }

    /// Build the per-address indexes. Call once on a state that was just created or decoded; the
    /// put and drop helpers keep them in step afterwards.
    pub fn build_index(&mut self) {
        self.index_payees();
        let mut listings = BTreeMap::<Address, BTreeSet<Hash32>>::new();
        for n in self.nfts.values().filter(|n| n.listing.is_some()) {
            listings.entry(n.owner).or_default().insert(n.id);
        }
        for (id, t) in self.box_tokens.iter().filter(|(_, t)| t.listing.is_some()) {
            listings.entry(t.owner).or_default().insert(*id);
        }
        self.listings_by_owner = Some(listings);
        let mut index: BTreeMap<Address, BTreeSet<OutPoint>> = BTreeMap::new();
        for u in self.utxos.values() {
            index.entry(u.output.address).or_default().insert(u.outpoint);
        }
        self.by_address = Some(index);
    }

    fn index_payees(&mut self) {
        let mut payees: BTreeMap<Address, u64> = BTreeMap::new();
        for p in self.participants.values() {
            *payees.entry(p.address).or_default() += 1;
        }
        self.payees = Some(payees);
    }

    /// Read a serialised state and index it.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut s: ChainState = bincode::deserialize(bytes).map_err(|e| Error::Invalid(format!("state: {e}")))?;
        s.build_index();
        Ok(s)
    }

    /// [`decode`] for bytes that came from a peer: refuse a document larger than `max_bytes` and
    /// stop the parser at that limit. A snapshot is only as good as its roots, which cannot be
    /// checked until it is decoded, so the parser itself is bounded before anything is trusted.
    pub fn decode_limited(bytes: &[u8], max_bytes: u64) -> Result<Self> {
        use bincode::Options;
        if bytes.len() as u64 > max_bytes {
            return Err(Error::Invalid(format!("state: {} bytes is over the limit", bytes.len())));
        }
        let mut s: ChainState = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .allow_trailing_bytes()
            .with_limit(max_bytes)
            .deserialize(bytes)
            .map_err(|e| Error::Invalid(format!("state: {e}")))?;
        s.build_index();
        Ok(s)
    }

    /// End the admission phase: anyone with the minimum bond may register from now on.
    pub fn open_registration(&mut self) {
        self.registrar = None;
        self.admitted.clear();
    }

    pub fn policy(&self, address: &Address) -> KeyPolicy {
        self.policies
            .get(address)
            .cloned()
            .unwrap_or_else(|| KeyPolicy::fresh_for(self.escrow_threshold))
    }

    pub fn balance(&self, address: &Address) -> (Amount, Amount) {
        self.balance_at(address, self.head_time_ms)
    }

    pub fn balance_at(&self, address: &Address, at: u64) -> (Amount, Amount) {
        let mut spendable = 0u64;
        let mut locked = self.policies.get(address).map_or(0, |p| p.pending_royalties.0);
        for u in self.utxos_of(address) {
            if u.output.release.spendable_at(at) {
                spendable += u.output.amount.0;
            } else {
                locked += u.output.amount.0;
            }
        }
        (Amount(spendable), Amount(locked))
    }

    pub fn utxos_of(&self, address: &Address) -> Vec<&Utxo> {
        match &self.by_address {
            Some(index) => index.get(address).into_iter().flatten().filter_map(|op| self.utxos.get(op)).collect(),
            None => self.utxos.values().filter(|u| &u.output.address == address).collect(),
        }
    }

    pub fn address_info(&self, address: &Address) -> AddressInfo {
        let (balance, locked) = self.balance(address);
        let list: Vec<&Utxo> = self.utxos_of(address);
        let first = list.iter().map(|u| u.created_height).min();
        let policy = self.policies.get(address);
        let staked = self.stakes.get(address).map(|s| s.amount).unwrap_or(Amount::ZERO);
        let seen_recently = self
            .records
            .values()
            .any(|r| r.from.as_ref() == Some(address) || r.recipients().any(|a| a == *address));
        AddressInfo {
            address: address.encode(),
            kind: Some(address.kind),
            valid: address.network == self.network,
            exists: !list.is_empty() || policy.is_some() || staked > Amount::ZERO || seen_recently,
            balance,
            locked,
            utxo_count: list.len() as u64,
            first_seen_height: first,
            frozen: policy.map(|p| p.frozen).unwrap_or(false),
            trusted_payees: policy.map(|p| p.trusted.len()).unwrap_or(0),
            stake: staked,
            error: if address.network == self.network { None } else { Some("another network".into()) },
        }
    }

    /// Addresses with a non-zero balance, used by the wallet's own scan.
    pub fn owners(&self) -> BTreeSet<Address> {
        self.utxos.values().map(|u| u.output.address).collect()
    }

    /// Every coin that exists: unspent outputs, bonded stake, unbonding stake, the reserve and the
    /// pools and ledgers fees wait in. A
    /// block that changes this number is invalid; genesis is the only source and there is no mint.
    pub fn supply_now(&self) -> Amount {
        let liquid: u128 = self.utxos.values().map(|u| u.output.amount.0 as u128).sum();
        let royalties: u128 = self.policies.values().map(|p| p.pending_royalties.0 as u128).sum();
        let bonded: u128 = self.validators.values().map(|v| v.stake.0 as u128).sum();
        let unbonding: u128 = self
            .stakes
            .values()
            .flat_map(|s| s.unbonding.iter().map(|u| u.amount.0 as u128))
            .sum();
        let owed: u128 = self.stakes.values().map(|s| s.owed.0 as u128).sum();
        let bounties: u128 = self.prover_bounties.values().map(|b| b.amount.0 as u128).sum();
        let delegator_pools: u128 = self.validators.values().map(|v| v.delegator_pool.0 as u128).sum();
        let total = liquid
            + royalties
            + delegator_pools
            + bonded
            + unbonding
            + owed
            + self.reserve.0 as u128
            + self.base_pool.0 as u128
            + self.participation_stake.0 as u128
            + self.participation_ledger.0 as u128
            + self.prover_pool.0 as u128
            + bounties;
        Amount(total.min(u64::MAX as u128) as u64)
    }

    // ------------------------------------------------------------------ validation

    fn check_spend(bundle: &PublicKeyBundle, msg: &[u8], sig: &[u8]) -> Result<()> {
        if !verify_with(&bundle.spend_pk, CTX_TX, msg, sig) {
            return Err(Error::BadSignature);
        }
        Ok(())
    }

    fn check_recovery(bundle: &PublicKeyBundle, msg: &[u8], sig: &[u8]) -> Result<()> {
        if !verify_with(&bundle.recovery_pk, CTX_TX, msg, sig) {
            return Err(Error::BadSignature);
        }
        Ok(())
    }

    /// Check that `keys[key_ref]` hashes to `address` and that its recovery key signed `msg`.
    fn check_action_proof(&self, tx: &Tx, address: &Address, key_ref: u8, sig: &[u8], msg: &[u8]) -> Result<()> {
        if address.network != self.network {
            return Err(Error::UnknownNetwork(address.network));
        }
        let bundle = tx.keys.get(key_ref as usize).ok_or(Error::KeyMismatch)?;
        if bundle.address(self.network, address.kind) != *address {
            return Err(Error::KeyMismatch);
        }
        Self::check_recovery(bundle, msg, sig)
    }

    /// Spendable (unlocked) outputs of an address at `now_ms`.
    pub fn spendable_of(&self, address: &Address, now_ms: u64) -> Vec<&Utxo> {
        self.utxos_of(address).into_iter().filter(|u| u.output.release.spendable_at(now_ms)).collect()
    }

    /// The outputs of an address that its owner can spend, and so merge: these count against
    /// `MAX_UTXOS_PER_ADDRESS`.
    pub fn outputs_held(&self, address: &Address, now_ms: u64) -> usize {
        self.spendable_of(address, now_ms).len()
    }

    /// Payments to an address still held in escrow, which have a limit of their own: nobody can merge
    /// them, so they must not take the room of the others.
    pub fn escrows_pending(&self, address: &Address, now_ms: u64) -> usize {
        self.utxos_of(address).iter().filter(|u| is_pending_escrow(u, now_ms)).count()
    }

    /// May `n` more payments, all escrowed or none, go to this address?
    pub fn can_receive(&self, address: &Address, n: usize, escrowed: bool, now_ms: u64) -> bool {
        let held = self.outputs_held(address, now_ms);
        if escrowed {
            self.escrow_fits(address, n, held, now_ms)
        } else {
            held + n <= consensus::MAX_UTXOS_PER_ADDRESS
        }
    }

    /// An escrowed output becomes an ordinary one within the hour. So the two together are limited
    /// too, or 64 more could come every hour.
    fn escrow_fits(&self, address: &Address, n: usize, held: usize, now_ms: u64) -> bool {
        let pending = self.escrows_pending(address, now_ms) + n;
        pending <= consensus::MAX_UTXOS_PER_ADDRESS && held + pending <= 2 * consensus::MAX_UTXOS_PER_ADDRESS
    }

    /// How many coins a transaction of `from` that returns `returned` outputs to it has to spend
    /// for [`Self::check_output_count`] to pass.
    pub fn must_spend(&self, from: &Address, returned: usize, now_ms: u64) -> usize {
        let excess = (self.outputs_held(from, now_ms) + returned).saturating_sub(consensus::MAX_UTXOS_PER_ADDRESS);
        if excess == 0 {
            return 0;
        }
        excess.min(self.spendable_of(from, now_ms).len()).min(MAX_INPUTS)
    }

    /// The ceiling on unspent outputs per address (`consensus::MAX_UTXOS_PER_ADDRESS`).
    fn check_output_count(&self, kind: TxKind, sender: &Address, spends: &[OutPoint], created: &[Utxo], now_ms: u64) -> Result<()> {
        // (ordinary, escrowed) outputs each address gets.
        let mut added: BTreeMap<Address, (usize, usize)> = BTreeMap::new();
        for u in created {
            let (ordinary, escrowed) = added.entry(u.output.address).or_default();
            *if is_pending_escrow(u, now_ms) { escrowed } else { ordinary } += 1;
        }
        for (address, (n, escrowed)) in added {
            let own = address == *sender;
            // A reclaim spends outputs of the payee, and taking a payment back is never refused.
            if own && kind == TxKind::Reclaim {
                continue;
            }
            // Every coin a sender spends counts among the held: only a spendable one can be an input.
            let spent = if own { spends.len() } else { 0 };
            let held = (self.outputs_held(&address, now_ms) + n).saturating_sub(spent);
            if escrowed > 0 && !self.escrow_fits(&address, escrowed, held, now_ms) {
                return Err(Error::AddressFull);
            }
            let within = held <= consensus::MAX_UTXOS_PER_ADDRESS;
            if n == 0 || within {
                continue;
            }
            if !own {
                return Err(Error::AddressFull);
            }
            let all_it_can = n == 1 && spends.len() >= self.must_spend(&address, n, now_ms);
            if !all_it_can {
                return Err(Error::MustMerge);
            }
        }
        Ok(())
    }

    /// Validate without mutating. `now_ms` is the timestamp of the block the transaction would go
    /// into, never the local wall clock: two nodes in different countries must agree.
    pub fn validate(&self, tx: &Tx, height: u64, now_ms: u64) -> Result<SpendPlan> {
        self.validate_as(tx, height, now_ms, self.protocol)
    }

    /// [`validate`] as a block written under `protocol` would run it. Rules that
    /// depend on the protocol read the transaction's version, so this is the whole of it: the mempool uses
    /// it to check a transaction of this release's protocol while the chain is still on the older
    /// one, without copying the state.
    pub fn validate_as(&self, tx: &Tx, height: u64, now_ms: u64, protocol: u16) -> Result<SpendPlan> {
        // Only transactions of the chain's protocol: after a fork the older form is refused.
        if tx.version != protocol {
            return Err(Error::Version(tx.version));
        }
        if tx.network != self.network {
            return Err(Error::UnknownNetwork(tx.network));
        }
        // The chain's identity is signed with the transaction (WOK-34): a stake-paid action, a
        // pre-signed freeze or an attestation cannot be replayed on another chain with the same
        // network number.
        if tx.genesis != self.genesis_hash {
            return Err(Error::Genesis("this transaction was signed for another chain".into()));
        }
        if tx.inputs.len() > MAX_INPUTS || tx.outputs.len() > MAX_OUTPUTS || tx.keys.len() > 2 {
            return Err(Error::Invalid("too many inputs, outputs or keys".into()));
        }
        if tx.valid_until_height != 0 && height > tx.valid_until_height {
            return Err(Error::Expired);
        }
        if tx.kind == TxKind::Attest {
            return self.validate_attest(tx);
        }
        if tx.kind == TxKind::Prove {
            return self.validate_proof(tx, now_ms);
        }
        // Only a Delegate or a Policy carries an action. A Transfer, Reclaim or Rotate with a stray
        // action would otherwise pass every check here and fail (or half-apply) in `apply`.
        match tx.kind {
            TxKind::Transfer | TxKind::Reclaim | TxKind::Rotate if tx.action.is_some() => {
                return Err(Error::Invalid("this kind of transaction carries no action".into()));
            }
            _ => {}
        }
        for bundle in &tx.keys {
            if !bundle.sane() {
                return Err(Error::Invalid("public key has the wrong size".into()));
            }
        }
        if tx.size() > consensus::MAX_TX_BYTES {
            return Err(Error::Invalid("transaction too large".into()));
        }
        let msg = crate::tx::signing_message(&tx.txid());
        if tx.inputs.is_empty() && matches!(tx.action, Some(Action::FromStake { .. })) {
            return self.validate_from_stake(tx, height, now_ms, &msg);
        }
        if tx.inputs.is_empty() {
            return self.validate_inputless_freeze(tx, height, now_ms, &msg);
        }

        // ---- inputs
        let mut input_total = 0u64;
        let mut spends = Vec::new();
        let mut seen = BTreeSet::new();
        let reclaim_target: Option<Address> = if tx.kind == TxKind::Reclaim {
            let mut target: Option<Address> = None;
            for (i, input) in tx.inputs.iter().enumerate() {
                let op = OutPoint { txid: input.prev_tx, index: input.index };
                let utxo = self.utxos.get(&op).ok_or(Error::UtxoNotFound(i))?;
                if !utxo.output.release.is_escrowed() {
                    return Err(Error::Invalid("a reclaim needs an escrowed output".into()));
                }
                let from = utxo.output.from.ok_or(Error::Invalid("escrow has no sender".into()))?;
                match target {
                    Some(t) if t != from => {
                        return Err(Error::Invalid("one reclaim can only return one sender's escrow".into()))
                    }
                    _ => target = Some(from),
                }
            }
            target
        } else {
            None
        };

        // One transaction spends one address's coins: `keys[0]` is its bundle, and one signature
        // covers every input.
        let bundle = tx.keys.first().ok_or(Error::KeyMismatch)?;
        let first = tx.inputs.first().ok_or(Error::Invalid("no sender".into()))?;
        let sender = match reclaim_target {
            Some(a) => a,
            None => {
                let op = OutPoint { txid: first.prev_tx, index: first.index };
                self.utxos.get(&op).ok_or(Error::UtxoNotFound(0))?.output.address
            }
        };
        if bundle.address(self.network, sender.kind) != sender {
            return Err(Error::KeyMismatch);
        }
        for (i, input) in tx.inputs.iter().enumerate() {
            let op = OutPoint { txid: input.prev_tx, index: input.index };
            if !seen.insert(op) {
                return Err(Error::Invalid(format!("input {i} is repeated")));
            }
            let utxo = self.utxos.get(&op).ok_or(Error::UtxoNotFound(i))?;
            if reclaim_target.is_none() && utxo.output.address != sender {
                return Err(Error::Invalid("all inputs of one transaction must come from one address".into()));
            }
            match utxo.output.release {
                Release::Escrowed { unlock_time_ms } => {
                    let unlocked = now_ms >= unlock_time_ms;
                    if !unlocked && tx.kind != TxKind::Reclaim {
                        return Err(Error::StillEscrowed);
                    }
                    if tx.kind == TxKind::Reclaim && unlocked {
                        return Err(Error::Invalid("this escrow already unlocked".into()));
                    }
                }
                Release::Locked { unlock_time_ms } => {
                    if now_ms < unlock_time_ms {
                        return Err(Error::Invalid("this vesting tranche is still locked".into()));
                    }
                }
                Release::Immediate => {}
            }
            input_total = input_total.checked_add(utxo.output.amount.0).ok_or(Error::Overflow)?;
            spends.push(op);
        }
        match tx.kind {
            TxKind::Reclaim | TxKind::Rotate | TxKind::Policy => {
                if !tx.spend_sig.is_empty() {
                    return Err(Error::Invalid("this kind of transaction is signed by the recovery key alone".into()));
                }
                let rs = tx.recovery_sig.as_ref().ok_or(Error::MissingSignature)?;
                Self::check_recovery(bundle, &msg, rs)?;
            }
            _ => {
                Self::check_spend(bundle, &msg, &tx.spend_sig)?;
                if let Some(rs) = &tx.recovery_sig {
                    Self::check_recovery(bundle, &msg, rs)?;
                }
            }
        }
        let threshold = self.escrow_threshold;
        let mut policy = self.policy(&sender);
        policy.roll(now_ms);
        let policy_recent = policy.policy_change_ms != 0
            && now_ms.saturating_sub(policy.policy_change_ms) < COOLOFF_SECS * 1_000;

        // ---- outputs, common rules
        let mut output_total = 0u64;
        for out in &tx.outputs {
            if out.amount == Amount::ZERO {
                return Err(Error::Invalid("zero-value output".into()));
            }
            if out.address.network != self.network {
                return Err(Error::UnknownNetwork(out.address.network));
            }
            if matches!(out.release, Release::Locked { .. }) {
                return Err(Error::Invalid("only genesis can create a locked output".into()));
            }
            if out.memo.as_ref().map(|m| m.len() > consensus::MAX_MEMO_BYTES).unwrap_or(false) {
                return Err(Error::Invalid("memo longer than 64 bytes".into()));
            }
            // An encrypted memo is a KEM ciphertext plus its nonce, and it is meaningless without
            // the memo it opens. Bounded so a transaction cannot smuggle padding into the chain.
            if let Some(kem) = &out.memo_kem {
                if kem.len() != crate::memo::MEMO_KEM_BYTES {
                    return Err(Error::Invalid(format!(
                        "an encrypted memo carries {} bytes of key material",
                        crate::memo::MEMO_KEM_BYTES
                    )));
                }
                if out.memo.is_none() {
                    return Err(Error::Invalid("an encrypted memo needs its ciphertext".into()));
                }
            }
            output_total = output_total.checked_add(out.amount.0).ok_or(Error::Overflow)?;
        }
        let only_change = |tx: &Tx| -> Result<()> {
            for out in &tx.outputs {
                if out.address != sender || out.release.is_escrowed() {
                    return Err(Error::Invalid(
                        "this kind of transaction may only return change to its sender".into(),
                    ));
                }
            }
            Ok(())
        };

        let mut freeze = Vec::new();
        let mut stake_op = None;
        let mut staked = 0u64;
        let mut nft_ops: Vec<NftOp> = Vec::new();
        let mut royalty_recipient = None;
        let mut state_fee: u64 = 0;
        let fee_base: u64;

        match tx.kind {
            TxKind::Transfer => {
                if policy.frozen || policy_recent {
                    require_recovery(tx)?;
                }
                let mut against_global = 0u64;
                for out in &tx.outputs {
                    let is_change = out.address == sender;
                    // A payee the owner explicitly trusted (recovery-key signed, past the 48 h
                    // cool-off) is paid immediately even above the threshold. Trust already
                    // expresses intent, so there is no mistake for escrow to undo, and a stolen
                    // hot key cannot add an entry. Everyone else above the threshold must go
                    // through escrow, and only an Escrow address may receive it: a Direct
                    // address never accepts an above-threshold payment from an untrusted sender.
                    let trusted = policy.trusted.get(&out.address).filter(|t| t.mature(now_ms)).cloned();
                    match out.release {
                        Release::Immediate => {
                            if !is_change && out.amount > threshold && trusted.is_none() {
                                return Err(match out.address.kind {
                                    AddressKind::Direct => Error::DirectAboveThreshold,
                                    AddressKind::Escrow => Error::PayeeCoolOff,
                                });
                            }
                        }
                        Release::Escrowed { unlock_time_ms } => {
                            if unlock_time_ms != 0 {
                                return Err(Error::Invalid(
                                    "the escrow unlock time is assigned by the chain; send 0".into(),
                                ));
                            }
                            if out.from != Some(sender) {
                                return Err(Error::Invalid("an escrowed output must name its sender".into()));
                            }
                            if is_change {
                                return Err(Error::Invalid("change cannot be escrowed".into()));
                            }
                            if out.address.kind == AddressKind::Direct {
                                return Err(Error::EscrowToDirect);
                            }
                        }
                        Release::Locked { .. } => unreachable!(),
                    }
                    if is_change {
                        continue;
                    }
                    against_global = against_global.saturating_add(out.amount.0);
                    if let Some(entry) = trusted {
                        let spent = policy.spent_to(&out.address, now_ms);
                        if spent.saturating_add(out.amount.0) > entry.daily_cap.0 {
                            return Err(Error::DestinationCap);
                        }
                        policy.spent.add_dest(now_ms, out.address, out.amount);
                    }
                    policy.spent.add_global(now_ms, out.amount);
                }
                if policy.spent_global(now_ms) > policy.global_cap.0 {
                    return Err(Error::GlobalCap);
                }
                fee_base = against_global;
            }
            TxKind::Reclaim => {
                require_recovery(tx)?;
                if tx.outputs.len() != 1 {
                    return Err(Error::Invalid("a reclaim returns exactly one output".into()));
                }
                let out = &tx.outputs[0];
                if out.address != sender || out.release != Release::Immediate {
                    return Err(Error::Invalid("a reclaim returns an immediate output to the original sender".into()));
                }
                freeze.push(sender);
                fee_base = 0;
            }
            TxKind::Rotate => {
                require_recovery(tx)?;
                if tx.outputs.len() != 1 {
                    return Err(Error::Invalid("a rotation has exactly one output".into()));
                }
                let out = &tx.outputs[0];
                if out.address == sender || out.release != Release::Immediate {
                    return Err(Error::Invalid("a rotation moves the funds, immediately, to a different address".into()));
                }
                // It need not name every output: a coin that arrives while the rotation waits, or
                // an address holding more than `MAX_INPUTS` coins, must not block the way out. The
                // address is frozen either way, so what is left needs the recovery key too, and
                // another rotation moves it.
                freeze.push(sender);
                fee_base = 0;
            }
            TxKind::Delegate => {
                if policy.frozen || policy_recent {
                    require_recovery(tx)?;
                }
                only_change(tx)?;
                let action = tx.action.as_ref().ok_or(Error::Invalid("delegate needs an action".into()))?;
                let after_change = input_total
                    .checked_sub(output_total)
                    .and_then(|x| x.checked_sub(tx.fee.0))
                    .ok_or(Error::InsufficientInputs)?;
                match action {
                    Action::Stake { validator } => {
                        let v = self.validators.get(validator).ok_or(Error::Invalid("unknown validator".into()))?;
                        if v.jailed {
                            return Err(Error::Invalid("this validator was jailed for equivocation".into()));
                        }
                        if after_change == 0 {
                            return Err(Error::Invalid("nothing to stake".into()));
                        }
                        staked = after_change;
                        stake_op = Some(StakeOp::Stake { validator: *validator, amount: Amount(staked) });
                    }
                    Action::Register { pubkey, reward, sig } => {
                        if pubkey.len() != 1312 {
                            return Err(Error::Invalid("validator key must be ML-DSA-44 (1312 bytes)".into()));
                        }
                        if reward.network != self.network {
                            return Err(Error::UnknownNetwork(reward.network));
                        }
                        let id = Hash32::tagged(b"wok/validator/v1", &[pubkey]).0;
                        if self.validators.contains_key(&id) {
                            return Err(Error::Invalid("this validator key is already registered".into()));
                        }
                        if !verify_with(pubkey, crate::CTX_ATTEST, &msg, sig) {
                            return Err(Error::Invalid("the validator key did not sign its registration".into()));
                        }
                        if self.registrar.is_some() && !self.admitted.contains(&id) {
                            return Err(Error::Invalid("new validators need admission while the network starts".into()));
                        }
                        if after_change < MIN_VALIDATOR_BOND.0 {
                            return Err(Error::Invalid(format!(
                                "a validator needs a self-bond of at least {}",
                                MIN_VALIDATOR_BOND
                            )));
                        }
                        staked = after_change;
                        stake_op = Some(StakeOp::Register {
                            validator: Validator {
                                id,
                                pubkey: pubkey.clone(),
                                reward_address: *reward,
                                operator: sender,
                                stake: Amount(staked),
                                self_bond: Amount(staked),
                                since_ms: now_ms,
                                jailed: false,
                                entity: None,
                                active_epoch: self.epoch,
                                delegator_pool: Amount::ZERO,
                            },
                        });
                    }
                    Action::Unstake { validator } => {
                        let rec = self.stakes.get(&sender).ok_or(Error::Invalid("nothing staked".into()))?;
                        let held = rec.delegations.get(validator).copied().unwrap_or(Amount::ZERO);
                        self.check_unstake(&sender, rec, validator, held, now_ms)?;
                        stake_op = Some(StakeOp::Unstake { validator: *validator, amount: held });
                    }
                    Action::UnstakePart { validator, amount } => {
                        let rec = self.stakes.get(&sender).ok_or(Error::Invalid("nothing staked".into()))?;
                        self.check_unstake(&sender, rec, validator, *amount, now_ms)?;
                        stake_op = Some(StakeOp::Unstake { validator: *validator, amount: *amount });
                    }
                    Action::Activate { validator, amount } => {
                        self.check_activate(&sender, validator, *amount)?;
                        stake_op = Some(StakeOp::Activate { validator: *validator, amount: *amount });
                    }
                    Action::ProverOptIn { on } => {
                        self.check_prover_opt_in(&sender, *on)?;
                        stake_op = Some(StakeOp::ProverOptIn(*on));
                    }
                    Action::SetCompound { on } => {
                        let current = self.stakes.get(&sender).map(|r| r.compound()).unwrap_or(true);
                        if current == *on {
                            return Err(Error::Invalid("restaking is already set this way".into()));
                        }
                        stake_op = Some(StakeOp::SetCompound(*on));
                    }
                    _ => return Err(Error::Invalid("wrong action for a delegate".into())),
                }
                // Staking moves liquid coins out of reach of the daily caps' protection (a stolen
                // spend key could lock the whole balance, or get it slashed, WOK-18). Staked value
                // counts against the rolling global cap like a payment; a transaction that carries
                // the recovery signature is the owner's own deliberate act and is not capped.
                if staked > 0 && tx.recovery_sig.is_none() {
                    policy.spent.add_global(now_ms, Amount(staked));
                    if policy.spent_global(now_ms) > policy.global_cap.0 {
                        return Err(Error::GlobalCap);
                    }
                }
                fee_base = staked;
            }
            TxKind::Policy => {
                require_recovery(tx)?;
                only_change(tx)?;
                let action = tx.action.clone().ok_or(Error::Invalid("policy needs an action".into()))?;
                let mut starts_cooloff = true;
                match action {
                    Action::Trust { address, daily_cap } => {
                        if address.network != self.network {
                            return Err(Error::UnknownNetwork(address.network));
                        }
                        if policy.trusted.len() >= MAX_TRUSTED && !policy.trusted.contains_key(&address) {
                            return Err(Error::Invalid("trusted set is full".into()));
                        }
                        let max_cap = Amount(threshold.0.saturating_mul(DEST_CAP_MULT));
                        if daily_cap == Amount::ZERO || daily_cap > max_cap {
                            return Err(Error::Invalid("daily cap out of range".into()));
                        }
                        policy.trusted.insert(address, TrustEntry { since_ms: now_ms, daily_cap });
                    }
                    Action::TrustSelf { address, key_ref, sig } => {
                        self.check_action_proof(tx, &address, key_ref, &sig, &msg)?;
                        if policy.trusted.len() >= MAX_TRUSTED && !policy.trusted.contains_key(&address) {
                            return Err(Error::Invalid("trusted set is full".into()));
                        }
                        policy.trusted.insert(
                            address,
                            TrustEntry { since_ms: 0, daily_cap: Amount(threshold.0.saturating_mul(DEST_CAP_MULT)) },
                        );
                        // Proven to be the same owner: no cool-off.
                        starts_cooloff = false;
                    }
                    Action::Untrust { address } => {
                        if address.network != self.network {
                            return Err(Error::UnknownNetwork(address.network));
                        }
                        policy.trusted.remove(&address);
                        starts_cooloff = false;
                    }
                    Action::SetGlobalCap { amount } => {
                        let max = Amount(threshold.0.saturating_mul(HIGH_CAP_MULT));
                        if amount < threshold || amount > max {
                            return Err(Error::Invalid("global cap out of range".into()));
                        }
                        if amount <= policy.global_cap {
                            // Tightening is immediate and needs no cool-off.
                            policy.global_cap = amount;
                            policy.pending_cap = None;
                            starts_cooloff = false;
                        } else {
                            policy.pending_cap = Some((amount, now_ms + COOLOFF_SECS * 1_000));
                        }
                    }
                    Action::Freeze { address, key_ref, sig } => {
                        if address != sender {
                            return Err(Error::Invalid("a freeze paid by inputs must freeze its own sender".into()));
                        }
                        self.check_action_proof(tx, &address, key_ref, &sig, &msg)?;
                        freeze.push(sender);
                        starts_cooloff = false;
                    }
                    Action::Admit { validator, on } => {
                        if self.registrar != Some(sender) {
                            return Err(Error::Invalid("only the registrar may admit a validator".into()));
                        }
                        if self.admitted.contains(&validator) == on || self.validators.contains_key(&validator) {
                            return Err(Error::Invalid("this validator is already set this way".into()));
                        }
                        stake_op = Some(StakeOp::Admit { validator, on });
                        starts_cooloff = false;
                    }
                    Action::OpenRegistration => {
                        if self.registrar != Some(sender) {
                            return Err(Error::Invalid("only the registrar may open registration".into()));
                        }
                        stake_op = Some(StakeOp::OpenRegistration);
                        starts_cooloff = false;
                    }
                    _ => return Err(Error::Invalid("wrong action for a policy transaction".into())),
                }
                if starts_cooloff {
                    policy.policy_change_ms = now_ms;
                }
                fee_base = 0;
            }
            TxKind::Nft => {
                // A frozen key (or one inside its policy cool-off) must co-sign any spend from it,
                // NFTs included; the rules of the action itself live in `validate_nft`.
                if policy.frozen || policy_recent {
                    require_recovery(tx)?;
                }
                let action = tx.action.as_ref().ok_or(Error::Invalid("an NFT transaction needs an action".into()))?;
                let checked = self.validate_nft(tx, &sender, action, &mut policy, height, now_ms)?;
                royalty_recipient = checked.royalty_recipient;
                nft_ops = checked.ops;
                fee_base = checked.fee_base.0;
                state_fee = checked.state_fee.0;
            }
            TxKind::Attest | TxKind::Prove => unreachable!(),
        }

        let size = tx.size();
        let min_fee = consensus::fee_for(Amount(fee_base), size, tx.escrowed());
        let byte_floor = Amount((size as u64).saturating_mul(MIN_FEE_PER_BYTE.0));
        let min_fee = min_fee.max(byte_floor);
        // A mint or a collection also pays for state that lives forever (see `crate::nft`).
        if tx.fee < min_fee.checked_add(Amount(state_fee))? {
            return Err(Error::FeeTooLow);
        }
        // A fee has an upper bound as well as a floor (WOK-06): honest wallets pay the minimum.
        if tx.fee > consensus::max_fee(min_fee.checked_add(Amount(state_fee))?) {
            return Err(Error::FeeTooHigh);
        }

        // Who pays the fee. `Reserve` is the sanctioned anti-stall path: a sender with nothing
        // liquid left at all, whose transaction moves its last coins exactly.
        let from_reserve = match tx.fee_source {
            FeeSource::Liquid => 0u64,
            FeeSource::Reserve => {
                if tx.kind != TxKind::Transfer {
                    return Err(Error::ReserveRefused("only a transfer may draw on the fee reserve".into()));
                }
                if input_total != output_total {
                    return Err(Error::ReserveRefused("inputs must equal outputs exactly".into()));
                }
                let spent: BTreeSet<OutPoint> = spends.iter().copied().collect();
                if self.utxos_of(&sender).iter().any(|u| {
                    !spent.contains(&u.outpoint) && u.output.release.spendable_at(now_ms)
                }) {
                    return Err(Error::ReserveRefused("this sender still holds liquid coins".into()));
                }
                // The reserve pays what the transaction costs, not what the sender offers.
                if tx.fee > min_fee {
                    return Err(Error::ReserveRefused("the reserve pays the minimum fee only".into()));
                }
                self.check_reserve(tx.fee, height, now_ms)?;
                tx.fee.0
            }
        };

        // A fee above the minimum is a spend like any other against the rolling global cap: honest
        // transactions pay the minimum and are unaffected, while a stolen key cannot burn a whole
        // balance as "extra fee" beyond the daily cap, nor as a capped-up one (WOK-06). A fee
        // paid by the reserve is not the sender's spend, and the recovery signature is the owner's
        // own deliberate act.
        let minimum_with_state = min_fee.checked_add(Amount(state_fee))?;
        if from_reserve == 0 && tx.fee > minimum_with_state && tx.recovery_sig.is_none() {
            policy.spent.add_global(now_ms, Amount(tx.fee.0 - minimum_with_state.0));
            if policy.spent_global(now_ms) > policy.global_cap.0 {
                return Err(Error::GlobalCap);
            }
        }

        if input_total.saturating_add(from_reserve) < output_total.saturating_add(tx.fee.0).saturating_add(staked) {
            return Err(Error::InsufficientInputs);
        }
        let change = input_total
            .saturating_add(from_reserve)
            .saturating_sub(output_total + tx.fee.0 + staked);
        if from_reserve > 0 && change > 0 {
            return Err(Error::ReserveRefused("a reserve-funded fee leaves no change".into()));
        }

        let txid = tx.txid();
        let mut created = Vec::new();
        if change > 0 {
            created.push(Utxo {
                outpoint: OutPoint { txid, index: tx.outputs.len() as u32 },
                output: Output::immediate(sender, Amount(change)),
                created_height: height,
                created_ms: now_ms,
            });
        }
        let mut policy_updates = Vec::new();
        for (i, out) in tx.outputs.iter().enumerate() {
            // The buyer still signs and pays the exact royalty. Only its settlement is
            // deferred when the third party cannot receive another ordinary output.
            if royalty_recipient == Some(out.address) && !self.can_receive(&out.address, 1, false, now_ms) {
                let mut payee = self.policy(&out.address);
                payee.pending_royalties = payee.pending_royalties.checked_add(out.amount)?;
                policy_updates.push((out.address, payee));
                continue;
            }
            let mut out = out.clone();
            // The signed body and expiring local record carry notes. They have no
            // spending semantics and must never enter live state or snapshots.
            out.memo = None;
            out.memo_kem = None;
            if out.release.is_escrowed() {
                // The chain, not the sender, sets the escrow window.
                out.release = Release::Escrowed { unlock_time_ms: now_ms + ESCROW_SECS * 1_000 };
            }
            created.push(Utxo {
                outpoint: OutPoint { txid, index: i as u32 },
                output: out,
                created_height: height,
                created_ms: now_ms,
            });
        }

        // A consolidation or other spend that frees a slot releases the whole credit once.
        // Reclaims spend somebody else's outputs. Keep the synthetic index distinct from
        // both signed outputs and implicit change at tx.outputs.len().
        if policy.pending_royalties != Amount::ZERO && tx.kind != TxKind::Reclaim {
            let returned = created.iter().filter(|u| u.output.address == sender).count();
            if self.outputs_held(&sender, now_ms).saturating_sub(spends.len()) + returned < consensus::MAX_UTXOS_PER_ADDRESS {
                created.push(Utxo {
                    outpoint: OutPoint { txid, index: tx.outputs.len() as u32 + 1 },
                    output: Output::immediate(sender, std::mem::take(&mut policy.pending_royalties)),
                    created_height: height,
                    created_ms: now_ms,
                });
            }
        }
        self.check_output_count(tx.kind, &sender, &spends, &created, now_ms)?;
        policy_updates.push((sender, policy));

        Ok(SpendPlan {
            sender,
            spends,
            created,
            freeze,
            policy_updates,
            stake_op,
            fee: tx.fee,
            fee_from_reserve: Amount(from_reserve),
            fee_from_stake: None,
            input_total: Amount(input_total),
            output_total: Amount(output_total),
            nft_ops,
        })
    }

    /// The free messages of running nodes: a wallet's attestation, a batch of enrolments, a
    /// validator's heartbeat. No inputs, no outputs, no keys, no fee.
    fn validate_attest(&self, tx: &Tx) -> Result<SpendPlan> {
        if !tx.inputs.is_empty() || !tx.outputs.is_empty() || !tx.keys.is_empty() || !tx.spend_sig.is_empty() || tx.recovery_sig.is_some() || tx.fee != Amount::ZERO || tx.fee_source != FeeSource::Liquid {
            return Err(Error::Invalid("an attest transaction has no inputs, no outputs and no fee".into()));
        }
        let (sender, op) = match &tx.action {
            Some(Action::Heartbeat { validator, epoch, sig }) => self.validate_heartbeat(tx, *validator, *epoch, sig)?,
            Some(Action::Attest { id, epoch, checkpoint, reveal }) => self.validate_participation(*id, *epoch, checkpoint, reveal)?,
            Some(Action::Join { witness, epoch, entries, sig }) => self.validate_join(tx, *witness, *epoch, entries, sig)?,
            _ => return Err(Error::Invalid("an attest transaction carries an attestation, an enrolment or a heartbeat".into())),
        };
        Ok(SpendPlan {
            sender,
            spends: Vec::new(),
            created: Vec::new(),
            freeze: Vec::new(),
            policy_updates: Vec::new(),
            stake_op: Some(op),
            fee: Amount::ZERO,
            fee_from_reserve: Amount::ZERO,
            fee_from_stake: None,
            input_total: Amount::ZERO,
            output_total: Amount::ZERO,
            nft_ops: Vec::new(),
        })
    }

    /// One heartbeat per validator per epoch, signed by the validator's identity key.
    fn validate_heartbeat(&self, tx: &Tx, validator: [u8; 32], epoch: u64, sig: &[u8]) -> Result<(Address, StakeOp)> {
        if epoch != self.epoch {
            return Err(Error::Invalid("heartbeat for another epoch".into()));
        }
        let v = self.validators.get(&validator).ok_or(Error::Invalid("heartbeat from an unknown validator".into()))?;
        if v.jailed || v.self_bond < MIN_VALIDATOR_BOND {
            return Err(Error::Invalid("this validator is not eligible".into()));
        }
        if v.active_epoch >= epoch {
            return Err(Error::Invalid("this validator is already active in this epoch".into()));
        }
        let msg = crate::tx::signing_message(&tx.txid());
        if !verify_with(&v.pubkey, crate::CTX_ATTEST, &msg, sig) {
            return Err(Error::BadSignature);
        }
        Ok((v.reward_address, StakeOp::Heartbeat { validator, epoch }))
    }

    /// The header that opened the current epoch: what an attestation names. Before the epoch's first
    /// block that is the head.
    pub fn epoch_checkpoint(&self) -> Hash32 {
        if self.epoch_first_block == Hash32::ZERO {
            self.head
        } else {
            self.epoch_opening
        }
    }

    /// Is this wallet drawn to attest in the current epoch? Everyone is while there are no more
    /// tickets than `ATTESTERS_PER_EPOCH`; above that each ticket has the same chance.
    pub fn is_drawn(&self, id: &[u8; 32], p: &Participant) -> bool {
        if self.epoch_tickets <= consensus::ATTESTERS_PER_EPOCH {
            return true;
        }
        let t = Hash32::tagged(b"wok/attester-draw/v1", &[&self.epoch_seed.0, id]);
        let draw = u64::from_le_bytes(t.0[..8].try_into().expect("8 bytes"));
        (draw as u128) * (self.epoch_tickets as u128) < ((consensus::ATTESTERS_PER_EPOCH * p.tickets) as u128) << 64
    }

    /// A wallet's attestation: enrolled, past its tenure, drawn, not done yet, on this chain, and
    /// made by whoever holds its hash chain.
    fn validate_participation(&self, id: [u8; 32], epoch: u64, checkpoint: &Hash32, reveal: &Hash32) -> Result<(Address, StakeOp)> {
        if epoch != self.epoch {
            return Err(Error::Invalid("attestation for another epoch".into()));
        }
        let p = self.participants.get(&id).ok_or(Error::Invalid("this wallet is not enrolled".into()))?;
        if p.since_epoch.saturating_add(consensus::PARTICIPANT_TENURE_EPOCHS) > epoch {
            return Err(Error::Invalid("this wallet enrolled too recently".into()));
        }
        if p.tip_epoch >= epoch {
            return Err(Error::Invalid("this wallet already attested in this epoch".into()));
        }
        if *checkpoint != self.epoch_checkpoint() {
            return Err(Error::Invalid("the attestation names another chain".into()));
        }
        if !self.is_drawn(&id, p) {
            return Err(Error::Invalid("this wallet was not drawn for this epoch".into()));
        }
        if !leads_to(reveal, epoch - p.tip_epoch, &p.tip) {
            return Err(Error::BadSignature);
        }
        Ok((p.address, StakeOp::Attest { id, epoch, reveal: *reveal }))
    }

    /// How many more wallets `witness` may enrol in this epoch.
    pub fn join_quota_left(&self, witness: &[u8; 32]) -> u64 {
        let total: u128 = self.committee.iter().map(|m| m.weight as u128).sum();
        let Some(m) = self.committee.iter().find(|m| m.id == *witness) else { return 0 };
        if self.validators.get(witness).map(|v| v.jailed).unwrap_or(true) {
            return 0;
        }
        let quota = (consensus::JOINS_PER_EPOCH as u128 * m.weight as u128 / total.max(1)).max(1) as u64;
        quota.saturating_sub(self.joins.get(witness).copied().unwrap_or(0))
    }

    /// A batch of enrolments, signed by a validator in office. Wallets that are already enrolled are
    /// skipped, so a wallet that asked two validators does not spoil either batch, but a batch must
    /// add at least one: a copy of an old one cannot eat the quota.
    fn validate_join(&self, tx: &Tx, witness: [u8; 32], epoch: u64, entries: &[crate::tx::JoinEntry], sig: &[u8]) -> Result<(Address, StakeOp)> {
        if epoch != self.epoch {
            return Err(Error::Invalid("enrolment for another epoch".into()));
        }
        if entries.is_empty() || entries.len() > consensus::MAX_JOINS_PER_TX {
            return Err(Error::Invalid("an enrolment batch has the wrong size".into()));
        }
        let v = self.validators.get(&witness).ok_or(Error::Invalid("enrolment by an unknown validator".into()))?;
        let mut seen = BTreeSet::new();
        let mut fresh = Vec::new();
        for e in entries {
            if e.address.network != self.network {
                return Err(Error::UnknownNetwork(e.address.network));
            }
            let id = participant_id(&e.address, &e.tip);
            if !seen.insert(id) {
                return Err(Error::Invalid("a wallet is listed twice in one enrolment batch".into()));
            }
            if !self.participants.contains_key(&id) {
                fresh.push(e.clone());
            }
        }
        if fresh.is_empty() {
            return Err(Error::Invalid("every wallet in this batch is already enrolled".into()));
        }
        // The basic pool pays every enrolled wallet the same flat share. One payee address may
        // therefore name at most MAX_PARTICIPANTS_PER_PAYEE enrolled wallets: without the limit
        // one address could multiply its share with many ids.
        let mut per_payee: BTreeMap<Address, u64> = BTreeMap::new();
        for e in &fresh {
            let n = per_payee.entry(e.address).or_insert_with(|| self.payee_count(&e.address));
            *n += 1;
            if *n > consensus::MAX_PARTICIPANTS_PER_PAYEE {
                return Err(Error::Invalid(format!(
                    "at most {} enrolled wallets may name one address",
                    consensus::MAX_PARTICIPANTS_PER_PAYEE
                )));
            }
        }
        if fresh.len() as u64 > self.join_quota_left(&witness) {
            return Err(Error::Invalid("this validator has used its enrolments for this epoch".into()));
        }
        let msg = crate::tx::signing_message(&tx.txid());
        if !verify_with(&v.pubkey, crate::CTX_ATTEST, &msg, sig) {
            return Err(Error::BadSignature);
        }
        Ok((v.reward_address, StakeOp::Join { witness, entries: fresh }))
    }

    /// An epoch STARK claiming its bounty: no inputs, outputs, keys or fee. Valid when the bounty
    /// is open, the claim joins exactly the bounty's two headers on this chain, the head start
    /// of the prover of the day is respected, and the receipt verifies (through the verifier the
    /// node installed with `epoch_proof::set_proof_verifier`).
    fn validate_proof(&self, tx: &Tx, now_ms: u64) -> Result<SpendPlan> {
        let (claim, receipt) = match &tx.action {
            Some(Action::EpochProof { claim, receipt }) => (claim, receipt),
            _ => return Err(Error::Invalid("a prove transaction carries an epoch proof".into())),
        };
        if !tx.inputs.is_empty() || !tx.outputs.is_empty() || !tx.keys.is_empty() || !tx.spend_sig.is_empty() || tx.recovery_sig.is_some() || tx.fee != Amount::ZERO || tx.fee_source != FeeSource::Liquid {
            return Err(Error::Invalid("a proof claim has no inputs, no outputs and no fee".into()));
        }
        if tx.size() > consensus::MAX_TX_BYTES {
            return Err(Error::Invalid("transaction too large".into()));
        }
        let bounty = self.prover_bounties.get(&claim.epoch).ok_or(Error::Invalid("no open bounty for this epoch".into()))?;
        if claim.statement_version != crate::epoch_proof::STATEMENT_VERSION
            || claim.network != self.network
            || claim.genesis_hash != self.genesis_hash
            || claim.start_header != bounty.start_header
            || claim.end_header != bounty.end_header
        {
            return Err(Error::Invalid("the proof does not join this epoch's headers".into()));
        }
        if !self.accepts_run(claim, now_ms) {
            return Err(Error::Invalid("the proof does not extend the chain's proof".into()));
        }
        if claim.reward_to.network != self.network {
            return Err(Error::UnknownNetwork(claim.reward_to.network));
        }
        if let Some(d) = bounty.designated {
            if claim.reward_to != d && now_ms < bounty.opened_ms.saturating_add(consensus::PROVER_HEAD_START_MS) {
                return Err(Error::Invalid("the prover of the day still has its head start".into()));
            }
        }
        let images: Vec<[u32; 8]> = self.proof_images.iter().copied().collect();
        // On the main network the accepted programs come from the chain's own record, never from
        // the verifier's compiled-in default (WOK-10).
        if self.network == crate::NETWORK_MAIN && images.is_empty() {
            return Err(Error::Invalid("this chain lists no accepted epoch-proof program".into()));
        }
        crate::epoch_proof::verify_with_installed(claim, receipt, &images)?;
        Ok(SpendPlan {
            sender: claim.reward_to,
            spends: Vec::new(),
            created: Vec::new(),
            freeze: Vec::new(),
            policy_updates: Vec::new(),
            stake_op: Some(StakeOp::ProofReward {
                epoch: claim.epoch,
                to: claim.reward_to,
                proven_from: claim.proven_from,
                origin: claim.origin,
            }),
            fee: Amount::ZERO,
            fee_from_reserve: Amount::ZERO,
            fee_from_stake: None,
            input_total: Amount::ZERO,
            output_total: Amount::ZERO,
            nft_ops: Vec::new(),
        })
    }

    /// Does a proof with this claim extend the chain's run of proved epochs, or start a new one
    /// where that is allowed?
    pub fn accepts_run(&self, claim: &crate::epoch_proof::EpochClaim, now_ms: u64) -> bool {
        let run = &self.proof_run;
        if claim.proven_from == run.from && claim.origin == run.origin {
            return true;
        }
        claim.proven_from == claim.epoch && claim.origin == claim.start_header && self.may_restart_proofs(claim.epoch, now_ms)
    }

    /// May the proof of `epoch` stand alone and start a new run? Only when the run is stuck: the
    /// epoch it needs next has had an open bounty for `PROOF_RESTART_MS` and is still unproved, or
    /// the bounty expired with the epoch's bodies. The epochs skipped stay covered by their
    /// checkpoints' certificates alone.
    pub fn may_restart_proofs(&self, epoch: u64, now_ms: u64) -> bool {
        let next = self.proof_run.next;
        epoch >= next
            && epoch > 0
            && next < self.epoch
            && match self.prover_bounties.get(&next) {
                Some(b) => now_ms >= b.opened_ms.saturating_add(consensus::PROOF_RESTART_MS),
                // Not open: expired, or its first block has not come yet.
                None => next + 1 < self.epoch || self.epoch_first_block != Hash32::ZERO,
            }
    }

    /// Open the bounty of the epoch closed by `closing_header` (called at the first block of
    /// every epoch, with the closed epoch's number `closed_epoch`; nothing for genesis), and
    /// remember the new epoch's opening header.
    pub fn open_prover_bounty(&mut self, current_epoch: u64, closing_header: Hash32, now_ms: u64) {
        if current_epoch > 0 {
            let closed = current_epoch - 1;
            // Set by the first block of every epoch, the genesis epoch's included.
            let start = self.epoch_opening;
            // Drawn among volunteers that still hold the minimum stake. The draw mixes the digest
            // of the header that just closed the epoch (not known before that block exists, so
            // the result cannot be predicted or steered, WOK-40) and is weighted by stake (so
            // splitting one stake over several addresses gains nothing).
            let drawable: Vec<(Address, u64)> = self
                .provers
                .iter()
                .filter(|a| self.stake_of(a) >= MIN_PROVER_STAKE)
                .map(|a| (*a, self.stake_of(a).0))
                .collect();
            let designated = if drawable.is_empty() {
                None
            } else {
                let t = Hash32::tagged(b"wok/prover-of-the-day/v2", &[&self.epoch_seed.0, &closed.to_le_bytes(), &closing_header.0]);
                let total: u128 = drawable.iter().map(|(_, s)| *s as u128).sum();
                let mut pick = (u64::from_le_bytes(t.0[..8].try_into().expect("8 bytes")) as u128 * total) >> 64;
                let mut chosen = drawable[drawable.len() - 1].0;
                for (a, s) in &drawable {
                    if pick < *s as u128 {
                        chosen = *a;
                        break;
                    }
                    pick -= *s as u128;
                }
                Some(chosen)
            };
            let amount = std::mem::replace(&mut self.prover_pool, Amount::ZERO);
            self.prover_bounties.insert(closed, ProverBounty { amount, start_header: start, end_header: closing_header, opened_ms: now_ms, designated });
        } else {
            // The chain's first block: the header before it is the genesis header.
            self.proof_run.origin = closing_header;
        }
        self.epoch_opening = closing_header;
    }

    /// A bounty nobody claimed before the closed epoch's bodies are deleted can no longer be
    /// earned: it goes to the reserve, and a prover of the day that never delivered leaves the
    /// draw.
    pub fn expire_prover_bounties(&mut self, now_ms: u64) {
        let window = BODY_RETENTION_SECS * 1_000;
        let expired: Vec<u64> = self.prover_bounties.iter().filter(|(_, b)| now_ms >= b.opened_ms.saturating_add(window)).map(|(e, _)| *e).collect();
        for e in expired {
            if let Some(b) = self.prover_bounties.remove(&e) {
                self.reserve = Amount(self.reserve.0.saturating_add(b.amount.0));
                if let Some(d) = b.designated {
                    self.provers.remove(&d);
                }
            }
        }
    }

    /// What an address has bonded, over all validators.
    pub fn stake_of(&self, address: &Address) -> Amount {
        self.stakes.get(address).map(|s| s.amount).unwrap_or(Amount::ZERO)
    }

    /// May `sender` (whose record is `rec`) take `amount` out of its delegation to `validator`?
    fn check_unstake(&self, sender: &Address, rec: &Stake, validator: &[u8; 32], amount: Amount, now_ms: u64) -> Result<()> {
        let held = rec.delegations.get(validator).copied().unwrap_or(Amount::ZERO);
        if held == Amount::ZERO {
            return Err(Error::Invalid("nothing staked with this validator".into()));
        }
        if amount == Amount::ZERO || amount > held {
            return Err(Error::Invalid("unstake amount out of range".into()));
        }
        if amount < held && amount < MIN_UNSTAKE {
            return Err(Error::Invalid(format!("a partial unstake is at least {MIN_UNSTAKE}")));
        }
        if rec.unbonding.len() >= MAX_UNBONDING_ENTRIES {
            return Err(Error::Invalid("too many unstakes are waiting; one must finish its 30 days first".into()));
        }
        if held.0 - amount.0 < rec.locked(validator, now_ms).0 {
            return Err(Error::Invalid("this stake is vesting: only the released part can be unstaked".into()));
        }
        // An operator may not leave its own validator under the minimum bond while still bonded:
        // it either keeps the bond or unstakes all of it.
        self.check_self_bond(sender, validator, amount)?;
        // Nor may the last eligible validator unstake itself out of eligibility: the next epoch
        // would have no committee and every later block would be refused, halting the chain for
        // good with no recovery transaction (WOK-14). This mirrors the slashing guard.
        if self.unstake_leaves_no_eligible_validator(sender, validator, amount) {
            return Err(Error::Invalid("the last eligible validator cannot unstake its bond: no validator would be left for the next epoch".into()));
        }
        if self.network == crate::NETWORK_MAIN && self.validators.get(validator).is_some_and(|v| {
            v.operator == *sender && !v.jailed && v.self_bond >= MIN_VALIDATOR_BOND && amount >= v.self_bond
        }) {
            self.check_exit_power(validator)?;
        }
        Ok(())
    }

    /// Project the actual voting committee after an operator withdraws. Another
    /// key of the same operator cannot count as independent replacement power.
    /// Forced expulsion is handled separately and is never vetoed by this rule.
    fn check_exit_power(&self, leaving: &[u8; 32]) -> Result<()> {
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        enum Operator<'a> {
            Declared(&'a str),
            Account(Address),
        }
        let declared: BTreeMap<_, _> = self.validators.values().filter_map(|v| {
            let name = crate::genesis::launch::operator_name(v.entity.as_ref()?);
            Some((v.operator, name))
        }).collect();
        let mut groups = BTreeMap::<_, u128>::new();
        let mut total = 0u128;
        for (v, _) in self.ranked_committee(Some(leaving)) {
            let operator = match declared.get(&v.operator) {
                Some(name) => Operator::Declared(name),
                None => Operator::Account(v.operator),
            };
            total += v.stake.0 as u128;
            *groups.entry(operator).or_default() += v.stake.0 as u128;
        }
        if total == 0 || groups.values().any(|power| !consensus::has_quorum(total - power, total)) {
            return Err(Error::Invalid("insufficient replacement voting power: one operator offline would stop finality".into()));
        }
        Ok(())
    }

    /// Would taking `amount` out of `sender`'s delegation to `validator` leave the chain with no
    /// eligible validator at all?
    fn unstake_leaves_no_eligible_validator(&self, sender: &Address, validator: &[u8; 32], amount: Amount) -> bool {
        let eligible = self.eligible();
        if eligible.len() != 1 || eligible[0].id != *validator {
            return false;
        }
        let v = eligible[0];
        let new_stake = v.stake.0.saturating_sub(amount.0);
        let new_self = if v.operator == *sender { v.self_bond.0.saturating_sub(amount.0) } else { v.self_bond.0 };
        !(new_self >= MIN_VALIDATOR_BOND.0 && new_stake > 0)
    }

    /// May `sender` move `amount` of its participation stake into a delegation to `validator`?
    fn check_activate(&self, sender: &Address, validator: &[u8; 32], amount: Amount) -> Result<()> {
        let held = self.stakes.get(sender).and_then(|r| r.delegations.get(&PARTICIPATION)).copied().unwrap_or(Amount::ZERO);
        if amount > held || (amount < MIN_UNSTAKE && amount < held) || amount == Amount::ZERO {
            return Err(Error::Invalid("amount out of range of the participation stake".into()));
        }
        match self.validators.get(validator) {
            None => Err(Error::Invalid("unknown validator".into())),
            Some(v) if v.jailed => Err(Error::Invalid("this validator was jailed for equivocation".into())),
            Some(_) => Ok(()),
        }
    }

    /// Refuse to take `amount` from an operator's self-bond if that leaves it above zero but under
    /// the eligibility minimum.
    fn check_self_bond(&self, sender: &Address, validator: &[u8; 32], amount: Amount) -> Result<()> {
        if let Some(v) = self.validators.get(validator) {
            let rest = v.self_bond.0.saturating_sub(amount.0);
            if v.operator == *sender && v.self_bond >= MIN_VALIDATOR_BOND && rest > 0 && rest < MIN_VALIDATOR_BOND.0 {
                return Err(Error::Invalid(format!(
                    "a validator's self-bond must stay at least {MIN_VALIDATOR_BOND} or go to zero"
                )));
            }
        }
        Ok(())
    }

    /// True when a stake-paid fee can come out of `sender`'s delegation to `validator`.
    pub fn stake_can_pay(&self, sender: &Address, validator: &[u8; 32], fee: Amount) -> bool {
        let held = self.stakes.get(sender).and_then(|r| r.delegations.get(validator)).copied().unwrap_or(Amount::ZERO);
        held > fee && self.check_self_bond(sender, validator, fee).is_ok()
    }

    fn check_prover_opt_in(&self, sender: &Address, on: bool) -> Result<()> {
        if self.provers.contains(sender) == on {
            return Err(Error::Invalid("prover opt-in is already set this way".into()));
        }
        if on && self.stake_of(sender) < MIN_PROVER_STAKE {
            return Err(Error::Invalid(format!("a prover needs at least {MIN_PROVER_STAKE} staked")));
        }
        Ok(())
    }

    /// A staking action whose fee is paid out of the sender's stake (`Action::FromStake`): the
    /// way out for an address whose coins are all bonded.
    fn validate_from_stake(&self, tx: &Tx, height: u64, now_ms: u64, msg: &[u8]) -> Result<SpendPlan> {
        let Some(Action::FromStake { address, nonce, fee_from, action }) = &tx.action else {
            return Err(Error::Invalid("not a stake-paid action".into()));
        };
        if tx.kind != TxKind::Delegate {
            return Err(Error::Invalid("a stake-paid action is a delegate transaction".into()));
        }
        if !tx.outputs.is_empty() || tx.keys.len() != 1 {
            return Err(Error::Invalid("a stake-paid action has one key and no outputs".into()));
        }
        if address.network != self.network {
            return Err(Error::UnknownNetwork(address.network));
        }
        let bundle = &tx.keys[0];
        if bundle.address(self.network, address.kind) != *address {
            return Err(Error::KeyMismatch);
        }
        let rec = self.stakes.get(address).ok_or(Error::Invalid("nothing staked".into()))?;
        if rec.nonce != *nonce {
            return Err(Error::Invalid(format!("this action carries counter {nonce}, the address is at {}", rec.nonce)));
        }
        Self::check_spend(bundle, msg, &tx.spend_sig)?;
        let mut policy = self.policy(address);
        policy.roll(now_ms);
        let policy_recent = policy.policy_change_ms != 0
            && now_ms.saturating_sub(policy.policy_change_ms) < COOLOFF_SECS * 1_000;
        match &tx.recovery_sig {
            Some(rs) => Self::check_recovery(bundle, msg, rs)?,
            None if policy.frozen || policy_recent => return Err(Error::KeyFrozen),
            None => {}
        }
        let min_fee = consensus::fee_for(Amount::ZERO, tx.size(), false);
        if tx.fee < min_fee {
            return Err(Error::FeeTooLow);
        }
        // A stake-paid fee is capped like every other fee (WOK-06).
        if tx.fee > consensus::max_fee(min_fee) {
            return Err(Error::FeeTooHigh);
        }
        let held = rec.delegations.get(fee_from).copied().unwrap_or(Amount::ZERO);
        if held <= tx.fee {
            return Err(Error::Invalid("the delegation cannot cover the fee".into()));
        }
        // A fee paid from stake may not eat into a vesting lock (WOK-05): a locked delegation can
        // only shrink by its released, unstakable part.
        if held.0.saturating_sub(tx.fee.0) < rec.locked(fee_from, now_ms).0 {
            return Err(Error::Invalid("this stake is vesting: the fee cannot come out of locked stake".into()));
        }
        let from_reserve = tx.fee_source == FeeSource::Reserve;
        if from_reserve {
            // An operator bonded at the minimum has nothing to pay a fee with: taking it from the
            // bond would end the validator. Turning restaking off is what gives it liquid coins,
            // so that one step is on the reserve, at the minimum fee.
            if !matches!(action, StakeAction::SetCompound { on: false }) {
                return Err(Error::ReserveRefused("the reserve pays only to turn restaking off".into()));
            }
            if rec.delegations.keys().any(|v| self.stake_can_pay(address, v, tx.fee)) {
                return Err(Error::ReserveRefused("this address can pay the fee from its stake".into()));
            }
            // Twice the fee: the ordinary form is a little larger than this one.
            let liquid: u64 = self.spendable_of(address, now_ms).iter().map(|u| u.output.amount.0).sum();
            if liquid >= tx.fee.0 * 2 {
                return Err(Error::ReserveRefused("this address can pay the fee from its liquid coins".into()));
            }
            if tx.fee > min_fee {
                return Err(Error::ReserveRefused("the reserve pays the minimum fee only".into()));
            }
            self.check_reserve(tx.fee, height, now_ms)?;
        }
        if !from_reserve {
            // The part of the fee above the minimum counts against the rolling global cap, like
            // for any payment; an honest stake-paid fee is the minimum and adds nothing (WOK-06).
            policy.spent.add_global(now_ms, Amount(tx.fee.0 - min_fee.0));
            if policy.spent_global(now_ms) > policy.global_cap.0 {
                return Err(Error::GlobalCap);
            }
        }
        let stake_op = match action {
            StakeAction::Unstake { validator } if validator == fee_from => {
                self.check_unstake(address, rec, validator, held, now_ms)?;
                StakeOp::Unstake { validator: *validator, amount: Amount(held.0 - tx.fee.0) }
            }
            StakeAction::UnstakePart { validator, amount } if validator == fee_from => {
                if *amount <= tx.fee {
                    return Err(Error::Invalid("unstake amount out of range".into()));
                }
                self.check_unstake(address, rec, validator, *amount, now_ms)?;
                StakeOp::Unstake { validator: *validator, amount: Amount(amount.0 - tx.fee.0) }
            }
            StakeAction::Activate { validator, amount } if *fee_from == PARTICIPATION => {
                if *amount <= tx.fee {
                    return Err(Error::Invalid("the amount does not cover the fee".into()));
                }
                self.check_activate(address, validator, *amount)?;
                StakeOp::Activate { validator: *validator, amount: Amount(amount.0 - tx.fee.0) }
            }
            StakeAction::SetCompound { on } => {
                if rec.compound() == *on {
                    return Err(Error::Invalid("restaking is already set this way".into()));
                }
                if !from_reserve {
                    self.check_self_bond(address, fee_from, tx.fee)?;
                }
                StakeOp::SetCompound(*on)
            }
            StakeAction::ProverOptIn { on } => {
                self.check_prover_opt_in(address, *on)?;
                self.check_self_bond(address, fee_from, tx.fee)?;
                StakeOp::ProverOptIn(*on)
            }
            _ => return Err(Error::Invalid("this action cannot be paid from stake".into())),
        };
        Ok(SpendPlan {
            sender: *address,
            spends: Vec::new(),
            created: Vec::new(),
            freeze: Vec::new(),
            policy_updates: vec![(*address, policy)],
            stake_op: Some(stake_op),
            fee: tx.fee,
            fee_from_reserve: if from_reserve { tx.fee } else { Amount::ZERO },
            fee_from_stake: if from_reserve { None } else { Some(*fee_from) },
            input_total: Amount::ZERO,
            output_total: Amount::ZERO,
            nft_ops: Vec::new(),
        })
    }

    /// Take a stake-paid fee out of `sender`'s delegation to `validator`.
    fn charge_stake_fee(&mut self, sender: Address, validator: &[u8; 32], fee: Amount) -> Result<()> {
        let mut rec = self.stakes.get(&sender).cloned().ok_or(Error::Invalid("nothing staked".into()))?;
        let d = rec.delegations.get_mut(validator).ok_or(Error::Invalid("nothing staked".into()))?;
        *d = d.checked_sub(fee)?;
        rec.amount = rec.amount.checked_sub(fee)?;
        self.put_stake(sender, rec);
        if *validator == PARTICIPATION {
            self.participation_stake = self.participation_stake.checked_sub(fee)?;
        }
        if let Some(mut v) = self.validators.get(validator).cloned() {
            v.stake = v.stake.checked_sub(fee)?;
            if v.operator == sender {
                v.self_bond = Amount(v.self_bond.0.saturating_sub(fee.0));
            }
            self.put_validator(v);
        }
        Ok(())
    }

    /// A pre-signed `Freeze` with no inputs, broadcast by a watchtower. Its fee comes from the
    /// reserve; it is refused for an address that is already frozen, so it cannot be replayed.
    /// The address must hold something worth protecting: freezes of empty, freshly generated
    /// addresses cost the caller nothing and drained the reserve's block and day allowances (WOK-16).
    fn validate_inputless_freeze(&self, tx: &Tx, height: u64, now_ms: u64, msg: &[u8]) -> Result<SpendPlan> {
        let (address, key_ref, sig) = match (&tx.kind, &tx.action) {
            (TxKind::Policy, Some(Action::Freeze { address, key_ref, sig })) => (*address, *key_ref, sig.clone()),
            _ => return Err(Error::Invalid("a transaction needs at least one input".into())),
        };
        if !tx.outputs.is_empty() || !tx.spend_sig.is_empty() || tx.recovery_sig.is_some() {
            return Err(Error::Invalid("an input-less freeze has no outputs, and its signature is in the action".into()));
        }
        self.check_action_proof(tx, &address, key_ref, &sig, msg)?;
        if self.policies.get(&address).map(|p| p.frozen).unwrap_or(false) {
            return Err(Error::Invalid("this address is already frozen".into()));
        }
        let (liquid, locked) = self.balance_at(&address, now_ms);
        let holding = liquid.0.saturating_add(locked.0).saturating_add(self.stake_of(&address).0);
        if holding < consensus::MIN_FREEZE_VALUE.0 {
            return Err(Error::ReserveRefused(format!(
                "the reserve does not pay to freeze an address holding less than {}",
                consensus::MIN_FREEZE_VALUE
            )));
        }
        if tx.fee_source != FeeSource::Reserve {
            return Err(Error::Invalid("an input-less freeze is paid by the reserve".into()));
        }
        let size = tx.size();
        let min_fee = consensus::fee_for(Amount::ZERO, size, false);
        if tx.fee < min_fee {
            return Err(Error::FeeTooLow);
        }
        if tx.fee > min_fee {
            return Err(Error::ReserveRefused("the reserve pays the minimum fee only".into()));
        }
        self.check_reserve(tx.fee, height, now_ms)?;
        Ok(SpendPlan {
            sender: address,
            spends: Vec::new(),
            created: Vec::new(),
            freeze: vec![address],
            policy_updates: Vec::new(),
            stake_op: None,
            fee: tx.fee,
            fee_from_reserve: tx.fee,
            fee_from_stake: None,
            input_total: Amount::ZERO,
            output_total: Amount::ZERO,
            nft_ops: Vec::new(),
        })
    }

    /// The reserve's three caps: per transaction, per block, per day (1 % of the balance at the
    /// first draw of the day, so it lasts at least 100 days of abuse).
    pub fn check_reserve(&self, fee: Amount, height: u64, now_ms: u64) -> Result<()> {
        if fee > consensus::RESERVE_MAX_FEE_PER_TX {
            return Err(Error::ReserveRefused("fee above the per-transaction reserve cap".into()));
        }
        if self.reserve < fee {
            return Err(Error::ReserveRefused("the reserve cannot cover this fee".into()));
        }
        if self.reserve_block_height == height && self.reserve_block_count >= consensus::RESERVE_MAX_TXS_PER_BLOCK {
            return Err(Error::ReserveRefused("the per-block reserve allowance is used up".into()));
        }
        let day = now_ms / DAY_MS;
        let (base, spent) = if day == self.reserve_day {
            (self.reserve_day_base, self.reserve_spent_today)
        } else {
            (self.reserve, Amount::ZERO)
        };
        let allowance = (base.0 as u128 * consensus::RESERVE_DAILY_BPS as u128 / 10_000) as u64;
        if spent.0.saturating_add(fee.0) > allowance {
            return Err(Error::ReserveRefused("the daily reserve allowance is used up".into()));
        }
        Ok(())
    }

    /// Apply a plan that `validate` produced on this state. Every lookup is checked before the
    /// first mutation, so the state is either left untouched or fully updated: a plan from
    /// `validate` applies without an error, and anything else is refused up front.
    pub fn apply(&mut self, tx: &Tx, plan: &SpendPlan, height: u64, now_ms: u64) -> Result<()> {
        for op in &plan.spends {
            if !self.utxos.contains_key(op) {
                return Err(Error::UtxoNotFound(0));
            }
        }
        for u in &plan.created {
            if self.utxos.contains_key(&u.outpoint) {
                return Err(Error::Invalid("output id collision".into()));
            }
        }
        if let Some(validator) = &plan.fee_from_stake {
            let held = self.stakes.get(&plan.sender).and_then(|s| s.delegations.get(validator)).copied().unwrap_or(Amount::ZERO);
            if held <= plan.fee {
                return Err(Error::Invalid("the delegation cannot cover the fee".into()));
            }
        }
        if matches!(tx.action, Some(Action::FromStake { .. })) && plan.stake_op.is_some() && !self.stakes.contains_key(&plan.sender) {
            return Err(Error::Invalid("nothing staked".into()));
        }
        match &plan.stake_op {
            Some(StakeOp::Register { validator }) => {
                if self.validators.contains_key(&validator.id) {
                    return Err(Error::Invalid("this validator key is already registered".into()));
                }
            }
            Some(StakeOp::Stake { validator, .. }) => {
                if !self.validators.contains_key(validator) {
                    return Err(Error::Invalid("unknown validator".into()));
                }
            }
            Some(StakeOp::Unstake { validator, amount }) => {
                let held = self.stakes.get(&plan.sender).and_then(|s| s.delegations.get(validator)).copied().unwrap_or(Amount::ZERO);
                if *amount > held {
                    return Err(Error::Invalid("unstake amount out of range".into()));
                }
            }
            Some(StakeOp::Activate { validator, amount }) => {
                let held = self.stakes.get(&plan.sender).and_then(|s| s.delegations.get(&PARTICIPATION)).copied().unwrap_or(Amount::ZERO);
                if *amount > held || !self.validators.contains_key(validator) {
                    return Err(Error::Invalid("amount out of range of the participation stake".into()));
                }
            }
            Some(StakeOp::ProofReward { epoch, .. }) => {
                if !self.prover_bounties.contains_key(epoch) {
                    return Err(Error::Invalid("bounty already paid".into()));
                }
            }
            _ => {}
        }
        for op in &plan.spends {
            if self.drop_utxo(op).is_none() {
                return Err(Error::UtxoNotFound(0));
            }
        }
        for u in &plan.created {
            if self.utxos.contains_key(&u.outpoint) {
                return Err(Error::Invalid("output id collision".into()));
            }
            self.put_utxo(u.clone());
        }
        for (addr, p) in &plan.policy_updates {
            self.put_policy(*addr, p.clone());
        }
        for addr in &plan.freeze {
            self.revoke_listings(*addr);
            let threshold = self.escrow_threshold;
            let mut entry = self.policies.get(addr).cloned().unwrap_or_else(|| KeyPolicy::fresh_for(threshold));
            entry.frozen = true;
            self.put_policy(*addr, entry);
        }
        if let Some(validator) = &plan.fee_from_stake {
            self.charge_stake_fee(plan.sender, validator, plan.fee)?;
        }
        // A stake-paid action raises its address's counter, so a copy is refused. Only a plan that
        // really is one (validation gives it a stake operation) may raise it: a transfer with a
        // stray action must change nothing.
        if matches!(tx.action, Some(Action::FromStake { .. })) && plan.stake_op.is_some() {
            let mut rec = self.stakes.get(&plan.sender).cloned().ok_or(Error::Invalid("nothing staked".into()))?;
            rec.nonce += 1;
            self.put_stake(plan.sender, rec);
        }
        let txid = tx.txid();
        if let Some(op) = &plan.stake_op {
            self.apply_stake_op(plan.sender, op, height, now_ms, &txid)?;
        }
        if !plan.nft_ops.is_empty() {
            self.apply_nft(&plan.nft_ops, height, now_ms)?;
        }
        if tx.kind == TxKind::Attest {
            // Nothing here is a payment: a basic reward that was credited has its own record.
            return Ok(());
        }
        if let Some(StakeOp::ProofReward { epoch, to, proven_from, origin }) = &plan.stake_op {
            let bounty = self.prover_bounties.remove(epoch).ok_or(Error::Invalid("bounty already paid".into()))?;
            let next = self.proof_run.next.max(epoch + 1);
            self.proof_run = ProofRun { from: *proven_from, origin: *origin, next };
            if let Some(d) = bounty.designated {
                if d != *to {
                    // The prover of the day let its head start pass: it leaves the draw.
                    self.provers.remove(&d);
                }
            }
            if bounty.amount.0 > 0 {
                let op = OutPoint { txid, index: 0 };
                self.put_utxo(Utxo { outpoint: op, output: Output::immediate(*to, bounty.amount), created_height: height, created_ms: now_ms });
            }
            self.records.insert(
                txid,
                TxRecord {
                    txid,
                    height,
                    payments: Vec::new(),
                    kind: TxKind::Prove,
                    amount: bounty.amount,
                    fee: Amount::ZERO,
                    fee_payer: None,
                    fee_source: FeeSource::Liquid,
                    time_ms: now_ms,
                    status: TxStatus::Confirmed,
                    from: None,
                    to: Some(*to),
                    memo: None,
                    memo_kem: None,
                    class: RecordClass::ProverFee,
                    unlock_ms: None,
                    related: None,
                    restaked: false,
                },
            );
            return Ok(());
        }
        let amount = match (&tx.kind, &plan.stake_op) {
            (TxKind::Transfer, _) | (TxKind::Nft, _) => Amount(tx.paid_out(&plan.sender)),
            (_, Some(StakeOp::Stake { amount, .. })) | (_, Some(StakeOp::Unstake { amount, .. })) | (_, Some(StakeOp::Activate { amount, .. })) => *amount,
            (_, Some(StakeOp::Register { validator })) => validator.stake,
            // A settings change moves no value; its only output is change.
            (_, Some(StakeOp::SetCompound(_)))
            | (_, Some(StakeOp::ProverOptIn(_)))
            | (_, Some(StakeOp::Admit { .. }))
            | (_, Some(StakeOp::OpenRegistration)) => Amount::ZERO,
            _ => plan.output_total,
        };
        // An unstake is recorded from the validator back to the sender, so a wallet shows it as
        // coming in (into the 30-day unbonding), not as a payment out.
        let unstake_from = match &plan.stake_op {
            Some(StakeOp::Unstake { validator, .. }) => self.validators.get(validator).map(|v| v.operator),
            _ => None,
        };
        let to = match &plan.stake_op {
            Some(StakeOp::Stake { validator, .. }) | Some(StakeOp::Activate { validator, .. }) => self.validators.get(validator).map(|v| v.operator),
            Some(StakeOp::Unstake { .. }) | Some(StakeOp::SetCompound(_)) | Some(StakeOp::ProverOptIn(_)) => Some(plan.sender),
            _ => tx.outputs.iter().find(|o| o.address != plan.sender).or(tx.outputs.first()).map(|o| o.address),
        };
        let unlock_ms = plan.created.iter().find_map(|u| match u.output.release {
            Release::Escrowed { unlock_time_ms } => Some(unlock_time_ms),
            _ => None,
        });
        let mut related = None;
        if tx.kind == TxKind::Reclaim {
            for op in &plan.spends {
                if let Some(original) = self.records.get_mut(&op.txid) {
                    if original.payments.is_empty() {
                        original.status = TxStatus::Reclaimed;
                        original.related = Some(txid);
                    } else if let Some(p) = original.payments.iter_mut().find(|p| p.index == op.index) {
                        p.reclaimed_by = Some(txid);
                        original.summarize_payments();
                    }
                    related.get_or_insert(op.txid);
                }
            }
            related.get_or_insert_with(|| plan.spends.first().map(|o| o.txid).unwrap_or(Hash32::ZERO));
        }
        // Memos live only in signed outputs. The chain assigns the common escrow
        // deadline during validation and strips memos from the spendable UTXOs.
        let mut payments = if matches!(tx.kind, TxKind::Transfer | TxKind::Nft) {
            Payment::from_outputs(&tx.outputs, plan.sender)
        } else {
            Vec::new()
        };
        if let Some(unlock_time_ms) = unlock_ms {
            for p in &mut payments {
                if p.output.release.is_escrowed() {
                    p.output.release = Release::Escrowed { unlock_time_ms };
                }
            }
        }
        let mut record = TxRecord {
            txid,
            height,
            payments,
            kind: tx.kind,
            amount,
            fee: plan.fee,
            fee_payer: (plan.fee_from_reserve == Amount::ZERO).then_some(plan.sender),
            fee_source: tx.fee_source,
            time_ms: now_ms,
            status: TxStatus::Confirmed,
            from: Some(unstake_from.unwrap_or(plan.sender)),
            to,
            memo: tx.outputs.iter().find_map(|o| o.memo.clone()),
            memo_kem: tx.outputs.iter().find_map(|o| o.memo_kem.clone()),
            class: RecordClass::Tx,
            unlock_ms,
            related,
            restaked: false,
        };
        record.summarize_payments();
        self.records.insert(txid, record);
        self.fees_paid = Amount(self.fees_paid.0.saturating_add(plan.fee.0));
        if plan.fee_from_reserve.0 > 0 {
            let day = now_ms / DAY_MS;
            if day != self.reserve_day {
                self.reserve_day = day;
                self.reserve_day_base = self.reserve;
                self.reserve_spent_today = Amount::ZERO;
            }
            if self.reserve_block_height != height {
                self.reserve_block_height = height;
                self.reserve_block_count = 0;
            }
            self.reserve = self.reserve.checked_sub(plan.fee_from_reserve)?;
            self.reserve_spent_today = Amount(self.reserve_spent_today.0.saturating_add(plan.fee_from_reserve.0));
            self.reserve_block_count += 1;
        }
        self.epoch_tx_count += 1;
        Ok(())
    }

    fn apply_stake_op(&mut self, sender: Address, op: &StakeOp, height: u64, now_ms: u64, txid: &Hash32) -> Result<()> {
        // Validators and stakes are copied out, changed, and written back through the helpers that
        // also update the commitment trees. In-place `get_mut` would leave the tree stale.
        match op {
            StakeOp::Stake { validator, amount } => {
                // Settle accrued delegator fees under the old share split before the new stake
                // joins: a delegator who joins just before the epoch boundary cannot claim the
                // fees earned before it, and one who leaves keeps what it earned.
                let settle_id = Hash32::tagged(b"wok/delegator-settle", &[validator, &txid.0]);
                self.settle_delegator_pool(validator, height, now_ms, settle_id)?;
                let mut v = self.validators.get(validator).cloned().ok_or(Error::Invalid("unknown validator".into()))?;
                v.stake = v.stake.checked_add(*amount)?;
                if v.operator == sender {
                    v.self_bond = v.self_bond.checked_add(*amount)?;
                }
                self.put_validator(v);
                let mut rec = self.stakes.get(&sender).cloned().unwrap_or_default();
                rec.amount = rec.amount.checked_add(*amount)?;
                let d = rec.delegations.entry(*validator).or_insert(Amount::ZERO);
                *d = d.checked_add(*amount)?;
                self.put_stake(sender, rec);
            }
            StakeOp::Register { validator } => {
                let id = validator.id;
                let amount = validator.stake;
                self.admitted.remove(&id);
                self.put_validator(validator.clone());
                let mut rec = self.stakes.get(&sender).cloned().unwrap_or_default();
                rec.amount = rec.amount.checked_add(amount)?;
                let d = rec.delegations.entry(id).or_insert(Amount::ZERO);
                *d = d.checked_add(amount)?;
                self.put_stake(sender, rec);
            }
            StakeOp::Unstake { validator, amount } => {
                // A full unstake takes everything, including delegator fees settled just before it.
                let full = self
                    .stakes
                    .get(&sender)
                    .and_then(|s| s.delegations.get(validator).copied())
                    .map(|h| h == *amount)
                    .unwrap_or(false);
                // Settle the pool before the leaving delegator's share disappears from the map.
                let settle_id = Hash32::tagged(b"wok/delegator-settle", &[validator, &txid.0]);
                self.settle_delegator_pool(validator, height, now_ms, settle_id)?;
                let mut rec = self.stakes.get(&sender).cloned().ok_or(Error::Invalid("nothing staked".into()))?;
                let held = rec.delegations.get(validator).copied().ok_or(Error::Invalid("nothing staked".into()))?;
                let amount = if full { held } else { *amount };
                let left = held.checked_sub(amount)?;
                if left == Amount::ZERO {
                    rec.delegations.remove(validator);
                    rec.locked_until.remove(validator);
                    rec.vesting.remove(validator);
                } else {
                    rec.delegations.insert(*validator, left);
                }
                rec.amount = rec.amount.checked_sub(amount)?;
                rec.unbonding.push(Unbonding { amount, unlock_ms: now_ms + UNBONDING_SECS * 1_000, validator: *validator });
                self.put_stake(sender, rec);
                if *validator == PARTICIPATION {
                    self.participation_stake = self.participation_stake.checked_sub(amount)?;
                }
                if let Some(mut v) = self.validators.get(validator).cloned() {
                    v.stake = Amount(v.stake.0.saturating_sub(amount.0));
                    if v.operator == sender {
                        v.self_bond = Amount(v.self_bond.0.saturating_sub(amount.0));
                    }
                    self.put_validator(v);
                }
            }
            StakeOp::SetCompound(on) => {
                let mut rec = self.stakes.get(&sender).cloned().unwrap_or_default();
                rec.liquid = !*on;
                self.put_stake(sender, rec);
            }
            StakeOp::Heartbeat { validator, epoch } => {
                if let Some(mut v) = self.validators.get(validator).cloned() {
                    v.active_epoch = *epoch;
                    self.put_validator(v);
                }
            }
            StakeOp::ProverOptIn(on) => {
                if *on {
                    self.provers.insert(sender);
                } else {
                    self.provers.remove(&sender);
                }
            }
            StakeOp::Admit { validator, on } => {
                if *on {
                    self.admitted.insert(*validator);
                } else {
                    self.admitted.remove(validator);
                }
            }
            StakeOp::OpenRegistration => self.open_registration(),
            StakeOp::Join { witness, entries } => {
                *self.joins.entry(*witness).or_default() += entries.len() as u64;
                for e in entries {
                    let mut p = Participant {
                        address: e.address,
                        since_epoch: self.epoch,
                        tip: e.tip,
                        tip_epoch: self.epoch,
                        unpaid: None,
                        owed: Amount::ZERO,
                        tickets: 0,
                    };
                    let id = participant_id(&e.address, &e.tip);
                    // Listed first, so that its level is taken with itself among those sharing the stake.
                    self.put_participant(id, p.clone());
                    p.tickets = self.level(&p.address);
                    self.tickets += p.tickets;
                    self.put_participant(id, p);
                }
            }
            StakeOp::Attest { id, epoch, reveal } => {
                let mut p = self.participants.get(id).cloned().ok_or(Error::Invalid("this wallet is not enrolled".into()))?;
                self.settle_participant(id, &mut p, false, height, now_ms)?;
                p.tip = *reveal;
                p.tip_epoch = *epoch;
                p.unpaid = Some(*epoch);
                let tickets = self.level(&p.address);
                self.tickets = self.tickets - p.tickets + tickets;
                p.tickets = tickets;
                self.attesters += 1;
                self.put_participant(*id, p);
            }
            StakeOp::Activate { validator, amount } => {
                let mut rec = self.stakes.get(&sender).cloned().ok_or(Error::Invalid("nothing staked".into()))?;
                let held = rec.delegations.get(&PARTICIPATION).copied().unwrap_or(Amount::ZERO);
                let left = held.checked_sub(*amount)?;
                if left == Amount::ZERO {
                    rec.delegations.remove(&PARTICIPATION);
                } else {
                    rec.delegations.insert(PARTICIPATION, left);
                }
                rec.amount = rec.amount.checked_sub(*amount)?;
                self.participation_stake = self.participation_stake.checked_sub(*amount)?;
                self.put_stake(sender, rec);
                self.apply_stake_op(sender, &StakeOp::Stake { validator: *validator, amount: *amount }, height, now_ms, txid)?;
            }
            // Paid in `apply`, which knows the transaction id for the output.
            StakeOp::ProofReward { .. } => {}
        }
        Ok(())
    }

    /// Apply one transaction atomically. Used by the mempool flush and by block application.
    pub fn apply_validated(&mut self, tx: &Tx, height: u64, now_ms: u64) -> Result<()> {
        let plan = self.validate(tx, height, now_ms)?;
        self.apply(tx, &plan, height, now_ms)
    }

    /// Credit a coinbase (the committee's part of the block's fees) to the committee, by weight.
    ///
    /// Each seat's share belongs to everyone bonded to it. The operator takes `commission_bps`
    /// of it plus the part earned by its own bond (the delegations held by the operator and the
    /// reward address), paid in the block. The delegators' part goes into the validator's
    /// delegator pool and is paid at the end of the epoch (`distribute_delegator_pools`).
    pub fn credit_fees(
        &mut self,
        coinbase: &Hash32,
        height: u64,
        now_ms: u64,
        shares: &[([u8; 32], u64)],
    ) -> Result<()> {
        for (i, (id, amount)) in shares.iter().enumerate() {
            if *amount == 0 {
                continue;
            }
            let v = self.validators.get(id).ok_or(Error::Invalid("fee split names a non-validator".into()))?.clone();
            let to = v.reward_address;
            let commission = (*amount as u128 * self.commission_bps.min(10_000) as u128 / 10_000) as u64;
            let rest = *amount - commission;
            let own = self.own_bond(&v);
            let total = v.stake.0.max(1);
            let own_part = (rest as u128 * own.min(total) as u128 / total as u128) as u64;
            let to_delegators = rest - own_part;
            let operator = commission + own_part;
            if to_delegators > 0 {
                let mut v = v.clone();
                v.delegator_pool = v.delegator_pool.checked_add(Amount(to_delegators))?;
                self.put_validator(v);
            }
            if operator > 0 {
                let op = OutPoint { txid: *coinbase, index: i as u32 };
                self.pay_reward(op, to, *id, Amount(operator), height, now_ms, RecordClass::Fee)?;
            }
        }
        Ok(())
    }

    /// Stake bonded to `v` by its own side: the operator's and the reward address's delegations.
    fn own_bond(&self, v: &Validator) -> u64 {
        let of = |a: &Address| self.stakes.get(a).and_then(|s| s.delegations.get(&v.id)).map(|d| d.0).unwrap_or(0);
        if v.operator == v.reward_address {
            of(&v.operator)
        } else {
            of(&v.operator).saturating_add(of(&v.reward_address))
        }
    }

    /// The outside delegations (not the operator's or the reward address's own) of each validator
    /// in `wanted`, in one pass over the stakes.
    fn outside_delegations(&self, wanted: &BTreeSet<[u8; 32]>) -> BTreeMap<[u8; 32], Vec<(Address, u64)>> {
        let mut out: BTreeMap<[u8; 32], Vec<(Address, u64)>> = BTreeMap::new();
        for (a, s) in &self.stakes {
            for (vid, d) in s.delegations.iter().filter(|(vid, d)| d.0 > 0 && wanted.contains(*vid)) {
                let own = self.validators.get(vid).map(|v| *a == v.operator || *a == v.reward_address).unwrap_or(true);
                if !own {
                    out.entry(*vid).or_default().push((*a, d.0));
                }
            }
        }
        out
    }

    /// Pay one validator's accrued `delegator_pool` to its outside delegations, pro rata to
    /// their stake at this moment. Called at every delegation change for that validator (so a
    /// leaving delegator keeps what it earned and a joining one cannot claim earlier fees) and at
    /// the epoch boundary. What rounds down stays in the pool; a validator with no outside
    /// delegator left pays the pool to its reward address.
    fn settle_delegator_pool(&mut self, vid: &[u8; 32], height: u64, now_ms: u64, id: Hash32) -> Result<()> {
        if self.validators.get(vid).map(|v| v.delegator_pool.0 == 0).unwrap_or(true) {
            return Ok(());
        }
        let shares = self.outside_delegations(&BTreeSet::from([*vid])).remove(vid).unwrap_or_default();
        self.pay_delegator_pool(vid, shares, height, now_ms, id)
    }

    fn pay_delegator_pool(&mut self, vid: &[u8; 32], shares: Vec<(Address, u64)>, height: u64, now_ms: u64, id: Hash32) -> Result<()> {
        let Some(v) = self.validators.get(vid) else { return Ok(()) };
        let (pool, reward) = (v.delegator_pool.0, v.reward_address);
        let total: u128 = shares.iter().map(|s| s.1 as u128).sum();
        let mut paid = 0u64;
        if total == 0 {
            self.pay_reward(OutPoint { txid: id, index: 0 }, reward, *vid, Amount(pool), height, now_ms, RecordClass::Fee)?;
            paid = pool;
        } else {
            for (i, (address, amount)) in shares.into_iter().enumerate() {
                let part = (pool as u128 * amount as u128 / total) as u64;
                if part == 0 {
                    continue;
                }
                self.pay_reward(OutPoint { txid: id, index: i as u32 }, address, *vid, Amount(part), height, now_ms, RecordClass::Fee)?;
                paid += part;
            }
        }
        if let Some(mut v) = self.validators.get(vid).cloned() {
            v.delegator_pool = Amount(v.delegator_pool.0.saturating_sub(paid));
            self.put_validator(v);
        }
        Ok(())
    }

    /// End of epoch: pay every validator's delegator pool to the delegations bonded to it at
    /// that moment (the operator's own excluded, it was paid in the block), pro rata.
    pub fn distribute_delegator_pools(&mut self, height: u64, now_ms: u64) -> Result<()> {
        let ids: BTreeSet<[u8; 32]> = self.validators.values().filter(|v| v.delegator_pool.0 > 0).map(|v| v.id).collect();
        if ids.is_empty() {
            return Ok(());
        }
        let mut shares = self.outside_delegations(&ids);
        for vid in ids {
            let id = Hash32::tagged(b"wok/delegator-reward", &[&vid, &height.to_le_bytes()]);
            self.pay_delegator_pool(&vid, shares.remove(&vid).unwrap_or_default(), height, now_ms, id)?;
        }
        Ok(())
    }

    /// Pay one fee reward: restaked into `validator` by default (rule 12 as changed on
    /// 2026-12-13), liquid when the receiver turned restaking off with `SetCompound`, or when the
    /// validator is jailed. Either way a node-local record tags it as a fee.
    ///
    /// Liquid rewards collect in `Stake::owed` until there is `MIN_LIQUID_PAYOUT`. Anybody can cause a
    /// payout, by a payment or a tiny stake, so without that minimum they could fill an address with
    /// outputs. (The basic reward keeps its own account, `Participant::owed`, and comes here once due.)
    #[allow(clippy::too_many_arguments)]
    fn pay_reward(
        &mut self,
        op: OutPoint,
        to: Address,
        validator: [u8; 32],
        mut amount: Amount,
        height: u64,
        now_ms: u64,
        class: RecordClass,
    ) -> Result<()> {
        let compound = self.stakes.get(&to).map(|s| s.compound()).unwrap_or(true);
        let free = validator == PARTICIPATION;
        // A fee in the exit block must not recreate a withdrawn self-bond.
        let restake = compound && (free || self.validators.get(&validator).is_some_and(|v| {
            !v.jailed && (v.operator != to || v.self_bond != Amount::ZERO)
        }));
        if !free {
            let mut rec = self.stakes.get(&to).cloned().unwrap_or_default();
            let total = rec.owed.checked_add(amount)?;
            let wait = !restake && total < consensus::MIN_LIQUID_PAYOUT;
            let owed = if wait { total } else { Amount::ZERO };
            if owed != rec.owed {
                rec.owed = owed;
                self.put_stake(to, rec);
            }
            if wait {
                return Ok(());
            }
            amount = total;
        }
        if restake {
            if free {
                self.participation_stake = self.participation_stake.checked_add(amount)?;
            } else {
                let mut v = self.validators.get(&validator).cloned().expect("checked above");
                v.stake = v.stake.checked_add(amount)?;
                if v.operator == to {
                    v.self_bond = v.self_bond.checked_add(amount)?;
                }
                self.put_validator(v);
            }
            let mut rec = self.stakes.get(&to).cloned().unwrap_or_default();
            rec.amount = rec.amount.checked_add(amount)?;
            let d = rec.delegations.entry(validator).or_insert(Amount::ZERO);
            *d = d.checked_add(amount)?;
            self.put_stake(to, rec);
        } else {
            self.put_utxo(
                Utxo { outpoint: op, output: Output::immediate(to, amount), created_height: height, created_ms: now_ms },
            );
        }
        // Tens of thousands of wallets credited every day would fill the memory of every node with
        // records: on a large network each keeps only its own.
        if free && self.participants.len() > BASIC_RECORDS_MAX && self.watched != Some(to) {
            return Ok(());
        }
        let id = Hash32::tagged(b"wok/reward-record", &[&op.txid.0, &op.index.to_le_bytes()]);
        self.records.insert(
            id,
            TxRecord {
                payments: Vec::new(),
                txid: id,
                height,
                kind: if restake { TxKind::Delegate } else { TxKind::Transfer },
                amount,
                fee: Amount::ZERO,
                fee_payer: None,
                fee_source: FeeSource::Liquid,
                time_ms: now_ms,
                status: TxStatus::Confirmed,
                from: None,
                to: Some(to),
                memo: None,
                memo_kem: None,
                class,
                unlock_ms: None,
                related: None,
                restaked: restake,
            },
        );
        Ok(())
    }

    /// How many enrolled wallets name `address` as their payee (see `MAX_PARTICIPANTS_PER_PAYEE`).
    fn payee_count(&self, address: &Address) -> u64 {
        match &self.payees {
            Some(index) => index.get(address).copied().unwrap_or(0),
            None => self.participants.values().filter(|p| p.address == *address).count() as u64,
        }
    }

    /// Draw weight of a wallet paid at `address`: its stake, shared between all the participants
    /// that name the same address, so one large stake cannot lift many identities.
    fn level(&self, address: &Address) -> u64 {
        let stake = self.stake_of(address);
        if stake < consensus::STAKER_LEVEL {
            return consensus::tickets_for(stake);
        }
        let sharing = match &self.payees {
            Some(index) => index.get(address).copied().unwrap_or(1),
            None => self.participants.values().filter(|p| p.address == *address).count() as u64,
        };
        consensus::tickets_for(Amount(stake.0 / sharing.max(1)))
    }

    /// Credit the share of the last epoch this wallet attested in, if that epoch has closed. It
    /// becomes participation stake (the default), or, with restaking off, an output once there is
    /// at least `MIN_LIQUID_PAYOUT`, or whatever there is when the wallet leaves.
    fn settle_participant(&mut self, id: &[u8; 32], p: &mut Participant, leaving: bool, height: u64, now_ms: u64) -> Result<()> {
        if let Some(epoch) = p.unpaid.filter(|e| *e < self.epoch) {
            p.unpaid = None;
            if let Some(mut payout) = self.payouts.get(&epoch).copied() {
                p.owed = p.owed.checked_add(payout.share)?;
                payout.open = payout.open.saturating_sub(1);
                if payout.open == 0 {
                    self.payouts.remove(&epoch);
                } else {
                    self.payouts.insert(epoch, payout);
                }
            }
        }
        let restake = self.stakes.get(&p.address).map(|s| s.compound()).unwrap_or(true);
        if p.owed == Amount::ZERO || (!restake && !leaving && p.owed < consensus::MIN_LIQUID_PAYOUT) {
            return Ok(());
        }
        let amount = std::mem::replace(&mut p.owed, Amount::ZERO);
        self.participation_ledger = self.participation_ledger.checked_sub(amount)?;
        let op = OutPoint { txid: Hash32::tagged(b"wok/basic-reward", &[id, &height.to_le_bytes()]), index: 0 };
        self.pay_reward(op, p.address, PARTICIPATION, amount, height, now_ms, RecordClass::BaseFee)
    }

    /// End of epoch, part one: divide the basic pool equally among this epoch's attesters. One entry
    /// in the ledger whatever their number. What rounds down stays in the pool, and with no attester
    /// the whole pool waits for the next epoch.
    pub fn close_basic_pool(&mut self) -> Result<()> {
        let n = std::mem::take(&mut self.attesters);
        let share = self.base_pool.0.checked_div(n).unwrap_or(0);
        if share > 0 {
            let total = Amount(share * n);
            self.base_pool = self.base_pool.checked_sub(total)?;
            self.participation_ledger = self.participation_ledger.checked_add(total)?;
            self.payouts.insert(self.epoch, EpochPayout { share: Amount(share), open: n });
        }
        Ok(())
    }

    /// How many epochs without an attestation before a wallet is dropped, as the draw stands.
    pub fn absence_limit(&self) -> u64 {
        consensus::PARTICIPANT_ABSENCE_EPOCHS * self.epoch_tickets.div_ceil(consensus::ATTESTERS_PER_EPOCH).max(1)
    }

    /// End of epoch, part two, once the new epoch's number is set: pay off and drop the wallets that
    /// have been away too long, reset the enrolment quotas and fix the tickets of the new draw.
    pub fn open_participation(&mut self, height: u64, now_ms: u64) -> Result<()> {
        let limit = self.absence_limit();
        let gone: Vec<[u8; 32]> = self
            .participants
            .iter()
            .filter(|(_, p)| self.epoch.saturating_sub(p.tip_epoch) > limit)
            .map(|(id, _)| *id)
            .take(consensus::PARTICIPANT_PRUNE_MAX)
            .collect();
        for id in gone {
            let mut p = self.participants.get(&id).cloned().expect("listed above");
            self.settle_participant(&id, &mut p, true, height, now_ms)?;
            self.tickets -= p.tickets;
            self.drop_participant(&id);
        }
        self.joins.clear();
        // Freeze the draw only after every departure and reward has settled. Reweight
        // all payees, including wallets that did not attest or joined in another batch.
        if self.payees.is_none() {
            self.index_payees();
        }
        let mut total = 0;
        let mut changed = Vec::new();
        for (id, p) in &self.participants {
            let tickets = self.level(&p.address);
            total += tickets;
            if p.tickets != tickets {
                changed.push((*id, tickets));
            }
        }
        for (id, tickets) in changed {
            let mut p = self.participants[&id].clone();
            p.tickets = tickets;
            self.put_participant(id, p);
        }
        self.tickets = total;
        self.epoch_tickets = total;
        Ok(())
    }

    /// Basic rewards of the wallets paid at `address` that are allotted but not credited yet.
    pub fn basic_pending(&self, address: &Address) -> Amount {
        let share = |p: &Participant| p.unpaid.and_then(|e| self.payouts.get(&e)).map(|x| x.share.0).unwrap_or(0);
        Amount(self.participants.values().filter(|p| p.address == *address).map(|p| p.owed.0 + share(p)).sum())
    }

    /// Pay out any unbonding stake whose 30 days are over.
    pub fn release_unbonded(&mut self, height: u64, now_ms: u64) {
        let mut due: Vec<(Address, Amount)> = Vec::new();
        let mut touched: Vec<(Address, Stake)> = Vec::new();
        let mut empty: Vec<Address> = Vec::new();
        let ready: Vec<(Address, Stake)> = self
            .stakes
            .iter()
            .filter(|(_, s)| s.unbonding.iter().any(|u| now_ms >= u.unlock_ms))
            .map(|(a, s)| (*a, s.clone()))
            .collect();
        for (address, mut rec) in ready {
            rec.unbonding.retain(|u| {
                if now_ms >= u.unlock_ms {
                    // A slashed-to-zero unbonding entry must not create a zero-value output.
                    if u.amount.0 > 0 {
                        due.push((address, u.amount));
                    }
                    false
                } else {
                    true
                }
            });
            // Nothing is staked any more: what is still owed goes out with the last of it.
            if rec.amount == Amount::ZERO && rec.unbonding.is_empty() && rec.owed > Amount::ZERO {
                due.push((address, std::mem::replace(&mut rec.owed, Amount::ZERO)));
            }
            // A record with nothing left in it goes: a "restaking off" preference does not keep it
            // alive for good (a later stake starts again from the default, restaking on). Only a
            // counter that has counted (`nonce > 0`) keeps the record, because a reset counter
            // would let an old stake-paid action be replayed.
            if rec.amount == Amount::ZERO && rec.unbonding.is_empty() && rec.locked_until.is_empty() && rec.vesting.is_empty() && rec.nonce == 0 {
                empty.push(address);
            } else {
                touched.push((address, rec));
            }
        }
        for (i, (address, amount)) in due.into_iter().enumerate() {
            let txid = Hash32::tagged(b"wok/unbond", &[&address.hash, &height.to_le_bytes(), &(i as u64).to_le_bytes()]);
            let op = OutPoint { txid, index: 0 };
            self.put_utxo(
                Utxo { outpoint: op, output: Output::immediate(address, amount), created_height: height, created_ms: now_ms },
            );
        }
        for (a, rec) in touched {
            self.put_stake(a, rec);
        }
        for a in empty {
            self.drop_stake(&a);
        }
    }

    /// Move `SLASH_EQUIVOCATION_BPS` of everything bonded or unbonding to `validator` into the
    /// reserve, and jail it. Moved, not burned: the supply audit still balances.
    pub fn slash(&mut self, validator: &[u8; 32]) -> Amount {
        let bps = consensus::SLASH_EQUIVOCATION_BPS as u128;
        let cut = |a: Amount| Amount((a.0 as u128 * bps / 10_000) as u64);
        let mut total = 0u64;
        let operator = self.validators.get(validator).map(|v| v.operator);
        let mut self_bond_cut = 0u64;
        let mut changes: Vec<(Address, Stake)> = Vec::new();
        for (address, rec) in self.stakes.iter() {
            // Only the records bonded or unbonding to this validator change; the rest are left
            // alone rather than rewritten into the stake tree.
            if !rec.delegations.contains_key(validator) && !rec.unbonding.iter().any(|u| &u.validator == validator) {
                continue;
            }
            let mut rec = rec.clone();
            if let Some(d) = rec.delegations.get_mut(validator) {
                let c = cut(*d);
                *d = Amount(d.0 - c.0);
                // Scale the schedule by the same fraction as the principal. Its
                // cliff and final date stay fixed, and rewards remain unlocked.
                if let Some(schedule) = rec.vesting.get_mut(validator) {
                    schedule.amount.0 -= cut(schedule.amount).0;
                }
                rec.amount = Amount(rec.amount.0.saturating_sub(c.0));
                total += c.0;
                if Some(*address) == operator {
                    self_bond_cut += c.0;
                }
            }
            for u in rec.unbonding.iter_mut().filter(|u| &u.validator == validator) {
                let c = cut(u.amount);
                u.amount = Amount(u.amount.0 - c.0);
                total += c.0;
            }
            changes.push((*address, rec));
        }
        for (a, rec) in changes {
            self.put_stake(a, rec);
        }
        // Invariant: a validator's stake is the sum of the delegations to it.
        let delegated: u64 = self.stakes.values().filter_map(|s| s.delegations.get(validator)).map(|a| a.0).sum();
        if let Some(mut v) = self.validators.get(validator).cloned() {
            v.self_bond = Amount(v.self_bond.0.saturating_sub(self_bond_cut));
            v.stake = Amount(delegated);
            v.jailed = true;
            self.put_validator(v);
        }
        self.reserve = Amount(self.reserve.0.saturating_add(total));
        Amount(total)
    }

    // ------------------------------------------------------------------ committee and leaders

    /// Validators that may sit on the committee: not jailed, operator self-bond at or above the minimum.
    pub fn eligible(&self) -> Vec<&Validator> {
        self.validators
            .values()
            .filter(|v| !v.jailed && v.self_bond >= MIN_VALIDATOR_BOND && v.stake > Amount::ZERO)
            .collect()
    }

    /// Fee and proposer weight: stake capped at `MAX_STAKE_SHARE_BPS` of eligible stake, linear below the
    /// cap (`consensus::reward_weight`). There is no equal-share floor and no curve.
    pub fn capped_weights(&self) -> Vec<(&Validator, u64)> {
        let eligible = self.eligible();
        if eligible.is_empty() {
            return Vec::new();
        }
        let total: u128 = eligible.iter().map(|v| v.stake.0 as u128).sum();
        let cap = (total * MAX_STAKE_SHARE_BPS as u128 / 10_000).max(1) as u64;
        eligible.into_iter().map(|v| (v, consensus::reward_weight(v.stake.0, cap))).collect()
    }

    // Exclusion is only for projecting voting power. The returned fee weights
    // are used only for the actual committee, with no exclusion.
    fn ranked_committee(&self, excluding: Option<&[u8; 32]>) -> Vec<(&Validator, u64)> {
        let mut ranked = self.capped_weights();
        ranked.retain(|(v, _)| Some(&v.id) != excluding);
        ranked.sort_by(|(a, _), (b, _)| b.stake.cmp(&a.stake).then(a.id.cmp(&b.id)));
        ranked.truncate(COMMITTEE_MAX);
        ranked
    }

    /// The committee for the next epoch: every eligible validator, or the `COMMITTEE_MAX` with the
    /// most stake when there are more. Nothing here is drawn, so no block producer can influence
    /// who sits, and a vote is worth the stake behind it (`CommitteeMember::power`).
    pub fn next_committee(&self) -> Vec<CommitteeMember> {
        let mut out: Vec<CommitteeMember> = self.ranked_committee(None)
            .into_iter()
            .map(|(v, w)| CommitteeMember { id: v.id, pubkey: v.pubkey.clone(), weight: w, power: v.stake.0 })
            .collect();
        out.sort_by_key(|m| m.id);
        out
    }

    pub fn committee_pubkeys(&self) -> BTreeMap<[u8; 32], Vec<u8>> {
        self.committee.iter().map(|m| (m.id, m.pubkey.clone())).collect()
    }

    /// Freeze the set of seats paid during the epoch that is starting: the committee members that
    /// proved liveness in the epoch that just ended (`active_epoch` of the old epoch - 1, or a
    /// registration in it). Called once, at the epoch boundary and at genesis; see
    /// [`ChainState::epoch_active`].
    pub fn open_epoch_active(&mut self) {
        let epoch = self.epoch;
        let seated: BTreeSet<[u8; 32]> = self.committee.iter().map(|m| m.id).collect();
        self.epoch_active = self
            .validators
            .values()
            .filter(|v| !v.jailed && v.active_epoch.saturating_add(1) >= epoch)
            .map(|v| v.id)
            .filter(|id| seated.contains(id))
            .collect();
    }

    // ------------------------------------------------------------------ roots
    //
    // The five roots use Poseidon2 (`state_hash`), so the epoch STARK can prove them cheaply;
    // the leaf contents are the same bincode encodings as before.

    pub fn utxo_root(&self) -> Hash32 {
        self.assert_trees_settled();
        self.trees.utxo.root()
    }

    /// Every field of every policy record: freeze flag, trusted set with caps and maturity,
    /// rolling spends, global and pending caps, change height.
    pub fn key_state_root(&self) -> Hash32 {
        self.assert_trees_settled();
        self.trees.policy.root()
    }

    pub fn validator_root(&self) -> Hash32 {
        self.assert_trees_settled();
        self.trees.validator.root()
    }

    pub fn stake_root(&self) -> Hash32 {
        self.assert_trees_settled();
        self.trees.stake.root()
    }

    // ---- every mutation of a committed map goes through one of these, so the tree cannot drift
    //      from the map it commits to.

    pub(crate) fn put_utxo(&mut self, u: Utxo) {
        match &mut self.touched {
            Some(t) => drop(t.utxos.insert(u.outpoint)),
            None => drop(self.trees.utxo.insert(utxo_key(&u.outpoint), utxo_leaf(&u))),
        }
        if let Some(index) = &mut self.by_address {
            index.entry(u.output.address).or_default().insert(u.outpoint);
        }
        self.utxos.insert(u.outpoint, u);
    }

    pub(crate) fn drop_utxo(&mut self, op: &OutPoint) -> Option<Utxo> {
        match &mut self.touched {
            Some(t) => drop(t.utxos.insert(*op)),
            None => drop(self.trees.utxo.remove(&utxo_key(op))),
        }
        let gone = self.utxos.remove(op)?;
        if let Some(index) = &mut self.by_address {
            if let Some(owned) = index.get_mut(&gone.output.address) {
                owned.remove(op);
                if owned.is_empty() {
                    index.remove(&gone.output.address);
                }
            }
        }
        Some(gone)
    }

    pub(crate) fn put_policy(&mut self, a: Address, p: KeyPolicy) {
        match &mut self.touched {
            Some(t) => drop(t.policies.insert(a)),
            None => drop(self.trees.policy.insert(policy_key(&a), policy_leaf(&a, &p))),
        }
        self.policies.insert(a, p);
    }

    pub(crate) fn put_validator(&mut self, v: Validator) {
        match &mut self.touched {
            Some(t) => drop(t.validators.insert(v.id)),
            None => drop(self.trees.validator.insert(validator_key(&v.id), validator_leaf(&v))),
        }
        self.validators.insert(v.id, v);
    }

    pub(crate) fn put_stake(&mut self, a: Address, s: Stake) {
        match &mut self.touched {
            Some(t) => drop(t.stakes.insert(a)),
            None => drop(self.trees.stake.insert(stake_key(&a), stake_leaf(&a, &s))),
        }
        self.stakes.insert(a, s);
    }

    pub(crate) fn drop_stake(&mut self, a: &Address) {
        match &mut self.touched {
            Some(t) => drop(t.stakes.insert(*a)),
            None => drop(self.trees.stake.remove(&stake_key(a))),
        }
        self.stakes.remove(a);
    }

    fn put_participant(&mut self, id: [u8; 32], p: Participant) {
        match &mut self.touched {
            Some(t) => drop(t.participants.insert(id)),
            None => drop(self.trees.participant.insert(id, participant_leaf(&p))),
        }
        let address = p.address;
        if self.participants.insert(id, p).is_none() {
            if let Some(index) = &mut self.payees {
                *index.entry(address).or_default() += 1;
            }
        }
    }

    fn drop_participant(&mut self, id: &[u8; 32]) {
        match &mut self.touched {
            Some(t) => drop(t.participants.insert(*id)),
            None => drop(self.trees.participant.remove(id)),
        }
        let Some(gone) = self.participants.remove(id) else { return };
        if let Some(index) = &mut self.payees {
            if let Some(n) = index.get_mut(&gone.address) {
                *n -= 1;
                if *n == 0 {
                    index.remove(&gone.address);
                }
            }
        }
    }

    /// Freeze, rotation and escrow recovery revoke prior approvals. A new listing
    /// from a frozen address requires the usual recovery co-signature.
    fn revoke_listings(&mut self, owner: Address) {
        let ids = match &mut self.listings_by_owner {
            Some(index) => index.remove(&owner).unwrap_or_default(),
            None => {
                let tokens = self.box_tokens.iter().filter(|(_, t)| t.owner == owner && t.listing.is_some()).map(|(id, _)| *id);
                self.nfts.values().filter(|n| n.owner == owner && n.listing.is_some()).map(|n| n.id).chain(tokens).collect()
            }
        };
        for id in ids {
            if let Some(t) = self.box_tokens.get(&id) {
                self.put_box_token(BoxToken { listing: None, ..t.clone() });
                continue;
            }
            let mut n = self.nfts[&id].clone();
            n.listing = None;
            self.put_nft(n);
        }
    }

    fn unindex_listing(&mut self, id: &Hash32) {
        let old = self.nfts.get(id).map(|n| n.owner).or_else(|| self.box_tokens.get(id).map(|t| t.owner));
        if let (Some(index), Some(owner)) = (&mut self.listings_by_owner, old) {
            if let Some(listed) = index.get_mut(&owner) {
                listed.remove(id);
                if listed.is_empty() {
                    index.remove(&owner);
                }
            }
        }
    }

    pub(crate) fn put_nft(&mut self, n: Nft) {
        self.unindex_listing(&n.id);
        if let Some(index) = &mut self.listings_by_owner {
            if n.listing.is_some() {
                index.entry(n.owner).or_default().insert(n.id);
            }
        }
        match &mut self.touched {
            Some(t) => drop(t.nfts.insert(n.id)),
            None => drop(self.trees.nft.insert(nft::nft_key(&n.id.0), nft::nft_leaf(&n))),
        }
        self.nfts.insert(n.id, n);
    }

    pub(crate) fn drop_nft(&mut self, id: &Hash32) -> Option<Nft> {
        self.unindex_listing(id);
        match &mut self.touched {
            Some(t) => drop(t.nfts.insert(*id)),
            None => drop(self.trees.nft.remove(&nft::nft_key(&id.0))),
        }
        self.nfts.remove(id)
    }

    pub(crate) fn put_collection(&mut self, c: NftCollection) {
        match &mut self.touched {
            Some(t) => drop(t.collections.insert(c.id)),
            None => drop(self.trees.nft.insert(nft::collection_key(&c.id.0), nft::collection_leaf(&c))),
        }
        self.collections.insert(c.id, c);
    }

    pub(crate) fn put_box(&mut self, b: MintBox) {
        match &mut self.touched {
            Some(t) => drop(t.boxes.insert(b.id)),
            None => drop(self.trees.nft.insert(mintbox::box_key(&b.id.0), mintbox::box_leaf(&b))),
        }
        self.boxes.insert(b.id, b);
    }

    pub(crate) fn put_box_token(&mut self, token: BoxToken) {
        let id = token.id();
        self.unindex_listing(&id);
        if let Some(index) = &mut self.listings_by_owner {
            if token.listing.is_some() {
                index.entry(token.owner).or_default().insert(id);
            }
        }
        match &mut self.touched {
            Some(t) => drop(t.box_tokens.insert(id)),
            None => drop(self.trees.nft.insert(mintbox::token_key(&id.0), mintbox::token_leaf(&token))),
        }
        self.box_tokens.insert(id, token);
    }

    pub(crate) fn drop_box_token(&mut self, id: &Hash32) {
        self.unindex_listing(id);
        match &mut self.touched {
            Some(t) => drop(t.box_tokens.insert(*id)),
            None => drop(self.trees.nft.remove(&mintbox::token_key(&id.0))),
        }
        self.box_tokens.remove(id);
    }

    /// Rebuild the trees from the maps: for genesis, and wherever a state comes from someone else
    /// (a witness inside the proof).
    pub fn rebuild_trees(&mut self) {
        self.trees = StateTrees::rebuild(self);
        self.touched = None;
        self.build_index();
    }

    /// From here on, note which entries change instead of updating the trees at each change. The
    /// epoch proof reads the roots only at the two ends of the epoch, so an entry that changes a
    /// hundred times in between is hashed once. `settle_trees` must run before a root is read.
    pub(crate) fn defer_trees(&mut self) {
        self.assert_trees_settled();
        self.touched = Some(Touched::default());
    }

    /// Bring deferred trees up to date, each touched entry taken from its map as it is now.
    pub(crate) fn settle_trees(&mut self) {
        let Some(t) = self.touched.take() else { return };
        self.trees.utxo.apply(t.utxos.iter().map(|op| (utxo_key(op), self.utxos.get(op).map(utxo_leaf))).collect());
        self.trees.policy.apply(t.policies.iter().map(|a| (policy_key(a), self.policies.get(a).map(|p| policy_leaf(a, p)))).collect());
        self.trees.validator.apply(t.validators.iter().map(|id| (validator_key(id), self.validators.get(id).map(validator_leaf))).collect());
        self.trees.stake.apply(t.stakes.iter().map(|a| (stake_key(a), self.stakes.get(a).map(|s| stake_leaf(a, s)))).collect());
        self.trees.participant.apply(t.participants.iter().map(|id| (*id, self.participants.get(id).map(participant_leaf))).collect());
        let mut nft_changes: BTreeMap<[u8; 32], Option<Hash32>> = BTreeMap::new();
        for id in &t.nfts {
            nft_changes.insert(nft::nft_key(&id.0), self.nfts.get(id).map(nft::nft_leaf));
        }
        for id in &t.collections {
            nft_changes.insert(nft::collection_key(&id.0), self.collections.get(id).map(nft::collection_leaf));
        }
        for id in &t.boxes {
            nft_changes.insert(mintbox::box_key(&id.0), self.boxes.get(id).map(mintbox::box_leaf));
        }
        for id in &t.box_tokens {
            nft_changes.insert(mintbox::token_key(&id.0), self.box_tokens.get(id).map(mintbox::token_leaf));
        }
        self.trees.nft.apply(nft_changes);
    }

    /// A root of trees that are behind their maps would be wrong: never hand one out.
    fn assert_trees_settled(&self) {
        assert!(self.touched.is_none(), "state root read while the trees are deferred");
    }

    /// True when the incremental trees still equal a rebuild from the maps.
    pub fn trees_match(&self) -> bool {
        self.assert_trees_settled();
        let fresh = StateTrees::rebuild(self);
        self.trees.utxo.root() == fresh.utxo.root()
            && self.trees.policy.root() == fresh.policy.root()
            && self.trees.validator.root() == fresh.validator.root()
            && self.trees.stake.root() == fresh.stake.root()
            && self.trees.participant.root() == fresh.participant.root()
            && self.trees.nft.root() == fresh.nft.root()
    }

    /// Everything else in the state: the chain's identity and protocol, the reserve and its
    /// counters, threshold, epoch, seed, committee, slashed evidence, supply, provers, admissions,
    /// and participation (the enrolled wallets through the root of their own tree).
    /// Only the height, head and head time are left out, because the header itself states them.
    pub fn globals_root(&self) -> Hash32 {
        self.assert_trees_settled();
        let globals = ((
            self.total_supply,
            self.escrow_threshold,
            self.fee_reserve_bps,
            self.reserve,
            self.reserve_day,
            self.reserve_day_base,
            self.reserve_spent_today,
            self.reserve_block_height,
            self.reserve_block_count,
        ), (
            self.epoch,
            self.epoch_start_ms,
            self.epoch_start_height,
            self.epoch_tx_count,
            self.last_epoch_tx_per_min,
            self.epoch_seed,
            self.epoch_first_block,
            &self.committee,
            &self.epoch_active,
            &self.slashed,
            self.base_pool,
        ), (
            self.prover_pool,
            &self.prover_bounties,
            self.epoch_opening,
            &self.proof_run,
            &self.provers,
            &self.proof_images,
        ));
        let identity = (
            self.network,
            self.genesis_hash,
            self.protocol,
            self.protocol_since_ms,
            self.commission_bps,
            self.fees_paid,
            &self.registrar,
            &self.admitted,
        );
        let participation = (
            self.trees.participant.root(),
            self.participation_stake,
            self.participation_ledger,
            &self.payouts,
            self.attesters,
            self.tickets,
            self.epoch_tickets,
            &self.joins,
            self.epoch_blocks,
            self.epoch_ms,
        );
        // Protocol 4 added the NFT tree and its counters. Blocks of protocol 3 must still hash to
        // the root they were produced under, so the new leaf is used only from the fork on.
        // Protocol 5 adds the tokens whose artwork the next block decides.
        if self.protocol >= mintbox::MINT_BOX_PROTOCOL {
            let nfts = (&self.trees.nft.root(), &self.nft_creators, &self.collection_creators, &self.box_pending);
            state_hash::leaf(
                b"wok/globals/v4",
                &bincode::serialize(&(globals, identity, participation, nfts)).expect("globals"),
            )
        } else if self.protocol == 4 {
            let nfts = (&self.trees.nft.root(), &self.nft_creators, &self.collection_creators);
            state_hash::leaf(
                b"wok/globals/v3",
                &bincode::serialize(&(globals, identity, participation, nfts)).expect("globals"),
            )
        } else {
            state_hash::leaf(b"wok/globals/v2", &bincode::serialize(&(globals, identity, participation)).expect("globals"))
        }
    }

    /// Remove node-local records older than the body window.
    pub fn prune_records(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(BODY_RETENTION_SECS * 1_000);
        self.records.prune(cutoff);
    }

    /// The published decentralisation figures, computed from state alone.
    pub fn metrics(&self) -> ChainMetrics {
        let eligible = self.eligible();
        let mut stakes: Vec<(&[u8; 32], u64)> = eligible.iter().map(|v| (&v.id, v.stake.0)).collect();
        stakes.sort_by(|a, b| b.1.cmp(&a.1));
        let total_staked: u128 = stakes.iter().map(|s| s.1 as u128).sum();
        let top10: Vec<&[u8; 32]> = stakes.iter().take(10).map(|s| s.0).collect();
        let top10_stake: u128 = stakes.iter().take(10).map(|s| s.1 as u128).sum();
        let committee_size = self.committee.len();
        let top10_seats = self.committee.iter().filter(|m| top10.contains(&&m.id)).count();
        let power: u128 = self.committee.iter().map(|m| m.power as u128).sum();
        let top10_power: u128 = self.committee.iter().filter(|m| top10.contains(&&m.id)).map(|m| m.power as u128).sum();
        let bonded: u128 = self.staked_supply().0 as u128;
        let unbonding: u128 =
            self.stakes.values().flat_map(|s| s.unbonding.iter().map(|u| u.amount.0 as u128)).sum();
        let bps = |part: u128, whole: u128| -> u64 { if whole == 0 { 0 } else { (part * 10_000 / whole) as u64 } };
        let mut entity_power: BTreeMap<&str, u128> = BTreeMap::new();
        let mut entity_stake: BTreeMap<&str, u128> = BTreeMap::new();
        for m in &self.committee {
            if let Some(e) = self.validators.get(&m.id).and_then(|v| v.entity.as_deref()) {
                *entity_power.entry(e).or_default() += m.power as u128;
            }
        }
        for v in &eligible {
            if let Some(e) = v.entity.as_deref() {
                *entity_stake.entry(e).or_default() += v.stake.0 as u128;
            }
        }
        ChainMetrics {
            eligible_validators: eligible.len() as u64,
            top10_stake_share_bps: bps(top10_stake, total_staked),
            top10_seat_share_bps: bps(top10_power, power),
            staked_ratio_bps: bps(bonded + unbonding, self.total_supply.0 as u128),
            committee_size: committee_size as u64,
            top10_seats: top10_seats as u64,
            largest_entity_seat_share_bps: bps(entity_power.values().copied().max().unwrap_or(0), power),
            largest_entity_stake_share_bps: bps(entity_stake.values().copied().max().unwrap_or(0), total_staked),
            permissioned: self.registrar.is_some(),
            operator_concentration_bps: None,
        }
    }

    pub fn staked_supply(&self) -> Amount {
        Amount(self.validators.values().map(|v| v.stake.0).sum::<u64>() + self.participation_stake.0)
    }

    /// Mempool rule: the same validation a block would run, against the head.
    /// The next block this node writes is in this release's protocol, so the mempool checks
    /// against it, even on a chain that has not forked to it yet.
    pub fn check_mempool(&self, tx: &Tx, now_ms: u64) -> Result<()> {
        let t = now_ms.max(self.head_time_ms + 1);
        let protocol = self.protocol.max(crate::PROTOCOL);
        self.validate_as(tx, self.height + 1, t, protocol).map(|_| ())
    }
}

fn require_recovery(tx: &Tx) -> Result<()> {
    if tx.recovery_sig.is_none() {
        return Err(Error::KeyFrozen);
    }
    Ok(())
}
