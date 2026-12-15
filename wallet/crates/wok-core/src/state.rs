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
use crate::state_hash;
use crate::keys::{verify_with, PublicKeyBundle};
use crate::tx::{Action, FeeSource, Output, Release, Tx, TxKind};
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
    /// A share of the epoch's base pool.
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
}

#[derive(Debug, Clone)]
pub enum StakeOp {
    Stake { validator: [u8; 32], amount: Amount },
    Register { validator: Validator },
    Unstake { validator: [u8; 32], amount: Amount },
    SetCompound(bool),
    Heartbeat { validator: [u8; 32], epoch: u64 },
    ProverOptIn(bool),
    ProofReward { epoch: u64, to: Address },
    Admit { validator: [u8; 32], on: bool },
    OpenRegistration,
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

/// The four set commitments: outputs, per-address policy, validators and delegations.
///
/// Each is a keyed sparse Merkle tree ([`crate::sparse`]) rather than a hash over the map in order,
/// so a block that touches three outputs costs three paths, not a pass over the whole state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StateTrees {
    pub utxo: crate::sparse::SparseTree,
    pub policy: crate::sparse::SparseTree,
    pub validator: crate::sparse::SparseTree,
    pub stake: crate::sparse::SparseTree,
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

impl StateTrees {
    /// Build all four from the maps. Used for genesis, for a state that predates the trees, and by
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
        }
    }

    pub fn is_empty(&self) -> bool {
        self.utxo.is_empty() && self.policy.is_empty() && self.validator.is_empty() && self.stake.is_empty()
    }
}

/// The entries of each committed map that changed while the trees were deferred.
#[derive(Debug, Clone, Default)]
struct Touched {
    utxos: BTreeSet<OutPoint>,
    policies: BTreeSet<Address>,
    validators: BTreeSet<[u8; 32]>,
    stakes: BTreeSet<Address>,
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
    pub records: BTreeMap<Hash32, TxRecord>,
    pub fees_paid: Amount,
    pub escrow_threshold: Amount,
    pub fee_reserve_bps: u64,
    /// Operator commission on a committee seat's share (`GenesisSpec::commission_bps`).
    #[serde(default = "default_commission")]
    pub commission_bps: u64,
    /// The protocol fee reserve. Funded only from fees and slashing, paid out only to cover a fee,
    /// part of the supply audit.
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
    /// Evidence ids already punished, so one equivocation is slashed once.
    pub slashed: BTreeSet<Hash32>,
    /// The four keyed commitments, maintained incrementally as the state changes. `globals` stays
    /// a single leaf (it is a tuple, not a set). Rebuilt from the maps when a state is created or
    /// loaded; `debug_assert_trees` proves the incremental form still equals a rebuild.
    pub trees: StateTrees,
    /// Fees set aside for the base reward, paid at the end of each epoch to active stake.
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
    /// Which outputs each address owns. Node-local and rebuilt from `utxos` (`build_index`), never
    /// serialised or committed. Without it the lookups below scan every output.
    #[serde(skip)]
    by_address: Option<BTreeMap<Address, BTreeSet<OutPoint>>>,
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
            records: BTreeMap::new(),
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
            slashed: BTreeSet::new(),
            trees: StateTrees::default(),
            base_pool: Amount::ZERO,
            prover_pool: Amount::ZERO,
            prover_bounties: BTreeMap::new(),
            epoch_opening: Hash32::ZERO,
            provers: BTreeSet::new(),
            proof_images: BTreeSet::new(),
            protocol: crate::PROTOCOL,
            protocol_since_ms: 0,
            registrar: None,
            admitted: BTreeSet::new(),
            by_address: None,
            touched: None,
        }
    }

    /// Build the per-address output index. Call once on a state that was just created or decoded;
    /// `put_utxo` and `drop_utxo` keep it in step afterwards.
    pub fn build_index(&mut self) {
        let mut index: BTreeMap<Address, BTreeSet<OutPoint>> = BTreeMap::new();
        for u in self.utxos.values() {
            index.entry(u.output.address).or_default().insert(u.outpoint);
        }
        self.by_address = Some(index);
    }

    /// Read a serialised state and index it.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut s: ChainState = bincode::deserialize(bytes).map_err(|e| Error::Invalid(format!("state: {e}")))?;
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
        let mut locked = 0u64;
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
            .any(|r| r.to.as_ref() == Some(address) || r.from.as_ref() == Some(address));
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

    /// Every coin that exists: unspent outputs, bonded stake, unbonding stake and the reserve. A
    /// block that changes this number is invalid; genesis is the only source and there is no mint.
    pub fn supply_now(&self) -> Amount {
        let liquid: u128 = self.utxos.values().map(|u| u.output.amount.0 as u128).sum();
        let bonded: u128 = self.validators.values().map(|v| v.stake.0 as u128).sum();
        let unbonding: u128 = self
            .stakes
            .values()
            .flat_map(|s| s.unbonding.iter().map(|u| u.amount.0 as u128))
            .sum();
        let bounties: u128 = self.prover_bounties.values().map(|b| b.amount.0 as u128).sum();
        let delegator_pools: u128 = self.validators.values().map(|v| v.delegator_pool.0 as u128).sum();
        let total = liquid
            + delegator_pools
            + bonded
            + unbonding
            + self.reserve.0 as u128
            + self.base_pool.0 as u128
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

    /// Validate without mutating. `now_ms` is the timestamp of the block the transaction would go
    /// into, never the local wall clock: two nodes in different countries must agree.
    pub fn validate(&self, tx: &Tx, height: u64, now_ms: u64) -> Result<SpendPlan> {
        // Only transactions of the chain's protocol: after a fork the older form is refused.
        if tx.version != self.protocol {
            return Err(Error::Version(tx.version));
        }
        if tx.network != self.network {
            return Err(Error::UnknownNetwork(tx.network));
        }
        if tx.inputs.len() > MAX_INPUTS || tx.outputs.len() > MAX_OUTPUTS || tx.keys.len() > 2 {
            return Err(Error::Invalid("too many inputs, outputs or keys".into()));
        }
        if tx.valid_until_height != 0 && height > tx.valid_until_height {
            return Err(Error::Expired);
        }
        if tx.kind == TxKind::Attest {
            return self.validate_heartbeat(tx, now_ms);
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
            TxKind::Attest | TxKind::Prove => unreachable!(),
        }

        let size = tx.size();
        let min_fee = consensus::fee_for(Amount(fee_base), size, tx.escrowed());
        let byte_floor = Amount((size as u64).saturating_mul(MIN_FEE_PER_BYTE.0));
        if tx.fee < min_fee.max(byte_floor) {
            return Err(Error::FeeTooLow);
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
                if tx.fee > min_fee.max(byte_floor) {
                    return Err(Error::ReserveRefused("the reserve pays the minimum fee only".into()));
                }
                self.check_reserve(tx.fee, height, now_ms)?;
                tx.fee.0
            }
        };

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
        for (i, out) in tx.outputs.iter().enumerate() {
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

        Ok(SpendPlan {
            sender,
            spends,
            created,
            freeze,
            policy_updates: vec![(sender, policy)],
            stake_op,
            fee: tx.fee,
            fee_from_reserve: Amount(from_reserve),
            fee_from_stake: None,
            input_total: Amount(input_total),
            output_total: Amount(output_total),
        })
    }

    /// A validator heartbeat: no inputs, no outputs, no fee, one per validator per epoch, signed
    /// by the validator's identity key.
    fn validate_heartbeat(&self, tx: &Tx, now_ms: u64) -> Result<SpendPlan> {
        let _ = now_ms;
        let (validator, epoch, sig) = match &tx.action {
            Some(Action::Heartbeat { validator, epoch, sig }) => (*validator, *epoch, sig),
            _ => return Err(Error::Invalid("an attest transaction carries a heartbeat".into())),
        };
        if !tx.inputs.is_empty() || !tx.outputs.is_empty() || !tx.keys.is_empty() || !tx.spend_sig.is_empty() || tx.recovery_sig.is_some() || tx.fee != Amount::ZERO || tx.fee_source != FeeSource::Liquid {
            return Err(Error::Invalid("a heartbeat has no inputs, no outputs and no fee".into()));
        }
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
        Ok(SpendPlan {
            sender: v.reward_address,
            spends: Vec::new(),
            created: Vec::new(),
            freeze: Vec::new(),
            policy_updates: Vec::new(),
            stake_op: Some(StakeOp::Heartbeat { validator, epoch }),
            fee: Amount::ZERO,
            fee_from_reserve: Amount::ZERO,
            fee_from_stake: None,
            input_total: Amount::ZERO,
            output_total: Amount::ZERO,
        })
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
        if claim.reward_to.network != self.network {
            return Err(Error::UnknownNetwork(claim.reward_to.network));
        }
        if let Some(d) = bounty.designated {
            if claim.reward_to != d && now_ms < bounty.opened_ms.saturating_add(consensus::PROVER_HEAD_START_MS) {
                return Err(Error::Invalid("the prover of the day still has its head start".into()));
            }
        }
        let images: Vec<[u32; 8]> = self.proof_images.iter().copied().collect();
        crate::epoch_proof::verify_with_installed(claim, receipt, &images)?;
        Ok(SpendPlan {
            sender: claim.reward_to,
            spends: Vec::new(),
            created: Vec::new(),
            freeze: Vec::new(),
            policy_updates: Vec::new(),
            stake_op: Some(StakeOp::ProofReward { epoch: claim.epoch, to: claim.reward_to }),
            fee: Amount::ZERO,
            fee_from_reserve: Amount::ZERO,
            fee_from_stake: None,
            input_total: Amount::ZERO,
            output_total: Amount::ZERO,
        })
    }

    /// Open the bounty of the epoch closed by `closing_header` (called at the first block of
    /// every epoch, with the closed epoch's number `closed_epoch`; nothing for genesis), and
    /// remember the new epoch's opening header.
    pub fn open_prover_bounty(&mut self, current_epoch: u64, closing_header: Hash32, now_ms: u64) {
        if current_epoch > 0 {
            let closed = current_epoch - 1;
            // Set by the first block of every epoch, the genesis epoch's included.
            let start = self.epoch_opening;
            // Drawn among volunteers that still hold the minimum stake.
            let drawable: Vec<Address> = self.provers.iter().filter(|a| self.stake_of(a) >= MIN_PROVER_STAKE).copied().collect();
            let designated = if drawable.is_empty() {
                None
            } else {
                let t = Hash32::tagged(b"wok/prover-of-the-day", &[&self.epoch_seed.0, &closed.to_le_bytes()]);
                let i = u64::from_le_bytes(t.0[..8].try_into().expect("8 bytes")) % drawable.len() as u64;
                Some(drawable[i as usize])
            };
            let amount = std::mem::replace(&mut self.prover_pool, Amount::ZERO);
            self.prover_bounties.insert(closed, ProverBounty { amount, start_header: start, end_header: closing_header, opened_ms: now_ms, designated });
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
        self.check_self_bond(sender, validator, amount)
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
        let policy = self.policy(address);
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
        let held = rec.delegations.get(fee_from).copied().unwrap_or(Amount::ZERO);
        if held <= tx.fee {
            return Err(Error::Invalid("the delegation cannot cover the fee".into()));
        }
        let from_reserve = tx.fee_source == FeeSource::Reserve;
        if from_reserve {
            // An operator bonded at the minimum has nothing to pay a fee with: taking it from the
            // bond would end the validator. Turning restaking off is what gives it liquid coins,
            // so that one step is on the reserve, at the minimum fee.
            if !matches!(action.as_ref(), Action::SetCompound { on: false }) {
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
        let stake_op = match action.as_ref() {
            Action::Unstake { validator } if validator == fee_from => {
                self.check_unstake(address, rec, validator, held, now_ms)?;
                StakeOp::Unstake { validator: *validator, amount: Amount(held.0 - tx.fee.0) }
            }
            Action::UnstakePart { validator, amount } if validator == fee_from => {
                if *amount <= tx.fee {
                    return Err(Error::Invalid("unstake amount out of range".into()));
                }
                self.check_unstake(address, rec, validator, *amount, now_ms)?;
                StakeOp::Unstake { validator: *validator, amount: Amount(amount.0 - tx.fee.0) }
            }
            Action::SetCompound { on } => {
                if rec.compound() == *on {
                    return Err(Error::Invalid("restaking is already set this way".into()));
                }
                if !from_reserve {
                    self.check_self_bond(address, fee_from, tx.fee)?;
                }
                StakeOp::SetCompound(*on)
            }
            Action::ProverOptIn { on } => {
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
            policy_updates: Vec::new(),
            stake_op: Some(stake_op),
            fee: tx.fee,
            fee_from_reserve: if from_reserve { tx.fee } else { Amount::ZERO },
            fee_from_stake: if from_reserve { None } else { Some(*fee_from) },
            input_total: Amount::ZERO,
            output_total: Amount::ZERO,
        })
    }

    /// Take a stake-paid fee out of `sender`'s delegation to `validator`.
    fn charge_stake_fee(&mut self, sender: Address, validator: &[u8; 32], fee: Amount) -> Result<()> {
        let mut rec = self.stakes.get(&sender).cloned().ok_or(Error::Invalid("nothing staked".into()))?;
        let d = rec.delegations.get_mut(validator).ok_or(Error::Invalid("nothing staked".into()))?;
        *d = d.checked_sub(fee)?;
        rec.amount = rec.amount.checked_sub(fee)?;
        self.put_stake(sender, rec);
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
        if tx.kind == TxKind::Attest {
            // A heartbeat changes one validator field and nothing a wallet shows.
            return Ok(());
        }
        if let Some(StakeOp::ProofReward { epoch, to }) = &plan.stake_op {
            let bounty = self.prover_bounties.remove(epoch).ok_or(Error::Invalid("bounty already paid".into()))?;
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
            (TxKind::Transfer, _) => Amount(tx.paid_out(&plan.sender)),
            (_, Some(StakeOp::Stake { amount, .. })) | (_, Some(StakeOp::Unstake { amount, .. })) => *amount,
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
            Some(StakeOp::Stake { validator, .. }) => self.validators.get(validator).map(|v| v.operator),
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
                    original.status = TxStatus::Reclaimed;
                    original.related = Some(txid);
                    related.get_or_insert(op.txid);
                }
            }
            related.get_or_insert_with(|| plan.spends.first().map(|o| o.txid).unwrap_or(Hash32::ZERO));
        }
        self.records.insert(
            txid,
            TxRecord {
                txid,
                height,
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
            },
        );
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
    #[allow(clippy::too_many_arguments)]
    fn pay_reward(
        &mut self,
        op: OutPoint,
        to: Address,
        validator: [u8; 32],
        amount: Amount,
        height: u64,
        now_ms: u64,
        class: RecordClass,
    ) -> Result<()> {
        let compound = self.stakes.get(&to).map(|s| s.compound()).unwrap_or(true);
        let restake = compound && self.validators.get(&validator).map(|v| !v.jailed).unwrap_or(false);
        if restake {
            let mut v = self.validators.get(&validator).cloned().expect("checked above");
            v.stake = v.stake.checked_add(amount)?;
            if v.operator == to {
                v.self_bond = v.self_bond.checked_add(amount)?;
            }
            self.put_validator(v);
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
        let id = Hash32::tagged(b"wok/reward-record", &[&op.txid.0, &op.index.to_le_bytes()]);
        self.records.insert(
            id,
            TxRecord {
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

    /// End of epoch: pay the base pool to every delegation (self-bonds included) held with a
    /// validator that was active during the epoch, pro rata to plain stake. What rounds down
    /// stays in the pool for the next epoch; with no active stake the whole pool waits.
    pub fn distribute_base_pool(&mut self, height: u64, now_ms: u64) -> Result<()> {
        let pool = self.base_pool.0;
        if pool == 0 {
            return Ok(());
        }
        let epoch = self.epoch;
        let active: BTreeSet<[u8; 32]> =
            self.eligible().into_iter().filter(|v| v.active_epoch == epoch).map(|v| v.id).collect();
        let mut shares: Vec<(Address, [u8; 32], u64)> = Vec::new();
        for (address, rec) in &self.stakes {
            for (vid, amount) in &rec.delegations {
                if active.contains(vid) && amount.0 > 0 {
                    shares.push((*address, *vid, amount.0));
                }
            }
        }
        let total: u128 = shares.iter().map(|s| s.2 as u128).sum();
        if total == 0 {
            return Ok(());
        }
        let base_id = Hash32::tagged(b"wok/base-reward", &[&epoch.to_le_bytes(), &height.to_le_bytes()]);
        let mut paid = 0u64;
        for (i, (address, vid, amount)) in shares.into_iter().enumerate() {
            let part = (pool as u128 * amount as u128 / total) as u64;
            if part == 0 {
                continue;
            }
            let op = OutPoint { txid: base_id, index: i as u32 };
            self.pay_reward(op, address, vid, Amount(part), height, now_ms, RecordClass::BaseFee)?;
            paid += part;
        }
        self.base_pool = Amount(pool - paid);
        Ok(())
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

    /// The committee for the next epoch: every eligible validator, or the `COMMITTEE_MAX` with the
    /// most stake when there are more. Nothing here is drawn, so no block producer can influence
    /// who sits, and a vote is worth the stake behind it (`CommitteeMember::power`).
    pub fn next_committee(&self) -> Vec<CommitteeMember> {
        let mut ranked = self.capped_weights();
        ranked.sort_by(|(a, _), (b, _)| b.stake.cmp(&a.stake).then(a.id.cmp(&b.id)));
        ranked.truncate(COMMITTEE_MAX);
        let mut out: Vec<CommitteeMember> = ranked
            .into_iter()
            .map(|(v, w)| CommitteeMember { id: v.id, pubkey: v.pubkey.clone(), weight: w, power: v.stake.0 })
            .collect();
        out.sort_by_key(|m| m.id);
        out
    }

    pub fn committee_pubkeys(&self) -> BTreeMap<[u8; 32], Vec<u8>> {
        self.committee.iter().map(|m| (m.id, m.pubkey.clone())).collect()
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

    /// Rebuild the trees from the maps: for genesis, and wherever a state comes from someone else
    /// (a witness inside the proof).
    pub fn rebuild_trees(&mut self) {
        self.trees = StateTrees::rebuild(self);
        self.touched = None;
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
    }

    /// Everything else in the state: the chain's identity and protocol, the reserve and its
    /// counters, threshold, epoch, seed, committee, slashed evidence, supply, provers, admissions.
    /// Only the height, head and head time are left out, because the header itself states them.
    pub fn globals_root(&self) -> Hash32 {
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
            &self.slashed,
            self.base_pool,
        ), (
            self.prover_pool,
            &self.prover_bounties,
            self.epoch_opening,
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
        state_hash::leaf(b"wok/globals/v1", &bincode::serialize(&(globals, identity)).expect("globals"))
    }

    /// Remove node-local records older than the body window.
    pub fn prune_records(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(BODY_RETENTION_SECS * 1_000);
        self.records.retain(|_, r| r.time_ms >= cutoff);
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
        let bonded: u128 = self.validators.values().map(|v| v.stake.0 as u128).sum();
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
        Amount(self.validators.values().map(|v| v.stake.0).sum())
    }

    /// Mempool rule: the same validation a block would run, against the head.
    /// The next block this node writes is in this release's protocol, so the mempool checks
    /// against it, even on a chain that has not forked to it yet.
    pub fn check_mempool(&self, tx: &Tx, now_ms: u64) -> Result<()> {
        let t = now_ms.max(self.head_time_ms + 1);
        if self.protocol >= crate::PROTOCOL {
            return self.validate(tx, self.height + 1, t).map(|_| ());
        }
        let mut next = self.clone();
        next.enter_protocol(crate::PROTOCOL, t);
        next.validate(tx, self.height + 1, t).map(|_| ())
    }
}

fn require_recovery(tx: &Tx) -> Result<()> {
    if tx.recovery_sig.is_none() {
        return Err(Error::KeyFrozen);
    }
    Ok(())
}
