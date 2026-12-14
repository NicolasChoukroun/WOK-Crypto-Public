//! Protocol 4 (release 1.2) layouts, kept so a protocol 5 node shares one chain with 1.2 nodes
//! until the switch, and reads what 1.2 wrote after it.
//!
//! Protocol 5 added three fields: `Validator::delegator_pool`, `Stake::vesting` and
//! `ChainState::commission_bps` (plus `protocol` and `protocol_since_ms`). State is encoded with bincode,
//! which has no field names and no defaults, so a 1.2 encoding cannot be read into the new types
//! and a new encoding cannot be read by 1.2. These mirrors are the 1.2 types field for field:
//!
//! - the state trees commit a validator or stake record in this form whenever the new field is
//!   empty (`state::validator_leaf`, `state::stake_leaf`), which before the switch is always;
//! - a chain file or snapshot written by 1.2 is decoded through [`ChainStateV4`];
//! - before the switch a 1.3 node sends snapshots in this form, so a 1.2 peer can read them;
//! - the genesis hash of a 1.2 genesis file is computed through [`GenesisSpecV4`].
//!
//! Once the body window has passed after the switch, nothing on the network is in this form any
//! more except the leaf encoding, which is permanent (it is part of the committed roots).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::address::Address;
use crate::amount::Amount;
use crate::genesis::{GenesisAllocation, GenesisSpec, GenesisValidator, Vesting};
use crate::hash::Hash32;
use crate::state::{
    ChainState, CommitteeMember, KeyPolicy, OutPoint, ProverBounty, Stake, StateTrees, TxRecord, Unbonding, Utxo, Validator,
};

/// Marks an encoding in the protocol 5 layout (chain file, snapshot). A 1.2 encoding has no
/// marker; it starts with the network byte.
pub const V5_MAGIC: &[u8; 4] = b"WOK5";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorV4 {
    pub id: [u8; 32],
    pub pubkey: Vec<u8>,
    pub reward_address: Address,
    pub operator: Address,
    pub stake: Amount,
    pub self_bond: Amount,
    pub since_ms: u64,
    pub jailed: bool,
    pub entity: Option<String>,
    #[serde(default)]
    pub active_epoch: u64,
}

impl From<&Validator> for ValidatorV4 {
    fn from(v: &Validator) -> Self {
        ValidatorV4 {
            id: v.id,
            pubkey: v.pubkey.clone(),
            reward_address: v.reward_address,
            operator: v.operator,
            stake: v.stake,
            self_bond: v.self_bond,
            since_ms: v.since_ms,
            jailed: v.jailed,
            entity: v.entity.clone(),
            active_epoch: v.active_epoch,
        }
    }
}

impl From<ValidatorV4> for Validator {
    fn from(v: ValidatorV4) -> Self {
        Validator {
            id: v.id,
            pubkey: v.pubkey,
            reward_address: v.reward_address,
            operator: v.operator,
            stake: v.stake,
            self_bond: v.self_bond,
            since_ms: v.since_ms,
            jailed: v.jailed,
            entity: v.entity,
            active_epoch: v.active_epoch,
            delegator_pool: Amount::ZERO,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StakeV4 {
    pub amount: Amount,
    pub delegations: BTreeMap<[u8; 32], Amount>,
    pub unbonding: Vec<Unbonding>,
    pub locked_until: BTreeMap<[u8; 32], u64>,
    #[serde(default)]
    pub liquid: bool,
}

impl From<&Stake> for StakeV4 {
    fn from(s: &Stake) -> Self {
        StakeV4 {
            amount: s.amount,
            delegations: s.delegations.clone(),
            unbonding: s.unbonding.clone(),
            locked_until: s.locked_until.clone(),
            liquid: s.liquid,
        }
    }
}

impl From<StakeV4> for Stake {
    fn from(s: StakeV4) -> Self {
        Stake {
            amount: s.amount,
            delegations: s.delegations,
            unbonding: s.unbonding,
            locked_until: s.locked_until,
            vesting: BTreeMap::new(),
            liquid: s.liquid,
        }
    }
}

/// `ChainState` as release 1.2 encoded it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainStateV4 {
    pub network: u8,
    pub height: u64,
    pub head: Hash32,
    pub head_time_ms: u64,
    pub genesis_hash: Hash32,
    pub total_supply: Amount,
    pub utxos: BTreeMap<OutPoint, Utxo>,
    pub policies: BTreeMap<Address, KeyPolicy>,
    pub validators: BTreeMap<[u8; 32], ValidatorV4>,
    pub stakes: BTreeMap<Address, StakeV4>,
    pub records: BTreeMap<Hash32, TxRecord>,
    pub fees_paid: Amount,
    pub escrow_threshold: Amount,
    pub fee_reserve_bps: u64,
    pub reserve: Amount,
    pub reserve_day: u64,
    pub reserve_day_base: Amount,
    pub reserve_spent_today: Amount,
    pub reserve_block_height: u64,
    pub reserve_block_count: u32,
    pub epoch: u64,
    pub epoch_start_ms: u64,
    pub epoch_tx_count: u64,
    pub last_epoch_tx_per_min: u64,
    pub epoch_seed: Hash32,
    pub epoch_first_block: Hash32,
    pub committee: Vec<CommitteeMember>,
    pub slashed: BTreeSet<Hash32>,
    pub trees: StateTrees,
    #[serde(default)]
    pub base_pool: Amount,
    #[serde(default)]
    pub prover_pool: Amount,
    #[serde(default)]
    pub prover_bounties: BTreeMap<u64, ProverBounty>,
    #[serde(default)]
    pub epoch_opening: Hash32,
    #[serde(default)]
    pub provers: BTreeSet<Address>,
    #[serde(default)]
    pub proof_images: BTreeSet<[u32; 8]>,
}

impl ChainStateV4 {
    /// The protocol 4 form of a state, or `None` once it holds something protocol 4 cannot
    /// express (a delegator pool, a staked vesting schedule): a state past the switch.
    pub fn from_state(s: &ChainState) -> Option<Self> {
        if s.validators.values().any(|v| v.delegator_pool != Amount::ZERO) || s.stakes.values().any(|r| !r.vesting.is_empty()) {
            return None;
        }
        Some(ChainStateV4 {
            network: s.network,
            height: s.height,
            head: s.head,
            head_time_ms: s.head_time_ms,
            genesis_hash: s.genesis_hash,
            total_supply: s.total_supply,
            utxos: s.utxos.clone(),
            policies: s.policies.clone(),
            validators: s.validators.iter().map(|(k, v)| (*k, ValidatorV4::from(v))).collect(),
            stakes: s.stakes.iter().map(|(k, v)| (*k, StakeV4::from(v))).collect(),
            records: s.records.clone(),
            fees_paid: s.fees_paid,
            escrow_threshold: s.escrow_threshold,
            fee_reserve_bps: s.fee_reserve_bps,
            reserve: s.reserve,
            reserve_day: s.reserve_day,
            reserve_day_base: s.reserve_day_base,
            reserve_spent_today: s.reserve_spent_today,
            reserve_block_height: s.reserve_block_height,
            reserve_block_count: s.reserve_block_count,
            epoch: s.epoch,
            epoch_start_ms: s.epoch_start_ms,
            epoch_tx_count: s.epoch_tx_count,
            last_epoch_tx_per_min: s.last_epoch_tx_per_min,
            epoch_seed: s.epoch_seed,
            epoch_first_block: s.epoch_first_block,
            committee: s.committee.clone(),
            slashed: s.slashed.clone(),
            trees: s.trees.clone(),
            base_pool: s.base_pool,
            prover_pool: s.prover_pool,
            prover_bounties: s.prover_bounties.clone(),
            epoch_opening: s.epoch_opening,
            provers: s.provers.clone(),
            proof_images: s.proof_images.clone(),
        })
    }

    pub fn into_state(self) -> ChainState {
        let mut s = ChainState::new(self.network);
        // A 1.2 state is protocol 4: the first newer block will move it.
        s.protocol = crate::LEGACY_PROTOCOL;
        s.protocol_since_ms = 0;
        s.height = self.height;
        s.head = self.head;
        s.head_time_ms = self.head_time_ms;
        s.genesis_hash = self.genesis_hash;
        s.total_supply = self.total_supply;
        s.utxos = self.utxos;
        s.policies = self.policies;
        s.validators = self.validators.into_iter().map(|(k, v)| (k, v.into())).collect();
        s.stakes = self.stakes.into_iter().map(|(k, v)| (k, v.into())).collect();
        s.records = self.records;
        s.fees_paid = self.fees_paid;
        s.escrow_threshold = self.escrow_threshold;
        s.fee_reserve_bps = self.fee_reserve_bps;
        s.reserve = self.reserve;
        s.reserve_day = self.reserve_day;
        s.reserve_day_base = self.reserve_day_base;
        s.reserve_spent_today = self.reserve_spent_today;
        s.reserve_block_height = self.reserve_block_height;
        s.reserve_block_count = self.reserve_block_count;
        s.epoch = self.epoch;
        s.epoch_start_ms = self.epoch_start_ms;
        s.epoch_tx_count = self.epoch_tx_count;
        s.last_epoch_tx_per_min = self.last_epoch_tx_per_min;
        s.epoch_seed = self.epoch_seed;
        s.epoch_first_block = self.epoch_first_block;
        s.committee = self.committee;
        s.slashed = self.slashed;
        s.trees = self.trees;
        s.base_pool = self.base_pool;
        s.prover_pool = self.prover_pool;
        s.prover_bounties = self.prover_bounties;
        s.epoch_opening = self.epoch_opening;
        s.provers = self.provers;
        s.proof_images = self.proof_images;
        s
    }
}

/// Encode a state for a snapshot or a chain file: in the 1.2 layout while the chain is still on
/// protocol 4 (so a 1.2 peer, still welcome until the fork block, can read it), the marked
/// layout after.
pub fn encode_state(s: &ChainState) -> Vec<u8> {
    if s.protocol <= crate::LEGACY_PROTOCOL {
        if let Some(v4) = ChainStateV4::from_state(s) {
            return bincode::serialize(&v4).expect("state");
        }
    }
    let mut out = V5_MAGIC.to_vec();
    out.extend(bincode::serialize(s).expect("state"));
    out
}

/// Decode either layout. A 1.2 state comes back on protocol 4.
pub fn decode_state(bytes: &[u8]) -> Result<ChainState, bincode::Error> {
    if let Some(rest) = bytes.strip_prefix(V5_MAGIC.as_slice()) {
        return bincode::deserialize::<ChainState>(rest);
    }
    bincode::deserialize::<ChainStateV4>(bytes).map(ChainStateV4::into_state)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GenesisAllocationV4 {
    address: Address,
    amount: Amount,
    note: String,
    vesting: Option<Vesting>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GenesisSpecV4 {
    network: u8,
    chain_name: String,
    timestamp_ms: u64,
    escrow_threshold: Amount,
    fee_reserve_bps: u64,
    proof_images: Vec<[u32; 8]>,
    allocations: Vec<GenesisAllocationV4>,
    validators: Vec<GenesisValidator>,
}

/// The 1.2 encoding of a genesis that uses nothing protocol 5 added, or `None`.
pub fn genesis_v4_bytes(spec: &GenesisSpec) -> Option<Vec<u8>> {
    if spec.commission_bps != crate::consensus::COMMISSION_BPS
        || spec.protocol.is_some()
        || spec.allocations.iter().any(|a: &GenesisAllocation| a.stake_with.is_some())
    {
        return None;
    }
    let v4 = GenesisSpecV4 {
        network: spec.network,
        chain_name: spec.chain_name.clone(),
        timestamp_ms: spec.timestamp_ms,
        escrow_threshold: spec.escrow_threshold,
        fee_reserve_bps: spec.fee_reserve_bps,
        proof_images: spec.proof_images.clone(),
        allocations: spec
            .allocations
            .iter()
            .map(|a| GenesisAllocationV4 { address: a.address, amount: a.amount, note: a.note.clone(), vesting: a.vesting.clone() })
            .collect(),
        validators: spec.validators.clone(),
    };
    Some(bincode::serialize(&v4).expect("spec"))
}
