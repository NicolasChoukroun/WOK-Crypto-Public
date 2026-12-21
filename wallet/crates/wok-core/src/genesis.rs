//! Genesis. Supply is fixed here, once, and every later block is checked against this number.
//!
//! A network is defined by a `GenesisSpec` that every node must share byte for byte. The node
//! command `wok-node init` prints this file so an operator can copy it to the other servers.

use serde::{Deserialize, Serialize};

use crate::address::{Address, AddressKind};
use crate::amount::{Amount, MAX_SUPPLY, UNIT};
use crate::block::{Block, BlockHeader};
use crate::error::{Error, Result};
use crate::hash::Hash32;
use crate::state::{ChainState, KeyPolicy, OutPoint, Stake, Utxo, Validator};
use crate::tx::{Output, Release};
use crate::{NETWORK_DEV, NETWORK_MAIN, NETWORK_TEST};

pub mod launch;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisAllocation {
    pub address: Address,
    pub amount: Amount,
    pub note: String,
    /// Optional vesting, enforced by consensus: the amount is split into `tranches` locked
    /// outputs; tranche k unlocks at `genesis + cliff_ms + k × interval_ms`. A block that spends a
    /// tranche early is invalid, which is what the tokenomics document promises.
    #[serde(default)]
    pub vesting: Option<Vesting>,
    /// Stake the allocation from the first block instead of paying it out: the amount is
    /// delegated, split evenly, to these validators (indices into `GenesisSpec::validators`), so
    /// it earns fees from genesis. With `vesting`, the schedule then governs what may be
    /// unstaked (tranche k from `genesis + cliff_ms + k × interval_ms`) instead of what may be
    /// spent. This is how the founder allocation is "staked from day 1".
    #[serde(default)]
    pub stake_with: Option<Vec<u32>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Vesting {
    pub cliff_ms: u64,
    pub tranches: u32,
    pub interval_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisValidator {
    pub pubkey: Vec<u8>,
    pub reward: Address,
    pub stake: Amount,
    /// Declared controller for concentration checks at mainnet launch and voluntary exit.
    /// Votes still follow the uncapped stake of each committee member.
    #[serde(default)]
    pub entity: Option<String>,
    /// The stake cannot be unstaked before this time (genesis vesting of a staked allocation).
    #[serde(default)]
    pub locked_until_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisSpec {
    pub network: u8,
    pub chain_name: String,
    pub timestamp_ms: u64,
    /// The spending threshold is a genesis parameter, not a wallet setting. It is repriced by a
    /// versioned upgrade, and the header commits it so an old node refuses new blocks instead of
    /// mis-validating them.
    #[serde(default = "default_threshold")]
    pub escrow_threshold: Amount,
    /// Share of fees diverted to the protocol reserve, in basis points. Fixed at genesis.
    #[serde(default = "default_reserve_bps")]
    pub fee_reserve_bps: u64,
    /// Funded from the last liquid treasury share on mainnet.
    #[serde(default)]
    pub initial_reserve: Amount,
    /// Guest image ids consensus accepts for an epoch proof. Empty means the verifier's own
    /// compiled-in default, which is what a fresh network wants. Listing an id here is how an
    /// upgrade that changes the proof program is scheduled: every node of the new release lists
    /// both the old and the new id, so proofs of either verify during the transition.
    #[serde(default)]
    pub proof_images: Vec<[u32; 8]>,
    /// Operator commission on a committee seat's share, in basis points, for every validator.
    #[serde(default = "default_commission")]
    pub commission_bps: u64,
    /// The protocol the chain is born on.
    #[serde(default = "default_protocol")]
    pub protocol: u16,
    /// Who may admit validators while the chain is young (`Action::Admit`). `None`: anyone with the
    /// minimum bond may register from the first block.
    #[serde(default)]
    pub registrar: Option<Address>,
    /// Length of an epoch: this many blocks or this long, whichever comes first. The main network
    /// runs the protocol's values (1 000 blocks, 24 h); a test network may shorten them, so that a
    /// rehearsal sees several payouts in an hour instead of in days.
    #[serde(default = "default_epoch_blocks")]
    pub epoch_blocks: u64,
    #[serde(default = "default_epoch_ms")]
    pub epoch_ms: u64,
    pub allocations: Vec<GenesisAllocation>,
    pub validators: Vec<GenesisValidator>,
}

fn default_threshold() -> Amount {
    crate::consensus::SPEND_THRESHOLD
}

/// The oldest protocol a chain can be born on: the first whose epoch proof extends the one before it
/// and that limits the unspent outputs of an address, which are not optional.
pub const FIRST_PROTOCOL: u16 = 3;

pub fn default_epoch_blocks() -> u64 {
    crate::consensus::EPOCH_BLOCKS
}

pub fn default_epoch_ms() -> u64 {
    crate::consensus::EPOCH_MAX_MS
}

fn default_protocol() -> u16 {
    crate::PROTOCOL
}

fn default_commission() -> u64 {
    crate::consensus::COMMISSION_BPS
}

fn default_reserve_bps() -> u64 {
    crate::consensus::FEE_RESERVE_BPS
}

impl GenesisSpec {
    pub fn total(&self) -> Result<Amount> {
        let mut sum = self.initial_reserve.0;
        for a in &self.allocations {
            sum = sum.checked_add(a.amount.0).ok_or(Error::Overflow)?;
        }
        for v in &self.validators {
            sum = sum.checked_add(v.stake.0).ok_or(Error::Overflow)?;
        }
        if sum != MAX_SUPPLY {
            return Err(Error::Genesis(format!(
                "allocations total {sum} units, the fixed supply is {MAX_SUPPLY}"
            )));
        }
        Ok(Amount(sum))
    }

    /// Check every genesis parameter that a rule divides by or branches on, so a malformed
    /// genesis file is rejected at load instead of producing an invalid first block.
    pub fn validate(&self) -> Result<()> {
        self.total()?;
        if self.escrow_threshold == Amount::ZERO {
            return Err(Error::Genesis("escrow_threshold must be positive".into()));
        }
        // The reserve is taken from the total beside the prover's and the basic pool's fixed
        // shares. Anything above the remainder would leave a negative committee share.
        let reserved = self.fee_reserve_bps.saturating_add(crate::consensus::PROVER_SHARE_BPS + crate::consensus::BASIC_SHARE_BPS);
        if reserved > 10_000 {
            return Err(Error::Genesis(format!(
                "fee_reserve_bps {} leaves nothing for the committee: the prover ({} bp) and basic pool ({} bp) shares are fixed",
                self.fee_reserve_bps, crate::consensus::PROVER_SHARE_BPS, crate::consensus::BASIC_SHARE_BPS
            )));
        }
        if self.commission_bps > 10_000 {
            return Err(Error::Genesis("commission_bps above 100 %".into()));
        }
        if self.epoch_blocks < 2 || self.epoch_ms < 10_000 {
            return Err(Error::Genesis("an epoch needs at least 2 blocks and 10 seconds".into()));
        }
        if self.network == NETWORK_MAIN && (self.epoch_blocks, self.epoch_ms) != (default_epoch_blocks(), default_epoch_ms()) {
            return Err(Error::Genesis("the main network runs the protocol's epoch length".into()));
        }
        if self.protocol < FIRST_PROTOCOL || self.protocol > crate::PROTOCOL {
            return Err(Error::Genesis(format!("genesis protocol {} is not supported by this release", self.protocol)));
        }
        // The epoch-proof program is chain state, fixed at genesis: the main network must name
        // the id it accepts, so no node falls back to the id compiled into its own binary (WOK-10).
        if self.network == NETWORK_MAIN && self.proof_images.is_empty() {
            return Err(Error::Genesis("the main network's genesis must list the epoch-proof program id in proof_images".into()));
        }
        if self.proof_images.iter().any(|i| *i == [0u32; 8]) {
            return Err(Error::Genesis("proof_images contains an empty image id".into()));
        }
        if self.registrar.map(|r| r.network != self.network).unwrap_or(false) {
            return Err(Error::Genesis("the registrar address belongs to another network".into()));
        }
        for (i, a) in self.allocations.iter().enumerate() {
            if a.address.network != self.network {
                return Err(Error::Genesis(format!("allocation {i} address belongs to another network")));
            }
            if let Some(v) = &a.vesting {
                if v.tranches == 0 || v.interval_ms == 0 {
                    return Err(Error::Genesis(format!("allocation {i} needs tranches and a positive interval")));
                }
            }
            if let Some(targets) = &a.stake_with {
                if targets.is_empty() || targets.iter().any(|t| *t as usize >= self.validators.len()) {
                    return Err(Error::Genesis(format!("allocation {i} names an unknown validator")));
                }
            }
        }
        for (i, v) in self.validators.iter().enumerate() {
            if v.reward.network != self.network {
                return Err(Error::Genesis(format!("validator {i} reward address belongs to another network")));
            }
        }
        if self.network == NETWORK_MAIN {
            self.validate_main()?;
        }
        Ok(())
    }

    /// The chain's identity: the one value every node, snapshot, vote and proof of this chain
    /// carries (`ChainState::genesis_hash`). It is the hash of this file, so it is known before the
    /// genesis block is built and the state root can commit to it.
    pub fn hash(&self) -> Hash32 {
        // Prelaunch state layout revision. Never reuse the previous test chain's files or peers.
        Hash32::tagged(b"wok/genesis/v3", &[&bincode::serialize(self).expect("spec")])
    }

    /// The development network: one validator, and a faucet whose seed is published in
    /// `docs/PROTOCOL.md`. It exists so a wallet can be tried without a sale; it is never mainnet.
    pub fn dev() -> Self {
        let faucet = crate::keys::WalletKeys::from_seeds([0xA5; 32], [0xA6; 32])
            .public()
            .address(NETWORK_DEV, AddressKind::Direct);
        let validator_identity = crate::keys::IdentityKey::from_seed([0x07; 32]);
        let reward = crate::keys::WalletKeys::from_seeds([0x11; 32], [0x12; 32])
            .public()
            .address(NETWORK_DEV, AddressKind::Direct);
        GenesisSpec {
            network: NETWORK_DEV,
            chain_name: "WOK Devnet".into(),
            initial_reserve: Amount::ZERO,
            timestamp_ms: 1_767_225_600_000, // 2026-01-01T00:00:00Z, fixed so every node agrees
            escrow_threshold: crate::consensus::SPEND_THRESHOLD,
            fee_reserve_bps: crate::consensus::FEE_RESERVE_BPS,
            proof_images: Vec::new(),
            commission_bps: crate::consensus::COMMISSION_BPS,
            protocol: crate::PROTOCOL,
            registrar: None,
            epoch_blocks: default_epoch_blocks(),
            epoch_ms: default_epoch_ms(),
            allocations: vec![GenesisAllocation {
                address: faucet,
                amount: Amount(900_000_000 * UNIT),
                note: "development faucet".into(),
                vesting: None,
                stake_with: None,
            }],
            validators: vec![GenesisValidator {
                pubkey: validator_identity.public_bytes(),
                reward,
                stake: Amount(100_000_000 * UNIT),
                entity: None,
                locked_until_ms: None,
            }],
        }
    }

    /// A test network whose whole supply is the given validators' stake. It carries no
    /// allocation and no private key from this repository; a real test or main network is
    /// written by `wok-node genesis`, which adds the treasury and the staked founder allocation.
    pub fn test(validators: Vec<GenesisValidator>) -> Self {
        GenesisSpec {
            network: NETWORK_TEST,
            chain_name: "WOK Testnet".into(),
            initial_reserve: Amount::ZERO,
            timestamp_ms: 1_767_225_600_000,
            escrow_threshold: crate::consensus::SPEND_THRESHOLD,
            fee_reserve_bps: crate::consensus::FEE_RESERVE_BPS,
            proof_images: Vec::new(),
            commission_bps: crate::consensus::COMMISSION_BPS,
            protocol: crate::PROTOCOL,
            registrar: None,
            epoch_blocks: default_epoch_blocks(),
            epoch_ms: default_epoch_ms(),
            allocations: Vec::new(),
            validators,
        }
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let spec: GenesisSpec = serde_json::from_str(text).map_err(|e| Error::Genesis(e.to_string()))?;
        spec.validate()?;
        if spec.is_main_placeholder() {
            return Err(Error::Genesis("the prelaunch placeholder is not a mainnet genesis file".into()));
        }
        Ok(spec)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("spec is serialisable")
    }
}

/// Build the genesis block and the state it starts from. The allocation id is derived from the
/// spec, not from the block hash, so the outpoints exist before the header is hashed.
pub fn build(spec: &GenesisSpec) -> Result<(Block, ChainState)> {
    spec.validate()?;
    let supply = spec.total()?;
    let mut state = ChainState::new(spec.network);
    state.escrow_threshold = spec.escrow_threshold;
    state.fee_reserve_bps = spec.fee_reserve_bps;
    state.reserve = spec.initial_reserve;
    state.reserve_day_base = spec.initial_reserve;
    state.commission_bps = spec.commission_bps;
    state.protocol = spec.protocol;
    state.protocol_since_ms = 0;
    state.registrar = spec.registrar;
    state.epoch_blocks = spec.epoch_blocks;
    state.epoch_ms = spec.epoch_ms;
    state.genesis_hash = spec.hash();
    state.proof_images = spec.proof_images.iter().copied().collect();
    let alloc_id = Hash32::tagged(b"wok/genesis-alloc", &[&spec.hash().0]);
    let mut index = 0u32;
    for allocation in &spec.allocations {
        if allocation.amount == Amount::ZERO || allocation.stake_with.is_some() {
            continue;
        }
        if allocation.address.network != spec.network {
            return Err(Error::Genesis("an allocation address belongs to another network".into()));
        }
        let pieces: Vec<(Amount, Release)> = match &allocation.vesting {
            None => vec![(allocation.amount, Release::Immediate)],
            Some(v) => {
                if v.tranches == 0 {
                    return Err(Error::Genesis("vesting needs at least one tranche".into()));
                }
                let each = allocation.amount.0 / v.tranches as u64;
                (0..v.tranches)
                    .map(|k| -> Result<(Amount, Release)> {
                        let amount = if k + 1 == v.tranches { allocation.amount.0 - each * (v.tranches as u64 - 1) } else { each };
                        // Checked: a genesis date near the u64 limit must be refused, not wrapped.
                        let at = spec
                            .timestamp_ms
                            .checked_add(v.cliff_ms)
                            .and_then(|t| (k as u64).checked_mul(v.interval_ms).and_then(|d| t.checked_add(d)))
                            .ok_or_else(|| Error::Genesis("a vesting date overflows the clock".into()))?;
                        Ok((Amount(amount), Release::Locked { unlock_time_ms: at }))
                    })
                    .collect::<Result<Vec<_>>>()?
            }
        };
        for (amount, release) in pieces {
            let outpoint = OutPoint { txid: alloc_id, index };
            let mut output = Output::immediate(allocation.address, amount);
            output.release = release;
            state.utxos.insert(outpoint, Utxo { outpoint, output, created_height: 0, created_ms: spec.timestamp_ms });
            index += 1;
        }
        let threshold = spec.escrow_threshold;
        state.policies.entry(allocation.address).or_insert_with(|| KeyPolicy::fresh_for(threshold));
    }
    for v in &spec.validators {
        if v.pubkey.len() != 1312 {
            return Err(Error::Genesis("validator public key must be ML-DSA-44 (1312 bytes)".into()));
        }
        if v.reward.network != spec.network {
            return Err(Error::Genesis("a validator reward address belongs to another network".into()));
        }
        let id = Hash32::tagged(b"wok/validator/v1", &[&v.pubkey]).0;
        if state.validators.contains_key(&id) {
            return Err(Error::Genesis("duplicate validator".into()));
        }
        state.validators.insert(
            id,
            Validator {
                id,
                pubkey: v.pubkey.clone(),
                reward_address: v.reward,
                operator: v.reward,
                stake: v.stake,
                self_bond: v.stake,
                since_ms: spec.timestamp_ms,
                jailed: false,
                entity: v.entity.clone(),
                active_epoch: 0,
                delegator_pool: Amount::ZERO,
            },
        );
        // The stake belongs to the reward address, which can unstake it (after any lock).
        let rec: &mut Stake = state.stakes.entry(v.reward).or_default();
        rec.amount = rec.amount.checked_add(v.stake)?;
        let d = rec.delegations.entry(id).or_insert(Amount::ZERO);
        *d = d.checked_add(v.stake)?;
        if let Some(until) = v.locked_until_ms {
            rec.locked_until.insert(id, until);
        }
    }
    // Staked allocations: delegated from the first block, released by their schedule.
    let ids: Vec<[u8; 32]> = spec.validators.iter().map(|v| Hash32::tagged(b"wok/validator/v1", &[&v.pubkey]).0).collect();
    for allocation in &spec.allocations {
        let Some(targets) = &allocation.stake_with else { continue };
        if allocation.amount == Amount::ZERO {
            continue;
        }
        if allocation.address.network != spec.network {
            return Err(Error::Genesis("an allocation address belongs to another network".into()));
        }
        if targets.is_empty() {
            return Err(Error::Genesis("a staked allocation names no validator".into()));
        }
        if let Some(v) = &allocation.vesting {
            if v.tranches == 0 {
                return Err(Error::Genesis("vesting needs at least one tranche".into()));
            }
        }
        let n = targets.len() as u64;
        let each = allocation.amount.0 / n;
        for (k, index) in targets.iter().enumerate() {
            let id = *ids.get(*index as usize).ok_or(Error::Genesis("a staked allocation names an unknown validator".into()))?;
            let amount = Amount(if k as u64 + 1 == n { allocation.amount.0 - each * (n - 1) } else { each });
            let mut v = state.validators.get(&id).cloned().ok_or(Error::Genesis("unknown validator".into()))?;
            v.stake = v.stake.checked_add(amount)?;
            state.validators.insert(id, v);
            let rec: &mut Stake = state.stakes.entry(allocation.address).or_default();
            rec.amount = rec.amount.checked_add(amount)?;
            let d = rec.delegations.entry(id).or_insert(Amount::ZERO);
            *d = d.checked_add(amount)?;
            if let Some(vest) = &allocation.vesting {
                let first_unlock_ms = spec
                    .timestamp_ms
                    .checked_add(vest.cliff_ms)
                    .ok_or_else(|| Error::Genesis("a vesting date overflows the clock".into()))?;
                let entry = rec.vesting.entry(id).or_insert(crate::state::StakeVesting {
                    amount: Amount::ZERO,
                    first_unlock_ms,
                    tranches: vest.tranches,
                    interval_ms: vest.interval_ms,
                });
                // One schedule per address and validator: silently using the first one would
                // release the second allocation on the wrong dates.
                if (entry.first_unlock_ms, entry.tranches, entry.interval_ms) != (first_unlock_ms, vest.tranches, vest.interval_ms) {
                    return Err(Error::Genesis("one address has two vesting schedules with one validator: use separate addresses".into()));
                }
                entry.amount = entry.amount.checked_add(amount)?;
            }
        }
        let threshold = spec.escrow_threshold;
        state.policies.entry(allocation.address).or_insert_with(|| KeyPolicy::fresh_for(threshold));
    }
    state.total_supply = supply;
    // The trees are built once, from the complete genesis state, before the header commits them.
    state.rebuild_trees();
    state.height = 0;
    state.head_time_ms = spec.timestamp_ms;
    state.epoch_start_ms = spec.timestamp_ms;
    state.epoch_seed = Hash32::tagged(b"wok/epoch-seed/genesis", &[&spec.hash().0]);
    state.committee = state.next_committee();
    if spec.network == NETWORK_MAIN && !spec.is_main_placeholder() {
        launch::check_launch_power(&state)?;
    }
    if state.committee.is_empty() {
        return Err(Error::Genesis("genesis needs at least one validator with the minimum bond".into()));
    }
    // The genesis committee is the active set of epoch 0.
    state.open_epoch_active();
    let header = BlockHeader {
        version: spec.protocol,
        network: spec.network,
        height: 0,
        round: 0,
        epoch: 0,
        prev_hash: Hash32::ZERO,
        committee_size: state.committee.len() as u16,
        committee_power: crate::block::committee_power(&state.committee),
        utxo_root: state.utxo_root(),
        key_state_root: state.key_state_root(),
        validator_root: state.validator_root(),
        stake_root: state.stake_root(),
        globals_root: state.globals_root(),
        tx_root: crate::hash::merkle_root(&[]),
        evidence_root: crate::hash::merkle_root(&[]),
        timestamp_ms: spec.timestamp_ms,
        tx_count: 0,
        total_fees: Amount::ZERO,
        fee_reserve: Amount::ZERO,
        escrow_threshold: spec.escrow_threshold.0,
        producer_id: [0u8; 32],
        fee_split: Vec::new(),
        // The genesis header publishes the first committee: the root of every checkpoint chain.
        next_committee: state.committee.clone(),
    };
    let block = Block { header, txs: Vec::new(), evidence: Vec::new(), qc: None };
    state.head = block.hash();
    state.build_index();
    Ok((block, state))
}
