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
use crate::{NETWORK_DEV, NETWORK_TEST, PROTOCOL_VERSION};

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
    /// Entity label (e.g. "founder"). All validators sharing a label hold fewer than one third
    /// of the committee seats, so a known entity can never finalise blocks alone.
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
    /// Guest image ids consensus accepts for an epoch proof. Empty means the verifier's own
    /// compiled-in default, which is what a fresh network wants. Listing an id here is how an
    /// upgrade that changes the proof program is scheduled: every node of the new release lists
    /// both the old and the new id, so proofs of either verify during the transition.
    #[serde(default)]
    pub proof_images: Vec<[u32; 8]>,
    pub allocations: Vec<GenesisAllocation>,
    pub validators: Vec<GenesisValidator>,
}

fn default_threshold() -> Amount {
    crate::consensus::SPEND_THRESHOLD
}

fn default_reserve_bps() -> u64 {
    crate::consensus::FEE_RESERVE_BPS
}

impl GenesisSpec {
    pub fn total(&self) -> Result<Amount> {
        let mut sum: u64 = 0;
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

    pub fn hash(&self) -> Hash32 {
        Hash32::tagged(b"wok/genesis/v1", &[&bincode::serialize(self).expect("spec")])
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
            timestamp_ms: 1_767_225_600_000, // 2026-01-01T00:00:00Z, fixed so every node agrees
            escrow_threshold: crate::consensus::SPEND_THRESHOLD,
            fee_reserve_bps: crate::consensus::FEE_RESERVE_BPS,
            proof_images: Vec::new(),
            allocations: vec![GenesisAllocation {
                address: faucet,
                amount: Amount(900_000_000 * UNIT),
                note: "development faucet".into(),
                vesting: None,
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

    /// The test network: the public launch allocation from the tokenomics document, with no
    /// private key anywhere in this repository. Spending from these addresses needs operator
    /// keys, so a test network is funded from its own faucet, not from here.
    pub fn test(validators: Vec<GenesisValidator>) -> Self {
        GenesisSpec {
            network: NETWORK_TEST,
            chain_name: "WOK Testnet".into(),
            timestamp_ms: 1_767_225_600_000,
            escrow_threshold: crate::consensus::SPEND_THRESHOLD,
            fee_reserve_bps: crate::consensus::FEE_RESERVE_BPS,
            proof_images: Vec::new(),
            allocations: Vec::new(),
            validators,
        }
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let spec: GenesisSpec = serde_json::from_str(text).map_err(|e| Error::Genesis(e.to_string()))?;
        spec.total()?;
        Ok(spec)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("spec is serialisable")
    }
}

/// Build the genesis block and the state it starts from. The allocation id is derived from the
/// spec, not from the block hash, so the outpoints exist before the header is hashed.
pub fn build(spec: &GenesisSpec) -> Result<(Block, ChainState)> {
    let supply = spec.total()?;
    let mut state = ChainState::new(spec.network);
    state.escrow_threshold = spec.escrow_threshold;
    state.fee_reserve_bps = spec.fee_reserve_bps;
    state.proof_images = spec.proof_images.iter().copied().collect();
    let alloc_id = Hash32::tagged(b"wok/genesis-alloc", &[&spec.hash().0]);
    let mut index = 0u32;
    for allocation in &spec.allocations {
        if allocation.amount == Amount::ZERO {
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
                    .map(|k| {
                        let amount = if k + 1 == v.tranches { allocation.amount.0 - each * (v.tranches as u64 - 1) } else { each };
                        let at = spec.timestamp_ms + v.cliff_ms + k as u64 * v.interval_ms;
                        (Amount(amount), Release::Locked { unlock_time_ms: at })
                    })
                    .collect()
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
    state.total_supply = supply;
    // The trees are built once, from the complete genesis state, before the header commits them.
    state.rebuild_trees();
    state.height = 0;
    state.head_time_ms = spec.timestamp_ms;
    state.epoch_start_ms = spec.timestamp_ms;
    state.epoch_seed = Hash32::tagged(b"wok/epoch-seed/genesis", &[&spec.hash().0]);
    let size = crate::consensus::committee_size_for(0, 0, state.eligible().len());
    state.committee = state.select_committee(state.epoch_seed, 0, size);
    if state.committee.is_empty() {
        return Err(Error::Genesis("genesis needs at least one validator with the minimum bond".into()));
    }
    let header = BlockHeader {
        version: PROTOCOL_VERSION,
        network: spec.network,
        height: 0,
        round: 0,
        epoch: 0,
        prev_hash: Hash32::ZERO,
        committee_size: state.committee.len() as u16,
        quorum: crate::consensus::quorum(state.committee.len()) as u16,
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
    state.genesis_hash = block.hash();
    Ok((block, state))
}
