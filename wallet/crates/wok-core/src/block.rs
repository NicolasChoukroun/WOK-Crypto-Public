//! Blocks, votes, quorum certificates and the one function that turns a state and a candidate
//! block into the next state (`execute`). The producer and every validator run the same function;
//! a header field that disagrees with what `execute` derives makes the block invalid.
//!
//! Consensus is a two-phase BFT protocol (prevote, precommit) with a lock, in the Tendermint
//! family. A block is final when members holding more than two thirds of the committee's stake have
//! *precommitted* it; the
//! quorum certificate carries those precommit signatures. The vote logic lives in `wok-net`;
//! this module holds the pieces every node must agree on byte for byte.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::amount::Amount;
use crate::consensus::{self, BLOCK_BYTE_CAP, MAX_TXS_PER_BLOCK};
use crate::error::{Error, Result};
use crate::hash::{merkle_root, Hash32};
use crate::keys::verify_with;
use crate::state::{ChainState, CommitteeMember};
use crate::tx::Tx;
use crate::{CTX_ATTEST, PROTOCOL};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u16,
    pub network: u8,
    pub height: u64,
    /// The round in which this block was first proposed; `producer_id` is that round's leader.
    pub round: u32,
    pub epoch: u64,
    pub prev_hash: Hash32,
    pub committee_size: u16,
    /// Total voting power of the committee in office: a certificate needs more than two thirds.
    pub committee_power: u64,
    pub utxo_root: Hash32,
    pub key_state_root: Hash32,
    pub validator_root: Hash32,
    pub stake_root: Hash32,
    pub globals_root: Hash32,
    pub tx_root: Hash32,
    pub evidence_root: Hash32,
    pub timestamp_ms: u64,
    pub tx_count: u32,
    pub total_fees: Amount,
    pub fee_reserve: Amount,
    pub escrow_threshold: u64,
    pub producer_id: [u8; 32],
    /// Coinbase: who receives the validators' share of the fees. Recomputed by every node.
    pub fee_split: Vec<([u8; 32], u64)>,
    /// Non-empty only on the last block of an epoch: the committee that verifies the next
    /// epoch, with its public keys. This is what lets a syncing node verify the chain of
    /// checkpoints from genesis without any transaction body.
    pub next_committee: Vec<CommitteeMember>,
}

impl BlockHeader {
    pub fn digest(&self) -> Hash32 {
        Hash32::tagged(b"wok/header/v1", &[&bincode::serialize(self).expect("header is serialisable")])
    }

    pub fn is_epoch_boundary(&self) -> bool {
        !self.next_committee.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VoteKind {
    Prevote,
    Precommit,
}

/// One committee member's vote. `block == Hash32::ZERO` is a vote for nothing (nil).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    pub kind: VoteKind,
    pub height: u64,
    pub round: u32,
    pub block: Hash32,
    pub validator: [u8; 32],
    pub signature: Vec<u8>,
}

/// The exact bytes a vote signs. `chain` is the chain's identity (`GenesisSpec::hash`): a server
/// that validates on a test network and on the main one with the same key must not produce votes
/// that look like an equivocation on either.
pub fn vote_message(chain: &Hash32, kind: VoteKind, height: u64, round: u32, block: &Hash32) -> Vec<u8> {
    let k = match kind {
        VoteKind::Prevote => 0u8,
        VoteKind::Precommit => 1u8,
    };
    Hash32::tagged(b"wok/vote/v1", &[&chain.0, &[k], &height.to_le_bytes(), &round.to_le_bytes(), &block.0]).0.to_vec()
}

impl Vote {
    pub fn sign(chain: &Hash32, kind: VoteKind, height: u64, round: u32, block: Hash32, key: &crate::keys::IdentityKey) -> Result<Vote> {
        let signature = key.sign(CTX_ATTEST, &vote_message(chain, kind, height, round, &block))?;
        Ok(Vote { kind, height, round, block, validator: key.id(), signature })
    }

    pub fn verify(&self, chain: &Hash32, pubkey: &[u8]) -> bool {
        verify_with(pubkey, CTX_ATTEST, &vote_message(chain, self.kind, self.height, self.round, &self.block), &self.signature)
    }
}

/// Kept for the wire: one signature inside a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    pub validator: [u8; 32],
    pub signature: Vec<u8>,
}

/// Precommit signatures for `block` in `round`, from members with more than two thirds of the
/// committee's voting power.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct QuorumCertificate {
    pub height: u64,
    pub round: u32,
    pub block: Hash32,
    pub signers: Vec<Attestation>,
}

impl QuorumCertificate {
    /// Verify against the committee that was in office for this height. Every signer must be a
    /// member, appear once and sign correctly; anything else rejects the whole certificate.
    pub fn verify(&self, chain: &Hash32, committee: &[CommitteeMember], height: u64, block: &Hash32) -> Result<()> {
        if self.height != height || &self.block != block || committee.is_empty() {
            return Err(Error::BadQuorum);
        }
        let msg = vote_message(chain, VoteKind::Precommit, self.height, self.round, &self.block);
        let mut seen = BTreeSet::new();
        let mut signed = 0u128;
        for a in &self.signers {
            if !seen.insert(a.validator) {
                return Err(Error::BadQuorum);
            }
            let member = committee.iter().find(|m| m.id == a.validator).ok_or(Error::BadQuorum)?;
            if !verify_with(&member.pubkey, CTX_ATTEST, &msg, &a.signature) {
                return Err(Error::BadQuorum);
            }
            signed += member.power as u128;
        }
        if !consensus::has_quorum(signed, committee_power(committee) as u128) {
            return Err(Error::BadQuorum);
        }
        Ok(())
    }

    /// Keep the fewest signers that still make a quorum: those with the most voting power.
    pub fn trim(&mut self, committee: &[CommitteeMember]) {
        let power = |a: &Attestation| committee.iter().find(|m| m.id == a.validator).map_or(0, |m| m.power) as u128;
        let total = committee_power(committee) as u128;
        self.signers.sort_by_key(|a| std::cmp::Reverse(power(a)));
        let mut signed = 0u128;
        if let Some(enough) = self.signers.iter().position(|a| {
            signed += power(a);
            consensus::has_quorum(signed, total)
        }) {
            self.signers.truncate(enough + 1);
        }
    }
}

/// Total voting power of a committee. The whole supply fits a `u64`, so this cannot overflow.
pub fn committee_power(committee: &[CommitteeMember]) -> u64 {
    committee.iter().map(|m| m.power).sum()
}

/// Proof that one validator signed two different blocks for the same (kind, height, round).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoubleSign {
    pub a: Vote,
    pub b: Vote,
}

impl DoubleSign {
    pub fn id(&self) -> Hash32 {
        let k = if self.a.kind == VoteKind::Prevote { 0u8 } else { 1u8 };
        Hash32::tagged(
            b"wok/evidence",
            &[&self.a.validator, &self.a.height.to_le_bytes(), &self.a.round.to_le_bytes(), &[k]],
        )
    }

    pub fn check(&self, state: &ChainState) -> Result<()> {
        let (a, b) = (&self.a, &self.b);
        if a.validator != b.validator || a.kind != b.kind || a.height != b.height || a.round != b.round || a.block == b.block {
            return Err(Error::Invalid("evidence does not show two different votes".into()));
        }
        let v = state.validators.get(&a.validator).ok_or(Error::Invalid("evidence names an unknown validator".into()))?;
        if !a.verify(&state.genesis_hash, &v.pubkey) || !b.verify(&state.genesis_hash, &v.pubkey) {
            return Err(Error::Invalid("evidence signature invalid".into()));
        }
        if state.slashed.contains(&self.id()) {
            return Err(Error::Invalid("this equivocation was already punished".into()));
        }
        if a.height.saturating_add(consensus::EVIDENCE_MAX_AGE_BLOCKS) < state.height {
            return Err(Error::Invalid("evidence is too old".into()));
        }
        if !state.eligible().iter().any(|v| v.id != a.validator) {
            return Err(Error::Invalid("the last eligible validator cannot be expelled".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<Tx>,
    #[serde(default)]
    pub evidence: Vec<DoubleSign>,
    pub qc: Option<QuorumCertificate>,
}

impl Block {
    pub fn hash(&self) -> Hash32 {
        self.header.digest()
    }

    pub fn size(&self) -> usize {
        bincode::serialized_size(self).unwrap_or(u64::MAX) as usize
    }

    /// The size the block cap applies to: everything the producer chose. The certificate is added
    /// after the vote, so counting it would let a block pass the vote and then be refused as final,
    /// which no node could ever get past.
    pub fn body_size(&self) -> usize {
        let qc = bincode::serialized_size(&self.qc).unwrap_or(0) as usize;
        self.size() - qc
    }

    pub fn tx_root(&self) -> Hash32 {
        tx_root(&self.txs)
    }

    /// True when the header commits to exactly this body. A proposal is signed over its header's
    /// hash alone, so this must hold before a body received from the network is stored under that
    /// hash: otherwise a relay could pair a good header with a broken body and have the good
    /// block refused.
    pub fn body_matches_header(&self) -> bool {
        self.header.tx_count as usize == self.txs.len()
            && self.tx_root() == self.header.tx_root
            && evidence_root(&self.evidence) == self.header.evidence_root
    }

    pub fn total_fees(&self) -> Amount {
        total_fees(&self.txs)
    }
}

/// Fees of all transactions. They are summed before each one is checked against the coins it
/// spends, so made-up fees must not overflow the sum; a block with such a fee is refused later.
fn total_fees(txs: &[Tx]) -> Amount {
    Amount(txs.iter().fold(0u64, |sum, t| sum.saturating_add(t.fee.0)))
}

/// Root over the block's transactions, signatures included (`Tx::full_hash`).
pub fn tx_root(txs: &[Tx]) -> Hash32 {
    merkle_root(&txs.iter().map(|t| t.full_hash()).collect::<Vec<_>>())
}

/// Root over the block's evidence, both signed votes included.
pub fn evidence_root(evidence: &[DoubleSign]) -> Hash32 {
    let leaf = |e: &DoubleSign| Hash32::tagged(b"wok/evidence-full/v1", &[&bincode::serialize(e).expect("evidence")]);
    merkle_root(&evidence.iter().map(leaf).collect::<Vec<_>>())
}

/// The leader for `(height, round)`: lowest `H(seed ‖ id ‖ height ‖ round) / weight` over the
/// committee. The seed is fixed when the epoch starts, so the previous block's producer cannot
/// steer who leads next. No VRF, no elliptic curve.
///
/// What the seed decides is only the order of proposers (and the prover of the day). Who sits on
/// the committee and what a vote is worth follow stake, so a producer that tried many closing
/// blocks to find a seed it likes would gain neither votes nor fees. The order is public for the
/// whole epoch; a leader that is knocked offline costs the chain one 5 s round.
pub fn leader(seed: Hash32, height: u64, round: u32, committee: &[CommitteeMember]) -> Option<&CommitteeMember> {
    committee
        .iter()
        .filter(|m| m.weight > 0)
        .map(|m| {
            let t = Hash32::tagged(b"wok/ticket", &[&seed.0, &m.id, &height.to_le_bytes(), &round.to_le_bytes()]);
            let mut b = [0u8; 16];
            b.copy_from_slice(&t.0[..16]);
            (u128::from_le_bytes(b) / m.weight as u128, m)
        })
        .min_by(|a, b| a.0.cmp(&b.0).then(a.1.id.cmp(&b.1.id)))
        .map(|(_, m)| m)
}

/// How a block's fees are split, each share taken from the total: 5 % to the reserve
/// (`fee_reserve_bps`), 12 % to the epoch's prover, 20 % to the basic pool (divided equally, once
/// per epoch, among every wallet that attested) and the remaining 63 % to the validators on the
/// committee by weight, who share it with their delegators.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeeSplit {
    pub reserve: u64,
    /// For the epoch STARK bounty (`consensus::PROVER_SHARE_BPS`).
    pub prover: u64,
    /// For every attesting wallet (`consensus::BASIC_SHARE_BPS`).
    pub base: u64,
    pub to_validators: u64,
    pub validators: Vec<([u8; 32], u64)>,
}

pub fn fee_split(state: &ChainState, total: u64) -> FeeSplit {
    if total == 0 {
        return FeeSplit::default();
    }
    // The committee share goes only to seats that proved liveness in the epoch before this one.
    // That set is fixed when the epoch starts (`ChainState::epoch_active`), not read from the
    // heartbeats arriving during it: a block producer decides which transactions go into its
    // block, so a live test would let a leader leave out every other seat's heartbeat and take
    // the whole committee share for itself. A certificate cannot be used here either: the epoch
    // STARK deliberately excludes QCs, so a QC-dependent split could not be proved. With no seat
    // ever active, every seat is paid.
    let paid: Vec<&crate::state::CommitteeMember> = if state.epoch_active.is_empty() {
        state.committee.iter().collect()
    } else {
        let active: Vec<&crate::state::CommitteeMember> = state
            .committee
            .iter()
            .filter(|m| {
                state.epoch_active.contains(&m.id)
                    && state.validators.get(&m.id).map(|v| !v.jailed).unwrap_or(false)
            })
            .collect();
        if active.is_empty() { state.committee.iter().collect() } else { active }
    };
    let weight: u128 = paid.iter().map(|m| m.weight as u128).sum();
    if weight == 0 {
        return FeeSplit { reserve: total, prover: 0, base: 0, to_validators: 0, validators: Vec::new() };
    }
    let reserve = ((total as u128 * state.fee_reserve_bps as u128) / 10_000) as u64;
    let prover = ((total as u128 * consensus::PROVER_SHARE_BPS as u128) / 10_000) as u64;
    let base = ((total as u128 * consensus::BASIC_SHARE_BPS as u128) / 10_000) as u64;
    // Checked: a genesis whose shares add up to more than the fees must never wrap here (WOK-32).
    let to_validators = total.checked_sub(reserve).and_then(|x| x.checked_sub(prover)).and_then(|x| x.checked_sub(base)).unwrap_or(0);
    let mut out = Vec::with_capacity(paid.len());
    let mut given = 0u64;
    for (i, m) in paid.iter().enumerate() {
        let amount = if i + 1 == paid.len() {
            to_validators - given
        } else {
            (to_validators as u128 * m.weight as u128 / weight) as u64
        };
        given += amount;
        out.push((m.id, amount));
    }
    FeeSplit { reserve, prover, base, to_validators, validators: out }
}

pub fn coinbase_id(prev: Hash32, height: u64) -> Hash32 {
    Hash32::tagged(b"wok/coinbase", &[&prev.0, &height.to_le_bytes()])
}

/// What a candidate block derives: every header field that is not a free choice of the producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    pub roots: [Hash32; 5],
    pub fee_split: Vec<([u8; 32], u64)>,
    pub fee_reserve: Amount,
    pub next_committee: Vec<CommitteeMember>,
}

/// Apply `txs` and `evidence` at `timestamp_ms` to a copy of `state` and return the next state
/// and the derived header fields. Pure: same inputs, same outputs, on every node.
pub fn execute(
    state: &ChainState,
    txs: &[Tx],
    evidence: &[DoubleSign],
    timestamp_ms: u64,
) -> Result<(ChainState, Derived)> {
    execute_owned(state.clone(), txs, evidence, timestamp_ms, true)
}

/// [`execute`] on a state the caller gives up, without cloning it. With `with_roots` false the
/// five state roots are not computed and `Derived::roots` is all zero: the epoch prover uses
/// this for every block but the last of an epoch, because the proof's claim is about the
/// roots at the epoch boundary and recomputing them per block would cost the whole state each
/// time. Every other rule runs unchanged.
pub fn execute_owned(
    mut next: ChainState,
    txs: &[Tx],
    evidence: &[DoubleSign],
    timestamp_ms: u64,
    with_roots: bool,
) -> Result<(ChainState, Derived)> {
    let height = next.height + 1;
    let total = total_fees(txs).0;
    let split = fee_split(&next, total);
    next.height = height;
    next.head_time_ms = timestamp_ms;
    next.reveal_boxes()?;
    let mut expelled = false;
    for e in evidence {
        e.check(&next)?;
        // A validator is slashed once: a second proof of equivocation by a validator already
        // jailed is recorded as punished but moves no further stake.
        let was_jailed = next.validators.get(&e.a.validator).map(|v| v.jailed).unwrap_or(true);
        next.slashed.insert(e.id());
        if was_jailed {
            continue;
        }
        let seated = next.committee.iter().any(|m| m.id == e.a.validator);
        next.slash(&e.a.validator);
        expelled |= seated;
    }
    let mut seen = BTreeSet::new();
    for tx in txs {
        if !seen.insert(tx.txid()) {
            return Err(Error::Invalid("transaction repeated in block".into()));
        }
        next.apply_validated(tx, height, timestamp_ms)?;
    }
    finish_execution(next, split, expelled, with_roots)
}

// The parent hash and epoch markers stay fixed until this step. Both proposal
// selection and independent validation settle rewards and epoch changes here.
fn finish_execution(mut next: ChainState, split: FeeSplit, expelled: bool, with_roots: bool) -> Result<(ChainState, Derived)> {
    let height = next.height;
    let timestamp_ms = next.head_time_ms;
    let prev_head = next.head;
    let prev_epoch = next.epoch;
    let prev_epoch_seed = next.epoch_seed;
    let prev_epoch_first_block = next.epoch_first_block;
    let prev_epoch_start_ms = next.epoch_start_ms;
    next.release_unbonded(height, timestamp_ms);
    next.credit_fees(&coinbase_id(prev_head, height), height, timestamp_ms, &split.validators)?;
    next.reserve = Amount(next.reserve.0.saturating_add(split.reserve));
    next.base_pool = Amount(next.base_pool.0.saturating_add(split.base));
    next.prune_records(timestamp_ms);
    // The first block of an epoch records its parent (the block that opened the epoch); the
    // next epoch's seed mixes it in. Set before the roots so the commitment covers it.
    if prev_epoch_first_block == Hash32::ZERO {
        next.epoch_first_block = prev_head;
        // The parent of an epoch's first block is the header that closed the epoch before it:
        // its STARK bounty opens now, with both headers it must join.
        next.open_prover_bounty(prev_epoch, prev_head, timestamp_ms);
    }
    next.prover_pool = Amount(next.prover_pool.0.saturating_add(split.prover));
    next.expire_prover_bounties(timestamp_ms);

    // Epoch boundary: after `epoch_blocks` blocks (1 000) or `epoch_ms` (24 h), whichever comes
    // first. A member
    // caught voting twice ends the epoch at once, so it keeps its vote for no further block; the
    // boundary header hands over to the next committee like any other.
    let mut next_committee = Vec::new();
    if expelled || height.saturating_sub(next.epoch_start_height) >= next.epoch_blocks || timestamp_ms.saturating_sub(prev_epoch_start_ms) >= next.epoch_ms {
        let elapsed = timestamp_ms.saturating_sub(prev_epoch_start_ms).max(60_000);
        let rate = next.epoch_tx_count.saturating_mul(60_000) / elapsed;
        let epoch = prev_epoch + 1;
        let seed = Hash32::tagged(b"wok/epoch-seed", &[&prev_epoch_seed.0, &prev_epoch_first_block.0, &epoch.to_le_bytes()]);
        // Allot the basic pool to this epoch's attesters, then settle the delegator pools.
        next.close_basic_pool()?;
        next.distribute_delegator_pools(height, timestamp_ms)?;
        // Enough validators have joined: the registrar's say ends here, for good.
        if next.registrar.is_some() && next.eligible().len() >= consensus::OPEN_REGISTRATION_AT {
            next.open_registration();
        }
        let committee = next.next_committee();
        if committee.is_empty() {
            return Err(Error::Invalid("no eligible validator left for the next epoch".into()));
        }
        next.epoch = epoch;
        next.open_participation(height, timestamp_ms)?;
        next.epoch_seed = seed;
        next.epoch_start_ms = timestamp_ms;
        next.epoch_start_height = height;
        next.epoch_tx_count = 0;
        next.last_epoch_tx_per_min = rate;
        next.epoch_first_block = Hash32::ZERO;
        next.committee = committee.clone();
        // The seats paid during this epoch are fixed here, from the liveness proved in the epoch
        // that just ended; nothing a leader does inside the epoch (including leaving a seat's
        // heartbeat out of a block) can change them.
        next.open_epoch_active();
        next_committee = committee;
    }
    let roots = if with_roots {
        next.settle_trees();
        [next.utxo_root(), next.key_state_root(), next.validator_root(), next.stake_root(), next.globals_root()]
    } else {
        [Hash32::ZERO; 5]
    };
    Ok((next, Derived { roots, fee_split: split.validators, fee_reserve: Amount(split.reserve), next_committee }))
}

/// Build a candidate header for the producer.
pub fn header_for(
    state: &ChainState,
    txs: &[Tx],
    evidence: &[DoubleSign],
    producer_id: [u8; 32],
    round: u32,
    timestamp_ms: u64,
) -> Result<BlockHeader> {
    // A producer always writes its own protocol; on an older chain that block is the fork.
    let mut s = state.clone();
    s.enter_protocol(PROTOCOL, timestamp_ms);
    let (_, d) = execute_owned(s, txs, evidence, timestamp_ms, true)?;
    Ok(candidate_header(state, txs, evidence, producer_id, round, timestamp_ms, d))
}

fn candidate_header(
    state: &ChainState, txs: &[Tx], evidence: &[DoubleSign], producer_id: [u8; 32],
    round: u32, timestamp_ms: u64, d: Derived,
) -> BlockHeader {
    BlockHeader {
        version: PROTOCOL,
        network: state.network,
        height: state.height + 1,
        round,
        epoch: state.epoch,
        prev_hash: state.head,
        committee_size: state.committee.len() as u16,
        committee_power: committee_power(&state.committee),
        utxo_root: d.roots[0],
        key_state_root: d.roots[1],
        validator_root: d.roots[2],
        stake_root: d.roots[3],
        globals_root: d.roots[4],
        tx_root: tx_root(txs),
        evidence_root: evidence_root(evidence),
        timestamp_ms,
        tx_count: txs.len() as u32,
        total_fees: total_fees(txs),
        fee_reserve: d.fee_reserve,
        escrow_threshold: state.escrow_threshold.0,
        producer_id,
        fee_split: d.fee_split,
        next_committee: d.next_committee,
    }
}

/// A producer applies pool entries once, in order. Only the producer uses this
/// draft. Voters and the commit path still execute the entire block independently.
pub struct Candidate<'a> {
    parent: &'a ChainState,
    next: ChainState,
    txs: Vec<Tx>,
    seen: BTreeSet<Hash32>,
}

impl<'a> Candidate<'a> {
    pub fn new(parent: &'a ChainState, now: u64) -> Result<Self> {
        let mut next = parent.clone();
        next.enter_protocol(PROTOCOL, now);
        next.height += 1;
        next.head_time_ms = now;
        next.reveal_boxes()?;
        Ok(Self { parent, next, txs: Vec::new(), seen: BTreeSet::new() })
    }

    pub fn count(&self) -> usize { self.txs.len() }

    pub fn try_add(&mut self, tx: Tx) -> Result<bool> {
        let height = self.next.height;
        let now = self.next.head_time_ms;
        let Ok(plan) = self.next.validate(&tx, height, now) else { return Ok(false) };
        if !self.seen.insert(tx.txid()) { return Ok(false); }
        self.next.apply(&tx, &plan, height, now)?;
        self.txs.push(tx);
        Ok(true)
    }

    pub fn finish(self, producer: [u8; 32], round: u32, evidence: Vec<DoubleSign>) -> Result<Block> {
        let Self { parent, next, txs, .. } = self;
        let now = next.head_time_ms;
        // Evidence precedes transactions. If present, re-execute in consensus
        // order. If incompatible, the selected transactions still stand alone.
        if !evidence.is_empty() {
            if let Ok(header) = header_for(parent, &txs, &evidence, producer, round, now) {
                return Ok(Block { header, txs, evidence, qc: None });
            }
        }
        let split = fee_split(parent, total_fees(&txs).0);
        let (_, d) = finish_execution(next, split, false, true)?;
        let header = candidate_header(parent, &txs, &[], producer, round, now, d);
        Ok(Block { header, txs, evidence: Vec::new(), qc: None })
    }
}

/// Everything a validator checks on a proposal before it prevotes, without the certificate.
/// Returns the state the block leads to.
pub fn check_proposal(state: &ChainState, block: &Block, now_ms: u64) -> Result<ChainState> {
    check_header_against(state, block, now_ms)?;
    let next = finish_proposal(state.clone(), block, true)?;
    // In a debug build, run the block the way the epoch prover does too: trees updated at the end
    // must give the roots that trees updated at every change gave.
    #[cfg(debug_assertions)]
    {
        let mut deferred = state.clone();
        deferred.defer_trees();
        let same = finish_proposal(deferred, block, true).is_ok_and(|s| s.trees_match() && s.head == next.head);
        assert!(same, "deferred trees disagree at height {}", block.header.height);
    }
    Ok(next)
}

/// [`check_proposal`] for the epoch prover: consumes the state instead of cloning it, and checks
/// the five state roots only when `check_roots` is set (the last block of the epoch). The
/// certificate is not checked here either: inside the proof, blocks are bound to the certified
/// epoch-boundary header by their `prev_hash` chain instead.
pub fn check_proposal_owned(state: ChainState, block: &Block, now_ms: u64, check_roots: bool) -> Result<ChainState> {
    check_header_against(&state, block, now_ms)?;
    finish_proposal(state, block, check_roots)
}

fn check_header_against(state: &ChainState, block: &Block, now_ms: u64) -> Result<()> {
    let h = &block.header;
    // Future timestamp tolerance must never open the chain before genesis.
    if state.height == 0 && now_ms < state.head_time_ms {
        return Err(Error::Timestamp);
    }
    // Not older than the chain (after a fork the old form is refused), not newer than this
    // release (it could not run those rules: it is outdated).
    if h.version < state.protocol || h.version > PROTOCOL {
        return Err(Error::Version(h.version));
    }
    if h.network != state.network {
        return Err(Error::UnknownNetwork(h.network));
    }
    if h.prev_hash != state.head || h.height != state.height + 1 {
        return Err(Error::NotExtending);
    }
    if h.epoch != state.epoch {
        return Err(Error::Invalid("wrong epoch".into()));
    }
    if h.timestamp_ms <= state.head_time_ms || h.timestamp_ms > now_ms.saturating_add(consensus::MAX_CLOCK_DRIFT_MS) {
        return Err(Error::Timestamp);
    }
    // A leader of round r cannot claim its slot before the slot opens.
    let slot_open = state.head_time_ms + h.round as u64 * consensus::LEADER_TIMEOUT_SECS * 1_000;
    if h.timestamp_ms < slot_open {
        return Err(Error::Timestamp);
    }
    if block.txs.len() > MAX_TXS_PER_BLOCK || block.body_size() > BLOCK_BYTE_CAP {
        return Err(Error::BlockTooLarge);
    }
    if !block.body_matches_header() {
        return Err(Error::Invalid("the body is not the one the header commits to".into()));
    }
    if block.total_fees() != h.total_fees {
        return Err(Error::Invalid("total_fees mismatch".into()));
    }
    if h.escrow_threshold != state.escrow_threshold.0 {
        return Err(Error::Invalid(format!(
            "block was produced under a {} threshold, this node runs {}",
            h.escrow_threshold, state.escrow_threshold.0
        )));
    }
    if h.committee_size as usize != state.committee.len() || h.committee_power != committee_power(&state.committee) {
        return Err(Error::Invalid("committee_size or committee_power does not match the committee in office".into()));
    }
    let elected = leader(state.epoch_seed, h.height, h.round, &state.committee).ok_or(Error::NotLeader)?;
    if elected.id != h.producer_id {
        return Err(Error::NotLeader);
    }
    Ok(())
}

fn finish_proposal(mut state: ChainState, block: &Block, check_roots: bool) -> Result<ChainState> {
    let h = &block.header;
    // A block of a newer protocol is the hard fork: it and every block after it run it.
    state.enter_protocol(h.version, h.timestamp_ms);
    let total_supply = state.total_supply;
    let (mut next, d) = execute_owned(state, &block.txs, &block.evidence, h.timestamp_ms, check_roots)?;
    if d.fee_split != h.fee_split || d.fee_reserve != h.fee_reserve {
        return Err(Error::Invalid("fee split or reserve share does not match the rule".into()));
    }
    if d.next_committee != h.next_committee {
        return Err(Error::Invalid("next committee does not match the rule".into()));
    }
    let roots = [h.utxo_root, h.key_state_root, h.validator_root, h.stake_root, h.globals_root];
    if check_roots && roots != d.roots {
        return Err(Error::Invalid("state root mismatch".into()));
    }
    if next.supply_now() != total_supply {
        return Err(Error::SupplyChanged(format!("{} != {}", next.supply_now(), total_supply)));
    }
    // In a debug build, prove that the incremental commitments still equal a rebuild from the
    // maps. A mutation that bypassed a helper would otherwise surface as a silent split later.
    debug_assert!(
        !check_roots || next.trees_match(),
        "state commitment drifted from the maps at height {}",
        h.height
    );
    next.head = block.hash();
    Ok(next)
}

/// Apply a certified block: full proposal checks plus the precommit certificate, verified
/// against the committee in office before the block.
pub fn apply_block(state: &mut ChainState, block: &Block, now_ms: u64) -> Result<()> {
    *state = certified_state(state, block, now_ms)?;
    Ok(())
}

/// Stage a certified transition so a node can persist its body before publishing it.
pub fn certified_state(state: &ChainState, block: &Block, now_ms: u64) -> Result<ChainState> {
    let qc = block.qc.as_ref().ok_or(Error::BadQuorum)?;
    qc.verify(&state.genesis_hash, &state.committee, block.header.height, &block.hash())?;
    check_proposal(state, block, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The certificate comes after the vote: it must not decide whether the block is too large.
    #[test]
    fn the_certificate_does_not_count_towards_the_block_cap() {
        let (_, state) = crate::genesis::build(&crate::genesis::GenesisSpec::dev()).unwrap();
        let header = header_for(&state, &[], &[], [0; 32], 0, state.head_time_ms + 1).unwrap();
        let mut block = Block { header, txs: vec![], evidence: vec![], qc: None };
        let voted = block.body_size();
        let signer = Attestation { validator: [1; 32], signature: vec![7; 3_309] };
        block.qc = Some(QuorumCertificate { height: 1, round: 0, block: block.hash(), signers: vec![signer; 43] });
        assert_eq!(block.body_size(), voted);
        assert!(block.size() > voted + 43 * 3_309);
    }

    #[test]
    fn made_up_fees_do_not_overflow_the_sum() {
        let mut tx = Tx::new(crate::TxKind::Transfer, crate::NETWORK_DEV);
        tx.fee = Amount(u64::MAX);
        assert_eq!(total_fees(&[tx.clone(), tx]), Amount(u64::MAX));
    }
}
