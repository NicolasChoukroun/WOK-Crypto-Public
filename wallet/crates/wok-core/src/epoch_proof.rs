//! The statement the epoch STARK proves, as plain Rust.
//!
//! [`run_epoch`] is executed twice: natively by a prover to check its witness, and inside the
//! zkVM guest (`crates/wok-zk/guest`), whose receipt is the proof. Both run this same function,
//! so the proof says exactly what this code checks, nothing more:
//!
//! > Starting from a state whose five Poseidon2 roots, height, head hash and head time are those
//! > of `start_header` (the genesis header, or the epoch-boundary header that closed the previous
//! > epoch), applying `blocks` in order under the consensus rules of this crate (every
//! > transaction signature verified under ML-DSA-44, every spend, cap, escrow, policy, fee,
//! > staking and supply rule) leads to a state whose roots are those committed in the last
//! > block's header; that last block closes the epoch, and the blocks form an unbroken
//! > `prev_hash` chain from `start_header` to it.
//!
//! What it deliberately leaves outside:
//!  * Quorum certificates. The verifier checks the certificate on the closing header (the
//!    checkpoint) outside the proof, which is cheap; the `prev_hash` chain then binds every block
//!    of the epoch to that certified header. The proof establishes validity; which chain is
//!    canonical is still the committee's decision, as on every proof-of-stake chain.
//!  * The state roots in the headers inside the epoch. Only the opening and closing roots are
//!    proved; intermediate roots are as good as the committee that certified them.

use serde::{Deserialize, Serialize};

use std::sync::OnceLock;

use crate::address::Address;
use crate::block::{check_proposal_owned, Block, BlockHeader};
use crate::error::{Error, Result};
use crate::hash::Hash32;
use crate::state::ChainState;

/// Version of the statement. Part of the claim, so a verifier never accepts a proof of an older
/// or newer statement as this one.
pub const STATEMENT_VERSION: u32 = 1;

/// Everything the prover feeds the guest for one epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochWitness {
    /// Genesis header for epoch 0, otherwise the header that closed the previous epoch.
    pub start_header: BlockHeader,
    /// The state right after `start_header`. Node-local `records` are ignored.
    pub start_state: ChainState,
    /// Every block of the epoch, in order; the last one closes it. Certificates may be omitted.
    pub blocks: Vec<Block>,
    /// Where the epoch's bounty goes. Committed in the claim, so a copied proof pays its maker.
    pub reward_to: Address,
    /// Image id of the epoch program, needed only when the epoch contains proof claims: inside
    /// the zkVM their receipts are verified by composition against this id, which the claim
    /// then states (`EpochClaim::verified_image`) for the verifier to check.
    pub proof_image: Option<[u32; 8]>,
}

/// The public output of the proof (the receipt's journal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochClaim {
    pub statement_version: u32,
    pub network: u8,
    pub genesis_hash: Hash32,
    /// The epoch the blocks belong to.
    pub epoch: u64,
    /// Digest of `start_header` and the roots it commits.
    pub start_header: Hash32,
    pub start_height: u64,
    pub start_roots: [Hash32; 5],
    /// Digest of the closing header (the checkpoint) and the roots it commits.
    pub end_header: Hash32,
    pub end_height: u64,
    pub end_roots: [Hash32; 5],
    pub blocks: u64,
    pub transactions: u64,
    /// The epoch's bounty goes here (`Action::EpochProof`).
    pub reward_to: Address,
    /// Set when the epoch contained proof claims: the image their receipts were verified against.
    /// A verifier accepts only its own epoch image here.
    pub verified_image: Option<[u32; 8]>,
}

/// How proof-claim receipts are checked while validating a block. A node installs the RISC Zero
/// verifier (`wok_zk`); the zkVM guest installs composition (`env::verify`). Without one, a proof
/// claim is invalid, which is the safe default.
///
/// The image ids are passed in from genesis state rather than baked into the check: a guest
/// upgrade changes the id, and an id that consensus accepts is a chain parameter, exactly like the
/// spending threshold. That makes a proof-program upgrade a scheduled, versioned fork instead of a
/// silent split between old and new nodes.
pub type ProofVerifier = fn(&EpochClaim, &[u8], &[[u32; 8]]) -> Result<()>;

static VERIFIER: OnceLock<ProofVerifier> = OnceLock::new();

/// Install the verifier once per process; later calls are ignored.
pub fn set_proof_verifier(f: ProofVerifier) {
    let _ = VERIFIER.set(f);
}

pub fn verify_with_installed(claim: &EpochClaim, receipt: &[u8], allowed_images: &[[u32; 8]]) -> Result<()> {
    match VERIFIER.get() {
        Some(f) => f(claim, receipt, allowed_images),
        None => Err(Error::Invalid("this build cannot verify epoch proofs".into())),
    }
}

pub fn header_roots(h: &BlockHeader) -> [Hash32; 5] {
    [h.utxo_root, h.key_state_root, h.validator_root, h.stake_root, h.globals_root]
}

pub fn state_roots(s: &ChainState) -> [Hash32; 5] {
    [s.utxo_root(), s.key_state_root(), s.validator_root(), s.stake_root(), s.globals_root()]
}

/// Check one epoch and return what was proved. See the module documentation.
pub fn run_epoch(w: EpochWitness) -> Result<EpochClaim> {
    let EpochWitness { start_header, mut start_state, blocks, reward_to, proof_image } = w;
    let has_claims = blocks.iter().flat_map(|b| b.txs.iter()).any(|t| t.kind == crate::tx::TxKind::Prove);
    if has_claims && proof_image.is_none() {
        return Err(Error::Invalid("this epoch holds proof claims: the witness must name the image".into()));
    }
    let start_digest = start_header.digest();
    // The opening state must be the one the opening header commits to.
    start_state.records.clear();
    // The trees come from the prover too. Rebuild them from the maps: a witness whose trees carry
    // the right roots over maps that say something else would otherwise prove a transition from a
    // state that never existed.
    start_state.rebuild_trees();
    let start_roots = state_roots(&start_state);
    if start_roots != header_roots(&start_header) {
        return Err(Error::Invalid("opening state does not match the opening header's roots".into()));
    }
    if start_state.head != start_digest
        || start_state.height != start_header.height
        || start_state.head_time_ms != start_header.timestamp_ms
        || start_state.network != start_header.network
    {
        return Err(Error::Invalid("opening state is not the state after the opening header".into()));
    }
    let is_genesis = start_header.height == 0 && start_header.prev_hash == Hash32::ZERO;
    if !is_genesis && !start_header.is_epoch_boundary() {
        return Err(Error::Invalid("opening header does not close an epoch".into()));
    }
    if start_state.epoch_first_block != Hash32::ZERO {
        return Err(Error::Invalid("opening state is not at the start of an epoch".into()));
    }
    let last = blocks.last().ok_or_else(|| Error::Invalid("an epoch has at least one block".into()))?;
    if !last.header.is_epoch_boundary() {
        return Err(Error::Invalid("the last block does not close the epoch".into()));
    }
    let network = start_state.network;
    let genesis_hash = start_state.genesis_hash;
    let epoch = start_state.epoch;
    let mut transactions = 0u64;
    let n = blocks.len();
    let mut state = start_state;
    // Only the roots at the two ends are proved: the trees are updated once, before the last
    // block's roots are compared (`check_roots` below).
    state.defer_trees();
    for (i, block) in blocks.iter().enumerate() {
        let is_last = i + 1 == n;
        if block.header.is_epoch_boundary() != is_last {
            return Err(Error::Invalid("an epoch boundary inside the epoch".into()));
        }
        transactions += block.txs.len() as u64;
        // `now` is the block's own time: the clock-drift rule is a live-network rule and has
        // nothing to say about a block that is being re-checked later.
        state = check_proposal_owned(state, block, block.header.timestamp_ms, is_last)?;
    }
    let end = &blocks[n - 1].header;
    if state.epoch != epoch + 1 {
        return Err(Error::Invalid("the epoch did not advance".into()));
    }
    Ok(EpochClaim {
        statement_version: STATEMENT_VERSION,
        network,
        genesis_hash,
        epoch,
        start_header: start_digest,
        start_height: start_header.height,
        start_roots,
        end_header: state.head,
        end_height: end.height,
        end_roots: header_roots(end),
        blocks: n as u64,
        transactions,
        reward_to,
        verified_image: if has_claims { proof_image } else { None },
    })
}

/// Checks a verifier makes after the receipt itself verified: the claim must join the two
/// headers it names, and those must be the headers this node already holds as certified.
pub fn claim_links(claim: &EpochClaim, network: u8, genesis_hash: Hash32, start: &BlockHeader, end: &BlockHeader) -> Result<()> {
    if claim.statement_version != STATEMENT_VERSION {
        return Err(Error::Invalid(format!("proof of statement v{}, this node checks v{}", claim.statement_version, STATEMENT_VERSION)));
    }
    if claim.network != network || claim.genesis_hash != genesis_hash {
        return Err(Error::Genesis("proof belongs to another chain".into()));
    }
    if claim.start_header != start.digest() || claim.start_height != start.height || claim.start_roots != header_roots(start) {
        return Err(Error::Invalid("proof does not start at the expected header".into()));
    }
    if claim.end_header != end.digest() || claim.end_height != end.height || claim.end_roots != header_roots(end) {
        return Err(Error::Invalid("proof does not end at the checkpoint".into()));
    }
    if claim.epoch != end.epoch {
        return Err(Error::Invalid("proof is for another epoch".into()));
    }
    if claim.reward_to.network != network {
        return Err(Error::UnknownNetwork(claim.reward_to.network));
    }
    Ok(())
}
