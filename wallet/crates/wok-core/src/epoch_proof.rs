//! The statement the epoch STARK proves, as plain Rust.
//!
//! [`run_epoch`] is executed twice: natively by a prover to check its witness, and inside the
//! zkVM guest (`zk/methods/guest`), whose receipt is the proof. Both run this same function,
//! so the proof says exactly what this code checks, nothing more:
//!
//! > Starting from a state whose five Poseidon2 roots, height, head hash and head time are those
//! > of `start_header` (the genesis header, or the epoch-boundary header that closed the previous
//! > epoch), applying `blocks` in order under the consensus rules of this crate (every
//! > transaction signature verified under ML-DSA-44, every spend, cap, escrow, policy, fee,
//! > staking and supply rule) leads to a state whose roots are those committed in the last
//! > block's header; that last block closes the epoch, and the blocks form an unbroken
//! > `prev_hash` chain from `start_header` to it. More than two thirds of the voting power of the
//! > committee named in `start_header` signed that last block.
//! >
//! > If the claim says `proven_from < epoch`, then the same holds for every epoch from
//! > `proven_from` to this one, the first of which opened with the header `origin`.
//!
//! The second part is recursion: the witness of epoch *e* carries the proof of *e* - 1, the guest
//! verifies it, and checks that it ends exactly where *e* starts. So one receipt covers the whole
//! run of epochs, and it replaces every receipt before it. A run that starts at the genesis header
//! (`proven_from == 0`, `origin` = the genesis header's digest) proves the chain from genesis.
//!
//! What it deliberately leaves outside:
//!  * The certificates of the blocks before the closing one. The `prev_hash` chain binds those
//!    blocks to the closing header, which the committee signed. The proof shows that each committee
//!    from `proven_from` on signed the end of its epoch; it cannot show that a committee signed only
//!    one chain, so which chain is canonical is still the committee's decision.
//!  * The state roots in the headers inside the epoch. Only the opening and closing roots are
//!    proved; intermediate roots are as good as the committee that certified them.

use serde::{Deserialize, Serialize};

use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::address::Address;
use crate::block::{check_proposal_owned, Block, BlockHeader};
use crate::error::{Error, Result};
use crate::hash::Hash32;
use crate::state::ChainState;
use crate::tx::Action;

/// Version of the statement. Part of the claim, so a verifier never accepts a proof of an older
/// or newer statement as this one.
pub const STATEMENT_VERSION: u32 = 4;

/// Everything the prover feeds the guest for one epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochWitness {
    /// Genesis header for epoch 0, otherwise the header that closed the previous epoch.
    pub start_header: BlockHeader,
    /// The state right after `start_header`. Node-local `records` are ignored.
    pub start_state: ChainState,
    /// Every block of the epoch, in order; the last one closes it and carries its certificate. Those
    /// of the other blocks may be omitted.
    pub blocks: Vec<Block>,
    /// Where the epoch's bounty goes. Committed in the claim, so a copied proof pays its maker.
    pub reward_to: Address,
    /// Image id of the epoch program, needed only when the epoch contains proof claims: inside
    /// the zkVM their receipts are verified by composition against this id, which the claim
    /// then states (`EpochClaim::verified_images`) for the verifier to check.
    pub proof_image: Option<[u32; 8]>,
    /// The proof of the previous epoch, which this one extends. Never present for epoch 0. Without
    /// it, a later epoch is proved alone and starts a new run (`EpochClaim::proven_from`), which
    /// consensus pays only after a gap (`ChainState::may_restart_proofs`).
    pub previous: Option<PreviousProof>,
}

impl EpochWitness {
    /// Drop the signatures the statement does not need: the certificates of all blocks but the last,
    /// and in that one every signer beyond a quorum, smallest voting power first. Each signature costs
    /// the prover time.
    pub fn trim_certificates(&mut self) {
        let Some((last, rest)) = self.blocks.split_last_mut() else { return };
        for b in rest {
            b.qc = None;
        }
        if let Some(qc) = &mut last.qc {
            qc.trim(&self.start_header.next_committee);
        }
    }
}

/// The proof of the epoch before the one being proved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviousProof {
    pub claim: EpochClaim,
    /// The program its receipt is a proof of.
    pub image: [u32; 8],
    /// The receipt. The prover hands it to the zkVM as an assumption and empties this field before
    /// the guest reads the witness: the guest needs only the claim.
    pub receipt: Vec<u8>,
}

/// How [`run_epoch`] checks the receipt in [`PreviousProof`]: natively with the RISC Zero verifier,
/// in the guest by composition (`env::verify`).
pub type PreviousVerifier = fn(&PreviousProof) -> Result<()>;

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
    /// First epoch of the run of epochs this receipt covers: every one from here to `epoch` is
    /// proved. Equal to `epoch` when no previous proof was extended.
    pub proven_from: u64,
    /// Digest of the header that opened `proven_from`: the genesis header for a proof from genesis.
    pub origin: Hash32,
    /// Every program whose receipts were verified anywhere under this one: those of proof claims in
    /// blocks, of the previous epoch, and those their own claims state. The receipt is worth no more
    /// than these programs, so a verifier refuses any it does not accept. Sorted, no repeats.
    pub verified_images: Vec<[u32; 8]>,
}

impl EpochClaim {
    /// Does this claim cover the chain from the genesis header whose digest is given?
    pub fn from_genesis(&self, genesis_header: Hash32) -> bool {
        self.proven_from == 0 && self.origin == genesis_header
    }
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
pub fn run_epoch(w: EpochWitness, verify_previous: PreviousVerifier) -> Result<EpochClaim> {
    let EpochWitness { start_header, mut start_state, blocks, reward_to, proof_image, previous } = w;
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
    // The opening header names the committee in office, and its digest is in the claim.
    last.qc
        .as_ref()
        .ok_or_else(|| Error::Invalid("the last block has no certificate".into()))?
        .verify(&genesis_hash, &start_header.next_committee, last.header.height, &last.header.digest())?;
    let epoch = start_state.epoch;
    if is_genesis && epoch != 0 {
        return Err(Error::Invalid("the genesis header opens epoch 0".into()));
    }
    let mut images: BTreeSet<[u32; 8]> = BTreeSet::new();
    let (proven_from, origin) = match &previous {
        None => (epoch, start_digest),
        Some(_) if is_genesis => return Err(Error::Invalid("nothing comes before the genesis epoch".into())),
        Some(p) => {
            let c = &p.claim;
            if c.statement_version != STATEMENT_VERSION || c.network != network || c.genesis_hash != genesis_hash {
                return Err(Error::Invalid("the previous proof is of another statement or chain".into()));
            }
            if c.epoch.checked_add(1) != Some(epoch)
                || c.end_header != start_digest
                || c.end_height != start_header.height
                || c.end_roots != start_roots
            {
                return Err(Error::Invalid("the previous proof does not end where this epoch starts".into()));
            }
            verify_previous(p)?;
            images.insert(p.image);
            images.extend(c.verified_images.iter().copied());
            (c.proven_from, c.origin)
        }
    };
    if has_claims {
        images.extend(proof_image);
        for tx in blocks.iter().flat_map(|b| b.txs.iter()) {
            if let Some(Action::EpochProof { claim, .. }) = &tx.action {
                images.extend(claim.verified_images.iter().copied());
            }
        }
    }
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
        proven_from,
        origin,
        verified_images: images.into_iter().collect(),
    })
}

/// Checks a verifier makes besides the receipt itself. `end` is the digest of the header that
/// closed the claim's epoch, which this node already holds as certified; `origins` are the headers
/// it accepts as the start of a run: the genesis header's digest for a proof from genesis. A
/// header's digest covers its height, epoch and roots, and the proof ties the claim's to it.
pub fn claim_links(claim: &EpochClaim, network: u8, genesis_hash: Hash32, origins: &[Hash32], end: Hash32) -> Result<()> {
    if claim.statement_version != STATEMENT_VERSION {
        return Err(Error::Invalid(format!("proof of statement v{}, this node checks v{}", claim.statement_version, STATEMENT_VERSION)));
    }
    if claim.network != network || claim.genesis_hash != genesis_hash {
        return Err(Error::Genesis("proof belongs to another chain".into()));
    }
    if !origins.contains(&claim.origin) {
        return Err(Error::Invalid("proof does not start at the expected header".into()));
    }
    if claim.end_header != end {
        return Err(Error::Invalid("proof does not end at the checkpoint".into()));
    }
    if claim.reward_to.network != network {
        return Err(Error::UnknownNetwork(claim.reward_to.network));
    }
    Ok(())
}
