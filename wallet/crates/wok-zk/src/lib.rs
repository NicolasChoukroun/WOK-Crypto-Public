//! The epoch STARK, on the verifying side.
//!
//! Each epoch, a prover runs the WOK consensus rules over the epoch's blocks inside the RISC
//! Zero zkVM (`wallet/zk`) and publishes an [`EpochProof`]: the public claim
//! ([`EpochClaim`]: from which header and roots to which header and roots) and a *succinct*
//! receipt. A succinct receipt is a STARK: FRI over BabyBear with Poseidon2, recursively
//! compressed, about 200 KiB, no elliptic curve and no trusted setup. The Groth16 form that RISC
//! Zero also offers is a SNARK on BN254 and is refused here by type, not by configuration.
//!
//! What a valid proof means is defined by `wok_core::epoch_proof::run_epoch`; this crate checks
//! that the receipt is genuine, that it was produced by exactly that program
//! ([`EPOCH_IMAGE_ID`]), and that its claim runs from the genesis header (or the header that
//! opened the chain's current run of proofs) to a header this node already holds as certified.
//! The proof of an epoch contains the proof of the one before it, so the newest is the only one
//! that matters.

use risc0_zkvm::{InnerReceipt, Receipt};
use serde::{Deserialize, Serialize};
pub use wok_core::epoch_proof::{EpochClaim, EpochWitness, PreviousProof, STATEMENT_VERSION};
use wok_core::Hash32;

mod image_id;
pub use image_id::EPOCH_IMAGE_ID;

/// A fingerprint of everything the epoch guest is compiled from, under the `wallet` folder: the
/// consensus rules, the guest itself, its vendored code and its lock file. Line endings do not count.
pub fn guest_sources(wallet: &std::path::Path) -> std::io::Result<String> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
        for e in std::fs::read_dir(dir)? {
            let p = e?.path();
            if !p.is_dir() {
                out.push(p);
            } else if p.file_name().map(|n| n != "target").unwrap_or(true) {
                walk(&p, out)?;
            }
        }
        Ok(())
    }
    let mut files = vec![wallet.join("crates/wok-core/Cargo.toml")];
    walk(&wallet.join("crates/wok-core/src"), &mut files)?;
    walk(&wallet.join("zk/methods/guest"), &mut files)?;
    let mut list = Vec::new();
    for f in files {
        let name = f.strip_prefix(wallet).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        let text: Vec<u8> = std::fs::read(&f)?.into_iter().filter(|b| *b != b'\r').collect();
        list.push((name, Hash32::tagged(b"wok/guest-source", &[&text]).0));
    }
    list.sort();
    let mut all = Vec::new();
    for (name, hash) in list {
        all.extend_from_slice(name.as_bytes());
        all.push(0);
        all.extend_from_slice(&hash);
    }
    Ok(Hash32::tagged(b"wok/guest-sources", &[&all]).to_hex())
}

/// The image ids accepted when the chain's `proof_images` set is empty. A hard fork that changes
/// the epoch program lists both images in genesis state, so earlier proofs stay valid.
pub fn accepted_image_ids() -> Vec<[u32; 8]> {
    vec![EPOCH_IMAGE_ID]
}

/// A succinct receipt is about 200–250 KiB; anything far larger is refused before decoding.
pub const MAX_RECEIPT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ZkError {
    #[error("this build has no epoch image id: the prover has not been built for it")]
    NoImage,
    #[error("receipt of {0} bytes is over the limit")]
    TooLarge(usize),
    #[error("receipt does not decode: {0}")]
    Decode(String),
    #[error("only a succinct STARK receipt is accepted, not {0}")]
    WrongKind(&'static str),
    #[error("receipt does not verify: {0}")]
    Verify(String),
    #[error("the claim attached does not match the receipt's journal")]
    ClaimMismatch,
    #[error("{0}")]
    Link(String),
}

/// One epoch's proof of state, as stored and as sent between nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochProof {
    pub claim: EpochClaim,
    /// `bincode` of a `risc0_zkvm::Receipt` whose inner receipt is `Succinct`.
    pub receipt: Vec<u8>,
}

impl EpochProof {
    pub fn epoch(&self) -> u64 {
        self.claim.epoch
    }

    /// Hex image id, for logs and the inspector API.
    pub fn image_hex() -> String {
        EPOCH_IMAGE_ID.iter().map(|w| hex::encode(w.to_le_bytes())).collect()
    }
}

pub fn image_is_set() -> bool {
    EPOCH_IMAGE_ID != [0u32; 8]
}

/// Full nodes and light verifiers must agree on the program at mainnet launch.
pub fn check_genesis_image(spec: &wok_core::genesis::GenesisSpec) -> wok_core::Result<()> {
    if spec.network == wok_core::NETWORK_MAIN && (!image_is_set() || spec.proof_images != [EPOCH_IMAGE_ID]) {
        return Err(wok_core::Error::Genesis("mainnet epoch proof program does not match this release".into()));
    }
    Ok(())
}

/// Check the receipt alone: genuine, succinct, from [`EPOCH_IMAGE_ID`], journal equal to the
/// attached claim.
pub fn verify_receipt(proof: &EpochProof) -> Result<(), ZkError> {
    if !image_is_set() {
        return Err(ZkError::NoImage);
    }
    verify_receipt_for(proof, EPOCH_IMAGE_ID)
}

/// [`verify_receipt`] against an explicit image id (the prover checks its own output with it).
pub fn verify_receipt_for(proof: &EpochProof, image: [u32; 8]) -> Result<(), ZkError> {
    verify_receipt_with(proof, image, &[image])
}

/// [`verify_receipt_for`] with an explicit set of images a nested proof claim may name. During an
/// upgrade both the old and the new program are accepted; a proof of a foreign program never is.
pub fn verify_receipt_with(proof: &EpochProof, image: [u32; 8], allowed: &[[u32; 8]]) -> Result<(), ZkError> {
    if proof.receipt.len() > MAX_RECEIPT_BYTES {
        return Err(ZkError::TooLarge(proof.receipt.len()));
    }
    // Look at the receipt kind BEFORE decoding: a composite receipt contains receipts, so decoding
    // a hostile one recurses without bound and overflows the stack (WOK-01). `Receipt` begins
    // with `inner: InnerReceipt`, a bincode enum (u32 variant index, little endian) whose order
    // is Composite = 0, Succinct = 1, Groth16 = 2, Fake = 3. Only a succinct receipt is accepted.
    if proof.receipt.len() < 4 {
        return Err(ZkError::Decode("receipt is too short".into()));
    }
    let variant = u32::from_le_bytes([proof.receipt[0], proof.receipt[1], proof.receipt[2], proof.receipt[3]]);
    match variant {
        1 => {}
        0 => return Err(ZkError::WrongKind("a composite receipt")),
        2 => return Err(ZkError::WrongKind("a Groth16 SNARK")),
        3 => return Err(ZkError::WrongKind("a fake development receipt")),
        _ => return Err(ZkError::WrongKind("an unknown receipt kind")),
    }
    use bincode::Options;
    let receipt: Receipt = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(MAX_RECEIPT_BYTES as u64)
        .deserialize(&proof.receipt)
        .map_err(|e| ZkError::Decode(e.to_string()))?;
    match &receipt.inner {
        InnerReceipt::Succinct(_) => {}
        InnerReceipt::Composite(_) => return Err(ZkError::WrongKind("a composite receipt")),
        InnerReceipt::Groth16(_) => return Err(ZkError::WrongKind("a Groth16 SNARK")),
        InnerReceipt::Fake(_) => return Err(ZkError::WrongKind("a fake development receipt")),
        _ => return Err(ZkError::WrongKind("an unknown receipt kind")),
    }
    receipt.verify(image).map_err(|e| ZkError::Verify(e.to_string()))?;
    let claim: EpochClaim = bincode::deserialize(&receipt.journal.bytes).map_err(|e| ZkError::Decode(e.to_string()))?;
    if claim != proof.claim {
        return Err(ZkError::ClaimMismatch);
    }
    // Every receipt verified under this one, at any depth, must be of an accepted epoch program, or
    // the recursion would trust a foreign program.
    if claim.verified_images.iter().any(|inner| !allowed.contains(inner)) {
        return Err(ZkError::Verify("the epoch verified proofs of another program".into()));
    }
    Ok(())
}

/// The verifier a node installs into consensus (`wok_core::epoch_proof::set_proof_verifier`), used
/// when a block carries a proof claim. `allowed` comes from genesis state; an empty list means the
/// compiled-in [`EPOCH_IMAGE_ID`], which is what a fresh network uses. Consensus accepts a proof
/// whose program id is in the list, so a guest upgrade that lists both ids is a scheduled fork.
pub fn consensus_verifier(claim: &EpochClaim, receipt: &[u8], allowed: &[[u32; 8]]) -> wok_core::Result<()> {
    let proof = EpochProof { claim: claim.clone(), receipt: receipt.to_vec() };
    accepted_image(&proof, allowed).map(|_| ()).map_err(|e| wok_core::Error::Invalid(format!("epoch proof: {e}")))
}

/// The accepted program this receipt is a proof of. An empty `allowed` means the compiled-in
/// [`EPOCH_IMAGE_ID`].
pub fn accepted_image(proof: &EpochProof, allowed: &[[u32; 8]]) -> Result<[u32; 8], ZkError> {
    let images: Vec<[u32; 8]> = if allowed.is_empty() { accepted_image_ids() } else { allowed.to_vec() };
    images
        .iter()
        .copied()
        .find(|image| verify_receipt_with(proof, *image, &images).is_ok())
        .ok_or_else(|| ZkError::Verify("no accepted image id verifies this receipt".into()))
}

/// Install [`consensus_verifier`]; call once at start-up, before any block is checked.
pub fn install() {
    wok_core::epoch_proof::set_proof_verifier(consensus_verifier);
}

impl EpochProof {
    /// The transaction that claims this proof's bounty. Anyone may broadcast it: the reward
    /// address is inside the proof.
    pub fn claim_tx(&self, network: u8, genesis: Hash32) -> wok_core::Tx {
        let mut tx = wok_core::Tx::new(wok_core::TxKind::Prove, network);
        tx.genesis = genesis;
        tx.action = Some(wok_core::Action::EpochProof { claim: self.claim.clone(), receipt: self.receipt.clone() });
        tx
    }
}

/// Everything a node checks before it stores or relays a proof: the receipt, and that the claim
/// runs from one of `origins` (the genesis header's digest for a proof from genesis) to `end` (the
/// digest of the checkpoint that closed its epoch), on this chain. `allowed` is the chain's accepted
/// image-id set (`ChainState::proof_images`); empty means the compiled-in [`EPOCH_IMAGE_ID`].
/// Returns the image the receipt is a proof of.
pub fn verify_epoch(
    proof: &EpochProof,
    network: u8,
    genesis_hash: Hash32,
    origins: &[Hash32],
    end: Hash32,
    allowed: &[[u32; 8]],
) -> Result<[u32; 8], ZkError> {
    // The cheap link check first: a proof for the wrong headers is refused without the STARK.
    wok_core::epoch_proof::claim_links(&proof.claim, network, genesis_hash, origins, end).map_err(|e| ZkError::Link(e.to_string()))?;
    accepted_image(proof, allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim() -> EpochClaim {
        EpochClaim {
            statement_version: STATEMENT_VERSION,
            network: 3,
            genesis_hash: Hash32::ZERO,
            epoch: 0,
            start_header: Hash32::ZERO,
            start_height: 0,
            start_roots: [Hash32::ZERO; 5],
            end_header: Hash32::ZERO,
            end_height: 1,
            end_roots: [Hash32::ZERO; 5],
            blocks: 1,
            transactions: 0,
            reward_to: wok_core::Address::from_hash(wok_core::AddressKind::Direct, [0u8; 32], 3),
            proven_from: 0,
            origin: Hash32::ZERO,
            verified_images: Vec::new(),
        }
    }

    /// The shipped guest must have been built from the rules in this tree. When this fails, run
    /// `bash scripts/build-prover.sh --write-id` in WSL or on Linux.
    #[test]
    fn the_shipped_guest_was_built_from_these_rules() {
        let wallet = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert_eq!(guest_sources(&wallet).unwrap(), image_id::GUEST_SOURCES, "the epoch guest is out of date: rebuild and pin it");
    }

    /// The pinned id must be the id of the guest binary shipped in `wallet/zk/guest-bin`, so a
    /// reviewer can check what program the proofs are proofs of.
    #[test]
    fn the_image_id_is_the_shipped_guest() {
        let bin = include_bytes!("../../../zk/guest-bin/wok-epoch.bin");
        let id = risc0_zkvm::compute_image_id(bin).unwrap();
        assert_eq!(id, risc0_zkvm::sha::Digest::from(EPOCH_IMAGE_ID));
    }

    #[test]
    fn garbage_and_oversized_receipts_are_refused() {
        let p = EpochProof { claim: claim(), receipt: vec![1, 2, 3] };
        assert!(verify_receipt_for(&p, [1; 8]).is_err());
        let p = EpochProof { claim: claim(), receipt: vec![0; MAX_RECEIPT_BYTES + 1] };
        assert!(matches!(verify_receipt_for(&p, [1; 8]), Err(ZkError::TooLarge(_))));
    }

    #[test]
    fn a_fake_receipt_is_refused_by_kind() {
        use risc0_zkvm::{FakeReceipt, ReceiptClaim, MaybePruned};
        let fake = Receipt::new(
            InnerReceipt::Fake(FakeReceipt::new(MaybePruned::<ReceiptClaim>::Pruned(Default::default()))),
            bincode::serialize(&claim()).unwrap(),
        );
        let p = EpochProof { claim: claim(), receipt: bincode::serialize(&fake).unwrap() };
        assert!(matches!(verify_receipt_for(&p, [1; 8]), Err(ZkError::WrongKind(_))));
    }
}
