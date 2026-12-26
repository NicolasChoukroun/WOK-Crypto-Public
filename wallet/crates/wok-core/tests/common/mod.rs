//! A recorded test chain with real blocks, signatures and certificates, shared by the tests of the
//! epoch statement and by the prover's (`wallet/zk/prover`), which make real receipts from it.
#![allow(dead_code)]

use wok_core::block::{apply_block, header_for, leader, Attestation, Block, QuorumCertificate, Vote, VoteKind};
use wok_core::consensus::EPOCH_MAX_MS;
use wok_core::epoch_proof::{EpochClaim, EpochWitness};
use wok_core::genesis::{self, GenesisSpec, GenesisValidator};
use wok_core::keys::{IdentityKey, WalletKeys};
use wok_core::state::ChainState;
use wok_core::wallet::build_transfer;
use wok_core::{Action, Address, AddressKind, Amount, Tx, TxKind, NETWORK_DEV, UNIT};

pub fn faucet() -> WalletKeys {
    WalletKeys::from_seeds([0xA5; 32], [0xA6; 32])
}
pub fn user(n: u8) -> WalletKeys {
    WalletKeys::from_seeds([n; 32], [n.wrapping_add(100); 32])
}
pub fn addr(k: &WalletKeys) -> Address {
    k.address(NETWORK_DEV, AddressKind::Direct)
}
pub fn validators() -> Vec<IdentityKey> {
    validators_n(4)
}
pub fn validators_n(n: u8) -> Vec<IdentityKey> {
    (0..n).map(|i| IdentityKey::from_seed([0x30 + i; 32])).collect()
}
pub fn prover() -> Address {
    addr(&user(150))
}

/// A recorded chain: every block, and the state right after every epoch boundary.
pub struct Recorded {
    pub state: ChainState,
    pub now: u64,
    pub genesis: Block,
    pub blocks: Vec<Block>,
    /// (header that opened the epoch, state after it), one per epoch, in order.
    pub openings: Vec<(Block, ChainState)>,
}

impl Recorded {
    /// The witness for epoch `e`.
    pub fn witness(&self, e: usize) -> EpochWitness {
        let (opening, state) = &self.openings[e];
        let from = opening.header.height;
        let blocks: Vec<Block> = self
            .blocks
            .iter()
            .filter(|b| b.header.height > from && b.header.epoch == state.epoch)
            .cloned()
            .collect();
        EpochWitness { start_header: opening.header.clone(), start_state: state.clone(), blocks, reward_to: prover(), proof_image: Some([7; 8]), previous: None }
    }
}

/// Four validators, `epochs` epochs, `per_block` transfers in each of `blocks_per_epoch` blocks.
pub fn record(epochs: usize, blocks_per_epoch: usize, per_block: usize) -> Recorded {
    record_with(validators(), epochs, blocks_per_epoch, per_block)
}

/// The same with other validators, who share the stake equally.
pub fn record_with(ids: Vec<IdentityKey>, epochs: usize, blocks_per_epoch: usize, per_block: usize) -> Recorded {
    let each = 100_000_000 / ids.len() as u64;
    let mut spec = GenesisSpec::dev();
    spec.validators = ids
        .iter()
        .enumerate()
        .map(|(i, v)| GenesisValidator {
            pubkey: v.public_bytes(),
            reward: addr(&user(200 + i as u8)),
            stake: Amount(each * UNIT),
            entity: None,
            locked_until_ms: None,
        })
        .collect();
    let (genesis_block, mut st) = genesis::build(&spec).unwrap();
    let mut now = spec.timestamp_ms + 60_000;
    let mut rec = Recorded {
        state: st.clone(),
        now,
        genesis: genesis_block.clone(),
        blocks: Vec::new(),
        openings: vec![(genesis_block, st.clone())],
    };
    let mut payee = 1u8;
    for _ in 0..epochs {
        let epoch_start = st.epoch_start_ms;
        for b in 0..blocks_per_epoch {
            let closing = b + 1 == blocks_per_epoch;
            if closing {
                now = now.max(epoch_start + EPOCH_MAX_MS);
            }
            let mut txs: Vec<Tx> = Vec::new();
            // Every transfer in a block spends a different coin: the faucet pays the previous
            // payees forward so the block holds several independent signatures.
            let mut scratch = st.clone();
            for _ in 0..per_block {
                let to = addr(&user(payee));
                payee = payee % 90 + 1;
                let tx = build_transfer(&scratch, &faucet(), &addr(&faucet()), &to, Amount::from_wok(10), false, None, scratch.height, now).unwrap();
                let plan = scratch.validate(&tx, scratch.height + 1, now).unwrap();
                scratch.apply(&tx, &plan, scratch.height + 1, now).unwrap();
                txs.push(tx);
            }
            let block = commit(&mut st, &ids, txs, now).unwrap();
            assert_eq!(block.header.is_epoch_boundary(), closing, "the test chain closes epochs where it means to");
            rec.blocks.push(block.clone());
            if closing {
                rec.openings.push((block, st.clone()));
            }
            now += 61_000;
        }
    }
    rec.state = st;
    rec.now = now;
    rec
}

/// Produce, certify and apply one block.
pub fn commit(st: &mut ChainState, ids: &[IdentityKey], txs: Vec<Tx>, now: u64) -> wok_core::Result<Block> {
    // Unsigned test transactions (a proof claim) carry no chain identity yet: bind them here.
    let txs: Vec<Tx> = txs
        .into_iter()
        .map(|mut t| {
            if t.genesis == wok_core::Hash32::ZERO && t.spend_sig.is_empty() && t.recovery_sig.is_none() {
                t.genesis = st.genesis_hash;
            }
            t
        })
        .collect();
    let l = leader(st.epoch_seed, st.height + 1, 0, &st.committee).unwrap().id;
    let header = header_for(st, &txs, &[], l, 0, now)?;
    let mut block = Block { header, txs, evidence: vec![], qc: None };
    let digest = block.hash();
    let signers: Vec<Attestation> = st
        .committee
        .iter()
        .map(|m| {
            let k = ids.iter().find(|k| k.id() == m.id).unwrap();
            let v = Vote::sign(&st.genesis_hash, VoteKind::Precommit, block.header.height, 0, digest, k).unwrap();
            Attestation { validator: m.id, signature: v.signature }
        })
        .collect();
    block.qc = Some(QuorumCertificate { height: block.header.height, round: 0, block: digest, signers });
    apply_block(st, &block, now)?;
    Ok(block)
}

/// A block that closes the epoch: empty, and late enough.
pub fn close_epoch(rec: &mut Recorded, txs: Vec<Tx>) {
    rec.now = rec.now.max(rec.state.epoch_start_ms + EPOCH_MAX_MS);
    push(rec, txs);
    assert!(rec.blocks.last().unwrap().header.is_epoch_boundary());
}

/// Produce a block and keep it in the record.
pub fn push(rec: &mut Recorded, txs: Vec<Tx>) {
    let block = commit(&mut rec.state, &validators(), txs, rec.now).unwrap();
    rec.blocks.push(block.clone());
    if block.header.is_epoch_boundary() {
        rec.openings.push((block, rec.state.clone()));
    }
    rec.now += 61_000;
}

pub fn claim_tx(claim: EpochClaim, receipt: &[u8]) -> Tx {
    let mut tx = Tx::new(TxKind::Prove, NETWORK_DEV);
    tx.action = Some(Action::EpochProof { claim, receipt: receipt.to_vec() });
    tx
}

/// One epoch with a mint box of each kind and a token from each. One more token is minted in the block that
/// closes the epoch, so the next epoch starts with its draw.
pub fn mint_boxes(rec: &mut Recorded) {
    use wok_core::mintbox::BoxKind;
    use wok_core::wallet::{build_box_create, build_box_mint};
    let (k, from) = (faucet(), addr(&faucet()));
    let mut ids = Vec::new();
    for (kind, supply) in [(BoxKind::Generated, 0), (BoxKind::Pictures, 3)] {
        let hash = wok_core::Hash32::of(&[supply as u8]);
        let tx = build_box_create(
            &rec.state, &k, &from, "Box", kind, hash, "https://art.example/box/", supply, Amount::ZERO, 500, rec.state.height, rec.now,
        )
        .unwrap();
        ids.push(tx.txid());
        push(rec, vec![tx]);
    }
    for id in &ids {
        let tx = build_box_mint(&rec.state, &k, &from, *id, rec.state.height, rec.now).unwrap();
        push(rec, vec![tx]);
    }
    let last = build_box_mint(&rec.state, &k, &from, ids[0], rec.state.height, rec.now).unwrap();
    close_epoch(rec, vec![last]);
    assert_eq!((rec.state.box_tokens.len(), rec.state.box_pending.len()), (3, 1));
}
