//! The epoch statement the STARK proves (`epoch_proof::run_epoch`), run natively on real blocks
//! with real ML-DSA signatures, and the ways a dishonest prover could try to bend it.

use wok_core::block::{apply_block, header_for, leader, Attestation, Block, QuorumCertificate, Vote, VoteKind};
use wok_core::consensus::{self, EPOCH_MAX_MS};
use wok_core::epoch_proof::{claim_links, header_roots, run_epoch, set_proof_verifier, state_roots, EpochClaim, EpochWitness};
use wok_core::genesis::{self, GenesisSpec, GenesisValidator};
use wok_core::keys::{IdentityKey, WalletKeys};
use wok_core::state::ChainState;
use wok_core::wallet::build_transfer;
use wok_core::{Action, Address, AddressKind, Amount, Tx, TxKind, NETWORK_DEV, UNIT};

fn faucet() -> WalletKeys {
    WalletKeys::from_seeds([0xA5; 32], [0xA6; 32])
}
fn user(n: u8) -> WalletKeys {
    WalletKeys::from_seeds([n; 32], [n.wrapping_add(100); 32])
}
fn addr(k: &WalletKeys) -> Address {
    k.address(NETWORK_DEV, AddressKind::Direct)
}
fn validators() -> Vec<IdentityKey> {
    (0..4u8).map(|i| IdentityKey::from_seed([0x30 + i; 32])).collect()
}
fn prover() -> Address {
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
        EpochWitness { start_header: opening.header.clone(), start_state: state.clone(), blocks, reward_to: prover(), proof_image: Some([7; 8]) }
    }
}

/// Four validators, `epochs` epochs, `per_block` transfers in each of `blocks_per_epoch` blocks.
pub fn record(epochs: usize, blocks_per_epoch: usize, per_block: usize) -> Recorded {
    let ids = validators();
    let mut spec = GenesisSpec::dev();
    spec.validators = ids
        .iter()
        .enumerate()
        .map(|(i, v)| GenesisValidator {
            pubkey: v.public_bytes(),
            reward: addr(&user(200 + i as u8)),
            stake: Amount(25_000_000 * UNIT),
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
fn commit(st: &mut ChainState, ids: &[IdentityKey], txs: Vec<Tx>, now: u64) -> wok_core::Result<Block> {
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

/// Set by `fake_verifier` when consensus hands it exactly the id set `[7, 0, …]`.
static SAW_GENESIS_IDS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Test stand-in for the STARK verifier: a receipt is "valid" when it reads `ok`. The verifier is
/// installed once per process, so every test shares this one, whichever runs first.
fn fake_verifier(_claim: &EpochClaim, receipt: &[u8], allowed: &[[u32; 8]]) -> wok_core::Result<()> {
    if allowed == [[7u32, 0, 0, 0, 0, 0, 0, 0]] {
        SAW_GENESIS_IDS.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if receipt == b"ok" {
        Ok(())
    } else {
        Err(wok_core::Error::Invalid("bad receipt".into()))
    }
}

fn claim_tx(claim: EpochClaim, receipt: &[u8]) -> Tx {
    let mut tx = Tx::new(TxKind::Prove, NETWORK_DEV);
    tx.action = Some(Action::EpochProof { claim, receipt: receipt.to_vec() });
    tx
}

#[test]
fn the_first_valid_proof_earns_the_epoch_bounty() {
    set_proof_verifier(fake_verifier);
    let mut rec = record(1, 3, 2);
    // Epoch 0 is closed; its bounty opens with the first block of epoch 1.
    let ids = validators();
    commit(&mut rec.state, &ids, vec![], rec.now).unwrap();
    rec.now += 61_000;
    let bounty = rec.state.prover_bounties.get(&0).cloned().expect("bounty for epoch 0");
    // 12 % of every fee of epoch 0 (six transfers), nothing from elsewhere.
    let fees: u64 = rec.blocks.iter().flat_map(|b| b.txs.iter()).map(|t| t.fee.0).sum();
    let shares: u64 = rec.blocks.iter().map(|b| b.txs.iter().map(|t| t.fee.0).sum::<u64>() * consensus::PROVER_SHARE_BPS / 10_000).sum();
    assert!(bounty.amount.0 > 0 && bounty.amount.0 == shares && shares <= fees * 12 / 100);
    assert_eq!(bounty.end_header, rec.openings[1].0.hash());
    assert_eq!(bounty.start_header, rec.genesis.hash());
    assert_eq!(rec.state.supply_now(), rec.state.total_supply);

    let claim = run_epoch(rec.witness(0)).unwrap();
    // A bad receipt is refused; so is a claim for headers that are not the bounty's.
    assert!(commit(&mut rec.state.clone(), &ids, vec![claim_tx(claim.clone(), b"forged")], rec.now).is_err());
    let mut wrong = claim.clone();
    wrong.end_header = rec.genesis.hash();
    assert!(commit(&mut rec.state.clone(), &ids, vec![claim_tx(wrong, b"ok")], rec.now).is_err());

    let before = rec.state.balance(&prover()).0;
    commit(&mut rec.state, &ids, vec![claim_tx(claim.clone(), b"ok")], rec.now).unwrap();
    rec.now += 61_000;
    assert_eq!(rec.state.balance(&prover()).0 .0, before.0 + bounty.amount.0);
    assert!(rec.state.prover_bounties.get(&0).is_none());
    assert_eq!(rec.state.supply_now(), rec.state.total_supply);
    // Paid once.
    assert!(commit(&mut rec.state, &ids, vec![claim_tx(claim, b"ok")], rec.now).is_err());
}

/// The accepted proof-program ids are a genesis parameter, committed by the state root. A network
/// that lists an id accepts a proof of that program and refuses one of a program it does not list.
/// This is what turns a guest upgrade into a scheduled fork rather than a silent split.
#[test]
fn the_accepted_proof_image_ids_are_committed_state() {
    set_proof_verifier(fake_verifier);
    let mut rec = record(1, 2, 1);
    let ids = validators();
    rec.state.proof_images.insert([7, 0, 0, 0, 0, 0, 0, 0]);
    // The set is part of the globals commitment: changing it changes the root.
    let before = rec.state.globals_root();
    rec.state.proof_images.insert([9, 0, 0, 0, 0, 0, 0, 0]);
    assert_ne!(before, rec.state.globals_root());
    rec.state.proof_images = [[7, 0, 0, 0, 0, 0, 0, 0]].into_iter().collect();
    commit(&mut rec.state, &ids, vec![], rec.now).unwrap();
    rec.now += 61_000;
    let claim = run_epoch(rec.witness(0)).unwrap();
    commit(&mut rec.state, &ids, vec![claim_tx(claim, b"ok")], rec.now).unwrap();
    // The verifier is handed exactly what genesis recorded.
    assert!(SAW_GENESIS_IDS.load(std::sync::atomic::Ordering::Relaxed), "consensus passed the genesis id set to the verifier");
}

#[test]
fn the_prover_of_the_day_has_a_head_start_then_anyone_may_claim() {
    set_proof_verifier(fake_verifier);
    let mut rec = record(1, 3, 1);
    let ids = validators();
    // Two volunteers; the one with no stake is never drawn, so the other always is.
    let staked = addr(&user(201));
    rec.state.provers.extend([addr(&user(151)), staked]);
    commit(&mut rec.state, &ids, vec![], rec.now).unwrap();
    let bounty = rec.state.prover_bounties.get(&0).cloned().unwrap();
    assert_eq!(bounty.designated, Some(staked));
    let claim = run_epoch(rec.witness(0)).unwrap();
    assert_eq!(claim.reward_to, prover());
    // Inside the head start an outsider's claim is refused.
    rec.now += 61_000;
    assert!(commit(&mut rec.state.clone(), &ids, vec![claim_tx(claim.clone(), b"ok")], rec.now).is_err());
    // After it, accepted, and the prover of the day that missed its turn leaves the draw.
    rec.now = bounty.opened_ms + consensus::PROVER_HEAD_START_MS + 1;
    commit(&mut rec.state, &ids, vec![claim_tx(claim, b"ok")], rec.now).unwrap();
    assert!(!rec.state.provers.contains(&staked));
}

#[test]
fn an_unclaimed_bounty_returns_to_the_reserve_after_the_body_window() {
    let mut rec = record(1, 3, 1);
    let ids = validators();
    commit(&mut rec.state, &ids, vec![], rec.now).unwrap();
    let bounty = rec.state.prover_bounties.get(&0).cloned().unwrap();
    let reserve = rec.state.reserve;
    // Empty blocks until the body window has passed (the 24 h rule closes an epoch per block).
    let mut now = bounty.opened_ms + wok_core::consensus::BODY_RETENTION_SECS * 1_000;
    let mut guard = 0;
    while rec.state.prover_bounties.contains_key(&0) && guard < 3 {
        commit(&mut rec.state, &ids, vec![], now).unwrap();
        now += 61_000;
        guard += 1;
    }
    assert!(rec.state.prover_bounties.get(&0).is_none());
    assert!(rec.state.reserve.0 >= reserve.0 + bounty.amount.0);
    assert_eq!(rec.state.supply_now(), rec.state.total_supply);
}

#[test]
fn an_honest_epoch_proves_and_links_to_its_checkpoints() {
    let rec = record(2, 3, 2);
    for e in 0..2 {
        let w = rec.witness(e);
        let end = w.blocks.last().unwrap().header.clone();
        let start = w.start_header.clone();
        let claim = run_epoch(w).unwrap();
        assert_eq!(claim.epoch, e as u64);
        assert_eq!(claim.blocks, 3);
        assert_eq!(claim.transactions, 6);
        assert_eq!(claim.end_roots, header_roots(&end));
        assert_eq!(claim.end_roots, state_roots(&rec.openings[e + 1].1));
        claim_links(&claim, NETWORK_DEV, rec.state.genesis_hash, &start, &end).unwrap();
        // The proof of epoch e does not link to any other pair of headers.
        assert!(claim_links(&claim, NETWORK_DEV, rec.state.genesis_hash, &end, &end).is_err());
    }
}

#[test]
fn certificates_are_not_needed_inside_the_proof() {
    let rec = record(1, 3, 1);
    let mut w = rec.witness(0);
    for b in &mut w.blocks {
        b.qc = None;
    }
    assert!(run_epoch(w).is_ok());
}

#[test]
fn a_forged_opening_state_is_refused() {
    let rec = record(1, 2, 1);
    let mut w = rec.witness(0);
    let k = *w.start_state.utxos.keys().next().unwrap();
    w.start_state.utxos.get_mut(&k).unwrap().output.amount.0 += 1;
    assert!(run_epoch(w).is_err());
    // Uncommitted fields are bound to the opening header too.
    let mut w = rec.witness(0);
    w.start_state.head_time_ms += 1;
    assert!(run_epoch(w).is_err());
}

/// The witness carries the maps and the trees over them. Correct trees over altered maps must not
/// prove anything.
#[test]
fn maps_that_do_not_match_the_trees_are_refused() {
    let rec = record(1, 2, 1);
    let mut w = rec.witness(0);
    let stranger = addr(&user(77));
    for u in w.start_state.utxos.values_mut() {
        u.output.address = stranger;
    }
    assert_eq!(w.start_state.utxo_root(), rec.openings[0].1.utxo_root(), "the carried tree still says otherwise");
    assert!(run_epoch(w).is_err());
}

#[test]
fn a_tampered_transaction_or_a_gap_is_refused() {
    let rec = record(1, 3, 2);
    // Change an amount after signing: the signature fails (and tx_root no longer matches).
    let mut w = rec.witness(0);
    w.blocks[0].txs[0].outputs[0].amount.0 += 1;
    assert!(run_epoch(w).is_err());
    // Drop a block: the prev_hash chain breaks.
    let mut w = rec.witness(0);
    w.blocks.remove(1);
    assert!(run_epoch(w).is_err());
    // Stop before the boundary: the epoch is not closed.
    let mut w = rec.witness(0);
    w.blocks.pop();
    assert!(run_epoch(w).is_err());
}

#[test]
fn a_closing_header_with_other_roots_is_refused() {
    let rec = record(1, 2, 1);
    let mut w = rec.witness(0);
    let last = w.blocks.last_mut().unwrap();
    last.header.utxo_root.0[0] ^= 1;
    assert!(run_epoch(w).is_err());
}

/// Writes witnesses for the zkVM benchmark: `WOK_WITNESS_DIR=… cargo test --release -p wok-core
/// --test epoch_proof write_witnesses -- --ignored`. Sizes from `WOK_WITNESS_SHAPE=blocks,txs`.
#[test]
#[ignore]
fn write_witnesses() {
    let dir = std::env::var("WOK_WITNESS_DIR").expect("WOK_WITNESS_DIR");
    let shape = std::env::var("WOK_WITNESS_SHAPE").unwrap_or_else(|_| "4,4".into());
    let mut it = shape.split(',').map(|x| x.trim().parse::<usize>().unwrap());
    let (blocks, txs) = (it.next().unwrap(), it.next().unwrap());
    let rec = record(1, blocks, txs);
    let mut w = rec.witness(0);
    w.proof_image = None; // no proof claims inside: the real prover accepts any image then
    let claim = run_epoch(w.clone()).unwrap();
    let path = format!("{dir}/witness-{blocks}x{txs}.bin");
    std::fs::write(&path, bincode::serialize(&w).unwrap()).unwrap();
    std::fs::write(format!("{dir}/witness-{blocks}x{txs}.claim.json"), serde_json::to_string_pretty(&claim).unwrap()).unwrap();
    println!("wrote {path}");
}
