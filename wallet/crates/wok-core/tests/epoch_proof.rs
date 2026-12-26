//! The epoch statement the STARK proves (`epoch_proof::run_epoch`), run natively on real blocks
//! with real ML-DSA signatures, and the ways a dishonest prover could try to bend it.

mod common;

use common::*;
use wok_core::block::{apply_block, header_for, leader, Attestation, Block, QuorumCertificate, Vote, VoteKind};
use wok_core::consensus;
use wok_core::epoch_proof::{claim_links, header_roots, set_proof_verifier, state_roots, EpochClaim, EpochWitness, PreviousProof};
use wok_core::keys::IdentityKey;
use wok_core::{Hash32, NETWORK_DEV};

/// The previous proof's receipt is checked like a claim's: it must read `ok`.
fn run_epoch(w: EpochWitness) -> wok_core::Result<EpochClaim> {
    wok_core::epoch_proof::run_epoch(w, |p| fake_verifier(&p.claim, &p.receipt, &[]))
}

/// The witness of epoch `e` extending `claim`.
fn extending(rec: &Recorded, e: usize, claim: &EpochClaim) -> EpochWitness {
    let mut w = rec.witness(e);
    w.previous = Some(PreviousProof { claim: claim.clone(), image: [7; 8], receipt: b"ok".to_vec() });
    w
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

/// The proof covers mint boxes: the draw of a token minted in the last block of an epoch belongs to the
/// next one, whose witness must carry it.
#[test]
fn mint_boxes_are_proved_across_an_epoch_boundary() {
    let mut rec = record(0, 0, 0);
    mint_boxes(&mut rec);
    push(&mut rec, vec![]);
    assert!(rec.state.box_pending.is_empty());
    close_epoch(&mut rec, vec![]);
    let first = run_epoch(rec.witness(0)).unwrap();
    let second = run_epoch(extending(&rec, 1, &first)).unwrap();
    assert_eq!((second.epoch, second.end_header), (1, rec.state.head));
    // A witness that hides the pending draw does not match the header it starts from.
    let mut w = extending(&rec, 1, &first);
    w.start_state.box_pending.clear();
    assert!(run_epoch(w).is_err());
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
        let (start, end) = (start.digest(), end.digest());
        claim_links(&claim, NETWORK_DEV, rec.state.genesis_hash, &[start], end).unwrap();
        // The proof of epoch e does not link to any other pair of headers.
        assert!(claim_links(&claim, NETWORK_DEV, rec.state.genesis_hash, &[end], end).is_err());
        assert!(claim_links(&claim, NETWORK_DEV, rec.state.genesis_hash, &[start], start).is_err());
        // Alone, it covers its own epoch only.
        assert_eq!((claim.proven_from, claim.origin), (e as u64, start));
        assert_eq!(claim.from_genesis(rec.genesis.hash()), e == 0);
    }
}

/// Three epochs, each proof extending the one before: the last one covers all of them.
#[test]
fn a_proof_extends_the_one_before_it_back_to_genesis() {
    let rec = record(3, 2, 1);
    let mut claim = run_epoch(rec.witness(0)).unwrap();
    for e in 1..3 {
        claim = run_epoch(extending(&rec, e, &claim)).unwrap();
        assert_eq!((claim.epoch, claim.proven_from), (e as u64, 0));
        assert!(claim.from_genesis(rec.genesis.hash()));
        assert_eq!(claim.verified_images, vec![[7; 8]], "the program of the proof it extends");
        assert_eq!(claim.start_header, rec.openings[e].0.hash(), "its own epoch's opening, for the bounty");
        assert_eq!(claim.end_header, rec.openings[e + 1].0.hash());
    }
}

#[test]
fn a_previous_proof_that_does_not_fit_is_refused() {
    let rec = record(3, 2, 1);
    let first = run_epoch(rec.witness(0)).unwrap();
    assert!(run_epoch(extending(&rec, 1, &first)).is_ok());
    let refused = |e: usize, c: EpochClaim| assert!(run_epoch(extending(&rec, e, &c)).is_err());
    refused(0, first.clone()); // nothing comes before epoch 0
    refused(2, first.clone()); // an epoch is missing in between
    let change = |f: &dyn Fn(&mut EpochClaim)| {
        let mut c = first.clone();
        f(&mut c);
        refused(1, c);
    };
    change(&|c| c.end_header = Hash32::ZERO);
    change(&|c| c.end_height += 1);
    change(&|c| c.end_roots[0] = Hash32::ZERO);
    change(&|c| c.epoch = 1);
    change(&|c| c.epoch = u64::MAX);
    change(&|c| c.statement_version -= 1);
    change(&|c| c.network += 1);
    change(&|c| c.genesis_hash = Hash32::ZERO);
    // The receipt itself.
    let mut w = extending(&rec, 1, &first);
    w.previous.as_mut().unwrap().receipt = b"forged".to_vec();
    assert!(run_epoch(w).is_err());
}

/// A program trusted anywhere below must reach the top, where every verifier looks.
#[test]
fn every_program_relied_on_is_stated_in_the_claim() {
    let rec = record(2, 2, 1);
    let mut first = run_epoch(rec.witness(0)).unwrap();
    first.verified_images = vec![[66; 8]];
    let claim = run_epoch(extending(&rec, 1, &first)).unwrap();
    assert_eq!(claim.verified_images, vec![[7; 8], [66; 8]]);
    // The same through a proof claim inside a block.
    set_proof_verifier(fake_verifier);
    let mut rec = record(1, 2, 1);
    push(&mut rec, vec![]);
    let mut first = run_epoch(rec.witness(0)).unwrap();
    first.verified_images = vec![[66; 8]];
    close_epoch(&mut rec, vec![claim_tx(first, b"ok")]);
    let claim = run_epoch(rec.witness(1)).unwrap();
    assert_eq!(claim.verified_images, vec![[7; 8], [66; 8]]);
}

/// Only a proof that extends the chain's run is paid; a proof standing alone is paid once the run
/// has been stuck for `PROOF_RESTART_MS`.
#[test]
fn a_lone_proof_is_paid_only_after_a_gap() {
    set_proof_verifier(fake_verifier);
    let mut rec = record(2, 2, 1);
    push(&mut rec, vec![]);
    let ids = validators();
    let opened = rec.state.prover_bounties[&0].opened_ms;
    let alone = run_epoch(rec.witness(1)).unwrap();
    let first = run_epoch(rec.witness(0)).unwrap();
    let chained = run_epoch(extending(&rec, 1, &first)).unwrap();
    assert!(commit(&mut rec.state.clone(), &ids, vec![claim_tx(alone.clone(), b"ok")], rec.now).is_err());
    // Epoch 1's proof, extending epoch 0's, needs no payment of epoch 0 first.
    let mut st = rec.state.clone();
    commit(&mut st, &ids, vec![claim_tx(chained.clone(), b"ok")], rec.now).unwrap();
    assert_eq!((st.proof_run.from, st.proof_run.next), (0, 2));
    commit(&mut st, &ids, vec![claim_tx(first.clone(), b"ok")], rec.now + 61_000).unwrap();
    assert_eq!((st.proof_run.from, st.proof_run.next), (0, 2));
    // Nobody proved epoch 0 for 20 days: epoch 1 may start again, and from then on only its run counts.
    let mut st = rec.state.clone();
    let late = opened + consensus::PROOF_RESTART_MS;
    assert!(!st.may_restart_proofs(1, late - 1) && st.may_restart_proofs(1, late));
    commit(&mut st, &ids, vec![claim_tx(alone.clone(), b"ok")], late).unwrap();
    assert_eq!((st.proof_run.from, st.proof_run.origin, st.proof_run.next), (1, alone.origin, 2));
    assert!(commit(&mut st, &ids, vec![claim_tx(first, b"ok")], late + 61_000).is_err());
}

#[test]
fn the_proof_needs_the_closing_certificate_and_no_other() {
    let rec = record(1, 3, 1);
    let mut w = rec.witness(0);
    w.trim_certificates();
    assert!(w.blocks[..2].iter().all(|b| b.qc.is_none()));
    // Four equal validators: three signatures are more than two thirds, two are not.
    assert_eq!(w.blocks[2].qc.as_ref().unwrap().signers.len(), 3);
    assert_eq!(run_epoch(w.clone()).unwrap(), run_epoch(rec.witness(0)).unwrap());
    let refused = |change: &dyn Fn(&mut Option<QuorumCertificate>)| {
        let mut w = w.clone();
        change(&mut w.blocks[2].qc);
        assert!(run_epoch(w).is_err());
    };
    refused(&|qc| *qc = None);
    refused(&|qc| drop(qc.as_mut().unwrap().signers.pop()));
    refused(&|qc| qc.as_mut().unwrap().signers[0].signature[100] ^= 1);
    refused(&|qc| {
        let s = &mut qc.as_mut().unwrap().signers;
        s[2] = s[0].clone();
    });
    refused(&|qc| *qc = rec.blocks[1].qc.clone());
    // Somebody who is not in the committee.
    refused(&|qc| {
        let last = rec.blocks.last().unwrap();
        let k = IdentityKey::from_seed([0x77; 32]);
        let v = Vote::sign(&rec.state.genesis_hash, VoteKind::Precommit, last.header.height, 0, last.hash(), &k).unwrap();
        qc.as_mut().unwrap().signers[2] = Attestation { validator: k.id(), signature: v.signature };
    });
}

/// A valid history that its committee never signed, closed by the same blocks with another time:
/// the old signatures do not fit it.
#[test]
fn a_private_history_without_the_committee_is_refused() {
    let rec = record(1, 2, 1);
    let mut w = rec.witness(0);
    let opening = w.start_state.clone();
    let mut st = opening.clone();
    let first = w.blocks[0].clone();
    apply_block(&mut st, &first, first.header.timestamp_ms).unwrap();
    let at = w.blocks[1].header.timestamp_ms + 1;
    let l = leader(st.epoch_seed, st.height + 1, 0, &st.committee).unwrap().id;
    let header = header_for(&st, &[], &[], l, 0, at).unwrap();
    w.blocks[1] = Block { header, txs: vec![], evidence: vec![], qc: w.blocks[1].qc.clone() };
    // The block itself follows every rule.
    assert!(wok_core::block::check_proposal_owned(st, &w.blocks[1], at, true).is_ok());
    assert!(matches!(run_epoch(w), Err(wok_core::Error::BadQuorum)));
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
/// --test epoch_proof write_witnesses -- --ignored`. Sizes from `WOK_WITNESS_SHAPE=blocks,txs`,
/// committee from `WOK_WITNESS_VALIDATORS`.
#[test]
#[ignore]
fn write_witnesses() {
    let dir = std::env::var("WOK_WITNESS_DIR").expect("WOK_WITNESS_DIR");
    let shape = std::env::var("WOK_WITNESS_SHAPE").unwrap_or_else(|_| "4,4".into());
    let mut it = shape.split(',').map(|x| x.trim().parse::<usize>().unwrap());
    let (blocks, txs) = (it.next().unwrap(), it.next().unwrap());
    // Two epochs: the second is for measuring with and without the first one's proof.
    // `WOK_WITNESS_VALIDATORS` sets how many seats sign the closing block (4 unless given).
    let seats = std::env::var("WOK_WITNESS_VALIDATORS").map_or(4, |v| v.parse::<u8>().unwrap());
    let rec = record_with(validators_n(seats), 2, blocks, txs);
    for e in 0..2 {
        let mut w = rec.witness(e);
        w.proof_image = None; // no proof claims inside: the real prover accepts any image then
        run_epoch(w.clone()).unwrap();
        let path = format!("{dir}/witness-{blocks}x{txs}-{seats}v-{e}.bin");
        std::fs::write(&path, bincode::serialize(&w).unwrap()).unwrap();
        println!("wrote {path}");
    }
}
