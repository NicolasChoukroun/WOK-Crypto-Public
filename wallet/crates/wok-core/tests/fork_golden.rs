//! The protocol 5 hard fork on a chain that release 1.2 built. `fork_golden.txt` holds a
//! genesis hash, six blocks, the roots and the state exactly as the 1.2 code produced them
//! (generated from the 1.2 tree). A 1.3 node must replay that history unchanged, then switch to
//! protocol 5 at the first block it writes, and from there refuse anything in the 1.2 format.

use wok_core::block::{apply_block, header_for, leader, Attestation, Block, QuorumCertificate, Vote, VoteKind};
use wok_core::consensus;
use wok_core::genesis::{self, GenesisSpec, GenesisValidator};
use wok_core::keys::{IdentityKey, WalletKeys};
use wok_core::legacy::ChainStateV4;
use wok_core::state::ChainState;
use wok_core::wallet::build_transfer;
use wok_core::{Address, AddressKind, Amount, Error, Tx, NETWORK_DEV, PROTOCOL, PROTOCOL_VERSION, UNIT};

fn user(n: u8) -> WalletKeys {
    WalletKeys::from_seeds([n; 32], [n.wrapping_add(100); 32])
}
fn addr(k: &WalletKeys) -> Address {
    k.public().address(NETWORK_DEV, AddressKind::Direct)
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn ids() -> Vec<IdentityKey> {
    (0..4u8).map(|i| IdentityKey::from_seed([0x30 + i; 32])).collect()
}

/// The genesis the 1.2 generator used: the dev network with four equal validators.
fn spec(ids: &[IdentityKey]) -> GenesisSpec {
    let mut spec = GenesisSpec::dev();
    let each = 100_000_000 * UNIT / 4;
    spec.validators = ids
        .iter()
        .enumerate()
        .map(|(i, v)| GenesisValidator {
            pubkey: v.public_bytes(),
            reward: addr(&user(200 + i as u8)),
            stake: Amount(each),
            entity: None,
            locked_until_ms: None,
        })
        .collect();
    spec
}

/// A block on `state`, certified by the committee, as a 1.3 producer writes it.
fn certify(state: &ChainState, ids: &[IdentityKey], txs: Vec<Tx>, now: u64) -> Block {
    let l = leader(state.epoch_seed, state.height + 1, 0, &state.committee).unwrap().id;
    let header = header_for(state, &txs, &[], l, 0, now).unwrap();
    let mut block = Block { header, txs, evidence: Vec::new(), qc: None };
    sign(state, ids, &mut block);
    block
}

fn sign(state: &ChainState, ids: &[IdentityKey], block: &mut Block) {
    let digest = block.hash();
    let h = block.header.height;
    let q = consensus::quorum(state.committee.len());
    let signers: Vec<Attestation> = state
        .committee
        .iter()
        .take(q)
        .map(|m| {
            let key = ids.iter().find(|k| k.id() == m.id).unwrap();
            Attestation { validator: m.id, signature: Vote::sign(VoteKind::Precommit, h, 0, digest, key).unwrap().signature }
        })
        .collect();
    block.qc = Some(QuorumCertificate { height: h, round: 0, block: digest, signers });
}

#[test]
fn a_1_2_chain_replays_then_forks_at_the_first_1_3_block() {
    let golden = include_str!("fork_golden.txt");
    let line = |tag: &str| golden.lines().find(|l| l.starts_with(tag)).unwrap()[tag.len() + 1..].to_string();
    let ids = ids();
    let spec = spec(&ids);
    assert_eq!(hex(&spec.hash().0), line("genesis"), "a 1.2 genesis keeps its hash");
    let (_, mut state) = genesis::build(&spec).unwrap();
    assert_eq!(state.protocol, 4, "a 1.2 genesis is protocol 4");

    // 1. The 1.2 history replays unchanged.
    let blocks: Vec<Block> = golden.lines().filter(|l| l.starts_with("block ")).map(|l| bincode::deserialize(&unhex(&l[6..])).unwrap()).collect();
    assert_eq!(blocks.len(), 6);
    for b in &blocks {
        assert_eq!(b.header.version, PROTOCOL_VERSION);
        apply_block(&mut state, b, b.header.timestamp_ms).unwrap();
    }
    assert!(!state.is_v5());
    let roots = format!("{} {} {} {} {}", hex(&state.utxo_root().0), hex(&state.key_state_root().0), hex(&state.validator_root().0), hex(&state.stake_root().0), hex(&state.globals_root().0));
    assert_eq!(roots, line("roots"), "the same roots as 1.2");
    let v4 = ChainStateV4::from_state(&state).expect("nothing of protocol 5 in a 1.2 chain");
    assert_eq!(hex(&bincode::serialize(&v4).unwrap()), line("state"), "byte for byte the 1.2 state");
    // A 1.2 chain file or snapshot reads back into the same state, not switched.
    let back = wok_core::legacy::decode_state(&unhex(&line("state"))).unwrap();
    assert_eq!(back.protocol, 4);
    assert_eq!(back.globals_root(), state.globals_root());

    // 2. The first block a 1.3 node writes is the fork.
    let mut now = state.head_time_ms + 2_000;
    let k = user(2);
    let pay = build_transfer(&state, &k, &addr(&k), &addr(&user(40)), Amount::from_wok(10), false, None, state.height, now).unwrap();
    assert_eq!(pay.version, PROTOCOL, "a 1.3 wallet writes protocol 5 transactions");
    state.check_mempool(&pay, now).expect("the mempool of a 1.3 node takes them before the fork");
    let fork = certify(&state, &ids, vec![pay], now);
    assert_eq!(fork.header.version, PROTOCOL);
    apply_block(&mut state, &fork, now).unwrap();
    assert_eq!(state.protocol, PROTOCOL);
    assert_eq!(state.protocol_since_ms, now, "the fork is at that block");
    now += 2_000;
    for n in 0..3u8 {
        let tx = build_transfer(&state, &user(3), &addr(&user(3)), &addr(&user(50 + n)), Amount::from_wok(5), false, None, state.height, now).unwrap();
        let b = certify(&state, &ids, vec![tx], now);
        apply_block(&mut state, &b, now).unwrap();
        now += 2_000;
    }
    assert!(state.validators.values().any(|x| x.delegator_pool > Amount::ZERO), "protocol 5 shares fees with delegators");

    // 3. After it, nothing in the 1.2 format is accepted.
    let mut old_tx = build_transfer(&state, &user(3), &addr(&user(3)), &addr(&user(60)), Amount::from_wok(1), false, None, state.height, now).unwrap();
    old_tx.version = PROTOCOL_VERSION;
    assert_eq!(state.check_mempool(&old_tx, now).unwrap_err(), Error::Version(PROTOCOL_VERSION), "a 1.2 transaction");
    let mut old_block = certify(&state, &ids, vec![], now);
    old_block.header.version = PROTOCOL_VERSION;
    sign(&state, &ids, &mut old_block);
    assert_eq!(apply_block(&mut state.clone(), &old_block, now).unwrap_err(), Error::Version(PROTOCOL_VERSION), "a 1.2 block");
    assert_eq!(state.supply_now(), state.total_supply);
}

/// A chain that started on protocol 5 never takes a 1.2 block.
#[test]
fn a_chain_born_on_protocol_5_never_takes_a_1_2_block() {
    let ids = ids();
    let mut spec = spec(&ids);
    spec.protocol = Some(PROTOCOL);
    let (_, mut state) = genesis::build(&spec).unwrap();
    let now = spec.timestamp_ms + 60_000;
    let mut b = certify(&state, &ids, vec![], now);
    b.header.version = PROTOCOL_VERSION;
    sign(&state, &ids, &mut b);
    assert_eq!(apply_block(&mut state, &b, now).unwrap_err(), Error::Version(PROTOCOL_VERSION));
}
