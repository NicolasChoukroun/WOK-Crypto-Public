//! Every running wallet attests and is paid from the basic pool: enrolment, tenure, the equal share,
//! the ledger, the participation stake, and the ways somebody might try to farm it.

use wok_core::block::{apply_block, fee_split, header_for, leader, Attestation, Block, QuorumCertificate, Vote, VoteKind};
use wok_core::consensus;
use wok_core::genesis::{self, GenesisSpec, GenesisValidator};
use wok_core::keys::{IdentityKey, WalletKeys};
use wok_core::participation::{participant_id, HashChain, PARTICIPATION};
use wok_core::state::{ChainState, RecordClass};
use wok_core::tx::{Action, JoinEntry};
use wok_core::wallet::{self, build_transfer};
use wok_core::{Address, AddressKind, Amount, Hash32, Tx, NETWORK_DEV, UNIT};

fn faucet() -> WalletKeys {
    WalletKeys::from_seeds([0xA5; 32], [0xA6; 32])
}
fn user(n: u8) -> WalletKeys {
    WalletKeys::from_seeds([n; 32], [n.wrapping_add(100); 32])
}
fn addr(k: &WalletKeys) -> Address {
    k.address(NETWORK_DEV, AddressKind::Direct)
}

/// A running wallet: a payee and the secret its hash chain comes from.
struct Member {
    address: Address,
    chain: HashChain,
    id: [u8; 32],
}

struct Net {
    state: ChainState,
    now: u64,
    ids: Vec<IdentityKey>,
    last: Option<Block>,
}

impl Net {
    fn new(n: u8) -> Self {
        let ids: Vec<IdentityKey> = (0..n).map(|i| IdentityKey::from_seed([0x30 + i; 32])).collect();
        let mut spec = GenesisSpec::dev();
        spec.epoch_ms = 60_000;
        let each = 100_000_000 * UNIT / n as u64;
        spec.validators = ids
            .iter()
            .enumerate()
            .map(|(i, v)| GenesisValidator { pubkey: v.public_bytes(), reward: addr(&user(200 + i as u8)), stake: Amount(each), entity: None, locked_until_ms: None })
            .collect();
        let (_, mut state) = genesis::build(&spec).unwrap();
        // These epochs last a minute: the faucet's 24 h cap must not get in the way.
        state.policies.get_mut(&addr(&faucet())).unwrap().global_cap = Amount::from_wok(10_000_000);
        state.rebuild_trees();
        Net { state, now: spec.timestamp_ms + 2_000, ids, last: None }
    }

    fn commit(&mut self, txs: Vec<Tx>) -> wok_core::Result<()> {
        let st = &self.state;
        let l = leader(st.epoch_seed, st.height + 1, 0, &st.committee).unwrap().id;
        let header = header_for(st, &txs, &[], l, 0, self.now)?;
        let mut block = Block { header, txs, evidence: Vec::new(), qc: None };
        let (digest, h) = (block.hash(), block.header.height);
        let signers = st
            .committee
            .iter()
            .map(|m| {
                let key = self.ids.iter().find(|k| k.id() == m.id).unwrap();
                let v = Vote::sign(&st.genesis_hash, VoteKind::Precommit, h, 0, digest, key).unwrap();
                Attestation { validator: m.id, signature: v.signature }
            })
            .collect();
        block.qc = Some(QuorumCertificate { height: h, round: 0, block: digest, signers });
        // In a debug build this also checks every root, the supply and the epoch prover's way.
        apply_block(&mut self.state, &block, self.now)?;
        assert_eq!(self.state.supply_now(), self.state.total_supply);
        self.last = Some(block);
        self.now += 1_000;
        Ok(())
    }

    /// Close the current epoch.
    fn next_epoch(&mut self) {
        let e = self.state.epoch;
        self.now = self.now.max(self.state.epoch_start_ms + self.state.epoch_ms);
        self.commit(vec![]).unwrap();
        assert_eq!(self.state.epoch, e + 1);
    }

    fn member(&self, secret: u8, address: Address) -> Member {
        let chain = HashChain::new(&[secret; 32], &self.state.genesis_hash, &address, 0);
        let id = participant_id(&address, &chain.value(self.state.epoch).unwrap());
        Member { address, chain, id }
    }

    fn entry(&self, m: &Member) -> JoinEntry {
        JoinEntry { address: m.address, tip: m.chain.value(self.state.epoch).unwrap() }
    }

    fn join(&mut self, members: &[&Member]) -> wok_core::Result<()> {
        let tx = wallet::build_join(&self.state, &self.ids[0], members.iter().map(|m| self.entry(m)).collect())?;
        self.commit(vec![tx])
    }

    fn attest(&self, m: &Member) -> Tx {
        wallet::build_attest(&self.state, m.id, m.chain.value(self.state.epoch).unwrap())
    }

    fn pay(&mut self, to: Address, wok: u64) {
        let tx = build_transfer(&self.state, &faucet(), &addr(&faucet()), &to, Amount::from_wok(wok), false, None, self.state.height, self.now).unwrap();
        self.commit(vec![tx]).unwrap();
    }

    fn stake(&self, a: &Address) -> u64 {
        self.state.stake_of(a).0
    }
}

#[test]
fn a_fee_is_split_5_12_20_63() {
    let net = Net::new(4);
    let s = fee_split(&net.state, 1_000_000);
    assert_eq!((s.reserve, s.prover, s.base, s.to_validators), (50_000, 120_000, 200_000, 630_000));
    assert_eq!(s.validators.iter().map(|v| v.1).sum::<u64>(), 630_000);
    for total in [1, 7, 99, 100_001] {
        let s = fee_split(&net.state, total);
        assert_eq!(s.reserve + s.prover + s.base + s.to_validators, total, "nothing is lost to rounding");
    }
}

/// The whole life of a wallet that never held a coin: it enrols, waits its tenure, attests, and its
/// equal share becomes participation stake, which neither votes nor needs a validator.
#[test]
fn a_wallet_with_no_coins_earns_an_equal_share_and_it_is_restaked() {
    let mut net = Net::new(4);
    let (poor, other) = (net.member(1, addr(&user(1))), net.member(2, addr(&user(2))));
    let rich_key = user(3);
    let rich = net.member(3, addr(&rich_key));
    net.pay(rich.address, 2_000);
    let v = net.ids[0].id();
    let st = wallet::build_stake(&net.state, &rich_key, &rich.address, v, Amount::from_wok(1_500), net.state.height, net.now).unwrap();
    net.commit(vec![st]).unwrap();
    net.join(&[&poor, &other, &rich]).unwrap();
    assert_eq!(net.state.participants.len(), 3);

    // Tenure: not in the epoch it enrolled in, nor in the next one.
    let early = net.attest(&poor);
    assert!(net.state.check_mempool(&early, net.now).is_err());
    net.next_epoch();
    let early = net.attest(&poor);
    assert!(net.state.check_mempool(&early, net.now).is_err(), "one whole epoch of tenure");
    net.next_epoch();

    // All three attest, at no cost; `other` does it twice and is refused.
    let txs = vec![net.attest(&poor), net.attest(&other), net.attest(&rich)];
    assert!(txs[0].size() < 250, "an attestation is {} bytes", txs[0].size());
    net.commit(txs.clone()).unwrap();
    assert_eq!(net.state.attesters, 3);
    assert!(net.state.check_mempool(&txs[1], net.now).is_err(), "once per epoch");
    net.pay(addr(&user(9)), 4_000);
    let pool = net.state.base_pool.0;
    assert!(pool > 0);
    let rich_before = net.stake(&rich.address);
    net.next_epoch();
    let payout = net.state.payouts[&2];
    assert_eq!((payout.share.0, payout.open), (pool / 3, 3), "one ledger entry, whatever the number of wallets");
    assert_eq!(net.state.base_pool.0, pool % 3, "the remainder waits");
    assert_eq!(net.state.basic_pending(&poor.address).0, pool / 3);
    let delegated = net.stake(&rich.address) - rich_before;
    assert!(delegated > 0, "the staker earns from the 63 % on top of its equal share");

    // The share is credited when the wallet attests again.
    let committee = net.state.next_committee();
    net.commit(vec![net.attest(&poor), net.attest(&rich)]).unwrap();
    assert_eq!(net.stake(&poor.address), pool / 3);
    assert_eq!(net.state.stakes[&poor.address].delegations[&PARTICIPATION].0, pool / 3);
    assert_eq!(net.stake(&rich.address) - rich_before - delegated, pool / 3, "the same for everyone");
    assert_eq!(net.state.next_committee(), committee, "participation stake has no vote");
    assert_eq!(net.state.payouts[&2].open, 1, "the third has not come back yet");
    assert!(net.state.records.values().any(|r| r.to == Some(poor.address) && r.class == RecordClass::BaseFee && r.restaked));
}

#[test]
fn participation_stake_can_be_activated_or_unstaked_and_pays_its_own_fee() {
    let mut net = Net::new(4);
    let key = user(1);
    let m = net.member(1, addr(&key));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    for i in 0..8 {
        net.pay(addr(&user(20 + i)), 5_000);
    }
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    let held = net.state.participation_stake;
    assert!(held.0 > 3 * UNIT, "{held}");
    assert_eq!(net.stake(&m.address), held.0);
    // Nobody can stake into it directly: it is only earned.
    let direct = wallet::build_stake(&net.state, &faucet(), &addr(&faucet()), PARTICIPATION, Amount::from_wok(5), net.state.height, net.now).unwrap();
    assert!(net.state.check_mempool(&direct, net.now).is_err());

    // Move one WOK of it to a validator. The address has no liquid coin: the fee is in the amount.
    let v = net.ids[1].id();
    let before = net.state.validators[&v].stake.0;
    let tx = wallet::build_activate(&net.state, &key, &m.address, v, Amount(UNIT), net.state.height, net.now).unwrap();
    let fee = tx.fee.0;
    net.commit(vec![tx.clone()]).unwrap();
    assert!(net.state.check_mempool(&tx, net.now).is_err(), "no replay");
    assert!(net.state.validators[&v].stake.0 >= before + UNIT - fee);
    assert_eq!(net.state.stakes[&m.address].delegations[&v].0, UNIT - fee);
    assert_eq!(net.state.participation_stake.0, held.0 - UNIT);
    let too_much = wallet::build_activate(&net.state, &key, &m.address, v, held, net.state.height, net.now).unwrap();
    assert!(net.state.check_mempool(&too_much, net.now).is_err());

    // Unstake the rest: 30 days, then liquid.
    let tx = wallet::build_unstake(&net.state, &key, &m.address, PARTICIPATION, net.state.height, net.now).unwrap();
    net.commit(vec![tx]).unwrap();
    assert_eq!(net.state.participation_stake, Amount::ZERO);
    net.now += consensus::UNBONDING_SECS * 1_000;
    net.commit(vec![]).unwrap();
    assert!(net.state.balance(&m.address).0 .0 > held.0 - 2 * UNIT);
}

#[test]
fn with_restaking_off_the_share_is_paid_liquid_once_it_is_worth_an_output() {
    let mut net = Net::new(4);
    let key = user(1);
    let m = net.member(1, addr(&key));
    net.pay(m.address, 10);
    let off = wallet::build_set_compound(&net.state, &key, &m.address, false, net.state.height, net.now).unwrap();
    net.commit(vec![off]).unwrap();
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    let outputs = net.state.utxos_of(&m.address).len();
    net.commit(vec![net.attest(&m)]).unwrap();
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    let owed = net.state.participants[&m.id].owed;
    assert!(owed > Amount::ZERO && owed < consensus::MIN_LIQUID_PAYOUT, "{owed}");
    assert_eq!(net.state.utxos_of(&m.address).len(), outputs, "too small for an output of its own");
    for i in 0..8 {
        net.pay(addr(&user(20 + i)), 5_000);
    }
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    assert_eq!(net.state.participants[&m.id].owed, Amount::ZERO);
    assert_eq!(net.state.utxos_of(&m.address).len(), outputs + 1);
    assert_eq!(net.stake(&m.address), 0);
}

#[test]
fn an_attestation_needs_the_wallets_own_hash_chain_and_this_chain() {
    let mut net = Net::new(4);
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    let good = net.attest(&m);
    let change = |f: &dyn Fn(&mut [u8; 32], &mut u64, &mut Hash32, &mut Hash32)| {
        let mut tx = good.clone();
        if let Some(Action::Attest { id, epoch, checkpoint, reveal }) = &mut tx.action {
            f(id, epoch, checkpoint, reveal);
        }
        net.state.check_mempool(&tx, net.now).is_err()
    };
    assert!(change(&|_, _, _, r| *r = Hash32::of(b"guess")), "a guessed value");
    assert!(change(&|_, _, _, r| *r = m.chain.value(0).unwrap()), "the public commitment");
    assert!(change(&|_, _, _, r| *r = m.chain.value(1).unwrap()), "an older value");
    assert!(change(&|_, _, c, _| *c = Hash32::of(b"fork")), "another chain");
    assert!(change(&|_, e, _, _| *e += 1), "another epoch");
    assert!(change(&|i, _, _, _| i[0] ^= 1), "another wallet");
    let mut paid = good.clone();
    paid.fee = Amount(1);
    assert!(net.state.check_mempool(&paid, net.now).is_err(), "it is free, and carries nothing");
    net.state.check_mempool(&good, net.now).unwrap();
    // Nobody can enrol it with another payee: the id commits to the address.
    assert_ne!(participant_id(&addr(&user(2)), &m.chain.value(0).unwrap()), m.id);
    // It skipped an epoch: the next value still works.
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
}

/// Free identities are limited by who may let them in: a validator in office, within its quota.
#[test]
fn only_a_validator_enrols_wallets_and_only_up_to_its_quota() {
    let mut net = Net::new(4);
    let entries = |from: u32, n: u32| -> Vec<JoinEntry> {
        // One distinct payee address per wallet: an address may name at most
        // MAX_PARTICIPANTS_PER_PAYEE enrolled wallets.
        (from..from + n)
            .map(|i| JoinEntry {
                address: Address::from_hash(AddressKind::Direct, Hash32::of(&i.to_le_bytes()).0, NETWORK_DEV),
                tip: Hash32::of(&i.to_le_bytes()),
            })
            .collect()
    };
    let stranger = IdentityKey::from_seed([0x77; 32]);
    let tx = wallet::build_join(&net.state, &stranger, entries(0, 1)).unwrap();
    assert!(net.state.check_mempool(&tx, net.now).is_err(), "not a validator");
    let mut forged = wallet::build_join(&net.state, &stranger, entries(0, 1)).unwrap();
    if let Some(Action::Join { witness, .. }) = &mut forged.action {
        *witness = net.ids[0].id();
    }
    assert!(net.state.check_mempool(&forged, net.now).is_err(), "signed by somebody else");
    let big = wallet::build_join(&net.state, &net.ids[0], entries(0, consensus::MAX_JOINS_PER_TX as u32 + 1)).unwrap();
    assert!(net.state.check_mempool(&big, net.now).is_err(), "batch too large");

    // Four equal validators: a quarter of the enrolments each.
    let quota = net.state.join_quota_left(&net.ids[0].id());
    assert_eq!(quota, consensus::JOINS_PER_EPOCH / 4);
    let first = wallet::build_join(&net.state, &net.ids[0], entries(0, 512)).unwrap();
    net.commit(vec![first.clone()]).unwrap();
    assert!(net.state.check_mempool(&first, net.now).is_err(), "a copy adds nothing and is refused");
    // A wallet already enrolled is skipped, and only the new one counts.
    let overlap = wallet::build_join(&net.state, &net.ids[0], entries(511, 2)).unwrap();
    net.commit(vec![overlap]).unwrap();
    assert_eq!(net.state.join_quota_left(&net.ids[0].id()), quota - 513);
    let mut at = 513;
    while net.state.join_quota_left(&net.ids[0].id()) > 0 {
        let n = net.state.join_quota_left(&net.ids[0].id()).min(512) as u32;
        let tx = wallet::build_join(&net.state, &net.ids[0], entries(at, n)).unwrap();
        net.commit(vec![tx]).unwrap();
        at += n;
    }
    let over = wallet::build_join(&net.state, &net.ids[0], entries(at, 1)).unwrap();
    assert!(net.state.check_mempool(&over, net.now).is_err(), "quota used up");
    let other = wallet::build_join(&net.state, &net.ids[1], entries(at, 1)).unwrap();
    net.state.check_mempool(&other, net.now).unwrap();
    net.next_epoch();
    assert_eq!(net.state.join_quota_left(&net.ids[0].id()), quota, "a new epoch, a new quota");
}

#[test]
fn a_wallet_that_stays_away_is_paid_and_dropped() {
    let mut net = Net::new(4);
    let (gone, stays) = (net.member(1, addr(&user(1))), net.member(2, addr(&user(2))));
    net.join(&[&gone, &stays]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&gone), net.attest(&stays)]).unwrap();
    net.pay(addr(&user(9)), 4_000);
    net.next_epoch();
    let share = net.state.payouts[&2].share.0;
    assert!(share > 0);
    for _ in 0..consensus::PARTICIPANT_ABSENCE_EPOCHS {
        assert!(net.state.participants.contains_key(&gone.id));
        net.commit(vec![net.attest(&stays)]).unwrap();
        net.next_epoch();
    }
    assert!(!net.state.participants.contains_key(&gone.id));
    assert!(net.state.participants.contains_key(&stays.id));
    assert_eq!(net.stake(&gone.address), share, "what it earned is not lost");
    assert_eq!((net.state.tickets, net.state.epoch_tickets), (1, 1));
    assert!(!net.state.payouts.contains_key(&2));
    // It may come back, with a new commitment.
    let back = net.member(1, gone.address);
    assert_ne!(back.id, gone.id);
    net.join(&[&back]).unwrap();
}

/// Stake buys better odds when there are more wallets than places, and one stake cannot lift many
/// identities that name the same address.
#[test]
fn stake_improves_the_odds_and_cannot_be_counted_twice() {
    assert_eq!([0, 999, 1_000, 9_999, 10_000].map(|w| consensus::tickets_for(Amount::from_wok(w))), [1, 1, 2, 2, 4]);
    let mut net = Net::new(4);
    let key = user(3);
    let a = addr(&key);
    for _ in 0..3 {
        net.pay(a, 4_000);
    }
    let v = net.ids[0].id();
    let tx = wallet::build_stake(&net.state, &key, &a, v, Amount::from_wok(11_000), net.state.height, net.now).unwrap();
    net.commit(vec![tx]).unwrap();
    let one = net.member(1, a);
    net.join(&[&one]).unwrap();
    assert_eq!(net.state.participants[&one.id].tickets, 4);
    let two = net.member(2, a);
    net.join(&[&two]).unwrap();
    assert_eq!(net.state.participants[&two.id].tickets, 2, "two wallets share one stake");

    // A crowded draw: five times more tickets than places.
    let (mut state, p) = (net.state.clone(), net.state.participants[&one.id].clone());
    state.epoch_tickets = 5 * consensus::ATTESTERS_PER_EPOCH;
    let drawn = |tickets: u64| {
        let mut p = p.clone();
        p.tickets = tickets;
        (0..20_000u32).filter(|i| state.is_drawn(&Hash32::of(&i.to_le_bytes()).0, &p)).count()
    };
    let (basic, staker, large) = (drawn(1), drawn(2), drawn(4));
    assert!((3_700..4_300).contains(&basic), "{basic} of 20 000");
    assert!((7_600..8_400).contains(&staker), "{staker}");
    assert!((15_600..16_400).contains(&large), "{large}");
    assert_eq!(state.absence_limit(), 5 * consensus::PARTICIPANT_ABSENCE_EPOCHS, "not being drawn is not being away");
}

/// What the epoch prover replays must accept exactly this: participation inside a proved epoch.
#[test]
fn the_epoch_statement_covers_participation() {
    use wok_core::epoch_proof::{run_epoch, EpochWitness};
    let mut net = Net::new(1);
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    // Keep the blocks of epoch 2: its opening state is the one after the boundary block.
    let mut blocks = Vec::new();
    let keep = |net: &mut Net, txs: Vec<Tx>, blocks: &mut Vec<Block>| {
        net.commit(txs).unwrap();
        blocks.push(net.last.clone().unwrap());
    };
    let start_state = net.state.clone();
    let start_header = net.last.clone().unwrap().header;
    let attest = net.attest(&m);
    let two = net.member(2, addr(&user(2)));
    let join = wallet::build_join(&net.state, &net.ids[0], vec![net.entry(&two)]).unwrap();
    keep(&mut net, vec![attest, join], &mut blocks);
    net.now = net.state.epoch_start_ms + net.state.epoch_ms;
    keep(&mut net, vec![], &mut blocks);
    let claim = run_epoch(EpochWitness { start_header, start_state, blocks, reward_to: m.address, proof_image: None, previous: None }, |_| Ok(())).unwrap();
    assert_eq!((claim.epoch, claim.transactions), (2, 2));
    assert_eq!(claim.end_header, net.state.head);
}

/// How the chain behaves with a million wallets: run with
/// `cargo test --release -p wok-core --test participation -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn a_million_wallets() {
    use std::time::Instant;
    use wok_core::participation::Participant;
    let mut net = Net::new(4);
    let real: Vec<Member> = (0..1_000u32)
        .map(|i| {
            let a = Address::from_hash(AddressKind::Direct, Hash32::tagged(b"real", &[&i.to_le_bytes()]).0, NETWORK_DEV);
            let chain = HashChain::new(&[1; 32], &net.state.genesis_hash, &a, 0);
            let id = participant_id(&a, &chain.value(0).unwrap());
            Member { address: a, chain, id }
        })
        .collect();
    let record = |address, tip| Participant { address, since_epoch: 0, tip, tip_epoch: 0, unpaid: None, owed: Amount::ZERO, tickets: 1 };
    for m in &real {
        net.state.participants.insert(m.id, record(m.address, m.chain.value(0).unwrap()));
    }
    for i in 0..999_000u32 {
        let h = Hash32::tagged(b"filler", &[&i.to_le_bytes()]);
        net.state.participants.insert(h.0, record(Address::from_hash(AddressKind::Direct, h.0, NETWORK_DEV), h));
    }
    net.state.tickets = 1_000_000;
    let t = Instant::now();
    net.state.rebuild_trees();
    net.state.build_index();
    println!("trees from scratch      {:?}", t.elapsed());
    net.next_epoch();
    net.next_epoch();
    let t = Instant::now();
    let copy = net.state.clone();
    println!("copy of the state       {:?}", t.elapsed());
    drop(copy);
    let drawn: Vec<Tx> = real.iter().filter(|m| net.state.is_drawn(&m.id, &net.state.participants[&m.id])).map(|m| net.attest(m)).collect();
    let n = drawn.len();
    let t = Instant::now();
    net.commit(drawn).unwrap();
    println!("block with {n} attestations (built and applied) {:?}", t.elapsed());
    let t = Instant::now();
    net.next_epoch();
    println!("end of the epoch        {:?}", t.elapsed());
    println!("snapshot                {} MB", bincode::serialize(&net.state).unwrap().len() / 1_000_000);
}

// ======================================================================================
// The arithmetic of the basic pool, checked case by case.  Every expected number is worked
// out from the published rule: 20 % of each fee divided equally among the epoch's attesters,
// remainder carried to the next epoch, share credited when the wallet attests again.
// ======================================================================================

/// One 4 000 WOK transfer pays a 2 WOK fee; 20 % of it is 0.4 WOK, exactly 40 000 000 base
/// units.  With three attesters it divides as 13 333 333 each and 1 unit carried over.
#[test]
fn the_basic_pool_remainder_carries_into_the_next_epoch() {
    let mut net = Net::new(4);
    let members: Vec<Member> = (1..=3).map(|i| net.member(i, addr(&user(i)))).collect();
    net.join(&[&members[0], &members[1], &members[2]]).unwrap();
    net.next_epoch();
    net.next_epoch();
    let epoch = net.state.epoch;
    net.commit(members.iter().map(|m| net.attest(m)).collect()).unwrap();
    net.pay(addr(&user(9)), 4_000);
    let pool = net.state.base_pool.0;
    assert_eq!(pool, 40_000_000, "20 % of the 2 WOK fee");
    net.next_epoch();
    let share = pool / 3;
    assert_eq!(net.state.payouts[&epoch].share.0, share);
    assert_eq!(net.state.base_pool.0, pool - share * 3, "the remainder stays in the pool");
    assert_eq!(net.state.participation_ledger.0, share * 3, "exactly what is owed to attesters");

    // In the next epoch the same three attest again: their old share is credited now (participation
    // stake, by default) and the remainder is back in the pool for the new division.
    let epoch2 = net.state.epoch;
    net.commit(members.iter().map(|m| net.attest(m)).collect()).unwrap();
    for m in &members {
        assert_eq!(net.stake(&m.address), share);
    }
    assert_eq!(net.state.participation_ledger.0, 0, "everything owed was credited");
    net.pay(addr(&user(9)), 4_000);
    let pool2 = pool - share * 3 + 40_000_000;
    assert_eq!(net.state.base_pool.0, pool2);
    net.next_epoch();
    assert_eq!(net.state.payouts[&epoch2].share.0, pool2 / 3);
    assert_eq!(net.state.base_pool.0, pool2 % 3);
}

/// The ledger entry of an epoch is opened with the number of its attesters, shrinks as each one
/// comes back and disappears when the last one has been credited.
#[test]
fn a_payout_is_credited_once_and_closed_when_the_last_attester_returns() {
    let mut net = Net::new(4);
    let members: Vec<Member> = (1..=3).map(|i| net.member(i, addr(&user(i)))).collect();
    net.join(&[&members[0], &members[1], &members[2]]).unwrap();
    net.next_epoch();
    net.next_epoch();
    let epoch = net.state.epoch;
    net.commit(members.iter().map(|m| net.attest(m)).collect()).unwrap();
    net.pay(addr(&user(9)), 4_000);
    net.next_epoch();
    let share = net.state.payouts[&epoch].share.0;
    assert_eq!(net.state.payouts[&epoch].open, 3);

    // One after the other in the same epoch: 2, 1, gone; each paid exactly once.
    net.commit(vec![net.attest(&members[0])]).unwrap();
    assert_eq!(net.state.payouts[&epoch].open, 2);
    assert_eq!(net.stake(&members[0].address), share);
    net.commit(vec![net.attest(&members[1])]).unwrap();
    assert_eq!(net.state.payouts[&epoch].open, 1);
    assert_eq!(net.stake(&members[1].address), share);
    net.commit(vec![net.attest(&members[2])]).unwrap();
    assert!(!net.state.payouts.contains_key(&epoch));
    assert_eq!(net.stake(&members[2].address), share);

    // The next epoch has no fees: attesting again credits nothing more.
    net.next_epoch();
    net.commit(members.iter().map(|m| net.attest(m)).collect()).unwrap();
    for m in &members {
        assert_eq!(net.stake(&m.address), share, "a close is credited once, never twice");
    }
    assert_eq!(net.state.participation_ledger.0, 0);
}

/// A wallet that skips epochs can still attest later: the hash chain makes the reveal valid for
/// any later epoch, and its older share is credited when it finally comes back.
#[test]
fn a_wallet_that_skips_epochs_still_attests_and_is_credited_when_it_returns() {
    let mut net = Net::new(4);
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    let epoch = net.state.epoch;
    net.commit(vec![net.attest(&m)]).unwrap();
    net.pay(addr(&user(9)), 4_000);
    net.next_epoch();
    let share = net.state.payouts[&epoch].share.0;
    assert!(share > 0);
    // Skip the whole next epoch; come back two epochs later.
    net.next_epoch();
    assert_eq!(net.state.epoch, epoch + 2);
    let tx = net.attest(&m);
    net.commit(vec![tx]).unwrap();
    assert_eq!(net.stake(&m.address), share);
    assert_eq!(net.state.participants[&m.id].unpaid, Some(epoch + 2), "its new attestation is open for its own epoch");
    // And it can attest again in the following epoch.
    net.next_epoch();
    assert!(net.state.check_mempool(&net.attest(&m), net.now).is_ok());
}

/// With no attester in the epoch the whole pool waits, and the next epoch that has attesters
/// shares all of it.  With one attester in the first epoch the pool is one share, no remainder.
#[test]
fn with_no_attester_the_pool_waits_and_with_one_it_is_all_its_share() {
    let mut net = Net::new(4);
    // Fees in epoch 0, nobody attests: the pool cannot be divided.
    net.pay(addr(&user(9)), 4_000);
    let first = net.state.base_pool.0;
    assert_eq!(first, 40_000_000);
    net.next_epoch();
    assert_eq!(net.state.base_pool.0, first, "no attester: the pool waits");
    assert!(net.state.payouts.is_empty());
    // Enrol in epoch 1, wait the two-epoch tenure, attest in epoch 3: the waiting pool plus what
    // the next fee adds.
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.pay(addr(&user(9)), 4_000);
    net.commit(vec![net.attest(&m)]).unwrap();
    let total = first + 40_000_000;
    assert_eq!(net.state.base_pool.0, total);
    net.next_epoch();
    let payout = net.state.payouts[&(net.state.epoch - 1)];
    assert_eq!((payout.share.0, payout.open), (total, 1));
    assert_eq!(net.state.base_pool.0, 0);
}

/// The share is the same for a wallet that staked 11 000 WOK and earned committee fees and for
/// one that never held a coin; the staker's extra comes only from the 63 %.
#[test]
fn the_flat_share_is_identical_for_a_staker_and_for_a_wallet_with_nothing() {
    let mut net = Net::new(4);
    let poor = net.member(1, addr(&user(1)));
    let rich_key = user(2);
    let rich = net.member(2, addr(&rich_key));
    for _ in 0..3 {
        net.pay(rich.address, 4_000);
    }
    let v = net.ids[0].id();
    let st = wallet::build_stake(&net.state, &rich_key, &rich.address, v, Amount::from_wok(11_000), net.state.height, net.now).unwrap();
    net.commit(vec![st]).unwrap();
    net.join(&[&poor, &rich]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&poor), net.attest(&rich)]).unwrap();
    net.pay(addr(&user(9)), 4_000);
    let pool = net.state.base_pool.0;
    net.next_epoch();
    let share = net.state.payouts[&(net.state.epoch - 1)].share.0;
    assert_eq!(share, pool / 2);
    assert_eq!(net.state.basic_pending(&poor.address).0, share);
    assert_eq!(net.state.basic_pending(&rich.address).0, share, "the same share, whatever the wallet holds");
    // Both are credited the same; the rich one had earned committee fees on its stake meanwhile.
    let rich_after_epoch = net.stake(&rich.address);
    net.commit(vec![net.attest(&poor), net.attest(&rich)]).unwrap();
    assert_eq!(net.stake(&poor.address), share, "the wallet with no coin gets exactly its share");
    let rich_gain = net.stake(&rich.address) - rich_after_epoch;
    assert!(rich_gain >= share, "the rich wallet gets its share and what its stake earned in the 63 %");
}

/// With restaking off a wallet's shares wait in `owed` until they reach one WOK; a wallet that is
/// then dropped for absence is paid what it is owed, even below that threshold.
#[test]
fn a_wallet_dropped_with_restaking_off_is_paid_its_small_owed_amount() {
    let mut net = Net::new(4);
    let key = user(1);
    let m = net.member(1, addr(&key));
    net.pay(m.address, 10);
    let off = wallet::build_set_compound(&net.state, &key, &m.address, false, net.state.height, net.now).unwrap();
    net.commit(vec![off]).unwrap();
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.pay(addr(&user(9)), 4_000);
    net.commit(vec![net.attest(&m)]).unwrap();
    net.next_epoch();
    let share = net.state.payouts[&(net.state.epoch - 1)].share.0;
    assert!(share > 0 && share < consensus::MIN_LIQUID_PAYOUT.0, "one share is 0.4 WOK, under the 1 WOK output floor");
    let utxos = net.state.utxos_of(&m.address).len();
    let liquid_before = net.state.balance(&m.address).0 .0;
    for _ in 0..consensus::PARTICIPANT_ABSENCE_EPOCHS {
        net.next_epoch();
    }
    assert!(!net.state.participants.contains_key(&m.id));
    assert_eq!(net.state.utxos_of(&m.address).len(), utxos + 1, "leaving pays what was owed, below the floor");
    assert_eq!(net.state.balance(&m.address).0 .0, liquid_before + share, "exactly the share it was owed");
    assert_eq!(net.stake(&m.address), 0, "nothing was restaked");
}

// ======================================================================================
// Enrolment quota, tickets, tenure, the absence limit.
// ======================================================================================

/// The enrolment quota is proportional to committee weight (JOINS_PER_EPOCH in total), never
/// below one for a seat, zero for anyone who is not a seat, and zero for a jailed validator.
#[test]
fn the_enrolment_quota_is_proportional_to_committee_weight() {
    let net = Net::new(4);
    let mut st = net.state.clone();
    st.committee.truncate(3);
    for (i, w) in [15u64, 15, 10].iter().enumerate() {
        st.committee[i].weight = *w;
    }
    let total: u64 = consensus::JOINS_PER_EPOCH;
    assert_eq!(total, 20_000);
    assert_eq!(st.join_quota_left(&st.committee[0].id), 7_500, "15 of 40");
    assert_eq!(st.join_quota_left(&st.committee[1].id), 7_500);
    assert_eq!(st.join_quota_left(&st.committee[2].id), 5_000, "10 of 40");
    assert_eq!(st.join_quota_left(&st.committee[0].id) + st.join_quota_left(&st.committee[1].id) + st.join_quota_left(&st.committee[2].id), total);
    // A validator outside the committee cannot enrol anyone.
    let out = *st.validators.keys().find(|id| !st.committee.iter().any(|m| m.id == **id)).unwrap();
    assert_eq!(st.join_quota_left(&out), 0, "not on the committee: no quota");
    // A tiny weight still gets one place, never zero.
    let mut tiny = st.clone();
    tiny.committee[0].weight = 1_000_000;
    tiny.committee[1].weight = 1_000_000;
    tiny.committee[2].weight = 1;
    assert_eq!(tiny.join_quota_left(&tiny.committee[2].id), 1, "at least one wallet per seat");
    // A jailed validator cannot enrol even with weight.
    let mut jailed = st.clone();
    jailed.validators.get_mut(&st.committee[0].id).unwrap().jailed = true;
    assert_eq!(jailed.join_quota_left(&st.committee[0].id), 0);
}

/// The basic pool pays every wallet the same flat share, so one payee address may name at most
/// MAX_PARTICIPANTS_PER_PAYEE enrolled wallets: no address can multiply its share with many ids.
#[test]
fn an_address_may_name_at_most_four_enrolled_wallets() {
    let mut net = Net::new(4);
    let a = addr(&user(7));
    let members: Vec<Member> = (1..=5).map(|i| net.member(i, a)).collect();
    assert_eq!(consensus::MAX_PARTICIPANTS_PER_PAYEE, 4);
    // Five at once is refused, and the state is left untouched.
    let entries: Vec<JoinEntry> = members.iter().map(|m| net.entry(m)).collect();
    let tx = wallet::build_join(&net.state, &net.ids[0], entries).unwrap();
    assert!(net.commit(vec![tx.clone()]).is_err());
    assert!(net.state.participants.is_empty());
    // Four are allowed...
    let entries: Vec<JoinEntry> = members[..4].iter().map(|m| net.entry(m)).collect();
    let tx = wallet::build_join(&net.state, &net.ids[0], entries).unwrap();
    net.commit(vec![tx]).unwrap();
    assert_eq!(net.state.participants.len(), 4);
    // ... and a later batch cannot add a fifth.
    let tx = wallet::build_join(&net.state, &net.ids[0], vec![net.entry(&members[4])]).unwrap();
    assert!(net.commit(vec![tx.clone()]).is_err());
    assert!(net.state.check_mempool(&tx, net.now).is_err(), "the mempool refuses it too");
    assert_eq!(net.state.participants.len(), 4);
}

/// Stake sets a wallet's level in the draw.  The same stake named by several wallets is shared
/// between them, so N wallets at one address can never lift N times the stake.
#[test]
fn the_draw_level_is_stake_shared_between_wallets_at_one_address() {
    let mut net = Net::new(4);
    let key = user(3);
    let a = addr(&key);
    for _ in 0..3 {
        net.pay(a, 4_000);
    }
    let v = net.ids[0].id();
    let st = wallet::build_stake(&net.state, &key, &a, v, Amount::from_wok(11_000), net.state.height, net.now).unwrap();
    net.commit(vec![st]).unwrap();
    let one = net.member(1, a);
    net.join(&[&one]).unwrap();
    assert_eq!(net.state.participants[&one.id].tickets, 4, "11 000 WOK: 4 tickets");
    let two = net.member(2, a);
    net.join(&[&two]).unwrap();
    assert_eq!(net.state.participants[&two.id].tickets, 2, "11 000 shared by 2 = 5 500: 2 tickets");
    let three = net.member(3, a);
    net.join(&[&three]).unwrap();
    assert_eq!(net.state.participants[&three.id].tickets, 2, "11 000 shared by 3 = 3 666: 2 tickets");
    // A wallet with no stake at all has one ticket.
    let poor = net.member(9, addr(&user(9)));
    net.join(&[&poor]).unwrap();
    assert_eq!(net.state.participants[&poor.id].tickets, 1, "no stake: 1 ticket");
    // After re-attesting the first wallet's tickets are recomputed with the current sharing (3).
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&one)]).unwrap();
    assert_eq!(net.state.participants[&one.id].tickets, 2);
}

/// The tenure rule in its exact boundary: enrolled in epoch E, refused in E and E+1, allowed in E+2.
#[test]
fn the_tenure_boundary_is_exact() {
    let mut net = Net::new(4);
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    let enrolled = net.state.epoch;
    // E: refused.
    assert!(net.state.check_mempool(&net.attest(&m), net.now).is_err());
    net.next_epoch();
    assert_eq!(net.state.epoch, enrolled + 1);
    // E+1: refused.
    assert!(net.state.check_mempool(&net.attest(&m), net.now).is_err());
    net.next_epoch();
    assert_eq!(net.state.epoch, enrolled + 2);
    // E+2: allowed.
    net.state.check_mempool(&net.attest(&m), net.now).unwrap();
}

/// The absence limit is 30 epochs times the number of draws the epoch runs, and the boundary is
/// exact: at the limit the wallet is still enrolled, one epoch later it is dropped and paid.
#[test]
fn the_absence_limit_scales_with_the_draw_and_the_boundary_is_exact() {
    let mut net = Net::new(4);
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    let tip = net.state.participants[&m.id].tip_epoch;
    assert_eq!(net.state.absence_limit(), consensus::PARTICIPANT_ABSENCE_EPOCHS, "a free epoch: 30");

    // At exactly the limit: still a participant.
    let mut s = net.state.clone();
    s.epoch = tip + consensus::PARTICIPANT_ABSENCE_EPOCHS;
    s.open_participation(100, net.now).unwrap();
    assert!(s.participants.contains_key(&m.id), "at the limit: still enrolled");
    assert_eq!(s.tickets, 1);
    // One epoch beyond: dropped, its ticket is given back to the total.
    let mut s = net.state.clone();
    s.epoch = tip + consensus::PARTICIPANT_ABSENCE_EPOCHS + 1;
    s.open_participation(100, net.now).unwrap();
    assert!(!s.participants.contains_key(&m.id), "one epoch past the limit: dropped");
    assert_eq!((s.tickets, s.epoch_tickets), (0, 0));

    // When the draw is crowded the limit stretches in proportion to the number of draws.
    let mut s = net.state.clone();
    s.epoch_tickets = 5 * consensus::ATTESTERS_PER_EPOCH;
    assert_eq!(s.absence_limit(), 5 * consensus::PARTICIPANT_ABSENCE_EPOCHS, "1 in 5 chance: 150 epochs");
    s.epoch_tickets = consensus::ATTESTERS_PER_EPOCH + 1;
    assert_eq!(s.absence_limit(), 2 * consensus::PARTICIPANT_ABSENCE_EPOCHS, "just over a full draw: 60");
    s.epoch_tickets = 1;
    assert_eq!(s.absence_limit(), consensus::PARTICIPANT_ABSENCE_EPOCHS, "never below 30");
}

/// Everyone is drawn while the tickets fit in one epoch; above that, a wallet's chance is
/// tickets / total tickets.
#[test]
fn everyone_is_drawn_while_the_epoch_has_room() {
    let mut net = Net::new(4);
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    let p = net.state.participants[&m.id].clone();
    let mut s = net.state.clone();
    s.epoch_tickets = consensus::ATTESTERS_PER_EPOCH; // exactly the room
    for i in 0..1_000u64 {
        assert!(s.is_drawn(&Hash32::of(&i.to_le_bytes()).0, &p), "with room for all, all are drawn");
    }
    s.epoch_tickets = consensus::ATTESTERS_PER_EPOCH * 2 + 1;
    let drawn = (0..20_000u64).filter(|i| s.is_drawn(&Hash32::of(&i.to_le_bytes()).0, &p)).count();
    // 1 ticket in 131 073 tickets but 65 536 places: about half.
    assert!((9_000..11_000).contains(&drawn), "{drawn} of 20 000 drawn");
}

/// The staked total includes participation stake; it never counts as a validator, a vote or a seat.
#[test]
fn participation_stake_counts_in_the_staked_supply_not_in_votes() {
    let mut net = Net::new(4);
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    net.pay(addr(&user(9)), 4_000);
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    let held = net.state.participation_stake;
    assert!(held.0 > 0);
    assert_eq!(net.stake(&m.address), held.0, "participation stake is held under the wallet address");
    let val_sum: u64 = net.state.validators.values().map(|v| v.stake.0).sum();
    assert_eq!(net.state.staked_supply().0, val_sum + held.0, "the staked ratio counts it");
    assert!(net.state.eligible().iter().all(|v| v.id != PARTICIPATION), "it is not a validator");
    assert_eq!(net.state.participants.len(), 1);
    assert!(net.state.trees_match());
}

/// The state commitment covers the enrolled wallets: enrolling changes the globals root, and the
/// incremental trees stay equal to a fresh rebuild through attestation and payout.
#[test]
fn the_state_commitment_covers_the_participants() {
    let mut net = Net::new(4);
    let m = net.member(1, addr(&user(1)));
    let before = net.state.globals_root();
    net.join(&[&m]).unwrap();
    assert_ne!(net.state.globals_root(), before, "the participant tree is in the commitment");
    assert!(net.state.trees_match());
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    assert!(net.state.trees_match());
    net.pay(addr(&user(9)), 4_000);
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    assert!(net.state.trees_match(), "after close and credit the incremental trees agree with a rebuild");
}

/// Activating participation stake: only to a real validator, never to PARTICIPATION itself,
/// never zero, never more than held.  A valid amount passes.
#[test]
fn activation_of_participation_stake_refuses_non_validators_and_zero() {
    let mut net = Net::new(4);
    let key = user(1);
    let m = net.member(1, addr(&key));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    for i in 0..8 {
        net.pay(addr(&user(20 + i)), 5_000);
    }
    net.next_epoch();
    net.commit(vec![net.attest(&m)]).unwrap();
    let held = net.state.participation_stake;
    assert!(held.0 > UNIT);
    assert!(wallet::build_activate(&net.state, &key, &m.address, net.ids[1].id(), Amount::ZERO, net.state.height, net.now).is_err(), "zero amount is refused");
    // PARTICIPATION is not a validator: it cannot be a destination.
    let bad = wallet::build_activate(&net.state, &key, &m.address, PARTICIPATION, Amount(UNIT), net.state.height, net.now).unwrap();
    assert!(net.state.check_mempool(&bad, net.now).is_err(), "cannot activate into the participation stake itself");
    // An unknown validator is refused.
    let unknown = wallet::build_activate(&net.state, &key, &m.address, [0x99; 32], Amount(UNIT), net.state.height, net.now).unwrap();
    assert!(net.state.check_mempool(&unknown, net.now).is_err());
    // More than held is refused (the fee comes out of the amount, so held + 1 is over).
    let over = wallet::build_activate(&net.state, &key, &m.address, net.ids[1].id(), Amount(held.0 + 1), net.state.height, net.now).unwrap();
    assert!(net.state.check_mempool(&over, net.now).is_err());
    // A valid amount to a real validator is accepted.
    let ok = wallet::build_activate(&net.state, &key, &m.address, net.ids[1].id(), Amount(UNIT), net.state.height, net.now).unwrap();
    net.state.check_mempool(&ok, net.now).unwrap();
}

/// An epoch's basic pool is shared only by the wallets that attested in it: a wallet that did not
/// attest in that epoch, or was not enrolled yet, gets nothing from it.
#[test]
fn a_wallet_that_did_not_attest_in_an_epoch_gets_nothing_from_its_pool() {
    let mut net = Net::new(4);
    let (a, b) = (net.member(1, addr(&user(1))), net.member(2, addr(&user(2))));
    net.join(&[&a, &b]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&a)]).unwrap(); // only `a` attests
    net.pay(addr(&user(9)), 4_000);
    let pool = net.state.base_pool.0;
    net.next_epoch();
    assert_eq!(net.state.payouts[&(net.state.epoch - 1)].share.0, pool, "one attester: the whole pool");
    assert_eq!(net.state.basic_pending(&a.address).0, pool);
    assert_eq!(net.state.basic_pending(&b.address).0, 0, "did not attest: nothing");
    // Next epoch: both attest, but only `a` was in the previous epoch's attester set.
    net.commit(vec![net.attest(&a), net.attest(&b)]).unwrap();
    assert_eq!(net.stake(&a.address), pool);
    assert_eq!(net.stake(&b.address), 0);
}

/// Exactly MIN_LIQUID_PAYOUT owed is paid on the next attestation, not one unit later.
#[test]
fn exactly_the_minimum_liquid_payout_is_paid_on_the_next_attestation() {
    let mut net = Net::new(4);
    let (a, b) = (user(1), user(2));
    let (ma, mb) = (net.member(1, addr(&a)), net.member(2, addr(&b)));
    for k in [&a, &b] {
        net.pay(addr(k), 10);
        let off = wallet::build_set_compound(&net.state, k, &addr(k), false, net.state.height, net.now).unwrap();
        net.commit(vec![off]).unwrap();
    }
    net.join(&[&ma, &mb]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(vec![net.attest(&ma), net.attest(&mb)]).unwrap();
    // The pool already holds the 20 % of the two 10 WOK transfers (2 x 100 000) and of the two
    // set-compound fees (2 x 20 000) = 240 000 units.  Add 19 976 WOK of transfers: 0.0001 WOK of
    // every WOK paid is 20 % of its 0.05 % fee, i.e. 10 000 units per WOK -> 199 760 000 units.
    let start = net.state.base_pool.0;
    assert_eq!(start, 240_000, "the setup fees only");
    for i in 0..4 {
        net.pay(addr(&user(30 + i)), 4_000);
    }
    net.pay(addr(&user(34)), 3_976);
    assert_eq!(net.state.base_pool.0, start + 199_760_000);
    assert_eq!(net.state.base_pool.0, 2 * consensus::MIN_LIQUID_PAYOUT.0, "2 WOK in the pool, two attesters");
    net.next_epoch();
    let share = net.state.payouts[&(net.state.epoch - 1)].share.0;
    assert_eq!(share, consensus::MIN_LIQUID_PAYOUT.0, "exactly one WOK each = the floor");
    let (ua, ub) = (net.state.utxos_of(&ma.address).len(), net.state.utxos_of(&mb.address).len());
    let (la, lb) = (net.state.balance(&ma.address).0 .0, net.state.balance(&mb.address).0 .0);
    net.commit(vec![net.attest(&ma), net.attest(&mb)]).unwrap();
    assert_eq!(net.state.participants[&ma.id].owed, Amount::ZERO, "owed cleared at exactly the floor");
    assert_eq!(net.state.utxos_of(&ma.address).len(), ua + 1, "a liquid output at exactly the floor");
    assert_eq!(net.state.utxos_of(&mb.address).len(), ub + 1);
    assert_eq!(net.state.balance(&ma.address).0 .0, la + share, "the exact share arrived as an output");
    assert_eq!(net.state.balance(&mb.address).0 .0, lb + share);
}

// Post-genesis accounting against an independent per-wallet model.
fn restart_and_check(net: &mut Net) {
    let roots = |s: &ChainState| [s.globals_root(), s.utxo_root(), s.key_state_root(), s.validator_root(), s.stake_root()];
    let before = roots(&net.state);
    net.state = bincode::deserialize(&bincode::serialize(&net.state).unwrap()).unwrap();
    net.state.build_index();
    net.state.rebuild_trees();
    assert_eq!(before, roots(&net.state));
    assert_eq!(net.state.supply_now(), net.state.total_supply);
}

#[test]
fn post_genesis_every_attester_subset_round_trips() {
    let mut net = Net::new(4);
    let members: Vec<_> = (1..=4).map(|i| net.member(i, addr(&user(i)))).collect();
    net.join(&members.iter().collect::<Vec<_>>()).unwrap();
    net.next_epoch();
    net.next_epoch();
    let mut pending = [0u64; 4];
    let mut credited = [0u64; 4];
    let mut pool = 0u64;
    for mask in 0u32..16 {
        net.pay(addr(&user(80)), 13);
        pool += 13 * 10_000;
        let mut batch = Vec::new();
        for (i, m) in members.iter().enumerate() {
            if mask & (1 << i) != 0 {
                batch.push(net.attest(m));
                credited[i] += pending[i];
                pending[i] = pool / u64::from(mask.count_ones());
            }
        }
        if !batch.is_empty() {
            pool %= batch.len() as u64;
            net.commit(batch).unwrap();
        }
        net.next_epoch();
        restart_and_check(&mut net);
        assert_eq!(net.state.base_pool.0, pool);
        assert_eq!(net.state.participation_ledger.0, pending.iter().sum::<u64>());
        assert_eq!(net.state.participation_stake.0, credited.iter().sum::<u64>());
        for (i, m) in members.iter().enumerate() {
            assert_eq!(net.state.basic_pending(&m.address).0, pending[i]);
            assert_eq!(net.stake(&m.address), credited[i]);
        }
    }
}

#[test]
fn post_genesis_duplicate_batches_leave_no_partial_credit() {
    let mut net = Net::new(4);
    let m = net.member(1, addr(&user(1)));
    net.join(&[&m]).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.pay(addr(&user(8)), 100);
    net.commit(vec![net.attest(&m)]).unwrap();
    net.next_epoch();
    let tx = net.attest(&m);
    let before = bincode::serialize(&net.state).unwrap();
    assert!(net.commit(vec![tx.clone(), tx.clone()]).is_err());
    assert_eq!(before, bincode::serialize(&net.state).unwrap());
    restart_and_check(&mut net);
    net.commit(vec![tx.clone()]).unwrap();
    restart_and_check(&mut net);
    assert!(net.state.check_mempool(&tx, net.now).is_err());
    assert_eq!(net.stake(&m.address), 1_000_000);
    assert_eq!(net.state.participation_ledger, Amount::ZERO);
}

#[test]
fn post_genesis_same_payee_settles_separate_liquid_outputs_on_expiry() {
    let mut net = Net::new(4);
    let key = user(5);
    let a = addr(&key);
    net.pay(a, 10);
    let off = wallet::build_set_compound(&net.state, &key, &a, false, net.state.height, net.now).unwrap();
    net.commit(vec![off]).unwrap();
    let members: Vec<_> = (1..=3).map(|i| net.member(i, a)).collect();
    net.join(&members.iter().collect::<Vec<_>>()).unwrap();
    net.next_epoch();
    net.next_epoch();
    net.commit(members.iter().map(|m| net.attest(m)).collect()).unwrap();
    net.next_epoch();
    restart_and_check(&mut net);
    let before = net.state.balance(&a).0;
    let count = net.state.utxos_of(&a).len();
    assert_eq!(net.state.basic_pending(&a), Amount(120_000));
    for _ in 0..30 {
        net.next_epoch();
    }
    restart_and_check(&mut net);
    assert_eq!(net.state.utxos_of(&a).len(), count + 3);
    assert_eq!(net.state.balance(&a).0, before.checked_add(Amount(120_000)).unwrap());
    assert_eq!(net.state.basic_pending(&a), Amount::ZERO);
    assert!(net.state.payouts.is_empty());
    assert_eq!(net.state.tickets, 0);
}

#[test]
fn post_genesis_transfer_debits_and_rounding_survive_restart() {
    let mut net = Net::new(4);
    let from = addr(&faucet());
    for (i, units) in [UNIT, 2 * UNIT - 1, 2 * UNIT, 2 * UNIT + 1, 10 * UNIT, 1000 * UNIT].into_iter().enumerate() {
        let to = addr(&user(10 + i as u8));
        let before = net.state.balance(&from).0;
        let tx = build_transfer(&net.state, &faucet(), &from, &to, Amount(units), false,
            Some(vec![b'x'; 64]), net.state.height, net.now).unwrap();
        let fee = units.div_ceil(2000).max(100_000);
        assert_eq!(tx.fee, Amount(fee));
        net.state.check_mempool(&tx, net.now).unwrap();
        net.commit(vec![tx.clone()]).unwrap();
        restart_and_check(&mut net);
        assert_eq!(net.state.balance(&to), (Amount(units), Amount::ZERO));
        assert_eq!(net.state.balance(&from).0, Amount(before.0 - units - fee));
        assert!(net.state.check_mempool(&tx, net.now).is_err());
    }
}

#[test]
fn post_genesis_escrow_example_locks_principal_and_charges_premium() {
    let mut net = Net::new(4);
    let from = addr(&faucet());
    let to = user(11).address(NETWORK_DEV, AddressKind::Escrow);
    let before = net.state.balance(&from).0;
    let tx = build_transfer(&net.state, &faucet(), &from, &to, Amount::from_wok(6000),
        true, None, net.state.height, net.now).unwrap();
    assert_eq!(tx.fee, Amount::from_wok(30));
    net.commit(vec![tx]).unwrap();
    restart_and_check(&mut net);
    assert_eq!(net.state.balance(&to), (Amount::ZERO, Amount::from_wok(6000)));
    assert_eq!(net.state.balance(&from).0, Amount(before.0 - 6030 * UNIT));
}

#[test]
fn post_genesis_partial_unstake_releases_exactly_at_day_thirty() {
    let mut net = Net::new(4);
    let key = user(7);
    let a = addr(&key);
    net.pay(a, 3000);
    let v = net.ids[0].id();
    let tx = wallet::build_stake(&net.state, &key, &a, v, Amount::from_wok(2000), net.state.height, net.now).unwrap();
    net.commit(vec![tx]).unwrap();
    restart_and_check(&mut net);
    let tx = wallet::build_unstake_part(&net.state, &key, &a, v, Amount::from_wok(500), net.state.height, net.now).unwrap();
    let validator = &net.state.validators[&v];
    // This fixture has exactly one outside delegator. The operator takes no share of this pool.
    let reward = validator.delegator_pool.0;
    assert!(reward > 0);
    let unlock = net.now + 30 * 86_400_000;
    net.commit(vec![tx]).unwrap();
    restart_and_check(&mut net);
    assert_eq!(net.stake(&a), 1500 * UNIT + reward);
    let before = net.state.balance(&a).0;
    let height = net.state.height + 1;
    net.state.release_unbonded(height, unlock - 1);
    assert_eq!(net.state.balance_at(&a, unlock - 1).0, before);
    for now in [unlock, unlock + 1] {
        net.state.release_unbonded(height, now);
        assert_eq!(net.state.balance_at(&a, now).0, Amount(before.0 + 500 * UNIT));
        restart_and_check(&mut net);
    }
}
#[test]
fn post_genesis_shared_address_tickets_are_fair_before_first_draw() {
    let mut net = Net::new(4);
    let key = user(11);
    let a = addr(&key);
    net.pay(a, 2000);
    let tx = wallet::build_stake(&net.state, &key, &a, net.ids[0].id(), Amount::from_wok(1500), net.state.height, net.now).unwrap();
    net.commit(vec![tx]).unwrap();
    let first = net.member(1, a);
    let second = net.member(2, a);
    net.join(&[&first, &second]).unwrap();
    net.next_epoch();
    net.next_epoch();
    restart_and_check(&mut net);
    assert_eq!(net.state.participants[&first.id].tickets, 1);
    assert_eq!(net.state.participants[&second.id].tickets, 1);
    assert_eq!(net.state.epoch_tickets, 2);
    net.commit(vec![net.attest(&first), net.attest(&second)]).unwrap();
    net.next_epoch();
    assert_eq!(net.state.epoch_tickets, 2);
}

#[test]
fn post_genesis_guide_fee_examples_and_byte_floor() {
    for (wok, fee) in [(10, 500_000), (1000, 50_000_000), (6000, 3 * UNIT), (100_000, 50 * UNIT)] {
        assert_eq!(consensus::fee_for(Amount::from_wok(wok), 4600, false), Amount(fee));
        assert_eq!(consensus::fee_for(Amount::from_wok(wok), 4600, true), Amount(10 * fee));
    }
    for bytes in [24_999, 25_000, 25_001] {
        assert_eq!(consensus::fee_for(Amount(UNIT), bytes, false), Amount(100_000.max(bytes as u64 * 4)));
    }
}

#[test]
fn post_genesis_absence_limit_steps_at_each_draw_capacity() {
    let mut net = Net::new(4);
    for (tickets, epochs) in [(0, 30), (65_535, 30), (65_536, 30), (65_537, 60), (131_072, 60), (131_073, 90), (1_000_000, 480)] {
        net.state.epoch_tickets = tickets;
        assert_eq!(net.state.absence_limit(), epochs);
    }
}
