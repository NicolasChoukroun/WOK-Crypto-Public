//! The arithmetic of the fee split, checked case by case: 5 / 12 / 20 / 63 of every fee, the
//! committee and its delegators (10 % operator commission, pro-rata stake, rounding), the fees of a
//! seat that missed its heartbeat, the reserve parameter, and the flat basic pool.
//!
//! Every expected number here is worked out from the published rule, not from the code under
//! test: if a rule changes, one of these tests fails and names the case.

use wok_core::block::{apply_block, fee_split, header_for, leader, Attestation, Block, QuorumCertificate, Vote, VoteKind};
use wok_core::consensus;
use wok_core::genesis::{self, GenesisAllocation, GenesisSpec, GenesisValidator};
use wok_core::keys::{IdentityKey, WalletKeys};
use wok_core::state::ChainState;
use wok_core::tx::Action;
use wok_core::wallet::{self, build_transfer};
use wok_core::{Address, AddressKind, Amount, Tx, NETWORK_DEV, UNIT};

fn faucet() -> WalletKeys {
    WalletKeys::from_seeds([0xA5; 32], [0xA6; 32])
}
fn user(n: u8) -> WalletKeys {
    WalletKeys::from_seeds([n; 32], [n.wrapping_add(100); 32])
}
fn addr(k: &WalletKeys) -> Address {
    k.address(NETWORK_DEV, AddressKind::Direct)
}

/// A net with the given validator stakes (in base units) and extra genesis allocations.
struct Net {
    state: ChainState,
    now: u64,
    ids: Vec<IdentityKey>,
}

impl Net {
    fn with_stakes(stakes: Vec<u64>, extras: Vec<GenesisAllocation>) -> Self {
        let ids: Vec<IdentityKey> = (0..stakes.len()).map(|i| IdentityKey::from_seed([0x30 + i as u8; 32])).collect();
        let total_stake: u64 = stakes.iter().sum();
        let extra_total: u64 = extras.iter().map(|a| a.amount.0).sum();
        let mut spec = GenesisSpec::dev();
        spec.epoch_ms = 60_000;
        spec.allocations = vec![GenesisAllocation {
            address: addr(&faucet()),
            amount: Amount(1_000_000_000 * UNIT - total_stake - extra_total),
            note: "faucet".into(),
            vesting: None,
            stake_with: None,
        }];
        spec.allocations.extend(extras);
        spec.validators = ids
            .iter()
            .enumerate()
            .map(|(i, v)| GenesisValidator {
                pubkey: v.public_bytes(),
                reward: addr(&user(200 + i as u8)),
                stake: Amount(stakes[i]),
                entity: None,
                locked_until_ms: None,
            })
            .collect();
        let (_, mut state) = genesis::build(&spec).unwrap();
        // The test epochs last a minute; the faucet's hourly caps must not get in the way.
        state.policies.get_mut(&addr(&faucet())).unwrap().global_cap = Amount::from_wok(10_000_000);
        state.rebuild_trees();
        Net { state, now: spec.timestamp_ms + 2_000, ids }
    }

    fn new(n: u8) -> Self {
        Self::with_stakes(vec![100_000_000 * UNIT / n as u64; n as usize], vec![])
    }

    /// A single-validator net (100 M WOK bond) whose faucet also funds the staked allocations.
    fn one(extras: Vec<GenesisAllocation>) -> Self {
        Self::with_stakes(vec![100_000_000 * UNIT], extras)
    }

    fn commit(&mut self, txs: Vec<Tx>) -> wok_core::Result<()> {
        let st = &self.state;
        let l = leader(st.epoch_seed, st.height + 1, 0, &st.committee).unwrap().id;
        let header = header_for(st, &txs, &[], l, 0, self.now)?;
        let mut block = Block { header, txs, evidence: Vec::new(), qc: None };
        let (digest, h) = (block.hash(), block.header.height);
        let signers: Vec<Attestation> = st
            .committee
            .iter()
            .map(|m| {
                let key = self.ids.iter().find(|k| k.id() == m.id).unwrap();
                let v = Vote::sign(&st.genesis_hash, VoteKind::Precommit, h, 0, digest, key).unwrap();
                Attestation { validator: m.id, signature: v.signature }
            })
            .collect();
        block.qc = Some(QuorumCertificate { height: h, round: 0, block: digest, signers });
        apply_block(&mut self.state, &block, self.now)?;
        assert_eq!(self.state.supply_now(), self.state.total_supply, "the supply audit after every block");
        self.now += 1_000;
        Ok(())
    }

    fn next_epoch(&mut self) {
        let e = self.state.epoch;
        self.now = self.now.max(self.state.epoch_start_ms + self.state.epoch_ms);
        self.commit(vec![]).unwrap();
        assert_eq!(self.state.epoch, e + 1);
    }

    /// A 4 000 WOK payment (below the spending threshold), returning the transaction so the test
    /// can read its fee. The fee is 0.05 % of 4 000 = 2 WOK, plus nothing else.
    fn pay(&mut self, to: Address) -> Tx {
        let tx = build_transfer(
            &self.state, &faucet(), &addr(&faucet()), &to, Amount::from_wok(4_000), false, None, self.state.height, self.now,
        )
        .unwrap();
        self.commit(vec![tx.clone()]).unwrap();
        tx
    }
}

const WOK: u64 = UNIT;

fn stake_of_validator(state: &ChainState, id: &[u8; 32]) -> u64 {
    state.validators[id].stake.0
}

// ======================================================================================
// 1. The split itself: 5 % reserve, 12 % prover, 20 % basic pool, 63 % committee.
// ======================================================================================

#[test]
fn the_split_is_exactly_5_12_20_63_of_every_fee() {
    let net = Net::new(4);
    let s = fee_split(&net.state, 1_000_000);
    assert_eq!((s.reserve, s.prover, s.base, s.to_validators), (50_000, 120_000, 200_000, 630_000));
    assert_eq!(s.validators.iter().map(|v| v.1).sum::<u64>(), 630_000);
    assert_eq!(
        (consensus::FEE_RESERVE_BPS, consensus::PROVER_SHARE_BPS, consensus::BASIC_SHARE_BPS),
        (500, 1_200, 2_000),
        "the published percentages are consensus constants"
    );
}

#[test]
fn the_split_rounds_down_each_share_and_gives_all_the_rest_to_the_committee() {
    let net = Net::new(4);
    assert_eq!(fee_split(&net.state, 0), wok_core::block::FeeSplit::default(), "no fee, no split");
    for total in [1u64, 2, 7, 99, 100, 101, 999, 1_000, 9_999, 10_000, 10_001, 123_456_789, 1_000_000_000_000] {
        let s = fee_split(&net.state, total);
        let reserve = (total as u128 * consensus::FEE_RESERVE_BPS as u128 / 10_000) as u64;
        let prover = (total as u128 * consensus::PROVER_SHARE_BPS as u128 / 10_000) as u64;
        let base = (total as u128 * consensus::BASIC_SHARE_BPS as u128 / 10_000) as u64;
        assert_eq!(s.reserve, reserve, "reserve of {total}");
        assert_eq!(s.prover, prover, "prover of {total}");
        assert_eq!(s.base, base, "basic pool of {total}");
        assert_eq!(s.to_validators, total - reserve - prover - base, "committee of {total}");
        assert_eq!(s.validators.iter().map(|v| v.1).sum::<u64>(), s.to_validators, "nothing is lost in the shares of {total}");
    }
}

#[test]
fn the_committee_share_is_by_weight_and_the_last_member_takes_the_rounding() {
    let net = Net::new(4);
    let mut st = net.state.clone();
    st.committee.truncate(3);
    for (i, w) in [5u64, 3, 2].iter().enumerate() {
        st.committee[i].weight = *w;
    }
    // 10 000: reserve 500, prover 1 200, basic 2 000 -> 6 300 to the committee, 5 : 3 : 2.
    let s = fee_split(&st, 10_000);
    assert_eq!((s.reserve, s.prover, s.base, s.to_validators), (500, 1_200, 2_000, 6_300));
    assert_eq!(s.validators.iter().map(|v| v.1).collect::<Vec<_>>(), vec![3_150, 1_890, 1_260]);
    // 10 001: the committee's share is 6 301; 5/10 and 3/10 round down, the last seat gets the rest.
    let s = fee_split(&st, 10_001);
    assert_eq!(s.to_validators, 6_301);
    assert_eq!(s.validators.iter().map(|v| v.1).collect::<Vec<_>>(), vec![3_150, 1_890, 1_261]);
}

#[test]
fn the_reserve_share_comes_from_the_genesis_parameter_not_the_constant() {
    let net = Net::new(4);
    let mut st = net.state.clone();
    st.fee_reserve_bps = 1_000; // 10 %
    let s = fee_split(&st, 1_000_000);
    assert_eq!(s.reserve, 100_000);
    assert_eq!(s.prover, 120_000);
    assert_eq!(s.base, 200_000);
    assert_eq!(s.to_validators, 580_000);
    assert_eq!(s.validators.iter().map(|v| v.1).sum::<u64>(), 580_000);
}

/// The genesis cannot set a reserve so large that the fixed 12 % prover and 20 % basic shares
/// do not fit beside it: the committee's share would underflow. 68 % is the exact ceiling.
#[test]
fn a_genesis_with_no_room_for_the_committee_is_refused() {
    let mut spec = GenesisSpec::dev();
    spec.fee_reserve_bps = 6_800; // 68 + 12 + 20 = 100
    assert!(spec.validate().is_ok(), "exactly 100 % is allowed");
    let mut st = Net::new(4).state.clone();
    st.fee_reserve_bps = 6_800;
    let s = fee_split(&st, 10_000);
    assert_eq!((s.reserve, s.prover, s.base, s.to_validators), (6_800, 1_200, 2_000, 0));
    assert_eq!(s.validators.iter().map(|v| v.1).sum::<u64>(), 0, "no committee share, no underflow");
    spec.fee_reserve_bps = 6_801;
    assert!(spec.validate().is_err(), "one basis point over leaves nothing for the committee");
}

#[test]
fn a_committee_with_no_weight_gives_everything_to_the_reserve() {
    let net = Net::new(4);
    let mut st = net.state.clone();
    for m in &mut st.committee {
        m.weight = 0;
    }
    let s = fee_split(&st, 1_000_000);
    assert_eq!((s.reserve, s.prover, s.base, s.to_validators), (1_000_000, 0, 0, 0));
    assert!(s.validators.is_empty());
}

// ======================================================================================
// 2. Who is a paid seat: a committee member that sent its heartbeat, not a jailed one.
// ======================================================================================

#[test]
fn a_seat_that_sent_no_heartbeat_earns_nothing_and_the_others_share_its_part() {
    let mut net = Net::new(4);
    net.next_epoch();
    let ids: Vec<[u8; 32]> = net.state.committee.iter().map(|m| m.id).collect();

    // Epoch 1 opens with the whole committee paid: every genesis seat counts as active in epoch 0.
    let before = fee_split(&net.state, 1_000_000);
    assert_eq!((before.validators.len(), before.to_validators), (4, 630_000));
    assert!(before.validators.iter().all(|v| v.1 == 157_500));

    // Three of the four send their heartbeat during epoch 1. The fourth is offline. The paid set
    // of the running epoch does not move: it was fixed when the epoch started, so a leader cannot
    // narrow it by leaving another seat's heartbeat out of a block.
    for id in &ids[..3] {
        let k = net.ids.iter().find(|k| k.id() == *id).unwrap();
        let hb = wallet::build_heartbeat(&net.state, k).unwrap();
        net.commit(vec![hb]).unwrap();
    }
    assert_eq!(net.state.validators[&ids[3]].active_epoch, 0, "it did not heartbeat");
    assert_eq!(fee_split(&net.state, 1_000_000).validators.len(), 4, "the epoch's paid set does not change mid-epoch");

    // The next epoch opens with only the seats that proved liveness when it began.
    net.next_epoch();
    let s = fee_split(&net.state, 1_000_000);
    assert_eq!(s.to_validators, 630_000);
    assert_eq!(s.validators.len(), 3, "the offline seat is not paid");
    assert!(!s.validators.iter().any(|(id, _)| *id == ids[3]));
    assert!(s.validators.iter().all(|v| v.1 == 210_000), "the three running seats split the whole share equally");
    assert_eq!(s.validators.iter().map(|v| v.1).sum::<u64>(), 630_000);

    // An actual block: the seat that is offline gains nothing, the others gain their part.
    let before: Vec<u64> = ids.iter().map(|id| stake_of_validator(&net.state, id)).collect();
    let to = addr(&user(9));
    let tx = build_transfer(&net.state, &faucet(), &addr(&faucet()), &to, Amount::from_wok(4_000), false, None, net.state.height, net.now).unwrap();
    let fee = tx.fee.0;
    net.commit(vec![tx]).unwrap();
    let after: Vec<u64> = ids.iter().map(|id| stake_of_validator(&net.state, id)).collect();
    let committee_share = fee - fee * 500 / 10_000 - fee * 1_200 / 10_000 - fee * 2_000 / 10_000;
    for i in 0..3 {
        assert_eq!(after[i] - before[i], committee_share / 3, "an online seat gets a third");
    }
    assert_eq!(after[3], before[3], "the seat that missed its heartbeat earns nothing");
}

#[test]
fn when_every_seat_missed_the_heartbeat_the_whole_committee_is_paid() {
    let mut net = Net::new(4);
    // Epoch 1 is paid from genesis liveness (active_epoch 0); close it without a heartbeat.
    net.next_epoch();
    // Epoch 2 opens with no seat having proved liveness: the fallback pays the whole committee.
    net.next_epoch();
    assert!(net.state.epoch_active.is_empty());
    let s = fee_split(&net.state, 1_000_000);
    assert_eq!(s.validators.len(), 4);
    assert!(s.validators.iter().all(|v| v.1 == 157_500));
    // One heartbeat in epoch 2 makes that seat the only one paid from the next epoch on.
    let me = net.ids[0].id();
    let hb = wallet::build_heartbeat(&net.state, &net.ids[0]).unwrap();
    net.commit(vec![hb]).unwrap();
    assert_eq!(fee_split(&net.state, 1_000_000).validators.len(), 4, "still the running epoch");
    net.next_epoch();
    let s = fee_split(&net.state, 1_000_000);
    assert_eq!(s.validators.len(), 1);
    assert_eq!(s.validators[0], (me, 630_000));
}

#[test]
fn a_validator_outside_the_committee_is_not_in_the_63_percent_split() {
    let net = Net::new(4);
    let mut st = net.state.clone();
    let out = st.committee.pop().unwrap().id;
    assert!(st.validators.contains_key(&out), "still a validator: just no seat");
    let s = fee_split(&st, 1_000_000);
    assert!(!s.validators.iter().any(|(id, _)| *id == out), "a validator without a seat gets nothing from the 63 %");
    assert_eq!(s.validators.iter().map(|v| v.1).sum::<u64>(), s.to_validators);
}

#[test]
fn a_jailed_validator_is_never_paid_a_committee_share() {
    let net = Net::new(4);
    let ids: Vec<[u8; 32]> = net.state.committee.iter().map(|m| m.id).collect();
    let mut st = net.state.clone();
    let v = st.validators.get_mut(&ids[1]).unwrap();
    v.jailed = true;
    let s = fee_split(&st, 1_000_000);
    assert!(!s.validators.iter().any(|(id, _)| *id == ids[1]), "a jailed seat is dropped from the split");
    assert_eq!(s.validators.iter().map(|v| v.1).sum::<u64>(), s.to_validators);
}

// ======================================================================================
// 3. A block: where the fee actually lands, and what the header commits to.
// ======================================================================================

#[test]
fn a_block_moves_the_fee_into_the_four_pools_exactly() {
    let mut net = Net::new(4);
    let ids: Vec<[u8; 32]> = net.state.committee.iter().map(|m| m.id).collect();
    let (reserve0, prover0, base0) = (net.state.reserve.0, net.state.prover_pool.0, net.state.base_pool.0);
    let stakes0: Vec<u64> = ids.iter().map(|id| stake_of_validator(&net.state, id)).collect();

    let to = addr(&user(9));
    let tx = build_transfer(&net.state, &faucet(), &addr(&faucet()), &to, Amount::from_wok(4_000), false, None, net.state.height, net.now).unwrap();
    assert_eq!(tx.fee.0, 2 * WOK, "0.05 % of 4 000 WOK is 2 WOK");
    let fee = tx.fee.0;

    // The block header the producer publishes carries the same split as the state.
    let l = leader(net.state.epoch_seed, net.state.height + 1, 0, &net.state.committee).unwrap().id;
    let header = header_for(&net.state, std::slice::from_ref(&tx), &[], l, 0, net.now).unwrap();
    assert_eq!(header.fee_reserve.0, fee * 500 / 10_000);
    assert_eq!(header.fee_split.iter().map(|x| x.1).sum::<u64>(), fee * 6_300 / 10_000);
    assert_eq!(header.fee_split.iter().map(|x| x.1).sum::<u64>() + header.fee_reserve.0, fee - fee * 1_200 / 10_000 - fee * 2_000 / 10_000);

    net.commit(vec![tx]).unwrap();
    assert_eq!(net.state.reserve.0 - reserve0, fee * 500 / 10_000, "5 % to the reserve");
    assert_eq!(net.state.prover_pool.0 - prover0, fee * 1_200 / 10_000, "12 % to the prover bounty");
    assert_eq!(net.state.base_pool.0 - base0, fee * 2_000 / 10_000, "20 % to the basic pool");
    let stakes1: Vec<u64> = ids.iter().map(|id| stake_of_validator(&net.state, id)).collect();
    let to_committee: u64 = stakes0.iter().zip(&stakes1).map(|(a, b)| b - a).sum();
    assert_eq!(to_committee, fee - fee * 500 / 10_000 - fee * 1_200 / 10_000 - fee * 2_000 / 10_000, "the remaining 63 % to the committee");
    // Four equal seats: 126 000 000 / 4 = 31 500 000 each, restaked into each validator.
    for i in 0..4 {
        assert_eq!(stakes1[i] - stakes0[i], 31_500_000);
    }
    assert_eq!(net.state.supply_now(), net.state.total_supply);
}

#[test]
fn the_basic_pool_does_not_depend_on_who_staked() {
    // The 20 % of a block's fees sits in the pool until the epoch closes; it is paid to the wallets
    // that attested in that epoch, not to the staked.  Two blocks of 4 000 WOK -> 2 x 0.4 WOK.
    let mut net = Net::new(4);
    let v = net.state.committee[0].id;
    let rich = user(3);
    let rich_addr = addr(&rich);
    // The rich wallet stakes 1 500 WOK into a validator: its stake does not matter to the basic pool.
    for _ in 0..1 {
        net.pay(rich_addr);
    }
    let st = wallet::build_stake(&net.state, &rich, &rich_addr, v, Amount::from_wok(1_500), net.state.height, net.now).unwrap();
    net.commit(vec![st]).unwrap();
    let before = net.state.base_pool.0;
    net.pay(addr(&user(9)));
    assert_eq!(net.state.base_pool.0 - before, 2 * WOK * 2_000 / 10_000, "20 % of the 2 WOK fee");
    // At the close of the epoch with no attester the whole pool waits.
    let pool = net.state.base_pool.0;
    net.next_epoch();
    assert_eq!(net.state.base_pool.0, pool, "no attester: the basic pool waits for the next epoch");
    assert!(net.state.payouts.is_empty(), "nothing was alloted");
}

// ======================================================================================
// 4. Inside the 63 %: operator commission and the delegators' pro-rata part.
// ======================================================================================

fn stake_alloc(who: &WalletKeys, wok: u64, targets: Vec<u32>) -> GenesisAllocation {
    GenesisAllocation {
        address: addr(who),
        amount: Amount(wok * UNIT),
        note: "test delegator".into(),
        vesting: None,
        stake_with: Some(targets),
    }
}

#[test]
fn the_operator_takes_ten_percent_commission_and_the_delegator_gets_the_rest_by_stake() {
    let delegator = user(5);
    let deleg_addr = addr(&delegator);
    let reward = addr(&user(200));
    // One validator with a 100 M WOK self-bond (its reward address) and one outside delegator
    // with 10 M WOK: own stake 100, delegator 10, total 110.
    let mut net = Net::one(vec![stake_alloc(&delegator, 10_000_000, vec![0])]);
    let v = net.ids[0].id();
    assert_eq!(net.state.stakes[&deleg_addr].delegations[&v], Amount(10_000_000 * WOK));
    assert_eq!(net.state.stakes[&reward].delegations[&v], Amount(100_000_000 * WOK));
    let reward_before = net.state.stakes[&reward].delegations[&v].0;
    let deleg_before = net.state.stakes[&deleg_addr].delegations[&v].0;
    let val_before = stake_of_validator(&net.state, &v);

    let to = addr(&user(9));
    let tx = build_transfer(&net.state, &faucet(), &addr(&faucet()), &to, Amount::from_wok(4_000), false, None, net.state.height, net.now).unwrap();
    let fee = tx.fee.0; // 200 000 000 = 2 WOK
    net.commit(vec![tx]).unwrap();

    // Worked out from the rule: 63 % of 2 WOK = 126 000 000.
    let to_committee = fee - fee * 500 / 10_000 - fee * 1_200 / 10_000 - fee * 2_000 / 10_000;
    assert_eq!(to_committee, 126_000_000);
    // 10 % commission to the operator, the rest split by stake: own 100 of 110, delegator 10 of 110.
    let commission = (to_committee as u128 * 1_000 / 10_000) as u64;
    let rest = to_committee - commission;
    let own_part = (rest as u128 * (100_000_000u128 * WOK as u128) / (110_000_000u128 * WOK as u128)) as u64;
    let to_delegators = rest - own_part;
    assert_eq!(commission, 12_600_000);
    assert_eq!(own_part, 103_090_909);
    assert_eq!(to_delegators, 10_309_091);

    // In the block: the operator is paid (commission + own part) and RESTAKED into the validator;
    // the delegators' part waits in the validator's pool for the end of the epoch.
    assert_eq!(net.state.validators[&v].delegator_pool.0, to_delegators);
    assert_eq!(net.state.stakes[&reward].delegations[&v].0 - reward_before, commission + own_part);
    assert_eq!(stake_of_validator(&net.state, &v) - val_before, commission + own_part);
    assert_eq!(net.state.stakes[&deleg_addr].delegations[&v].0, deleg_before, "not paid before the epoch closes");

    // End of the epoch: the delegator is paid its full pro-rata part, restaked by default.
    net.next_epoch();
    assert_eq!(net.state.validators[&v].delegator_pool.0, 0, "the pool was settled");
    assert_eq!(net.state.stakes[&deleg_addr].delegations[&v].0 - deleg_before, to_delegators);
    assert_eq!(stake_of_validator(&net.state, &v) - val_before, to_committee, "the whole 63 % ends in stake");
    assert_eq!(net.state.validators[&v].delegator_pool.0 + net.state.stakes[&deleg_addr].delegations[&v].0, deleg_before + to_delegators);
    assert_eq!(net.state.supply_now(), net.state.total_supply);
}

#[test]
fn the_delegators_part_rounds_down_and_the_dust_stays_in_the_pool() {
    // Three outside delegators of 1 M WOK each on a 100 M WOK operator. The pool will not divide
    // by three; the leftover unit stays in delegator_pool, it is never invented.
    let a = user(5);
    let b = user(6);
    let c = user(7);
    let mut net = Net::one(vec![stake_alloc(&a, 1_000_000, vec![0]), stake_alloc(&b, 1_000_000, vec![0]), stake_alloc(&c, 1_000_000, vec![0])]);
    let v = net.ids[0].id();
    let (aa, ab, ac) = (addr(&a), addr(&b), addr(&c));
    let before = [net.state.stakes[&aa].delegations[&v].0, net.state.stakes[&ab].delegations[&v].0, net.state.stakes[&ac].delegations[&v].0];

    let to = addr(&user(9));
    let tx = build_transfer(&net.state, &faucet(), &addr(&faucet()), &to, Amount::from_wok(4_000), false, None, net.state.height, net.now).unwrap();
    let fee = tx.fee.0;
    net.commit(vec![tx]).unwrap();
    let to_committee = fee - fee * 500 / 10_000 - fee * 1_200 / 10_000 - fee * 2_000 / 10_000;
    let commission = (to_committee as u128 * 1_000 / 10_000) as u64;
    let rest = to_committee - commission;
    let total_stake = 103_000_000u128 * WOK as u128;
    let own_part = (rest as u128 * 100_000_000u128 * WOK as u128 / total_stake) as u64;
    let pool = rest - own_part;
    let paid = pool / 3;
    assert_eq!(net.state.validators[&v].delegator_pool.0, pool, "the delegators' whole pool waits");
    net.next_epoch();
    for (addr, old) in [(aa, before[0]), (ab, before[1]), (ac, before[2])] {
        assert_eq!(net.state.stakes[&addr].delegations[&v].0 - old, paid, "each delegator gets floor(pool / 3)");
    }
    assert_eq!(net.state.validators[&v].delegator_pool.0, pool - 3 * paid, "the remainder stays, it is not minted");
    assert!(pool - 3 * paid <= 2);
    let sum_paid = own_part + commission + 3 * paid + (pool - 3 * paid);
    assert_eq!(sum_paid, to_committee, "every unit of the committee share is accounted for");
    assert_eq!(net.state.supply_now(), net.state.total_supply);
}

#[test]
fn a_delegator_keeps_what_it_earned_when_it_leaves_and_a_newcomer_cannot_claim_earlier_fees() {
    // The delegator's pool is settled at a stake change: whoever leaves is paid at once, whoever
    // joins just after does not share fees earned before it.
    let early = user(5);
    let late = user(6);
    let mut net = Net::one(vec![]);
    let v = net.ids[0].id();
    let ea = addr(&early);
    for _ in 0..3 {
        net.pay(ea);
    }
    let cash = net.state.balance(&ea).0;
    let st = wallet::build_stake(&net.state, &early, &ea, v, Amount(cash.0 / 2), net.state.height, net.now).unwrap();
    net.commit(vec![st]).unwrap();
    // A fee arrives: the early delegator is the only outside stake.
    net.pay(addr(&user(9)));
    let pool = net.state.validators[&v].delegator_pool.0;
    assert!(pool > 0);
    let early_stake = net.state.stakes[&ea].delegations[&v];

    // The late delegator stakes while the pool is waiting: it must not receive the old pool; the
    // early delegator is settled and paid immediately instead.
    let la = addr(&late);
    net.pay(la);
    let pool = net.state.validators[&v].delegator_pool.0;
    assert!(pool > 0);
    let cash = net.state.balance(&la).0;
    let late_amt = Amount(cash.0 / 2);
    let st = wallet::build_stake(&net.state, &late, &la, v, late_amt, net.state.height, net.now).unwrap();
    net.commit(vec![st]).unwrap();
    assert_eq!(net.state.stakes[&ea].delegations[&v].0, early_stake.0 + pool, "the early delegator was settled when the late one joined");
    assert_eq!(net.state.stakes[&la].delegations[&v], late_amt, "the late one only has what it staked");
    // Now a fresh fee is shared pro-rata between both, and the late one earns from it.
    net.pay(addr(&user(10)));
    net.next_epoch();
    assert!(net.state.stakes[&la].delegations[&v].0 > late_amt.0, "the late delegator earns from fees paid after it joined");
    assert_eq!(net.state.supply_now(), net.state.total_supply);
}

// ======================================================================================
// 5. A delegator can switch restaking off: then their part arrives liquid.
// ======================================================================================

#[test]
fn a_delegator_with_restaking_off_is_paid_liquid_at_the_end_of_the_epoch() {
    let d = user(5);
    let da = addr(&d);
    let mut net = Net::one(vec![stake_alloc(&d, 10_000_000, vec![0])]);
    let v = net.ids[0].id();
    // The delegator has no liquid coin: switching restaking off uses the stake-paid form.
    let off = wallet::build_set_compound(&net.state, &d, &da, false, net.state.height, net.now).unwrap();
    assert!(matches!(off.action, Some(Action::FromStake { .. })), "a staked-only address pays its fee from its stake");
    net.commit(vec![off.clone()]).unwrap();
    assert!(!net.state.stakes[&da].compound());
    let stake_before = net.state.stakes[&da].delegations[&v].0;

    net.pay(addr(&user(9)));
    let pool = net.state.validators[&v].delegator_pool.0;
    assert!(pool > 0);
    net.next_epoch();
    // Liquid, not as stake. Under 1 WOK it waits, counted as the delegator's, then comes in one output.
    assert!(pool < consensus::MIN_LIQUID_PAYOUT.0);
    assert_eq!((net.state.balance(&da).0, net.state.stakes[&da].owed.0), (Amount::ZERO, pool));
    let mut earned = pool;
    while net.state.balance(&da).0 == Amount::ZERO {
        assert!(earned < consensus::MIN_LIQUID_PAYOUT.0, "paid as soon as it makes 1 WOK");
        net.pay(addr(&user(9)));
        earned += net.state.validators[&v].delegator_pool.0;
        net.next_epoch();
    }
    assert_eq!((net.state.balance(&da).0 .0, net.state.stakes[&da].owed), (earned, Amount::ZERO));
    assert_eq!(net.state.utxos_of(&da).len(), 1);
    assert_eq!(net.state.stakes[&da].delegations[&v].0, stake_before, "no reward was restaked");
}

/// Anyone can make a validator settle with its delegators, by staking a tiny amount. That must not put
/// tiny outputs on their addresses; what they earned waits, counted as theirs, until it makes 1 WOK.
#[test]
fn forced_settlements_leave_no_dust_on_a_delegator() {
    let (d, pest) = (user(5), user(6));
    let (da, pa) = (addr(&d), addr(&pest));
    let mut net = Net::one(vec![stake_alloc(&d, 10_000_000, vec![0]), stake_alloc(&pest, 1_000, vec![0])]);
    let v = net.ids[0].id();
    net.pay(pa);
    let off = wallet::build_set_compound(&net.state, &d, &da, false, net.state.height, net.now).unwrap();
    net.commit(vec![off]).unwrap();
    let staked = net.state.stakes[&da].amount;
    let mut earned = 0;
    let mut outputs = 0;
    for _ in 0..12 {
        let before = net.state.stakes[&da].owed.0 + net.state.balance(&da).0 .0;
        let tx = wallet::build_stake(&net.state, &pest, &pa, v, Amount(UNIT), net.state.height, net.now).unwrap();
        net.commit(vec![tx]).unwrap();
        let after = net.state.stakes[&da].owed.0 + net.state.balance(&da).0 .0;
        earned += after - before;
        outputs = net.state.utxos_of(&da).len();
        assert!(net.state.stakes[&da].owed < consensus::MIN_LIQUID_PAYOUT);
        assert!(net.state.utxos_of(&da).iter().all(|u| u.output.amount >= consensus::MIN_LIQUID_PAYOUT));
        assert_eq!(net.state.supply_now(), net.state.total_supply);
    }
    assert!(earned > 0, "its part is kept");
    assert!(outputs as u64 <= earned / UNIT, "{outputs} outputs for {earned}");
    assert_eq!(net.state.stakes[&da].amount, staked, "nothing was restaked");
    // Leaving for good pays the remainder with the last of the stake.
    let out = wallet::build_unstake_part(&net.state, &d, &da, v, staked, net.state.height, net.now).unwrap();
    net.commit(vec![out]).unwrap();
    let owed = net.state.stakes[&da].owed;
    assert!(owed > Amount::ZERO);
    let liquid = net.state.balance(&da).0 .0;
    let bonded: u64 = net.state.stakes[&da].unbonding.iter().map(|u| u.amount.0).sum();
    let mut st = net.state.clone();
    st.release_unbonded(st.height + 1, net.now + consensus::UNBONDING_SECS * 1_000);
    assert_eq!(st.balance(&da).0 .0, liquid + bonded + owed.0);
    assert_eq!(st.supply_now(), st.total_supply);
}

// ======================================================================================
// 6. What a zero-stake wallet earns: the flat pool, and its exact boundaries.
// ======================================================================================

#[test]
fn the_basic_pool_is_split_equally_whatever_the_stake() {
    // Two attesters in an epoch: the 20 % is one share each; stake plays no part.
    use wok_core::participation::{participant_id, HashChain};
    let mut net = Net::new(4);
    let (a_key, b_key) = (user(1), user(2));
    let (aa, ab) = (addr(&a_key), addr(&b_key));
    let chain_a = HashChain::new(&[1; 32], &net.state.genesis_hash, &aa, 0);
    let chain_b = HashChain::new(&[2; 32], &net.state.genesis_hash, &ab, 0);
    let id_a = participant_id(&aa, &chain_a.value(0).unwrap());
    let id_b = participant_id(&ab, &chain_b.value(0).unwrap());
    let join = wallet::build_join(
        &net.state,
        &net.ids[0],
        vec![
            wok_core::tx::JoinEntry { address: aa, tip: chain_a.value(0).unwrap() },
            wok_core::tx::JoinEntry { address: ab, tip: chain_b.value(0).unwrap() },
        ],
    )
    .unwrap();
    net.commit(vec![join]).unwrap();
    net.next_epoch();
    net.next_epoch();
    let epoch = net.state.epoch;
    net.commit(vec![
        wallet::build_attest(&net.state, id_a, chain_a.value(epoch).unwrap()),
        wallet::build_attest(&net.state, id_b, chain_b.value(epoch).unwrap()),
    ])
    .unwrap();
    net.pay(addr(&user(9))); // fees after the attestations still belong to this epoch
    let pool = net.state.base_pool.0;
    assert!(pool > 0);
    net.next_epoch();
    let payout = net.state.payouts[&epoch];
    assert_eq!(payout.share.0, pool / 2);
    assert_eq!(payout.open, 2);
    assert_eq!(net.state.base_pool.0, pool % 2);
    assert_eq!(net.state.basic_pending(&aa), Amount(pool / 2));
    assert_eq!(net.state.basic_pending(&ab), Amount(pool / 2), "same amount for both, stake or not");
}
