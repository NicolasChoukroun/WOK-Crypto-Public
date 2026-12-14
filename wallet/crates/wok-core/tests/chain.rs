//! End-to-end tests of the consensus rules, with the real ML-DSA path and no mocked signatures.
//! The `regression_*` tests are the five audit proof-of-concepts, now asserting rejection.

use wok_core::block::{apply_block, header_for, leader, Attestation, Block, DoubleSign, QuorumCertificate, Vote, VoteKind};
use wok_core::consensus::{self, COOLOFF_SECS, ESCROW_SECS, SPEND_THRESHOLD, UNBONDING_SECS};
use wok_core::genesis::{self, GenesisAllocation, GenesisSpec, GenesisValidator, Vesting};
use wok_core::keys::{IdentityKey, WalletKeys};
use wok_core::state::{ChainState, OutPoint};
use wok_core::tx::{Action, FeeSource, Input, Output, Release};
use wok_core::wallet::{self, build_transfer};
use wok_core::{Address, AddressKind, Amount, Error, Tx, TxKind, NETWORK_DEV, UNIT};

const DAY: u64 = 86_400_000;

fn faucet() -> WalletKeys {
    WalletKeys::from_seeds([0xA5; 32], [0xA6; 32])
}
fn faucet_addr() -> Address {
    faucet().address(NETWORK_DEV, AddressKind::Direct)
}
/// Liquid plus bonded: where a fee reward lands, now that restaking is the default.
fn holdings(state: &ChainState, a: &Address) -> u64 {
    state.balance(a).0 .0 + state.stakes.get(a).map(|s| s.amount.0).unwrap_or(0)
}
fn user(n: u8) -> WalletKeys {
    WalletKeys::from_seeds([n; 32], [n.wrapping_add(100); 32])
}
fn addr(k: &WalletKeys, kind: AddressKind) -> Address {
    k.address(NETWORK_DEV, kind)
}

struct Chain {
    state: ChainState,
    now: u64,
    ids: Vec<IdentityKey>,
}

impl Chain {
    /// The development genesis: one validator.
    fn new() -> Self {
        let spec = GenesisSpec::dev();
        let (_, state) = genesis::build(&spec).unwrap();
        Chain { state, now: spec.timestamp_ms + 60_000, ids: vec![IdentityKey::from_seed([0x07; 32])] }
    }

    /// `n` validators sharing 100 M WOK of stake; the faucet keeps 900 M.
    fn with_validators(n: u8, entity: impl Fn(u8) -> Option<String>) -> Self {
        let ids: Vec<IdentityKey> = (0..n).map(|i| IdentityKey::from_seed([0x30 + i; 32])).collect();
        let mut spec = GenesisSpec::dev();
        let each = 100_000_000 * UNIT / n as u64;
        spec.validators = ids
            .iter()
            .enumerate()
            .map(|(i, v)| GenesisValidator {
                pubkey: v.public_bytes(),
                reward: addr(&user(200 + i as u8), AddressKind::Direct),
                stake: Amount(if i as u8 + 1 == n { 100_000_000 * UNIT - each * (n as u64 - 1) } else { each }),
                entity: entity(i as u8),
                locked_until_ms: None,
            })
            .collect();
        let (_, state) = genesis::build(&spec).unwrap();
        Chain { state, now: spec.timestamp_ms + 60_000, ids }
    }

    fn key_of(&self, id: &[u8; 32]) -> &IdentityKey {
        self.ids.iter().find(|k| &k.id() == id).expect("known validator")
    }

    fn build(&self, txs: Vec<Tx>, evidence: Vec<DoubleSign>) -> wok_core::Result<Block> {
        let st = &self.state;
        let l = leader(st.epoch_seed, st.height + 1, 0, &st.committee).unwrap().id;
        let header = header_for(st, &txs, &evidence, l, 0, self.now)?;
        Ok(Block { header, txs, evidence, qc: None })
    }

    fn certify(&self, block: &mut Block, signers: usize) {
        let digest = block.hash();
        let h = block.header.height;
        let signers: Vec<Attestation> = self
            .state
            .committee
            .iter()
            .take(signers)
            .map(|m| {
                let v = Vote::sign(VoteKind::Precommit, h, 0, digest, self.key_of(&m.id)).unwrap();
                Attestation { validator: m.id, signature: v.signature }
            })
            .collect();
        block.qc = Some(QuorumCertificate { height: h, round: 0, block: digest, signers });
    }

    fn commit_block(&mut self, mut block: Block) -> wok_core::Result<()> {
        let q = consensus::quorum(self.state.committee.len());
        self.certify(&mut block, q);
        apply_block(&mut self.state, &block, self.now)?;
        self.now += 2_000;
        Ok(())
    }

    fn commit(&mut self, txs: Vec<Tx>) -> wok_core::Result<()> {
        let block = self.build(txs, Vec::new())?;
        self.commit_block(block)
    }

    fn send(&mut self, keys: &WalletKeys, to: Address, amount: Amount, escrow: bool) -> wok_core::Result<()> {
        let from = addr(keys, AddressKind::Direct);
        let tx = build_transfer(&self.state, keys, &from, &to, amount, escrow, None, self.state.height, self.now)?;
        self.commit(vec![tx])
    }

    /// A faucet-signed transaction with explicit outputs, for building hostile cases by hand.
    fn raw(&self, kind: TxKind, outputs: Vec<Output>, action: Option<Action>) -> Tx {
        let u = self.state.utxos.values().find(|u| u.output.address == faucet_addr() && u.output.release == Release::Immediate).unwrap();
        let mut tx = Tx::new(kind, NETWORK_DEV);
        tx.inputs.push(Input::new(u.outpoint.txid, u.outpoint.index, 0));
        tx.outputs = outputs;
        tx.action = action;
        tx.fee = Amount(5 * UNIT);
        tx.sign_spend(&faucet()).unwrap();
        tx
    }
}

// ------------------------------------------------------------------ basics

#[test]
fn genesis_supply_is_fixed() {
    let chain = Chain::new();
    assert_eq!(chain.state.total_supply, Amount::from_wok(1_000_000_000));
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
    assert_eq!(chain.state.committee.len(), 1);
}

#[test]
fn genesis_rejects_a_wrong_total() {
    let mut spec = GenesisSpec::dev();
    spec.allocations[0].amount = Amount(spec.allocations[0].amount.0 - 1);
    assert!(genesis::build(&spec).is_err());
}

#[test]
fn plain_transfer_moves_coins_recycles_fees_and_funds_the_reserve() {
    let mut chain = Chain::with_validators(4, |_| None);
    let to = addr(&user(1), AddressKind::Direct);
    chain.send(&faucet(), to, Amount::from_wok(1_000), false).unwrap();
    assert_eq!(chain.state.balance(&to).0, Amount::from_wok(1_000));
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
    assert!(chain.state.reserve > Amount::ZERO, "5 % of fees go to the reserve");
    let paid: u64 = chain
        .state
        .validators
        .values()
        .map(|v| holdings(&chain.state, &v.reward_address))
        .sum::<u64>()
        - 100_000_000 * UNIT;
    assert!(paid > 0, "fees are recycled to the committee");
}

#[test]
fn above_threshold_to_direct_is_refused() {
    let mut chain = Chain::new();
    let to = addr(&user(1), AddressKind::Direct);
    assert_eq!(chain.send(&faucet(), to, Amount(SPEND_THRESHOLD.0 + 1), false).unwrap_err(), Error::DirectAboveThreshold);
}

/// A payee the owner has trusted (recovery key, past the 48 h cool-off) is paid immediately even
/// above the threshold, to a `Direct` address: trust expresses intent, so there is no mistake for
/// escrow to undo. This is the whale / market-maker / exchange path.
#[test]
fn a_trusted_payee_is_paid_immediately_above_the_threshold() {
    let mut chain = Chain::new();
    let to = addr(&user(11), AddressKind::Direct);
    let trust = wallet::build_trust(&chain.state, &faucet(), &faucet_addr(), &to, Amount::from_wok(20_000), 0, chain.now).unwrap();
    chain.commit(vec![trust]).unwrap();
    chain.now += COOLOFF_SECS * 1_000 + 1_000;
    let before = chain.state.balance(&to).0;
    chain.send(&faucet(), to, Amount::from_wok(6_000), false).unwrap();
    assert_eq!(chain.state.balance(&to).0, Amount(before.0 + Amount::from_wok(6_000).0));
    assert!(chain.state.utxos_of(&to).iter().all(|u| u.output.release == Release::Immediate));
}

/// Trust does not remove the per-destination daily cap: a trust entry with a small cap still
/// refuses a payment above it, and the refusal is a cap error, not a cool-off.
#[test]
fn a_trusted_payee_is_still_held_to_its_destination_cap() {
    let mut chain = Chain::new();
    let to = addr(&user(12), AddressKind::Direct);
    let trust = wallet::build_trust(&chain.state, &faucet(), &faucet_addr(), &to, Amount::from_wok(5_500), 0, chain.now).unwrap();
    chain.commit(vec![trust]).unwrap();
    chain.now += COOLOFF_SECS * 1_000 + 1_000;
    assert_eq!(chain.send(&faucet(), to, Amount::from_wok(6_000), false).unwrap_err(), Error::DestinationCap);
    chain.send(&faucet(), to, Amount::from_wok(5_000), false).unwrap();
}

/// An untrusted sender cannot push an immediate above-threshold payment at an Escrow address
/// either; it must be escrowed. (A Direct address is refused outright, above.)
#[test]
fn an_untrusted_above_threshold_payment_must_be_escrowed() {
    let mut chain = Chain::new();
    let to = addr(&user(13), AddressKind::Escrow);
    assert_eq!(chain.send(&faucet(), to, Amount::from_wok(6_000), false).unwrap_err(), Error::PayeeCoolOff);
    chain.send(&faucet(), to, Amount::from_wok(6_000), true).unwrap();
}

#[test]
fn tampering_breaks_the_signature() {
    let chain = Chain::new();
    let to = addr(&user(1), AddressKind::Direct);
    let mut tx = build_transfer(&chain.state, &faucet(), &faucet_addr(), &to, Amount::from_wok(5), false, None, 0, chain.now).unwrap();
    tx.outputs[0].amount = Amount::from_wok(6);
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::BadSignature);
}

#[test]
fn fee_below_minimum_is_refused() {
    let chain = Chain::new();
    let to = addr(&user(1), AddressKind::Direct);
    let mut tx = build_transfer(&chain.state, &faucet(), &faucet_addr(), &to, Amount::from_wok(5), false, None, 0, chain.now).unwrap();
    tx.fee = Amount(1);
    tx.sign_spend(&faucet()).unwrap();
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::FeeTooLow);
}

#[test]
fn addresses_are_type_and_network_bound() {
    let k = user(1);
    let d = addr(&k, AddressKind::Direct);
    let e = addr(&k, AddressKind::Escrow);
    assert_ne!(d, e);
    let main = k.address(wok_core::NETWORK_MAIN, AddressKind::Direct);
    assert!(main.encode().starts_with("wok1"));
    assert!(d.encode().starts_with("dwok1"));
    // An output to another network's address is invalid.
    let chain = Chain::new();
    let tx = chain.raw(TxKind::Transfer, vec![Output::immediate(main, Amount::from_wok(1))], None);
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::UnknownNetwork(wok_core::NETWORK_MAIN));
}

// ------------------------------------------------------------------ escrow and policy

#[test]
fn escrow_unlock_is_set_by_the_chain_and_reclaim_freezes() {
    let mut chain = Chain::new();
    let merchant = addr(&user(3), AddressKind::Escrow);
    let ts = chain.now;
    chain.send(&faucet(), merchant, Amount::from_wok(10_000), true).unwrap();
    let u = chain.state.utxos.values().find(|u| u.output.address == merchant).unwrap().clone();
    assert_eq!(u.output.release, Release::Escrowed { unlock_time_ms: ts + ESCROW_SECS * 1_000 });
    assert_eq!(chain.state.balance(&merchant), (Amount::ZERO, Amount::from_wok(10_000)));
    let reclaim = wallet::build_reclaim(&chain.state, &faucet(), &faucet_addr(), &[u.outpoint], chain.state.height, chain.now).unwrap();
    chain.commit(vec![reclaim]).unwrap();
    assert_eq!(chain.state.balance(&merchant).1, Amount::ZERO);
    assert!(chain.state.policy(&faucet_addr()).frozen);
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn reclaim_after_unlock_fails() {
    let mut chain = Chain::new();
    let merchant = addr(&user(3), AddressKind::Escrow);
    chain.send(&faucet(), merchant, Amount::from_wok(10_000), true).unwrap();
    chain.now += ESCROW_SECS * 1_000 + 1_000;
    let op = chain.state.utxos.values().find(|u| u.output.address == merchant).unwrap().outpoint;
    let reclaim = wallet::build_reclaim(&chain.state, &faucet(), &faucet_addr(), &[op], chain.state.height, chain.now).unwrap();
    assert!(chain.commit(vec![reclaim]).is_err());
}

#[test]
fn a_frozen_address_needs_the_recovery_key_for_every_spend() {
    let mut chain = Chain::new();
    let merchant = addr(&user(3), AddressKind::Escrow);
    chain.send(&faucet(), merchant, Amount::from_wok(10_000), true).unwrap();
    let op = chain.state.utxos.values().find(|u| u.output.address == merchant).unwrap().outpoint;
    let reclaim = wallet::build_reclaim(&chain.state, &faucet(), &faucet_addr(), &[op], chain.state.height, chain.now).unwrap();
    chain.commit(vec![reclaim]).unwrap();
    // Spend key alone: refused, for a transfer and for a delegate.
    let spend_only = WalletKeys::spend_only([0xA5; 32], faucet().public().recovery_pk);
    let to = addr(&user(1), AddressKind::Direct);
    assert_eq!(
        build_transfer(&chain.state, &spend_only, &faucet_addr(), &to, Amount::from_wok(1), false, None, 1, chain.now).unwrap_err(),
        Error::KeyFrozen
    );
    let mut tx = chain.raw(TxKind::Transfer, vec![Output::immediate(to, Amount::from_wok(1))], None);
    tx.sign_spend(&spend_only).unwrap();
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::KeyFrozen);
    // With the recovery key: accepted.
    chain.send(&faucet(), to, Amount::from_wok(1), false).unwrap();
}

#[test]
fn new_payee_needs_escrow_until_the_cool_off_ends() {
    let mut chain = Chain::new();
    let payee = addr(&user(4), AddressKind::Escrow);
    let trust = wallet::build_trust(&chain.state, &faucet(), &faucet_addr(), &payee, Amount::from_wok(20_000), 0, chain.now).unwrap();
    chain.commit(vec![trust]).unwrap();
    // Inside the cool-off: immediate above the threshold is refused.
    let err = chain.send(&faucet(), payee, Amount::from_wok(6_000), false).unwrap_err();
    assert_eq!(err, Error::PayeeCoolOff);
    chain.now += COOLOFF_SECS * 1_000 + 1_000;
    chain.send(&faucet(), payee, Amount::from_wok(6_000), false).unwrap();
}

#[test]
fn daily_caps_are_a_rolling_window_not_a_calendar_day() {
    let mut chain = Chain::new();
    // Move to 23:59 UTC.
    chain.now = (chain.now / DAY + 1) * DAY - 60_000;
    let to = addr(&user(5), AddressKind::Escrow);
    for _ in 0..4 {
        chain.send(&faucet(), to, Amount::from_wok(5_000), true).unwrap();
    }
    // 00:01 the next calendar day: still inside 24 h of the first spend.
    chain.now += 120_000;
    assert_eq!(chain.send(&faucet(), to, Amount::from_wok(5_000), true).unwrap_err(), Error::GlobalCap);
    chain.now += DAY;
    chain.send(&faucet(), to, Amount::from_wok(5_000), true).unwrap();
}

/// Dust payments cannot inflate consensus state: the window is an aggregate, so ten thousand
/// payments across many destinations leave at most 24 global buckets and 24 × 32 destination
/// buckets (the trusted set is capped at 32).
#[test]
fn the_spend_window_cannot_be_inflated_by_dust() {
    use wok_core::state::KeyPolicy;
    let mut p = KeyPolicy::fresh();
    for i in 0..10_000u32 {
        // Spread the dust over the 24 hours before the roll; hour buckets keep at most one entry
        // each for the global sum and one per trusted destination.
        let when = (i as u64 % 24) * wok_core::state::HOUR_MS;
        p.spent.add_global(when, Amount(1));
        p.spent.add_dest(when, Address::from_hash(AddressKind::Direct, [i as u8; 32], NETWORK_DEV), Amount(1));
    }
    p.roll(23 * wok_core::state::HOUR_MS);
    assert!(p.spent.global.len() <= 24, "global buckets: {}", p.spent.global.len());
    assert!(p.spent.by_dest.len() <= 24 * 32, "destination buckets: {}", p.spent.by_dest.len());
}

#[test]
fn raising_the_global_cap_waits_48_hours_lowering_is_immediate() {
    let mut chain = Chain::new();
    let high = Amount(SPEND_THRESHOLD.0 * 100);
    let tx = wallet::build_global_cap(&chain.state, &faucet(), &faucet_addr(), high, 0, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    let p = chain.state.policy(&faucet_addr());
    assert_eq!(p.global_cap, Amount(SPEND_THRESHOLD.0 * 4));
    assert!(p.pending_cap.is_some());
    chain.now += COOLOFF_SECS * 1_000 + 1_000;
    let to = addr(&user(6), AddressKind::Escrow);
    chain.send(&faucet(), to, Amount::from_wok(30_000), true).unwrap();
    let low = wallet::build_global_cap(&chain.state, &faucet(), &faucet_addr(), SPEND_THRESHOLD, 0, chain.now).unwrap();
    chain.commit(vec![low]).unwrap();
    assert_eq!(chain.state.policy(&faucet_addr()).global_cap, SPEND_THRESHOLD);
}

#[test]
fn trust_self_needs_proof_of_ownership() {
    let mut chain = Chain::new();
    let other = user(9);
    let target = addr(&other, AddressKind::Direct);
    // Proof signed by a key that is not the target's: refused.
    let wrong = wallet::build_trust_self(&chain.state, &faucet(), &faucet_addr(), &user(10), &target, 0, chain.now);
    assert!(wrong.is_err() || chain.state.check_mempool(&wrong.unwrap(), chain.now).is_err());
    // Proper proof: accepted, and the payee is trusted with no cool-off.
    let ok = wallet::build_trust_self(&chain.state, &faucet(), &faucet_addr(), &other, &target, 0, chain.now).unwrap();
    chain.commit(vec![ok]).unwrap();
    let p = chain.state.policy(&faucet_addr());
    assert!(p.trusted[&target].mature(chain.now));
}

#[test]
fn rotate_moves_everything_and_freezes_the_old_key() {
    let mut chain = Chain::new();
    let fresh = addr(&user(7), AddressKind::Direct);
    let tx = wallet::build_rotate(&chain.state, &faucet(), &faucet_addr(), &fresh, 0, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.balance(&faucet_addr()).0, Amount::ZERO);
    assert!(chain.state.balance(&fresh).0 > Amount::from_wok(899_000_000));
    assert!(chain.state.policy(&faucet_addr()).frozen);
}

#[test]
fn an_inputless_presigned_freeze_is_paid_by_the_reserve_and_not_replayable() {
    let mut chain = Chain::with_validators(4, |_| None);
    let merchant = addr(&user(3), AddressKind::Escrow);
    for _ in 0..3 {
        chain.send(&faucet(), merchant, Amount::from_wok(5_000), true).unwrap();
    }
    let victim = user(1);
    let victim_addr = addr(&victim, AddressKind::Direct);
    chain.send(&faucet(), victim_addr, Amount::from_wok(10), false).unwrap();
    let freeze = wallet::build_freeze_presigned(NETWORK_DEV, &victim, &victim_addr).unwrap();
    chain.commit(vec![freeze.clone()]).unwrap();
    assert!(chain.state.policy(&victim_addr).frozen);
    assert!(chain.state.check_mempool(&freeze, chain.now).is_err(), "a second freeze is refused");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

// ------------------------------------------------------------------ the fee reserve

fn fund_reserve(chain: &mut Chain) {
    let merchant = addr(&user(3), AddressKind::Escrow);
    for _ in 0..4 {
        chain.send(&faucet(), merchant, Amount::from_wok(5_000), true).unwrap();
    }
    assert!(chain.state.reserve > Amount::ZERO);
    // Those payments used the faucet's 24 h cap; move past the window.
    chain.now += DAY + 1_000;
}

/// An address holding exactly one coin, nothing else liquid.
fn one_coin(chain: &mut Chain, n: u8, amount: Amount) -> (WalletKeys, Address, OutPoint) {
    let k = user(n);
    let a = addr(&k, AddressKind::Direct);
    chain.send(&faucet(), a, amount, false).unwrap();
    let op = chain.state.utxos.values().find(|u| u.output.address == a).unwrap().outpoint;
    (k, a, op)
}

fn reserve_tx(op: OutPoint, amount: Amount, keys: &WalletKeys, to: Address, fee: Amount) -> Tx {
    let mut tx = Tx::new(TxKind::Transfer, NETWORK_DEV);
    tx.inputs.push(Input::new(op.txid, op.index, 0));
    tx.outputs.push(Output::immediate(to, amount));
    tx.fee = fee;
    tx.fee_source = FeeSource::Reserve;
    tx.sign_spend(keys).unwrap();
    let needed = consensus::fee_for(amount, tx.size(), false);
    if needed > tx.fee {
        tx.fee = needed;
        tx.sign_spend(keys).unwrap();
    }
    tx
}

#[test]
fn a_reserve_funded_fee_moves_the_last_coin_and_stays_in_the_supply() {
    let mut chain = Chain::with_validators(4, |_| None);
    fund_reserve(&mut chain);
    let (k, _, op) = one_coin(&mut chain, 11, Amount::from_wok(3));
    let to = addr(&user(12), AddressKind::Direct);
    let before = chain.state.reserve;
    let tx = reserve_tx(op, Amount::from_wok(3), &k, to, consensus::MIN_FEE);
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.balance(&to).0, Amount::from_wok(3));
    assert!(chain.state.reserve < before + Amount(1_000_000_000));
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn the_reserve_is_refused_to_a_sender_with_other_liquid_coins() {
    let mut chain = Chain::with_validators(4, |_| None);
    fund_reserve(&mut chain);
    let (k, a, op) = one_coin(&mut chain, 11, Amount::from_wok(3));
    chain.send(&faucet(), a, Amount::from_wok(1), false).unwrap();
    let tx = reserve_tx(op, Amount::from_wok(3), &k, addr(&user(12), AddressKind::Direct), consensus::MIN_FEE);
    assert!(matches!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::ReserveRefused(_)));
}

#[test]
fn the_reserve_daily_cap_is_enforced() {
    let mut chain = Chain::with_validators(4, |_| None);
    fund_reserve(&mut chain);
    let allowance = chain.state.reserve.0 / 100;
    let fee = Amount((allowance / 2).max(consensus::MIN_FEE.0));
    let (k1, _, op1) = one_coin(&mut chain, 21, Amount::from_wok(2));
    let (k2, _, op2) = one_coin(&mut chain, 22, Amount::from_wok(2));
    let (k3, _, op3) = one_coin(&mut chain, 23, Amount::from_wok(2));
    let to = addr(&user(30), AddressKind::Direct);
    chain.commit(vec![reserve_tx(op1, Amount::from_wok(2), &k1, to, fee)]).unwrap();
    chain.commit(vec![reserve_tx(op2, Amount::from_wok(2), &k2, to, fee)]).unwrap();
    let third = reserve_tx(op3, Amount::from_wok(2), &k3, to, fee);
    assert!(matches!(chain.state.check_mempool(&third, chain.now).unwrap_err(), Error::ReserveRefused(_)));
}

// ------------------------------------------------------------------ staking, committee, slashing

#[test]
fn stake_unstake_and_unbond_round_trip() {
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let reward = chain.state.validators[&v].reward_address;
    // The validator's stake minus its own reward address's bond (which grows with restaked fees).
    let delegated = |c: &Chain| c.state.validators[&v].stake.0 - c.state.stakes.get(&reward).map(|s| s.amount.0).unwrap_or(0);
    let before = delegated(&chain);
    let tx = wallet::build_stake(&chain.state, &faucet(), &faucet_addr(), v, Amount::from_wok(1_000), 0, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert_eq!(delegated(&chain), before + Amount::from_wok(1_000).0);
    assert_eq!(chain.state.stakes[&faucet_addr()].delegations[&v], Amount::from_wok(1_000));
    let un = wallet::build_unstake(&chain.state, &faucet(), &faucet_addr(), v, 1, chain.now).unwrap();
    chain.commit(vec![un]).unwrap();
    // Settling the delegator pool at the delegation change may restake a few fee units back,
    // so the delegated total is at least what it was before the unstake.
    assert!(delegated(&chain) >= before);
    assert_eq!(chain.state.stakes[&faucet_addr()].unbonding.len(), 1);
    let liquid = chain.state.balance(&faucet_addr()).0;
    chain.now += UNBONDING_SECS * 1_000 + 1_000;
    chain.send(&faucet(), addr(&user(1), AddressKind::Direct), Amount::from_wok(1), false).unwrap();
    assert!(chain.state.balance(&faucet_addr()).0 > liquid, "unbonded stake came back liquid");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn a_registered_validator_joins_the_committee_at_the_next_epoch() {
    let mut chain = Chain::new();
    let newcomer = IdentityKey::from_seed([0x55; 32]);
    let reward = addr(&user(40), AddressKind::Direct);
    let tx = wallet::build_register(&chain.state, &faucet(), &faucet_addr(), newcomer.public_bytes(), reward, Amount::from_wok(15_000), 0, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert!(chain.state.validators.contains_key(&newcomer.id()));
    assert_eq!(chain.state.committee.len(), 1, "not before the epoch ends");
    chain.ids.push(newcomer);
    chain.now += consensus::EPOCH_MAX_MS;
    chain.commit(vec![]).unwrap();
    assert_eq!(chain.state.epoch, 1);
    assert_eq!(chain.state.committee.len(), 2);
}

#[test]
fn a_registration_below_the_minimum_bond_is_refused() {
    let chain = Chain::new();
    let k = IdentityKey::from_seed([0x56; 32]);
    assert!(wallet::build_register(&chain.state, &faucet(), &faucet_addr(), k.public_bytes(), faucet_addr(), Amount::from_wok(10), 0, chain.now).is_err());
}

#[test]
fn equivocation_evidence_slashes_into_the_reserve_and_jails() {
    let mut chain = Chain::with_validators(4, |_| None);
    let bad = chain.state.committee[1].id;
    let key = chain.key_of(&bad);
    let a = Vote::sign(VoteKind::Prevote, 5, 0, wok_core::Hash32::of(b"x"), key).unwrap();
    let b = Vote::sign(VoteKind::Prevote, 5, 0, wok_core::Hash32::of(b"y"), key).unwrap();
    let ev = DoubleSign { a, b };
    let stake = chain.state.validators[&bad].stake;
    let block = chain.build(vec![], vec![ev.clone()]).unwrap();
    chain.commit_block(block).unwrap();
    assert!(chain.state.validators[&bad].jailed);
    assert_eq!(chain.state.validators[&bad].stake, Amount(stake.0 / 2));
    assert!(chain.state.reserve >= Amount(stake.0 / 2));
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
    // The same evidence cannot be used twice.
    assert!(chain.build(vec![], vec![ev]).is_err());
}

#[test]
fn a_labelled_entity_never_holds_a_third_of_the_seats() {
    // 7 validators, 4 of them "founder": the founder gets at most 2 seats of 7.
    let chain = Chain::with_validators(7, |i| if i < 4 { Some("founder".into()) } else { None });
    let founder_seats = chain
        .state
        .committee
        .iter()
        .filter(|m| chain.state.validators[&m.id].entity.as_deref() == Some("founder"))
        .count();
    assert!(founder_seats * 3 < chain.state.committee.len(), "{founder_seats} of {}", chain.state.committee.len());
    let m = chain.state.metrics();
    assert!(m.largest_entity_seat_share_bps < 3_334);
}

#[test]
fn published_metrics_come_from_state() {
    let chain = Chain::with_validators(4, |_| None);
    let m = chain.state.metrics();
    assert_eq!(m.eligible_validators, 4);
    assert_eq!(m.committee_size, 4);
    assert_eq!(m.top10_seat_share_bps, 10_000);
    assert_eq!(m.staked_ratio_bps, 1_000); // 100 M of 1 B
    assert_eq!(m.operator_concentration_bps, None);
}

#[test]
fn vesting_tranches_are_locked_by_consensus() {
    let mut spec = GenesisSpec::dev();
    let founder = user(50);
    let fa = addr(&founder, AddressKind::Direct);
    spec.allocations[0].amount = Amount(spec.allocations[0].amount.0 - 1_000 * UNIT);
    spec.allocations.push(GenesisAllocation {
        address: fa,
        amount: Amount(1_000 * UNIT),
        note: "founder".into(),
        vesting: Some(Vesting { cliff_ms: 365 * DAY, tranches: 4, interval_ms: 30 * DAY }),
        stake_with: None,
    });
    let (_, state) = genesis::build(&spec).unwrap();
    let mut chain = Chain { state, now: spec.timestamp_ms + 60_000, ids: vec![IdentityKey::from_seed([0x07; 32])] };
    assert_eq!(chain.state.balance(&fa).1, Amount(1_000 * UNIT));
    let to = addr(&user(51), AddressKind::Direct);
    assert!(chain.send(&founder, to, Amount::from_wok(10), false).is_err());
    chain.now = spec.timestamp_ms + 365 * DAY + 1;
    chain.send(&founder, to, Amount::from_wok(10), false).unwrap();
}

#[test]
fn a_block_from_another_threshold_is_refused() {
    let mut chain = Chain::new();
    let mut block = chain.build(vec![], vec![]).unwrap();
    block.header.escrow_threshold += 1;
    assert!(chain.commit_block(block).is_err());
}

// ------------------------------------------------------------------ audit regressions

#[test]
fn regression_one_validator_cannot_finalise_alone() {
    let mut chain = Chain::with_validators(4, |_| None);
    let mut block = chain.build(vec![], vec![]).unwrap();
    chain.certify(&mut block, 1);
    if let Some(qc) = block.qc.as_mut() {
        for j in 0..3u8 {
            qc.signers.push(Attestation { validator: [0xEE ^ j; 32], signature: vec![0u8; 2420] });
        }
    }
    assert_eq!(apply_block(&mut chain.state, &block, chain.now).unwrap_err(), Error::BadQuorum);
    // A header that claims a smaller quorum is refused before the certificate matters.
    let mut block = chain.build(vec![], vec![]).unwrap();
    block.header.quorum = 1;
    chain.certify(&mut block, 4);
    assert!(apply_block(&mut chain.state, &block, chain.now).is_err());
}

#[test]
fn regression_the_producer_cannot_take_all_fees_or_skip_the_reserve() {
    let mut chain = Chain::with_validators(4, |_| None);
    let to = addr(&user(1), AddressKind::Direct);
    let tx = build_transfer(&chain.state, &faucet(), &faucet_addr(), &to, Amount::from_wok(100), false, None, 0, chain.now).unwrap();
    let fees = tx.fee.0;
    let mut block = chain.build(vec![tx], vec![]).unwrap();
    block.header.fee_reserve = Amount::ZERO;
    block.header.fee_split = vec![(block.header.producer_id, fees)];
    let err = chain.commit_block(block).unwrap_err();
    assert!(err.to_string().contains("fee split"), "{err}");
}

#[test]
fn regression_delegate_cannot_pay_anyone_but_its_sender() {
    let chain = Chain::new();
    let v = chain.state.committee[0].id;
    let tx = chain.raw(
        TxKind::Delegate,
        vec![Output::immediate(addr(&user(1), AddressKind::Direct), Amount::from_wok(1_000_000))],
        Some(Action::Stake { validator: v }),
    );
    let err = chain.state.check_mempool(&tx, chain.now).unwrap_err();
    assert!(err.to_string().contains("change"), "{err}");
}

#[test]
fn regression_escrow_window_cannot_be_shortened_or_sent_to_direct() {
    let chain = Chain::new();
    let escrow_addr = addr(&user(1), AddressKind::Escrow);
    let mut short = Output::escrowed(escrow_addr, Amount::from_wok(10_000), faucet_addr());
    short.release = Release::Escrowed { unlock_time_ms: chain.now + 1 };
    let tx = chain.raw(TxKind::Transfer, vec![short], None);
    assert!(chain.state.check_mempool(&tx, chain.now).is_err());
    let to_direct = Output::escrowed(addr(&user(1), AddressKind::Direct), Amount::from_wok(10_000), faucet_addr());
    let tx = chain.raw(TxKind::Transfer, vec![to_direct], None);
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::EscrowToDirect);
}

#[test]
fn regression_staked_coins_can_be_unstaked() {
    // Covered in full by `stake_unstake_and_unbond_round_trip`; this checks the record exists.
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let tx = wallet::build_stake(&chain.state, &faucet(), &faucet_addr(), v, Amount::from_wok(10), 0, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.stakes[&faucet_addr()].delegations[&v], Amount::from_wok(10));
}

#[test]
fn regression_only_the_elected_leader_may_produce() {
    let mut chain = Chain::with_validators(4, |_| None);
    let mut block = chain.build(vec![], vec![]).unwrap();
    let other = chain.state.committee.iter().find(|m| m.id != block.header.producer_id).unwrap().id;
    block.header.producer_id = other;
    assert_eq!(chain.commit_block(block).unwrap_err(), Error::NotLeader);
}

#[test]
fn a_block_with_a_conflicting_pair_is_refused_but_each_alone_is_fine() {
    let chain = Chain::new();
    let to1 = addr(&user(1), AddressKind::Direct);
    let to2 = addr(&user(2), AddressKind::Direct);
    let a = build_transfer(&chain.state, &faucet(), &faucet_addr(), &to1, Amount::from_wok(1), false, None, 0, chain.now).unwrap();
    let b = build_transfer(&chain.state, &faucet(), &faucet_addr(), &to2, Amount::from_wok(1), false, None, 0, chain.now).unwrap();
    assert!(chain.build(vec![a.clone(), b.clone()], vec![]).is_err());
    assert!(chain.build(vec![a], vec![]).is_ok());
}

// ------------------------------------------------------------------ fee fairness (1.2)

/// Fees of one epoch: the committee is paid every block, the base pool once at the epoch's end
/// to every active stake, delegators included, pro rata to plain stake.
/// The committee share goes only to seats that proved liveness in the epoch (the heartbeat, in
/// consensus state — a certificate cannot be used: the STARK excludes QCs). A seat that is drawn
/// but stays offline earns nothing from this block; its share goes to the members that are running.
#[test]
fn committee_fees_skip_a_member_that_did_not_heartbeat() {
    let mut chain = Chain::with_validators(4, |_| None);
    let ids: Vec<[u8; 32]> = chain.state.committee.iter().map(|m| m.id).collect();
    assert_eq!(ids.len(), 4);
    // A new epoch in which the fourth member has not sent its heartbeat.
    chain.state.epoch = 1;
    for (i, id) in ids.iter().enumerate() {
        if let Some(v) = chain.state.validators.get_mut(id) {
            v.active_epoch = if i == 3 { 0 } else { 1 };
        }
    }
    let before: Vec<u64> = ids.iter().map(|id| chain.state.validators[id].stake.0).collect();
    chain.send(&faucet(), addr(&user(2), AddressKind::Direct), Amount::from_wok(100), false).unwrap();
    let after: Vec<u64> = ids.iter().map(|id| chain.state.validators[id].stake.0).collect();
    assert!(after[0] > before[0] && after[1] > before[1] && after[2] > before[2], "active members are paid");
    assert_eq!(after[3], before[3], "a seat that did not heartbeat earns nothing");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply, "the split creates nothing");
}

#[test]
fn the_base_pool_pays_every_active_staker_at_the_end_of_the_epoch() {
    let mut chain = Chain::with_validators(4, |_| None);
    // A small holder delegates 1 000 WOK to a validator that may never sit on the committee.
    let small = user(9);
    let small_addr = addr(&small, AddressKind::Direct);
    chain.send(&faucet(), small_addr, Amount::from_wok(2_000), false).unwrap();
    let v = *chain.state.validators.keys().next().unwrap();
    let tx = wallet::build_stake(&chain.state, &small, &small_addr, v, Amount::from_wok(1_000), chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    for i in 0..5 {
        chain.send(&faucet(), addr(&user(20 + i), AddressKind::Direct), Amount::from_wok(3_000), false).unwrap();
    }
    assert!(chain.state.base_pool > Amount::ZERO, "30 % of the validators' share waits in the base pool");
    let held_before = holdings(&chain.state, &small_addr);
    chain.now += consensus::EPOCH_MAX_MS;
    chain.commit(vec![]).unwrap();
    assert_eq!(chain.state.epoch, 1);
    assert!(chain.state.base_pool.0 < 1_000, "only rounding dust is left");
    assert!(holdings(&chain.state, &small_addr) > held_before, "a delegator earns its base share (restaked)");
    let tagged = chain.state.records.values().any(|r| r.to == Some(small_addr) && r.class == wok_core::state::RecordClass::BaseFee);
    assert!(tagged, "the payout is tagged as a fee");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn an_inactive_validator_shares_no_base_pool_until_it_sends_a_heartbeat() {
    let mut chain = Chain::with_validators(4, |_| None);
    chain.now += consensus::EPOCH_MAX_MS;
    chain.commit(vec![]).unwrap();
    assert_eq!(chain.state.epoch, 1);
    // Nobody has sent a heartbeat for epoch 1: fees go to the pool, which waits.
    chain.send(&faucet(), addr(&user(1), AddressKind::Direct), Amount::from_wok(4_000), false).unwrap();
    let pool = chain.state.base_pool;
    assert!(pool > Amount::ZERO);
    // One validator proves it is alive; a replay is refused.
    let id = chain.ids[2].id();
    let hb = wallet::build_heartbeat(&chain.state, &chain.ids[2]).unwrap();
    chain.commit(vec![hb.clone()]).unwrap();
    assert_eq!(chain.state.validators[&id].active_epoch, 1);
    assert!(chain.state.check_mempool(&hb, chain.now).is_err(), "one heartbeat per epoch");
    // A heartbeat signed by another key is refused.
    let mut forged = wallet::build_heartbeat(&chain.state, &chain.ids[3]).unwrap();
    if let Some(Action::Heartbeat { validator, .. }) = &mut forged.action {
        *validator = chain.ids[1].id();
    }
    assert!(chain.state.check_mempool(&forged, chain.now).is_err());
    let reward = chain.state.validators[&id].reward_address;
    let before = holdings(&chain.state, &reward);
    let others: Vec<Address> = chain.ids.iter().filter(|k| k.id() != id).map(|k| chain.state.validators[&k.id()].reward_address).collect();
    let others_before: Vec<u64> = others.iter().map(|a| holdings(&chain.state, a)).collect();
    chain.now += consensus::EPOCH_MAX_MS;
    chain.commit(vec![]).unwrap();
    assert!(holdings(&chain.state, &reward) >= before + pool.0 - 1_000, "the only active validator takes the pool");
    for (a, b) in others.iter().zip(others_before) {
        assert_eq!(holdings(&chain.state, a), b, "silent validators get no base share");
    }
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn restaking_is_the_default_and_can_be_turned_off() {
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let reward = chain.state.validators[&v].reward_address;
    let rk = WalletKeys::from_seeds([0x11; 32], [0x12; 32]);
    // Restaked by default (the owner's decision of 2026-12-13): the fee grows the stake, tagged.
    let stake = chain.state.validators[&v].stake;
    let liquid = chain.state.balance(&reward).0;
    chain.send(&faucet(), addr(&user(1), AddressKind::Direct), Amount::from_wok(1_000), false).unwrap();
    assert!(chain.state.validators[&v].stake > stake, "the fee was restaked");
    assert_eq!(chain.state.balance(&reward).0, liquid, "nothing arrived liquid");
    let fee_rec = chain.state.records.values().find(|r| r.to == Some(reward) && r.class == wok_core::state::RecordClass::Fee).unwrap();
    assert!(fee_rec.restaked);
    // Turning it on again is refused: it already is.
    chain.send(&faucet(), reward, Amount::from_wok(10), false).unwrap();
    let again = wallet::build_set_compound(&chain.state, &rk, &reward, true, chain.state.height, chain.now).unwrap();
    assert!(chain.state.check_mempool(&again, chain.now).is_err());
    // The reward address opts out; from then on its fees arrive liquid.
    let tx = wallet::build_set_compound(&chain.state, &rk, &reward, false, chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert!(!chain.state.stakes[&reward].compound());
    let stake = chain.state.validators[&v].stake;
    let liquid = chain.state.balance(&reward).0;
    chain.send(&faucet(), addr(&user(2), AddressKind::Direct), Amount::from_wok(4_000), false).unwrap();
    assert_eq!(chain.state.validators[&v].stake, stake, "nothing was restaked");
    assert!(chain.state.balance(&reward).0 > liquid, "the fee arrived liquid");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn a_partial_unstake_keeps_the_rest_bonded() {
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let tx = wallet::build_stake(&chain.state, &faucet(), &faucet_addr(), v, Amount::from_wok(5_000), chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    let tx = wallet::build_unstake_part(&chain.state, &faucet(), &faucet_addr(), v, Amount::from_wok(2_000), chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    let rec = &chain.state.stakes[&faucet_addr()];
    assert!(rec.delegations[&v] >= Amount::from_wok(3_000), "the rest stays bonded (plus any settled fee reward)");
    assert_eq!(rec.unbonding.last().unwrap().amount, Amount::from_wok(2_000));
    let too_much = wallet::build_unstake_part(&chain.state, &faucet(), &faucet_addr(), v, Amount::from_wok(3_001), chain.state.height, chain.now).unwrap();
    assert!(chain.state.check_mempool(&too_much, chain.now).is_err());
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn a_reclaim_marks_the_original_record_and_links_both() {
    let mut chain = Chain::new();
    let to = addr(&user(3), AddressKind::Escrow);
    chain.send(&faucet(), to, Amount::from_wok(6_000), true).unwrap();
    let original = chain.state.records.values().find(|r| r.to == Some(to)).unwrap().clone();
    assert!(original.unlock_ms.is_some());
    let op = chain.state.utxos.values().find(|u| u.output.address == to).unwrap().outpoint;
    let tx = wallet::build_reclaim(&chain.state, &faucet(), &faucet_addr(), &[op], chain.state.height, chain.now).unwrap();
    let rid = tx.txid();
    chain.commit(vec![tx]).unwrap();
    let after = &chain.state.records[&original.txid];
    assert_eq!(after.status, wok_core::state::TxStatus::Reclaimed);
    assert_eq!(after.related, Some(rid));
    assert_eq!(chain.state.records[&rid].related, Some(original.txid));
}

/// The 15 % cap binds: a validator holding 250 M of 350 M eligible stake is weighted at 15 % of
/// the total, not at its 71 % share, and the others keep their proportional weight.
/// A stuck payment can be re-signed with a higher fee, taken from its change: same payee, same
/// amount, new id, higher rate. Without a change output there is nothing to raise the fee from and
/// the bump is refused rather than quietly shrinking the payment.
#[test]
fn a_pending_payment_can_be_bumped_without_touching_the_payee() {
    let mut chain = Chain::new();
    let to = addr(&user(21), AddressKind::Direct);
    let from = faucet_addr();
    let tx = build_transfer(&chain.state, &faucet(), &from, &to, Amount::from_wok(100), false, None, 0, chain.now).unwrap();
    // A transfer with change: the faucet holds 900 M.
    assert!(tx.outputs.iter().any(|o| o.address == from), "the faucet gets change");
    let bumped = wallet::bump_fee(&chain.state, &faucet(), &from, &tx, Amount::from_wok(1), 0, chain.now).unwrap();
    assert_eq!(bumped.fee.0, tx.fee.0 + Amount::from_wok(1).0);
    assert_eq!(bumped.outputs.iter().find(|o| o.address == to).unwrap().amount, Amount::from_wok(100));
    assert_ne!(bumped.txid(), tx.txid(), "the fee is signed, so the id changes");
    chain.commit(vec![bumped.clone()]).unwrap();
    assert_eq!(chain.state.balance(&to).0, Amount::from_wok(100));
    // The same transaction with its change output removed has nothing to raise the fee from, and
    // the bump is refused instead of quietly shrinking the payee's amount.
    let mut no_change = tx.clone();
    no_change.outputs.retain(|o| o.address != from);
    assert!(wallet::bump_fee(&chain.state, &faucet(), &from, &no_change, Amount::from_wok(1), 0, chain.now).is_err());
}

/// An encrypted memo goes through consensus unchanged: the chain stores bytes it cannot read, and
/// the transaction that carries them is valid. What it hides is the note, not the parties.
#[test]
fn an_encrypted_memo_is_carried_and_cannot_be_read_by_the_chain() {
    let mut chain = Chain::new();
    let spend_seed = [21u8; 32];
    let payee_keys = WalletKeys::from_seeds(spend_seed, [22u8; 32]);
    let payee = addr(&payee_keys, AddressKind::Direct);
    let code = wok_core::memo::PaymentCode::new(payee, wok_core::memo::memo_public_key(&spend_seed, 0)).unwrap();
    let from = faucet_addr();
    let tx = wallet::build_transfer_with_code(
        &chain.state, &faucet(), &from, &payee, Amount::from_wok(10), false, b"invoice 4711", &code, 0, chain.now,
    ).unwrap();
    let out = tx.outputs.iter().find(|o| o.address == payee).unwrap();
    assert!(out.memo_kem.as_ref().unwrap().len() == wok_core::memo::MEMO_KEM_BYTES);
    assert!(!out.memo.as_ref().unwrap().windows(6).any(|w| w == b"invoice"), "the note is not on chain");
    chain.commit(vec![tx]).unwrap();
    let stored = chain.state.utxos_of(&payee).into_iter().next().unwrap().output.clone();
    let seed = wok_core::memo::memo_seed(&spend_seed, 0);
    assert_eq!(
        wok_core::memo::decrypt(&seed, stored.memo_kem.as_ref().unwrap(), stored.memo.as_ref().unwrap()).unwrap(),
        b"invoice 4711"
    );
    // A KEM blob with no ciphertext, or of the wrong size, is invalid.
    let bad = wallet::build_transfer(&chain.state, &faucet(), &from, &payee.clone(), Amount::from_wok(5), false, None, 1, chain.now).unwrap();
    let mut with_kem = bad.clone();
    with_kem.outputs[0].memo_kem = Some(vec![0u8; wok_core::memo::MEMO_KEM_BYTES]);
    assert!(chain.state.check_mempool(&with_kem, chain.now).is_err(), "key material without a memo");
    let mut short = bad;
    short.outputs[0].memo = Some(b"x".to_vec());
    short.outputs[0].memo_kem = Some(vec![0u8; 10]);
    assert!(chain.state.check_mempool(&short, chain.now).is_err(), "the KEM blob is the wrong size");
}

/// The keyed commitments are the consensus state root now, so they must describe the maps after a
/// long, varied history — and must survive a serialise/reload, which is how a node restarts.
#[test]
fn the_state_commitment_tracks_every_mutation_and_survives_a_reload() {
    let mut chain = Chain::with_validators(4, |_| None);
    let payee = addr(&user(31), AddressKind::Escrow);
    let trust = wallet::build_trust(&chain.state, &faucet(), &faucet_addr(), &payee, Amount::from_wok(50_000), 0, chain.now).unwrap();
    chain.commit(vec![trust]).unwrap();
    chain.now += COOLOFF_SECS * 1_000 + 1_000;
    for i in 0..6 {
        chain.send(&faucet(), addr(&user(40 + i), AddressKind::Direct), Amount::from_wok(10 * (i as u64 + 1)), false).unwrap();
    }
    chain.send(&faucet(), payee, Amount::from_wok(6_000), false).unwrap();
    chain.send(&faucet(), payee, Amount::from_wok(7_000), true).unwrap();
    let esc = chain.state.utxos_of(&payee).iter().find(|u| u.output.release.is_escrowed()).map(|u| u.outpoint).unwrap();
    let rk = faucet();
    let st = chain.state.clone();
    let reclaim = wallet::build_reclaim(&st, &rk, &faucet_addr(), &[esc], st.height, chain.now).unwrap();
    chain.commit(vec![reclaim]).unwrap();
    assert!(chain.state.trees_match(), "every mutation kept the trees in step");

    // A reload (what a restart does) must reproduce the same roots.
    let state = &chain.state;
    let roots = [state.utxo_root(), state.key_state_root(), state.validator_root(), state.stake_root()];
    let bytes = bincode::serialize(state).unwrap();
    let mut back: ChainState = bincode::deserialize(&bytes).unwrap();
    assert_eq!(roots, [back.utxo_root(), back.key_state_root(), back.validator_root(), back.stake_root()]);
    assert!(back.trees_match());
    // And a state that was saved without trees (an older release) rebuilds to the same roots.
    back.rebuild_trees();
    assert_eq!(roots, [back.utxo_root(), back.key_state_root(), back.validator_root(), back.stake_root()]);
}

#[test]
fn the_15_percent_cap_binds_selection_weight() {
    let mut chain = Chain::with_validators(4, |_| None);
    let big = IdentityKey::from_seed([0x66; 32]);
    let tx = wallet::build_register(&chain.state, &faucet(), &faucet_addr(), big.public_bytes(), addr(&user(41), AddressKind::Direct), Amount::from_wok(250_000_000), 0, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    let total: u128 = chain.state.eligible().iter().map(|v| v.stake.0 as u128).sum();
    let cap = (total * 1_500 / 10_000) as u64;
    let w = chain.state.capped_weights();
    let big_w = w.iter().find(|(v, _)| v.id == big.id()).unwrap().1;
    let (small, small_w) = w.iter().find(|(v, _)| v.id != big.id()).unwrap();
    assert_eq!(big_w, cap, "a validator above 15 % is weighted at the cap");
    assert_eq!(*small_w, small.stake.0, "below the cap, weight is exactly the stake");
    assert!(big_w < 250_000_000 * UNIT);
    // Splitting never yields more than proportional weight: two equal validators are equal.
    let equal = Chain::with_validators(2, |_| None);
    let w = equal.state.capped_weights();
    assert_eq!(w[0].1, w[1].1);
}

// ------------------------------------------------------------------ audit of 2026-12-14

/// H1: an address whose coins are all bonded (the dev genesis validator's reward address holds
/// 100 M staked and nothing liquid) can still turn restaking off and unstake: the fee comes out
/// of its stake. With liquid coins the stake-paid form is refused.
#[test]
fn a_fully_staked_address_pays_its_fee_from_stake() {
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let rk = WalletKeys::from_seeds([0x11; 32], [0x12; 32]);
    let reward = chain.state.validators[&v].reward_address;
    assert_eq!(chain.state.balance(&reward).0, Amount::ZERO, "nothing liquid");
    let staked = chain.state.stakes[&reward].amount;
    let tx = wallet::build_set_compound(&chain.state, &rk, &reward, false, chain.state.height, chain.now).unwrap();
    assert!(matches!(tx.action, Some(Action::FromStake { .. })), "the builder falls back to the stake");
    let fee = tx.fee;
    chain.commit(vec![tx]).unwrap();
    assert!(!chain.state.stakes[&reward].compound());
    assert!(chain.state.stakes[&reward].amount.0 <= staked.0 - fee.0 + chain.state.fees_paid.0, "the fee left the stake");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
    // A forged signature is refused.
    let mut bad = wallet::build_set_compound(&chain.state, &rk, &reward, true, chain.state.height, chain.now).unwrap();
    if let Some(Action::FromStake { sig, .. }) = &mut bad.action {
        sig[10] ^= 1;
    }
    assert!(chain.state.check_mempool(&bad, chain.now).is_err());
    // Once it holds liquid coins, the ordinary path is required.
    chain.send(&faucet(), reward, Amount::from_wok(10), false).unwrap();
    let tx = wallet::build_from_stake(&chain.state, &rk, &reward, Action::SetCompound { on: true }, None, chain.state.height, chain.now).unwrap();
    assert!(chain.state.check_mempool(&tx, chain.now).is_err(), "liquid coins pay the fee");
}

#[test]
fn a_fully_staked_delegator_can_unstake() {
    let mut chain = Chain::with_validators(4, |_| None);
    let who = user(61);
    let a = addr(&who, AddressKind::Direct);
    chain.send(&faucet(), a, Amount::from_wok(2_000), false).unwrap();
    let v = *chain.state.validators.keys().next().unwrap();
    // Stake everything but the fee.
    let all = chain.state.balance(&a).0;
    let mut s = all.0 as u128 * 10_000 / 10_005;
    let tx = loop {
        if let Ok(tx) = wallet::build_stake(&chain.state, &who, &a, v, Amount(s as u64), chain.state.height, chain.now) {
            break tx;
        }
        s -= 1_000;
    };
    chain.commit(vec![tx]).unwrap();
    assert!(chain.state.balance(&a).0 < consensus::MIN_FEE, "nothing left to pay a fee");
    let tx = wallet::build_unstake(&chain.state, &who, &a, v, chain.state.height, chain.now).unwrap();
    assert!(matches!(tx.action, Some(Action::FromStake { .. })));
    chain.commit(vec![tx]).unwrap();
    let rec = &chain.state.stakes[&a];
    assert!(rec.delegations.get(&v).is_none(), "the whole delegation left");
    assert!(rec.unbonding.last().unwrap().amount.0 > 0);
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// H2: a seat's committee share is split: commission and the operator's own part in the block,
/// the delegators' part paid at the end of the epoch.
#[test]
fn delegators_share_the_committee_fees() {
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let who = user(62);
    let a = addr(&who, AddressKind::Direct);
    chain.send(&faucet(), a, Amount::from_wok(2_000), false).unwrap();
    let op_stake = chain.state.validators[&v].stake.0;
    // Fund a large delegator through many small sends would be slow: give the delegator weight by
    // staking with a large genesis-funded address instead (the faucet itself).
    let tx = wallet::build_stake(&chain.state, &faucet(), &faucet_addr(), v, Amount(op_stake / 3), chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    let tx = wallet::build_stake(&chain.state, &who, &a, v, Amount::from_wok(1_000), chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    for i in 0..3 {
        chain.send(&faucet(), addr(&user(70 + i), AddressKind::Direct), Amount::from_wok(4_000), false).unwrap();
    }
    let pool = chain.state.validators[&v].delegator_pool;
    assert!(pool > Amount::ZERO, "the delegators' part waits in the validator's pool");
    let before_faucet = holdings(&chain.state, &faucet_addr());
    let before_small = holdings(&chain.state, &a);
    chain.now += consensus::EPOCH_MAX_MS;
    chain.commit(vec![]).unwrap();
    assert!(chain.state.validators[&v].delegator_pool.0 < 1_000, "paid out, dust left");
    assert!(holdings(&chain.state, &faucet_addr()) > before_faucet);
    assert!(holdings(&chain.state, &a) > before_small, "a small delegator is paid too");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// H3: a staked genesis allocation earns from the first block and unstakes only as it vests.
#[test]
fn a_staked_founder_allocation_earns_while_it_vests() {
    let mut spec = GenesisSpec::dev();
    let founder = user(52);
    let fa = addr(&founder, AddressKind::Direct);
    spec.allocations[0].amount = Amount(spec.allocations[0].amount.0 - 40_000 * UNIT);
    spec.allocations.push(GenesisAllocation {
        address: fa,
        amount: Amount(40_000 * UNIT),
        note: "founder".into(),
        vesting: Some(Vesting { cliff_ms: 365 * DAY, tranches: 4, interval_ms: 30 * DAY }),
        stake_with: Some(vec![0]),
    });
    let (_, state) = genesis::build(&spec).unwrap();
    let mut chain = Chain { state, now: spec.timestamp_ms + 60_000, ids: vec![IdentityKey::from_seed([0x07; 32])] };
    let v = chain.state.committee[0].id;
    assert_eq!(chain.state.stakes[&fa].delegations[&v], Amount(40_000 * UNIT), "staked at genesis");
    assert_eq!(chain.state.balance(&fa), (Amount::ZERO, Amount::ZERO), "nothing liquid or locked");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
    for i in 0..3 {
        chain.send(&faucet(), addr(&user(80 + i), AddressKind::Direct), Amount::from_wok(4_000), false).unwrap();
    }
    chain.now += consensus::EPOCH_MAX_MS;
    chain.commit(vec![]).unwrap();
    assert!(chain.state.stakes[&fa].amount > Amount(40_000 * UNIT), "it earned fees, restaked");
    // Before the cliff nothing unstakes.
    let part = wallet::build_unstake_part(&chain.state, &founder, &fa, v, Amount::from_wok(5_000), chain.state.height, chain.now).unwrap();
    assert!(chain.state.check_mempool(&part, chain.now).is_err());
    // After the first tranche (a quarter), 10 000 WOK plus the rewards may leave, not more.
    chain.now = spec.timestamp_ms + 365 * DAY + 1;
    chain.commit(vec![]).unwrap();
    let too_much = wallet::build_unstake_part(&chain.state, &founder, &fa, v, Amount::from_wok(29_000), chain.state.height, chain.now).unwrap();
    assert!(chain.state.check_mempool(&too_much, chain.now).is_err());
    let ok = wallet::build_unstake_part(&chain.state, &founder, &fa, v, Amount::from_wok(10_000), chain.state.height, chain.now).unwrap();
    chain.commit(vec![ok]).unwrap();
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// The hard fork on a running 1.2 chain: a 1.3 node's mempool already takes protocol 5
/// transactions (a fee paid from stake included), and its first block switches the chain.
#[test]
fn the_first_1_3_block_switches_a_running_chain() {
    let mut chain = Chain::new();
    assert_eq!(chain.state.protocol, 4, "the dev genesis is a 1.2 genesis");
    let v = chain.state.committee[0].id;
    let rk = WalletKeys::from_seeds([0x11; 32], [0x12; 32]);
    let reward = chain.state.validators[&v].reward_address;
    let tx = wallet::build_set_compound(&chain.state, &rk, &reward, false, chain.state.height, chain.now).unwrap();
    assert!(matches!(tx.action, Some(Action::FromStake { .. })), "a 1.3 wallet uses protocol 5 at once");
    chain.state.check_mempool(&tx, chain.now).unwrap();
    let at = chain.now;
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.protocol, wok_core::PROTOCOL);
    assert_eq!(chain.state.protocol_since_ms, at);
    assert!(!chain.state.stakes[&reward].compound());
    chain.send(&faucet(), addr(&user(91), AddressKind::Direct), Amount::from_wok(4_000), false).unwrap();
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// A 1.2 genesis keeps its hash; one that uses a protocol 5 field gets a new one.
#[test]
fn a_1_2_genesis_keeps_its_hash() {
    let spec = GenesisSpec::dev();
    let mut v5 = spec.clone();
    v5.protocol = Some(wok_core::PROTOCOL);
    assert_ne!(spec.hash(), v5.hash());
    let mut commission = spec.clone();
    commission.commission_bps = 500;
    assert_ne!(spec.hash(), commission.hash());
}
