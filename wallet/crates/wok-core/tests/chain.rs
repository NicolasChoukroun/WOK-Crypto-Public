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
                let v = Vote::sign(&self.state.genesis_hash, VoteKind::Precommit, h, 0, digest, self.key_of(&m.id)).unwrap();
                Attestation { validator: m.id, signature: v.signature }
            })
            .collect();
        block.qc = Some(QuorumCertificate { height: h, round: 0, block: digest, signers });
    }

    fn commit_block(&mut self, mut block: Block) -> wok_core::Result<()> {
        let all = self.state.committee.len();
        self.certify(&mut block, all);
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
        tx.genesis = self.state.genesis_hash;
        tx.inputs.push(Input::new(u.outpoint.txid, u.outpoint.index));
        // The fee follows the consensus rule (0.05 % of what leaves the sender, escrow premium,
        // byte floor): a fee above the consensus maximum is refused (WOK-06).
        let sent: u64 = outputs.iter().filter(|o| o.address != faucet_addr()).map(|o| o.amount.0).sum();
        let escrowed = outputs.iter().any(|o| o.release.is_escrowed());
        tx.fee = wok_core::consensus::fee_for(Amount(sent), 8_000, escrowed);
        tx.outputs = outputs;
        tx.action = action;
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

#[test]
fn cap_retains_the_overlapping_hour_for_both_totals() {
    use wok_core::state::{SpendWindow, HOUR_MS};
    let mut window = SpendWindow::default();
    let dest = faucet_addr();
    window.add_global(HOUR_MS - 1, Amount(7));
    window.add_dest(HOUR_MS - 1, dest, Amount(7));
    window.prune(DAY);
    assert_eq!((window.spent_global(), window.spent_to(&dest)), (7, 7));
    window.prune(DAY + HOUR_MS);
    assert_eq!((window.spent_global(), window.spent_to(&dest)), (0, 0));
}

#[test]
fn short_epoch_resets_the_block_counter() {
    let mut state = Chain::new().state;
    state.height = 949;
    let at = state.epoch_start_ms + DAY;
    let (mut state, _) = wok_core::block::execute_owned(state, &[], &[], at, true).unwrap();
    assert_eq!(state.epoch_start_height, 950);
    state.height = 999;
    let (mut state, _) = wok_core::block::execute_owned(state, &[], &[], at + 1, true).unwrap();
    assert_eq!(state.epoch_start_height, 950);
    state.height = 1949;
    let (state, _) = wok_core::block::execute_owned(state, &[], &[], at + 2, true).unwrap();
    assert_eq!(state.epoch_start_height, 1950);
}

/// Dust payments cannot inflate consensus state beyond the hourly and trusted-set bounds.
#[test]
fn the_spend_window_cannot_be_inflated_by_dust() {
    use wok_core::state::KeyPolicy;
    let mut p = KeyPolicy::fresh();
    for i in 0..10_000u32 {
        // Spread the dust over the 24 hours before the roll; hour buckets keep at most one entry
        // each for the global sum and one per trusted destination.
        let when = (i as u64 % 25) * wok_core::state::HOUR_MS;
        p.spent.add_global(when, Amount(1));
        p.spent.add_dest(when, Address::from_hash(AddressKind::Direct, [i as u8; 32], NETWORK_DEV), Amount(1));
    }
    p.roll(24 * wok_core::state::HOUR_MS);
    assert!(p.spent.global.len() <= 25, "global buckets: {}", p.spent.global.len());
    assert!(p.spent.by_dest.len() <= 25 * 32, "destination buckets: {}", p.spent.by_dest.len());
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
    let txs = wallet::build_rotate(&chain.state, &faucet(), &faucet_addr(), &fresh, 0, chain.now).unwrap();
    assert_eq!(txs.len(), 1);
    chain.commit(txs).unwrap();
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
    let freeze = wallet::build_freeze_presigned(NETWORK_DEV, chain.state.genesis_hash, &victim, &victim_addr).unwrap();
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

/// Put the reserve at a chosen size, keeping the supply check honest.
fn set_reserve(chain: &mut Chain, to: Amount) {
    chain.state.total_supply = Amount(chain.state.total_supply.0 - chain.state.reserve.0 + to.0);
    chain.state.reserve = to;
}

/// An address holding exactly one coin, nothing else liquid.
fn one_coin(chain: &mut Chain, n: u8, amount: Amount) -> (WalletKeys, Address, OutPoint) {
    let k = user(n);
    let a = addr(&k, AddressKind::Direct);
    chain.send(&faucet(), a, amount, false).unwrap();
    let op = chain.state.utxos.values().find(|u| u.output.address == a).unwrap().outpoint;
    (k, a, op)
}

fn reserve_tx(genesis: wok_core::Hash32, op: OutPoint, amount: Amount, keys: &WalletKeys, to: Address, fee: Amount) -> Tx {
    let mut tx = Tx::new(TxKind::Transfer, NETWORK_DEV);
    tx.genesis = genesis;
    tx.inputs.push(Input::new(op.txid, op.index));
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
    let tx = reserve_tx(chain.state.genesis_hash, op, Amount::from_wok(3), &k, to, consensus::MIN_FEE);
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
    let tx = reserve_tx(chain.state.genesis_hash, op, Amount::from_wok(3), &k, addr(&user(12), AddressKind::Direct), consensus::MIN_FEE);
    assert!(matches!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::ReserveRefused(_)));
}

#[test]
fn the_reserve_daily_cap_is_enforced() {
    let mut chain = Chain::with_validators(4, |_| None);
    fund_reserve(&mut chain);
    let (k1, _, op1) = one_coin(&mut chain, 21, Amount::from_wok(2));
    let (k2, _, op2) = one_coin(&mut chain, 22, Amount::from_wok(2));
    let (k3, _, op3) = one_coin(&mut chain, 23, Amount::from_wok(2));
    let to = addr(&user(30), AddressKind::Direct);
    // 1 % of this reserve pays two of these fees, not three.
    let fee = reserve_tx(chain.state.genesis_hash, op1, Amount::from_wok(2), &k1, to, consensus::MIN_FEE).fee;
    set_reserve(&mut chain, Amount(fee.0 * 250));
    chain.commit(vec![reserve_tx(chain.state.genesis_hash, op1, Amount::from_wok(2), &k1, to, fee)]).unwrap();
    chain.commit(vec![reserve_tx(chain.state.genesis_hash, op2, Amount::from_wok(2), &k2, to, fee)]).unwrap();
    let third = reserve_tx(chain.state.genesis_hash, op3, Amount::from_wok(2), &k3, to, fee);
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
    let tx = wallet::build_register(&chain.state, &faucet(), &faucet_addr(), &newcomer, reward, Amount::from_wok(15_000), 0, chain.now).unwrap();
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
    assert!(wallet::build_register(&chain.state, &faucet(), &faucet_addr(), &k, faucet_addr(), Amount::from_wok(10), 0, chain.now).is_err());
}

#[test]
fn equivocation_evidence_slashes_into_the_reserve_and_jails() {
    let mut chain = Chain::with_validators(4, |_| None);
    let bad = chain.state.committee[1].id;
    let key = chain.key_of(&bad);
    let a = Vote::sign(&chain.state.genesis_hash, VoteKind::Prevote, 5, 0, wok_core::Hash32::of(b"x"), key).unwrap();
    let b = Vote::sign(&chain.state.genesis_hash, VoteKind::Prevote, 5, 0, wok_core::Hash32::of(b"y"), key).unwrap();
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
fn a_second_proof_of_equivocation_does_not_slash_twice() {
    let mut chain = Chain::with_validators(4, |_| None);
    let bad = chain.state.committee[1].id;
    let key = chain.key_of(&bad);
    let vote = |h: u64, blk: &[u8]| Vote::sign(&chain.state.genesis_hash, VoteKind::Prevote, h, 1, wok_core::Hash32::of(blk), key).unwrap();
    let first = DoubleSign { a: vote(5, b"x"), b: vote(5, b"y") };
    let second = DoubleSign { a: vote(6, b"x"), b: vote(6, b"y") };
    let stake = chain.state.validators[&bad].stake;
    let block = chain.build(vec![], vec![first]).unwrap();
    chain.commit_block(block).unwrap();
    assert_eq!(chain.state.validators[&bad].stake, Amount(stake.0 / 2));
    // A second, different equivocation by the same (already jailed) validator is recorded as
    // punished but moves no further stake: a validator is slashed once.
    let block = chain.build(vec![], vec![second]).unwrap();
    chain.commit_block(block).unwrap();
    assert_eq!(chain.state.validators[&bad].stake, Amount(stake.0 / 2), "no second 50 % cut");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn decode_limited_refuses_a_document_over_its_limit() {
    let chain = Chain::new();
    let bytes = bincode::serialize(&chain.state).unwrap();
    assert!(ChainState::decode_limited(&bytes, bytes.len() as u64).is_ok());
    assert!(ChainState::decode_limited(&bytes, bytes.len() as u64 - 1).is_err(), "one byte over the limit");
}

#[test]
fn the_share_of_votes_of_a_labelled_entity_is_published() {
    // 7 equal validators, 5 of them "founder": the figure says that it finalises alone.
    let chain = Chain::with_validators(7, |i| if i < 5 { Some("founder".into()) } else { None });
    let m = chain.state.metrics();
    assert!((7_100..7_200).contains(&m.largest_entity_seat_share_bps), "{}", m.largest_entity_seat_share_bps);
    assert!(!m.permissioned);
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
    let unlock = spec.timestamp_ms + 365 * DAY;
    assert_eq!(chain.state.balance_at(&fa, unlock - 1).0, Amount::ZERO);
    assert_eq!(chain.state.balance_at(&fa, unlock).0, Amount(250 * UNIT));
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
    // A header that claims less voting power is refused before the certificate matters.
    let mut block = chain.build(vec![], vec![]).unwrap();
    block.header.committee_power = 1;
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
/// The committee share goes only to seats that proved liveness in the epoch before (the heartbeat,
/// in consensus state — a certificate cannot be used: the STARK excludes QCs). That set is fixed
/// when the epoch starts, so a block producer cannot narrow it inside the epoch. A seat that is
/// drawn but stayed offline earns nothing from this block; its share goes to the members running.
#[test]
fn committee_fees_skip_a_member_that_did_not_heartbeat() {
    let mut chain = Chain::with_validators(4, |_| None);
    let ids: Vec<[u8; 32]> = chain.state.committee.iter().map(|m| m.id).collect();
    assert_eq!(ids.len(), 4);
    // A new epoch whose paid set was fixed from the liveness proved in the epoch before: the
    // fourth member sent no heartbeat then.
    chain.state.epoch = 2;
    for (i, id) in ids.iter().enumerate() {
        if let Some(v) = chain.state.validators.get_mut(id) {
            v.active_epoch = if i == 3 { 0 } else { 1 };
        }
    }
    chain.state.open_epoch_active();
    assert_eq!(chain.state.epoch_active.len(), 3);
    let before: Vec<u64> = ids.iter().map(|id| chain.state.validators[id].stake.0).collect();
    chain.send(&faucet(), addr(&user(2), AddressKind::Direct), Amount::from_wok(100), false).unwrap();
    let after: Vec<u64> = ids.iter().map(|id| chain.state.validators[id].stake.0).collect();
    assert!(after[0] > before[0] && after[1] > before[1] && after[2] > before[2], "active members are paid");
    assert_eq!(after[3], before[3], "a seat that did not heartbeat earns nothing");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply, "the split creates nothing");
}

/// A heartbeat is what a seat is paid for, once per epoch and only with the validator's own key.
/// It earns nothing from the basic pool, which belongs to the wallets that attest
/// (`tests/participation.rs`) and waits while there are none.
#[test]
fn a_heartbeat_is_single_use_and_signed_by_its_validator() {
    let mut chain = Chain::with_validators(4, |_| None);
    chain.now += consensus::EPOCH_MAX_MS;
    chain.commit(vec![]).unwrap();
    assert_eq!(chain.state.epoch, 1);
    chain.send(&faucet(), addr(&user(1), AddressKind::Direct), Amount::from_wok(4_000), false).unwrap();
    let pool = chain.state.base_pool;
    assert!(pool > Amount::ZERO);
    let id = chain.ids[2].id();
    let hb = wallet::build_heartbeat(&chain.state, &chain.ids[2]).unwrap();
    chain.commit(vec![hb.clone()]).unwrap();
    assert_eq!(chain.state.validators[&id].active_epoch, 1);
    assert!(chain.state.check_mempool(&hb, chain.now).is_err(), "one heartbeat per epoch");
    let mut forged = wallet::build_heartbeat(&chain.state, &chain.ids[3]).unwrap();
    if let Some(Action::Heartbeat { validator, .. }) = &mut forged.action {
        *validator = chain.ids[1].id();
    }
    assert!(chain.state.check_mempool(&forged, chain.now).is_err());
    chain.now += consensus::EPOCH_MAX_MS;
    chain.commit(vec![]).unwrap();
    assert_eq!(chain.state.base_pool, pool, "no wallet attested: the pool waits");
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
fn candidate_matches_full_execution_at_epoch_boundary() {
    let mut chain = Chain::new();
    chain.state.epoch_blocks = 1;
    let dest = addr(&user(9), AddressKind::Direct);
    let tx = build_transfer(&chain.state, &faucet(), &faucet_addr(), &dest,
        Amount::from_wok(100), false, None, chain.state.height, chain.now).unwrap();
    let expected = chain.build(vec![tx.clone()], vec![]).unwrap();
    let mut draft = wok_core::block::Candidate::new(&chain.state, chain.now).unwrap();
    assert!(draft.try_add(tx.clone()).unwrap());
    assert!(!draft.try_add(tx).unwrap());
    let result = draft.finish(expected.header.producer_id, expected.header.round, vec![]).unwrap();
    assert_eq!(result.hash(), expected.hash());
    assert!(result.header.is_epoch_boundary());
    chain.commit_block(result).unwrap();
}

#[test]
fn multi_output_reclaim_preserves_other_recipients_and_history_snapshots() {
    use wok_core::state::TxStatus;
    let mut chain = Chain::new();
    let a = addr(&user(3), AddressKind::Escrow);
    let b = addr(&user(4), AddressKind::Escrow);
    let input = chain.state.utxos.values().find(|u| u.output.address == faucet_addr()
        && u.output.release == Release::Immediate).unwrap().output.amount;
    let tx = chain.raw(TxKind::Transfer, vec![
        Output::escrowed(a, Amount::from_wok(20), faucet_addr()),
        Output::escrowed(b, Amount::from_wok(30), faucet_addr()),
        Output::immediate(faucet_addr(), Amount(input.0 - 55 * UNIT)),
    ], None);
    let id = tx.txid();
    chain.commit(vec![tx]).unwrap();
    let before = chain.state.records.clone();
    assert!(std::ptr::eq(&before[&id], &chain.state.records[&id]));
    assert_eq!(before[&id].to, None);
    assert_eq!(before[&id].amount, Amount::from_wok(50));
    let op = OutPoint { txid: id, index: 0 };
    let tx = wallet::build_reclaim(&chain.state, &faucet(), &faucet_addr(), &[op], chain.state.height, chain.now).unwrap();
    let reclaim = tx.txid();
    chain.commit(vec![tx]).unwrap();
    let row = &chain.state.records[&id];
    assert_eq!(row.status, TxStatus::Confirmed);
    assert_eq!(row.payments[0].reclaimed_by, Some(reclaim));
    assert_eq!(before[&id].payments[0].reclaimed_by, None);
    let first = row.for_recipients(|dest| *dest == a);
    let second = row.for_recipients(|dest| *dest == b);
    assert_eq!((first.amount, first.status, first.related), (Amount::from_wok(20), TxStatus::Reclaimed, Some(reclaim)));
    assert_eq!((second.amount, second.status), (Amount::from_wok(30), TxStatus::Confirmed));
    assert!(second.unlock_ms.is_some());
    let cutoff = row.time_ms + consensus::BODY_RETENTION_SECS * 1000;
    chain.state.prune_records(cutoff);
    assert!(chain.state.records.contains_key(&id));
    chain.state.prune_records(cutoff + 1);
    assert!(!chain.state.records.contains_key(&id));
    assert!(before.contains_key(&id));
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
    let id = tx.txid();
    chain.commit(vec![tx]).unwrap();
    let live = &chain.state.utxos_of(&payee)[0].output;
    assert!(live.memo.is_none() && live.memo_kem.is_none());
    let stored = &chain.state.records[&id];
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
    let tx = wallet::build_register(&chain.state, &faucet(), &faucet_addr(), &big, addr(&user(41), AddressKind::Direct), Amount::from_wok(250_000_000), 0, chain.now).unwrap();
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
/// of its stake.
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
    bad.spend_sig[10] ^= 1;
    assert!(chain.state.check_mempool(&bad, chain.now).is_err());
    // Once it holds liquid coins, the wallet uses the ordinary form again.
    chain.send(&faucet(), reward, Amount::from_wok(10), false).unwrap();
    let tx = wallet::build_set_compound(&chain.state, &rk, &reward, true, chain.state.height, chain.now).unwrap();
    assert!(!matches!(tx.action, Some(Action::FromStake { .. })));
    chain.commit(vec![tx]).unwrap();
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

// ------------------------------------------------------------------ audit of 2026-12-15

/// A founder with 100 M WOK and three outsiders at the minimum bond.
fn founder_and_three_small() -> (Chain, [u8; 32]) {
    let ids: Vec<IdentityKey> = (0..4u8).map(|i| IdentityKey::from_seed([0x30 + i; 32])).collect();
    let mut spec = GenesisSpec::dev();
    let small = 10_000 * UNIT;
    spec.validators = ids
        .iter()
        .enumerate()
        .map(|(i, v)| GenesisValidator {
            pubkey: v.public_bytes(),
            reward: addr(&user(200 + i as u8), AddressKind::Direct),
            stake: Amount(if i == 0 { 100_000_000 * UNIT - 3 * small } else { small }),
            entity: None,
            locked_until_ms: None,
        })
        .collect();
    let big = ids[0].id();
    let (_, state) = genesis::build(&spec).unwrap();
    (Chain { state, now: spec.timestamp_ms + 60_000, ids }, big)
}

/// Votes follow stake. Counted by seats, three validators with 30 000 WOK between them would
/// outvote one with 99.97 M and own the chain.
#[test]
fn three_small_validators_cannot_outvote_a_large_one() {
    let (mut chain, big) = founder_and_three_small();
    assert_eq!(chain.state.committee.len(), 4);
    let mut block = chain.build(vec![], vec![]).unwrap();
    chain.certify(&mut block, 4);
    let all = block.qc.clone().unwrap();
    let only = |keep: &dyn Fn(&[u8; 32]) -> bool| {
        let mut b = block.clone();
        let mut qc = all.clone();
        qc.signers.retain(|s| keep(&s.validator));
        b.qc = Some(qc);
        b
    };
    let small_ones = only(&|id| *id != big);
    assert_eq!(small_ones.qc.as_ref().unwrap().signers.len(), 3);
    assert_eq!(apply_block(&mut chain.state.clone(), &small_ones, chain.now).unwrap_err(), Error::BadQuorum);
    apply_block(&mut chain.state, &only(&|id| *id == big), chain.now).unwrap();
    // Fees and turns to propose still use the capped weight.
    let m = chain.state.committee.iter().find(|m| m.id == big).unwrap();
    assert!(m.weight < m.power / 6);
}

fn permissioned(n: u8) -> (Chain, WalletKeys, Address) {
    let mut chain = Chain::with_validators(n, |_| None);
    let k = user(90);
    let a = addr(&k, AddressKind::Direct);
    chain.state.registrar = Some(a);
    chain.send(&faucet(), a, Amount::from_wok(100), false).unwrap();
    (chain, k, a)
}

#[test]
fn while_the_network_starts_only_admitted_validators_register() {
    let (mut chain, rk, ra) = permissioned(4);
    let newcomer = IdentityKey::from_seed([0x55; 32]);
    let reward = addr(&user(40), AddressKind::Direct);
    let register = |c: &Chain, k: &IdentityKey| {
        wallet::build_register(&c.state, &faucet(), &faucet_addr(), k, reward, Amount::from_wok(15_000), c.state.height, c.now).unwrap()
    };
    assert!(chain.state.check_mempool(&register(&chain, &newcomer), chain.now).is_err(), "not admitted yet");
    // Only the registrar admits.
    let stranger = wallet::build_admit(&chain.state, &faucet(), &faucet_addr(), newcomer.id(), true, 0, chain.now).unwrap();
    assert!(chain.state.check_mempool(&stranger, chain.now).is_err());
    let root = chain.state.globals_root();
    let tx = wallet::build_admit(&chain.state, &rk, &ra, newcomer.id(), true, chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert_ne!(root, chain.state.globals_root());
    let tx = register(&chain, &newcomer);
    chain.commit(vec![tx]).unwrap();
    assert!(chain.state.validators.contains_key(&newcomer.id()));
    assert!(chain.state.admitted.is_empty(), "an admission is used once");
    // Opening registration is for good.
    let tx = wallet::build_open_registration(&chain.state, &rk, &ra, chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert!(chain.state.registrar.is_none());
    let tx = register(&chain, &IdentityKey::from_seed([0x57; 32]));
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

#[test]
fn registration_opens_by_itself_with_enough_validators() {
    let (mut few, ..) = permissioned(4);
    few.now += consensus::EPOCH_MAX_MS;
    few.commit(vec![]).unwrap();
    assert!(few.state.registrar.is_some());
    let (mut many, ..) = permissioned(consensus::OPEN_REGISTRATION_AT as u8);
    many.now += consensus::EPOCH_MAX_MS;
    many.commit(vec![]).unwrap();
    assert!(many.state.registrar.is_none());
}

/// Without the validator key's signature anyone could register somebody else's public key and own
/// its record, its fees and its bond rules.
#[test]
fn a_validator_key_must_sign_its_own_registration() {
    let mut chain = Chain::new();
    let victim = IdentityKey::from_seed([0x58; 32]);
    let good = wallet::build_register(&chain.state, &faucet(), &faucet_addr(), &victim, faucet_addr(), Amount::from_wok(15_000), 0, chain.now).unwrap();
    let mut forged = good.clone();
    if let Some(Action::Register { sig, .. }) = &mut forged.action {
        let msg = wok_core::tx::signing_message(&good.txid());
        *sig = IdentityKey::from_seed([0x59; 32]).sign(wok_core::CTX_ATTEST, &msg).unwrap();
    }
    forged.sign_spend(&faucet()).unwrap();
    assert!(chain.state.check_mempool(&forged, chain.now).is_err());
    chain.commit(vec![good]).unwrap();
}

/// A stake-paid action spends no coin, so its counter is what stops a second use.
#[test]
fn a_stake_paid_action_cannot_be_replayed() {
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let rk = WalletKeys::from_seeds([0x11; 32], [0x12; 32]);
    let reward = chain.state.validators[&v].reward_address;
    let part = wallet::build_unstake_part(&chain.state, &rk, &reward, v, Amount::from_wok(1_000), chain.state.height, chain.now).unwrap();
    assert!(matches!(part.action, Some(Action::FromStake { nonce: 0, .. })));
    chain.commit(vec![part.clone()]).unwrap();
    assert_eq!(chain.state.stakes[&reward].nonce, 1);
    assert!(chain.state.check_mempool(&part, chain.now).is_err());
    assert!(chain.build(vec![part], vec![]).is_err());
    // The next one, with the next number, is fine.
    let part = wallet::build_unstake_part(&chain.state, &rk, &reward, v, Amount::from_wok(1_000), chain.state.height, chain.now).unwrap();
    chain.commit(vec![part]).unwrap();
    assert_eq!(chain.state.stakes[&reward].unbonding.len(), 2);
}

/// `n` coins of 1 WOK paid out by the chain itself (rewards, finished unbonding), which no limit
/// refuses. The faucet's coin pays for them, so the supply holds.
fn paid_by_the_chain(chain: &mut Chain, to: Address, n: usize) {
    let mut st = chain.state.clone();
    let mut coin = st.utxos_of(&faucet_addr()).into_iter().max_by_key(|u| u.output.amount).unwrap().clone();
    coin.output.amount.0 -= n as u64 * UNIT;
    st.utxos.insert(coin.outpoint, coin.clone());
    for index in 0..n as u32 {
        let outpoint = wok_core::OutPoint { txid: wok_core::Hash32::of(&[chain.now.to_le_bytes(), (st.utxos.len() as u64).to_le_bytes()].concat()), index };
        st.utxos.insert(outpoint, wok_core::Utxo { outpoint, output: Output::immediate(to, Amount(UNIT)), ..coin.clone() });
    }
    st.rebuild_trees();
    chain.state = st;
}

/// An address takes 64 coins and no more. Its owner merges and it can be paid again.
#[test]
fn an_address_holds_64_coins_at_most() {
    const K: usize = consensus::MAX_UTXOS_PER_ADDRESS;
    let mut chain = Chain::new();
    let k = user(70);
    let a = addr(&k, AddressKind::Escrow);
    let pay = |chain: &Chain, n: usize| {
        let mut tx = chain.raw(TxKind::Transfer, vec![Output::immediate(a, Amount(UNIT)); n], None);
        tx.sign_spend(&faucet()).unwrap();
        tx
    };
    // In one transaction or over several.
    let tx = pay(&chain, K + 1);
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::AddressFull);
    let tx = pay(&chain, K);
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.outputs_held(&a, chain.now), K);
    assert!(!chain.state.can_receive(&a, 1, false, chain.now));
    for n in [1, 2] {
        let tx = pay(&chain, n);
        assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::AddressFull);
        assert!(chain.build(vec![tx], vec![]).is_err(), "a block with it is refused");
    }
    // An escrowed payment has its own room.
    chain.send(&faucet(), a, Amount::from_wok(1), true).unwrap();
    // A rotation to a full address is refused too.
    let b = user(71);
    chain.send(&faucet(), addr(&b, AddressKind::Direct), Amount::from_wok(1), false).unwrap();
    let moved = wallet::build_rotate(&chain.state, &b, &addr(&b, AddressKind::Direct), &a, chain.state.height, chain.now).unwrap();
    assert_eq!(chain.state.check_mempool(&moved[0], chain.now).unwrap_err(), Error::AddressFull);
    // Full is not over-full: it spends as before, and one merge makes room.
    let tx = build_transfer(&chain.state, &k, &a, &faucet_addr(), Amount(UNIT / 2), false, None, chain.state.height, chain.now).unwrap();
    assert_eq!(tx.inputs.len(), 1);
    chain.commit(vec![tx]).unwrap();
    let merge = wallet::build_consolidate(&chain.state, &k, &a, chain.state.height, chain.now).unwrap();
    chain.commit(merge).unwrap();
    assert_eq!((chain.state.outputs_held(&a, chain.now), chain.state.escrows_pending(&a, chain.now)), (1, 1));
    chain.send(&faucet(), a, Amount::from_wok(1), false).unwrap();
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// Escrowed dust cannot be merged for an hour, so it must not keep an address from being paid or from
/// merging. It stays bounded when it matures, however many hours it goes on.
#[test]
fn escrowed_dust_does_not_lock_an_address() {
    const K: usize = consensus::MAX_UTXOS_PER_ADDRESS;
    let mut chain = Chain::new();
    let k = user(80);
    let v = addr(&k, AddressKind::Escrow);
    let dust = |chain: &Chain, n: usize| {
        let o = Output { release: Release::Escrowed { unlock_time_ms: 0 }, from: Some(faucet_addr()), ..Output::immediate(v, Amount(UNIT)) };
        let mut tx = chain.raw(TxKind::Transfer, vec![o; n], None);
        tx.sign_spend(&faucet()).unwrap();
        tx
    };
    let held = |chain: &Chain| (chain.state.outputs_held(&v, chain.now), chain.state.escrows_pending(&v, chain.now));
    let tx = dust(&chain, K + 1);
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::AddressFull);
    let tx = dust(&chain, K);
    chain.commit(vec![tx]).unwrap();
    assert_eq!(held(&chain), (0, K));
    assert!(!chain.state.can_receive(&v, 1, true, chain.now) && chain.state.can_receive(&v, K, false, chain.now));
    // Ordinary payments arrive, and the owner merges and spends them.
    for _ in 0..2 {
        chain.send(&faucet(), v, Amount::from_wok(5), false).unwrap();
    }
    let merge = wallet::build_consolidate(&chain.state, &k, &v, chain.state.height, chain.now).unwrap();
    chain.commit(merge).unwrap();
    assert_eq!(held(&chain), (1, K));
    // A rotation to it works too.
    let b = user(81);
    chain.send(&faucet(), addr(&b, AddressKind::Direct), Amount::from_wok(1), false).unwrap();
    let moved = wallet::build_rotate(&chain.state, &b, &addr(&b, AddressKind::Direct), &v, chain.state.height, chain.now).unwrap();
    chain.commit(moved).unwrap();
    assert_eq!(held(&chain), (2, K));
    // An hour later the dust is ordinary; another round fits once, and then no more until a merge.
    chain.now += consensus::ESCROW_SECS * 1_000;
    let tx = dust(&chain, K - 2);
    chain.commit(vec![tx]).unwrap();
    assert_eq!(held(&chain), (K + 2, K - 2));
    let tx = dust(&chain, 1);
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::AddressFull);
    chain.now += consensus::ESCROW_SECS * 1_000;
    let tx = dust(&chain, 1);
    assert_eq!(chain.state.check_mempool(&tx, chain.now).unwrap_err(), Error::AddressFull, "two rounds are all there is room for");
    let merge = wallet::build_consolidate(&chain.state, &k, &v, chain.state.height, chain.now).unwrap();
    chain.commit(merge).unwrap();
    assert_eq!(held(&chain), (1, 0));
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// What the chain pays can pass the limit. The next spend brings the address back, and the limit
/// never keeps an owner from their coins.
#[test]
fn a_spend_from_an_over_full_address_merges() {
    const K: usize = consensus::MAX_UTXOS_PER_ADDRESS;
    let mut chain = Chain::new();
    let k = user(72);
    let a = addr(&k, AddressKind::Direct);
    // Nobody splits a coin past the limit, not even for themselves.
    let f = faucet_addr();
    let mut split = chain.raw(TxKind::Transfer, vec![Output::immediate(f, Amount(UNIT)); K + 1], None);
    split.sign_spend(&faucet()).unwrap();
    assert_eq!(chain.state.check_mempool(&split, chain.now).unwrap_err(), Error::MustMerge);
    paid_by_the_chain(&mut chain, a, K + 6);
    let spend = |chain: &Chain| build_transfer(&chain.state, &k, &a, &faucet_addr(), Amount(UNIT / 2), false, None, chain.state.height, chain.now).unwrap();
    let tx = spend(&chain);
    assert_eq!(tx.inputs.len(), 7, "the wallet adds the coins it has to");
    let mut few = tx.clone();
    few.inputs.pop();
    few.outputs.last_mut().unwrap().amount.0 -= UNIT;
    few.sign_spend(&k).unwrap();
    assert_eq!(chain.state.check_mempool(&few, chain.now).unwrap_err(), Error::MustMerge);
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.outputs_held(&a, chain.now), K);
    // More coins than one transaction can take: the most it can, for one back.
    paid_by_the_chain(&mut chain, a, 400);
    let tx = spend(&chain);
    assert_eq!(tx.inputs.len(), consensus::MAX_INPUTS);
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.outputs_held(&a, chain.now), K + 400 - consensus::MAX_INPUTS + 1);
    let tx = spend(&chain);
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.outputs_held(&a, chain.now), K);
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// The way out after a compromise must work for an address that holds more coins than one
/// transaction can take, and must not be blocked by a coin that arrives meanwhile.
#[test]
fn rotation_copes_with_many_coins_and_late_arrivals() {
    let mut chain = Chain::new();
    let old = user(60);
    let a = addr(&old, AddressKind::Direct);
    paid_by_the_chain(&mut chain, a, 400);
    let held = chain.state.utxos_of(&a).len();
    assert!(held > consensus::MAX_INPUTS, "{held}");
    let fresh = addr(&user(61), AddressKind::Direct);
    let both = wallet::build_rotate(&chain.state, &old, &a, &fresh, chain.state.height, chain.now).unwrap();
    assert_eq!(both.len(), 2);
    // A late coin does not invalidate the waiting rotation.
    paid_by_the_chain(&mut chain, a, 1);
    chain.commit(both).unwrap();
    assert!(chain.state.policy(&a).frozen);
    assert_eq!(chain.state.balance(&a).0, Amount::from_wok(1), "only the late coin is left");
    let late = wallet::build_rotate(&chain.state, &old, &a, &fresh, chain.state.height, chain.now).unwrap();
    chain.commit(late).unwrap();
    assert_eq!(chain.state.balance(&a).0, Amount::ZERO);
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// One signature covers every input, so spending many coins costs little more than spending one.
#[test]
fn many_inputs_need_one_signature() {
    let mut chain = Chain::new();
    let k = user(63);
    let a = addr(&k, AddressKind::Direct);
    for _ in 0..8 {
        chain.send(&faucet(), a, Amount::from_wok(10), false).unwrap();
    }
    let tx = build_transfer(&chain.state, &k, &a, &faucet_addr(), Amount::from_wok(75), false, None, chain.state.height, chain.now).unwrap();
    assert_eq!(tx.inputs.len(), 8);
    assert!(tx.size() < 6_500, "{}", tx.size());
    // Coins of two addresses cannot be mixed under one signature.
    let mut mixed = tx.clone();
    let other = chain.state.utxos_of(&faucet_addr())[0].outpoint;
    mixed.inputs.push(Input::new(other.txid, other.index));
    mixed.sign_spend(&k).unwrap();
    assert!(chain.state.check_mempool(&mixed, chain.now).is_err());
    chain.commit(vec![tx]).unwrap();
}

#[test]
fn the_reserve_pays_the_minimum_fee_only() {
    let mut chain = Chain::with_validators(4, |_| None);
    fund_reserve(&mut chain);
    let (k, _, op) = one_coin(&mut chain, 11, Amount::from_wok(3));
    let to = addr(&user(12), AddressKind::Direct);
    let exact = reserve_tx(chain.state.genesis_hash, op, Amount::from_wok(3), &k, to, consensus::MIN_FEE);
    let generous = reserve_tx(chain.state.genesis_hash, op, Amount::from_wok(3), &k, to, Amount(exact.fee.0 + 1));
    assert!(matches!(chain.state.check_mempool(&generous, chain.now).unwrap_err(), Error::ReserveRefused(_)));
    chain.state.check_mempool(&exact, chain.now).unwrap();
}

#[test]
fn tiny_and_endless_unstakes_are_refused() {
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let tx = wallet::build_stake(&chain.state, &faucet(), &faucet_addr(), v, Amount::from_wok(5_000), chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    let part = |c: &Chain, a: Amount| wallet::build_unstake_part(&c.state, &faucet(), &faucet_addr(), v, a, c.state.height, c.now).unwrap();
    assert!(chain.state.check_mempool(&part(&chain, Amount(1)), chain.now).is_err());
    for _ in 0..consensus::MAX_UNBONDING_ENTRIES {
        let tx = part(&chain, consensus::MIN_UNSTAKE);
        chain.commit(vec![tx]).unwrap();
    }
    assert!(chain.state.check_mempool(&part(&chain, consensus::MIN_UNSTAKE), chain.now).is_err());
}

/// An operator bonded at exactly the minimum, with nothing liquid, must be able to turn restaking
/// off: otherwise it could never reach a coin again without giving up its validator.
#[test]
fn an_operator_at_the_minimum_bond_can_turn_restaking_off() {
    let (mut chain, _) = founder_and_three_small();
    set_reserve(&mut chain, Amount::from_wok(1_000));
    let rk = user(201);
    let a = addr(&rk, AddressKind::Direct);
    assert_eq!(chain.state.stakes[&a].amount, Amount::from_wok(10_000));
    let on_chain = wallet::build_set_compound(&chain.state, &rk, &a, false, chain.state.height, chain.now).unwrap();
    assert_eq!(on_chain.fee_source, FeeSource::Reserve);
    chain.commit(vec![on_chain]).unwrap();
    assert!(!chain.state.stakes[&a].compound());
    assert!(chain.state.stakes[&a].amount >= Amount::from_wok(10_000), "the bond is untouched");
    // Nothing else is on the reserve.
    let mut other = wallet::build_from_stake(&chain.state, &rk, &a, Action::SetCompound { on: true }, None, chain.state.height, chain.now).unwrap();
    other.fee_source = FeeSource::Reserve;
    other.sign_spend(&rk).unwrap();
    assert!(chain.state.check_mempool(&other, chain.now).is_err());
}

#[test]
fn a_prover_must_hold_stake() {
    let mut chain = Chain::new();
    let v = chain.state.committee[0].id;
    let opt_in = |c: &Chain| wallet::build_prover_opt_in(&c.state, &faucet(), &faucet_addr(), true, c.state.height, c.now).unwrap();
    assert!(chain.state.check_mempool(&opt_in(&chain), chain.now).is_err(), "a free address is not in the draw");
    let tx = wallet::build_stake(&chain.state, &faucet(), &faucet_addr(), v, consensus::MIN_PROVER_STAKE, chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    let tx = opt_in(&chain);
    chain.commit(vec![tx]).unwrap();
    assert!(chain.state.provers.contains(&faucet_addr()));
}

fn double_sign(chain: &Chain, id: &[u8; 32]) -> DoubleSign {
    let vote = |b: &[u8]| {
        Vote::sign(&chain.state.genesis_hash, VoteKind::Prevote, 5, 0, wok_core::Hash32::of(b), chain.key_of(id)).unwrap()
    };
    DoubleSign { a: vote(b"x"), b: vote(b"y") }
}

/// A member caught voting twice votes on no later block: the epoch ends with the block that
/// carries the evidence.
#[test]
fn a_jailed_member_loses_its_vote_at_once() {
    let mut chain = Chain::with_validators(4, |_| None);
    let bad = chain.state.committee[1].id;
    let block = chain.build(vec![], vec![double_sign(&chain, &bad)]).unwrap();
    assert!(block.header.is_epoch_boundary());
    chain.commit_block(block).unwrap();
    assert_eq!(chain.state.epoch, 1);
    assert!(chain.state.committee.iter().all(|m| m.id != bad));
    assert_eq!(chain.state.committee.len(), 3);
    chain.commit(vec![]).unwrap();
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// Expelling the only validator would end the chain, so a block cannot do it.
#[test]
fn the_last_validator_is_not_expelled() {
    let chain = Chain::new();
    let only = chain.state.committee[0].id;
    assert!(chain.build(vec![], vec![double_sign(&chain, &only)]).is_err());
}

/// The same key may run a validator on two networks; its votes on one are not evidence on the other.
#[test]
fn votes_are_bound_to_their_chain() {
    let chain = Chain::with_validators(4, |_| None);
    let id = chain.state.committee[0].id;
    let other = wok_core::Hash32::of(b"another chain");
    let vote = |b: &[u8]| Vote::sign(&other, VoteKind::Prevote, 5, 0, wok_core::Hash32::of(b), chain.key_of(&id)).unwrap();
    assert!(chain.build(vec![], vec![DoubleSign { a: vote(b"x"), b: vote(b"y") }]).is_err());
}

/// A relay that swaps a signature inside a block gets a body that no longer belongs to the header,
/// rather than a block that looks validly proposed and fails.
#[test]
fn a_block_commits_to_the_signatures_it_carries() {
    let chain = Chain::new();
    let to = addr(&user(1), AddressKind::Direct);
    let tx = build_transfer(&chain.state, &faucet(), &faucet_addr(), &to, Amount::from_wok(1), false, None, 0, chain.now).unwrap();
    let mut block = chain.build(vec![tx], vec![]).unwrap();
    assert!(block.body_matches_header());
    block.txs[0].spend_sig[0] ^= 1;
    assert!(!block.body_matches_header());
}

/// Everything that tells one chain from another, or one rule set from another, is in the root.
#[test]
fn the_globals_root_covers_the_identity_of_the_chain() {
    let chain = Chain::new();
    let root = chain.state.globals_root();
    let changed = |f: &dyn Fn(&mut ChainState)| {
        let mut st = chain.state.clone();
        f(&mut st);
        st.globals_root() != root
    };
    assert!(changed(&|s| s.protocol += 1));
    assert!(changed(&|s| s.protocol_since_ms += 1));
    assert!(changed(&|s| s.network ^= 1));
    assert!(changed(&|s| s.genesis_hash.0[0] ^= 1));
    assert!(changed(&|s| s.fees_paid.0 += 1));
    assert!(changed(&|s| s.commission_bps += 1));
    assert!(changed(&|s| s.registrar = Some(faucet_addr())));
    assert!(changed(&|s| s.admitted.insert([1; 32]).then_some(()).unwrap()));
}

#[test]
fn the_address_index_matches_a_full_scan() {
    let mut chain = Chain::new();
    for i in 0..5 {
        chain.send(&faucet(), addr(&user(40 + i % 2), AddressKind::Direct), Amount::from_wok(10), false).unwrap();
    }
    let back = ChainState::decode(&bincode::serialize(&chain.state).unwrap()).unwrap();
    let plain: ChainState = bincode::deserialize(&bincode::serialize(&chain.state).unwrap()).unwrap();
    for a in [faucet_addr(), addr(&user(40), AddressKind::Direct), addr(&user(41), AddressKind::Direct), addr(&user(42), AddressKind::Direct)] {
        let ops = |s: &ChainState| s.utxos_of(&a).iter().map(|u| u.outpoint).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ops(&chain.state), ops(&plain), "kept in step");
        assert_eq!(ops(&back), ops(&plain), "rebuilt on load");
    }
}

/// Only a Delegate or a Policy carries an action. A stray action on a Transfer, Reclaim or Rotate
/// is refused at validation, not accepted and then failed (or half-applied) when applied.
#[test]
fn a_transfer_a_reclaim_and_a_rotation_carry_no_action() {
    let mut chain = Chain::new();
    let to = addr(&user(70), AddressKind::Direct);
    let tx = build_transfer(&chain.state, &faucet(), &faucet_addr(), &to, Amount::from_wok(50), false, None, chain.state.height, chain.now).unwrap();
    let mut stray = tx.clone();
    stray.action = Some(Action::SetCompound { on: false });
    stray.sign_spend(&faucet()).unwrap();
    let utxos = chain.state.utxos.len();
    let supply = chain.state.supply_now();
    assert!(chain.state.validate(&stray, chain.state.height + 1, chain.now).is_err(), "a transfer carries no action");
    assert!(chain.state.check_mempool(&stray, chain.now).is_err(), "the mempool refuses it too");
    assert!(chain.state.apply_validated(&stray, chain.state.height + 1, chain.now).is_err());
    assert_eq!(chain.state.utxos.len(), utxos, "a refused transaction leaves the state untouched");
    assert_eq!(chain.state.supply_now(), supply);
    assert!(chain.state.stakes.get(&faucet_addr()).is_none(), "no counter was raised for a transfer");

    // A reclaim and a rotation, with a stray action, are refused the same way.
    let esc = addr(&user(71), AddressKind::Escrow);
    chain.send(&faucet(), esc, Amount::from_wok(6_000), true).unwrap();
    let op = chain.state.utxos.values().find(|u| u.output.address == esc).unwrap().outpoint;
    let mut reclaim = wallet::build_reclaim(&chain.state, &faucet(), &faucet_addr(), &[op], chain.state.height, chain.now).unwrap();
    reclaim.action = Some(Action::SetCompound { on: false });
    reclaim.sign_recovery(&faucet()).unwrap();
    assert!(chain.state.validate(&reclaim, chain.state.height + 1, chain.now).is_err(), "a reclaim carries no action");
    let fresh = addr(&user(72), AddressKind::Direct);
    let mut rot = wallet::build_rotate(&chain.state, &faucet(), &faucet_addr(), &fresh, chain.state.height, chain.now).unwrap().remove(0);
    rot.action = Some(Action::SetCompound { on: false });
    rot.sign_recovery(&faucet()).unwrap();
    assert!(chain.state.validate(&rot, chain.state.height + 1, chain.now).is_err(), "a rotation carries no action");
}

/// "Restaking off" is a preference on a stake record, not a reason to keep an empty one for good.
#[test]
fn an_empty_stake_record_is_dropped_even_if_restaking_was_off() {
    let mut chain = Chain::with_validators(4, |_| None);
    let who = user(64);
    let a = addr(&who, AddressKind::Direct);
    chain.send(&faucet(), a, Amount::from_wok(500), false).unwrap();
    let v = *chain.state.validators.keys().next().unwrap();
    let tx = wallet::build_stake(&chain.state, &who, &a, v, Amount::from_wok(100), chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    let tx = wallet::build_set_compound(&chain.state, &who, &a, false, chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert!(!chain.state.stakes[&a].compound());
    let tx = wallet::build_unstake(&chain.state, &who, &a, v, chain.state.height, chain.now).unwrap();
    chain.commit(vec![tx]).unwrap();
    assert!(chain.state.stakes.contains_key(&a), "the unbonding entry is still a record");
    chain.now += UNBONDING_SECS * 1_000 + 1_000;
    chain.commit(vec![]).unwrap();
    assert!(!chain.state.stakes.contains_key(&a), "the record has nothing left in it, so it goes");
    assert!(chain.state.balance(&a).0 >= Amount::from_wok(100), "the money came back liquid");
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// `Untrust` names an address of this network, like `Trust` does.
#[test]
fn untrust_names_an_address_of_this_network_only() {
    let chain = Chain::new();
    let other = Address::from_hash(AddressKind::Direct, [7; 32], wok_core::NETWORK_TEST);
    let tx = wallet::build_untrust(&chain.state, &faucet(), &faucet_addr(), &other, chain.state.height, chain.now).unwrap();
    assert!(chain.state.validate(&tx, chain.state.height + 1, chain.now).is_err());
    let here = addr(&user(80), AddressKind::Direct);
    let tx = wallet::build_untrust(&chain.state, &faucet(), &faucet_addr(), &here, chain.state.height, chain.now).unwrap();
    assert!(chain.state.validate(&tx, chain.state.height + 1, chain.now).is_ok());
}

/// A payment to the sender's own address is change for consensus: no threshold check, fee on
/// size only. The wallet's builder prices and allows it the same way (consolidation relies on it).
#[test]
fn a_self_send_is_change_for_the_wallet_too() {
    let mut chain = Chain::new();
    let from = faucet_addr();
    let amount = Amount::from_wok(100_000);
    let before = chain.state.balance(&from).0;
    let tx = wallet::build_transfer(&chain.state, &faucet(), &from, &from, amount, false, None, chain.state.height, chain.now).unwrap();
    assert_eq!(tx.fee, consensus::MIN_FEE, "a self-send is charged on size only");
    chain.commit(vec![tx]).unwrap();
    assert_eq!(chain.state.balance(&from).0, Amount(before.0 - consensus::MIN_FEE.0), "the coins stay, only the fee leaves");
}

/// Consolidation: many small outputs at one address become one, at the minimum fee.
#[test]
fn consolidation_merges_an_addresses_coins_back_into_one() {
    let mut chain = Chain::new();
    let k = user(70);
    let a = addr(&k, AddressKind::Direct);
    for _ in 0..5 {
        chain.send(&faucet(), a, Amount::from_wok(10), false).unwrap();
    }
    assert_eq!(chain.state.utxos_of(&a).len(), 5);
    let before = chain.state.balance(&a).0;
    let txs = wallet::build_consolidate(&chain.state, &k, &a, chain.state.height, chain.now).unwrap();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].fee, consensus::MIN_FEE);
    chain.commit(txs).unwrap();
    assert_eq!(chain.state.utxos_of(&a).len(), 1, "five coins, one output");
    assert_eq!(chain.state.balance(&a).0, Amount(before.0 - consensus::MIN_FEE.0));
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}
