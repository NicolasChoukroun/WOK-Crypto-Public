//! Regression tests for the pre-genesis audit of 20 December 2026 (WOK-05, WOK-06, WOK-14,
//! WOK-16, WOK-18). Each one is the proof of concept of the report, now asserting rejection.

use wok_core::block::{apply_block, header_for, leader, Attestation, Block, QuorumCertificate, Vote, VoteKind};
use wok_core::genesis::{self, GenesisAllocation, GenesisSpec, GenesisValidator, Vesting};
use wok_core::keys::{IdentityKey, WalletKeys};
use wok_core::tx::{Action, Input, Output, StakeAction};
use wok_core::wallet::{self, build_transfer};
use wok_core::{Address, AddressKind, Amount, Error, Tx, TxKind, NETWORK_DEV, UNIT};

const DAY: u64 = 86_400_000;

fn faucet() -> WalletKeys {
    WalletKeys::from_seeds([0xA5; 32], [0xA6; 32])
}
fn faucet_addr() -> Address {
    faucet().address(NETWORK_DEV, AddressKind::Direct)
}
fn user(n: u8) -> WalletKeys {
    WalletKeys::from_seeds([n; 32], [n.wrapping_add(100); 32])
}
fn addr(k: &WalletKeys, kind: AddressKind) -> Address {
    k.address(NETWORK_DEV, kind)
}

struct Chain {
    state: wok_core::state::ChainState,
    now: u64,
    ids: Vec<IdentityKey>,
}

impl Chain {
    fn with_validators(n: u8) -> Self {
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
                entity: None,
                locked_until_ms: None,
            })
            .collect();
        let (_, state) = genesis::build(&spec).unwrap();
        Chain { state, now: spec.timestamp_ms + 60_000, ids }
    }

    fn key_of(&self, id: &[u8; 32]) -> &IdentityKey {
        self.ids.iter().find(|k| &k.id() == id).expect("known validator")
    }

    fn commit(&mut self, txs: Vec<Tx>) -> wok_core::Result<()> {
        let st = &self.state;
        let l = leader(st.epoch_seed, st.height + 1, 0, &st.committee).unwrap().id;
        let header = header_for(st, &txs, &[], l, 0, self.now)?;
        let mut block = Block { header, txs, evidence: vec![], qc: None };
        let digest = block.hash();
        let h = block.header.height;
        let signers: Vec<Attestation> = self
            .state
            .committee
            .iter()
            .map(|m| {
                let v = Vote::sign(&self.state.genesis_hash, VoteKind::Precommit, h, 0, digest, self.key_of(&m.id)).unwrap();
                Attestation { validator: m.id, signature: v.signature }
            })
            .collect();
        block.qc = Some(QuorumCertificate { height: h, round: 0, block: digest, signers });
        apply_block(&mut self.state, &block, self.now)?;
        self.now += 2_000;
        Ok(())
    }
}

fn founder_chain() -> (Chain, WalletKeys, Address, [u8; 32]) {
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
    let v = state.committee[0].id;
    (Chain { state, now: spec.timestamp_ms + 60_000, ids: vec![IdentityKey::from_seed([0x07; 32])] }, founder, fa, v)
}

/// WOK-05: the founder's locked delegation cannot be turned into spendable coins through a
/// stake-paid fee. Neither a huge fee nor the minimum one can come out of locked stake.
#[test]
fn a_stake_paid_fee_cannot_touch_a_vesting_lock() {
    let (chain, founder, fa, _v) = founder_chain();
    // The wallet's own attempt to turn restaking off: paid from stake, minimum fee. It would
    // leave the locked delegation below its locked amount, so it is refused.
    let built = wallet::build_set_compound(&chain.state, &founder, &fa, false, chain.state.height, chain.now).unwrap();
    assert!(matches!(built.action, Some(Action::FromStake { .. })), "nothing liquid: paid from stake");
    assert!(chain.state.check_mempool(&built, chain.now).is_err(), "the fee may not come out of locked stake");
    // A copied POC-A: the same settings change with a fee of 30 000 WOK. It must be refused as
    // over the consensus fee cap (and would also be refused as touching the lock).
    let mut huge = built.clone();
    huge.fee = Amount::from_wok(30_000);
    huge.spend_sig.clear();
    huge.recovery_sig = None;
    huge.sign_spend(&founder).unwrap();
    let err = chain.state.check_mempool(&huge, chain.now).unwrap_err();
    assert!(matches!(err, Error::FeeTooHigh), "unexpected: {err}");
    // Even a fee right under the cap cannot eat the locked part.
    let mut small = built;
    small.fee = Amount(consensus_fee_floor(&small));
    small.spend_sig.clear();
    small.recovery_sig = None;
    small.sign_spend(&founder).unwrap();
    let err = chain.state.check_mempool(&small, chain.now).unwrap_err();
    assert!(err.to_string().contains("vesting"), "unexpected: {err}");
}

fn consensus_fee_floor(tx: &Tx) -> u64 {
    wok_core::consensus::fee_for(Amount::ZERO, tx.size(), false).0
}

/// WOK-06: POC-B. A 1 WOK payment carrying a 600 M WOK fee is refused; the daily caps' promise
/// is not bypassed by declaring the balance a fee.
#[test]
fn an_unbounded_fee_is_refused() {
    let chain = Chain::with_validators(1);
    let spend_only = WalletKeys::spend_only([0xA5; 32], faucet().public().recovery_pk);
    let u = chain.state.utxos.values().find(|u| u.output.address == faucet_addr() && u.output.release == wok_core::Release::Immediate).unwrap();
    let to = addr(&user(9), AddressKind::Direct);
    let mut tx = Tx::new(TxKind::Transfer, NETWORK_DEV);
    tx.genesis = chain.state.genesis_hash;
    tx.inputs.push(Input::new(u.outpoint.txid, u.outpoint.index));
    tx.outputs.push(Output::immediate(to, Amount::from_wok(1)));
    tx.outputs.push(Output::immediate(faucet_addr(), Amount(u.output.amount.0 - Amount::from_wok(1).0)));
    tx.fee = Amount::from_wok(600_000_000);
    tx.sign_spend(&spend_only).unwrap();
    let err = chain.state.check_mempool(&tx, chain.now).unwrap_err();
    assert!(matches!(err, Error::FeeTooHigh), "unexpected: {err}");
    // The fee the wallet computes passes, and a modest bump within the cap passes too.
    let ok = build_transfer(&chain.state, &faucet(), &faucet_addr(), &to, Amount::from_wok(1), false, None, 0, chain.now).unwrap();
    chain.state.check_mempool(&ok, chain.now).unwrap();
    let min = ok.fee.0;
    let mut bump = ok.clone();
    bump.fee = Amount(min + min * 10);
    bump.spend_sig.clear();
    bump.recovery_sig = None;
    bump.outputs.last_mut().unwrap().amount.0 -= min * 10;
    bump.sign_spend(&faucet()).unwrap();
    chain.state.check_mempool(&bump, chain.now).unwrap();
}

/// WOK-14: POC-D. The last eligible validator cannot unstake its bond: the chain would have no
/// committee for the next epoch and halt for good.
#[test]
fn the_last_eligible_validator_cannot_unstake_itself_out_of_existence() {
    let mut chain = Chain::with_validators(4);
    // Three of the four operators withdraw their whole bond: allowed, three validators remain.
    let operators: Vec<([u8; 32], WalletKeys, Address)> = chain
        .state
        .validators
        .values()
        .map(|v| {
            let keys = (200u8..204).map(user).find(|k| addr(k, AddressKind::Direct) == v.reward_address).expect("operator key");
            (v.id, keys, v.reward_address)
        })
        .collect();
    assert_eq!(operators.len(), 4);
    for (i, (id, keys, reward)) in operators.iter().enumerate() {
        let tx = wallet::build_unstake(&chain.state, keys, reward, *id, chain.state.height, chain.now).unwrap();
        if i < 3 {
            chain.commit(vec![tx]).unwrap_or_else(|e| panic!("unstake {i}: {e}"));
        } else {
            // The fourth would leave no eligible validator.
            let err = chain.state.check_mempool(&tx, chain.now).unwrap_err();
            assert!(err.to_string().contains("last eligible validator"), "unexpected: {err}");
        }
    }
    assert_eq!(chain.state.eligible().len(), 1);
}

/// WOK-16: POC-C. The reserve does not pay to freeze an address that holds nothing.
#[test]
fn an_inputless_freeze_of_an_empty_address_is_refused() {
    let mut chain = Chain::with_validators(4);
    // Fund the reserve first (escrowed fees pay 5 % into it), as the POC did.
    let merchant = addr(&user(3), AddressKind::Escrow);
    for _ in 0..4 {
        let tx = build_transfer(&chain.state, &faucet(), &faucet_addr(), &merchant, Amount::from_wok(5_000), true, None, 0, chain.now).unwrap();
        chain.commit(vec![tx]).unwrap();
    }
    assert!(chain.state.reserve > Amount::ZERO);
    let empty = user(90);
    let ea = addr(&empty, AddressKind::Direct);
    let freeze = wallet::build_freeze_presigned(NETWORK_DEV, chain.state.genesis_hash, &empty, &ea).unwrap();
    let err = chain.state.check_mempool(&freeze, chain.now).unwrap_err();
    assert!(matches!(err, Error::ReserveRefused(_)), "unexpected: {err}");
    // An address holding coins is still frozen by the reserve. (The faucet is past its 24 h
    // window after the four escrowed payments, so move the clock past it first.)
    chain.now += DAY + 2_000;
    let funded = user(91);
    let fa = addr(&funded, AddressKind::Direct);
    let pay = build_transfer(&chain.state, &faucet(), &faucet_addr(), &fa, Amount::from_wok(10), false, None, 0, chain.now).unwrap();
    chain.commit(vec![pay]).unwrap();
    let ok = wallet::build_freeze_presigned(NETWORK_DEV, chain.state.genesis_hash, &funded, &fa).unwrap();
    chain.state.check_mempool(&ok, chain.now).unwrap();
}

/// WOK-18: a stolen spend key cannot stake past the daily cap; the owner holding the recovery
/// key can (the wallet's staking builders co-sign when it is available).
#[test]
fn staking_without_the_recovery_key_is_bounded_by_the_daily_cap() {
    let mut chain = Chain::with_validators(1);
    let v = chain.state.committee[0].id;
    let spend_only = WalletKeys::spend_only([0xA5; 32], faucet().public().recovery_pk);
    // 15 000 WOK fits inside the faucet's 20 000 WOK rolling cap: allowed, and counted.
    let first = wallet::build_stake(&chain.state, &spend_only, &faucet_addr(), v, Amount::from_wok(15_000), chain.state.height, chain.now).unwrap();
    chain.commit(vec![first]).unwrap();
    // A second stolen-key stake of 15 000 WOK would pass the remaining 5 000 WOK of the cap.
    let second = wallet::build_stake(&chain.state, &spend_only, &faucet_addr(), v, Amount::from_wok(15_000), chain.state.height, chain.now).unwrap();
    assert_eq!(chain.state.check_mempool(&second, chain.now).unwrap_err(), Error::GlobalCap);
    // With the recovery key (the owner's deliberate act) the same stake goes through.
    let owned = wallet::build_stake(&chain.state, &faucet(), &faucet_addr(), v, Amount::from_wok(15_000), chain.state.height, chain.now).unwrap();
    assert!(owned.recovery_sig.is_some(), "staking builders co-sign with the recovery key");
    chain.commit(vec![owned]).unwrap();
    assert_eq!(chain.state.supply_now(), chain.state.total_supply);
}

/// The stake-paid action type is flat: an `Action` can no longer contain another `Action`, so a
/// hostile frame has no recursion to exhaust the decoder's stack with (WOK-01).
#[test]
fn actions_cannot_nest() {
    let inner = StakeAction::SetCompound { on: false };
    let action = Action::FromStake { address: faucet_addr(), nonce: 0, fee_from: [0; 32], action: inner };
    let bytes = bincode::serialize(&action).unwrap();
    // Decoding a maximal run of bytes shaped like a chain of nested FromStake markers cannot
    // recurse: the inner action is a flat enum, so trailing bytes simply fail to decode.
    let nested: Vec<u8> = std::iter::repeat([0x0du8, 0, 0, 0]).take(1_000_000).flatten().collect();
    // Returns (an error, most likely) instead of recursing without bound.
    let _ = bincode::deserialize::<Action>(&nested);
    let back: Action = bincode::deserialize(&bytes).unwrap();
    assert_eq!(back, action);
}
