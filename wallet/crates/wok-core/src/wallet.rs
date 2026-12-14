//! Wallet-side transaction building. Everything here is ordinary chain logic signed with keys that
//! only exist in memory after unlock; nothing about policy is decided here, the state decides.
//!
//! Spends that the chain requires a recovery co-signature for (a frozen address, or a spend inside
//! the 48 h after a policy change) are signed with both keys when `keys` carries the recovery key,
//! and refused with a clear error when it does not.

use crate::address::Address;
use crate::amount::Amount;
use crate::consensus::{self, COOLOFF_SECS};
use crate::error::{Error, Result};
use crate::keys::WalletKeys;
use crate::state::{ChainState, OutPoint, Utxo};
use crate::tx::{Action, FeeSource, Input, Output, Tx, TxKind};

/// Everything the confirmation screen must show before a signature exists (§5.4).
pub fn quote(
    state: &ChainState,
    from: &Address,
    to: &Address,
    amount: Amount,
    escrow: bool,
    memo_len: usize,
    now_ms: u64,
) -> consensus::FeeQuote {
    let estimate = 4_600 + memo_len;
    let base = consensus::fee_for(amount, estimate, false);
    let fee = consensus::fee_for(amount, estimate, escrow);
    let mut policy = state.policy(from);
    policy.roll(now_ms);
    let remaining_dest = policy.remaining_destination(to, now_ms);
    let destination_trusted = policy.destination_trusted(to, now_ms);
    let premium = Amount(fee.0.saturating_sub(base.0));
    consensus::FeeQuote {
        fee,
        escrow_premium: if escrow { premium } else { Amount::ZERO },
        total: Amount(amount.0 + fee.0),
        threshold: state.escrow_threshold,
        escrowed: escrow,
        destination_trusted,
        remaining_daily: policy.remaining_global(now_ms),
        remaining_destination: remaining_dest,
    }
}

/// True when the chain will demand a recovery co-signature on an ordinary spend from `from`.
pub fn needs_recovery(state: &ChainState, from: &Address, now_ms: u64) -> bool {
    let p = state.policy(from);
    p.frozen || (p.policy_change_ms != 0 && now_ms.saturating_sub(p.policy_change_ms) < COOLOFF_SECS * 1_000)
}

fn spendable(state: &ChainState, from: &Address, now_ms: u64) -> Vec<Utxo> {
    let mut list: Vec<Utxo> = state
        .utxos_of(from)
        .into_iter()
        .filter(|u| u.output.release.spendable_at(now_ms))
        .cloned()
        .collect();
    list.sort_by(|a, b| b.output.amount.cmp(&a.output.amount));
    list
}

fn pick_inputs(state: &ChainState, from: &Address, need: Amount, now_ms: u64) -> Result<Vec<Utxo>> {
    let mut sum = 0u64;
    let mut picked = Vec::new();
    for utxo in spendable(state, from, now_ms) {
        if sum >= need.0 {
            break;
        }
        sum += utxo.output.amount.0;
        picked.push(utxo);
    }
    if sum < need.0 {
        return Err(Error::InsufficientInputs);
    }
    Ok(picked)
}

fn add_inputs(tx: &mut Tx, inputs: &[Utxo]) {
    for u in inputs {
        tx.inputs.push(Input::new(u.outpoint.txid, u.outpoint.index, 0));
    }
}

fn input_sum(state: &ChainState, tx: &Tx) -> u64 {
    tx.inputs
        .iter()
        .filter_map(|i| state.utxos.get(&OutPoint { txid: i.prev_tx, index: i.index }))
        .map(|u| u.output.amount.0)
        .sum()
}

/// Sign an ordinary spend: spend key, plus the recovery key when the chain requires it.
fn sign_ordinary(state: &ChainState, tx: &mut Tx, keys: &WalletKeys, from: &Address, now_ms: u64) -> Result<()> {
    if needs_recovery(state, from, now_ms) {
        if !keys.has_recovery() {
            return Err(Error::KeyFrozen);
        }
        tx.sign_both(keys)
    } else {
        tx.sign_spend(keys)
    }
}

/// Grow the fee until it covers the real size (up to three passes).
fn settle_fee(
    state: &ChainState,
    tx: &mut Tx,
    from: &Address,
    fee_base: Amount,
    extra_need: Amount,
    escrowed: bool,
    now_ms: u64,
) -> Result<()> {
    let mut fee = consensus::fee_for(fee_base, 4_600, escrowed);
    for _ in 0..4 {
        let chosen = pick_inputs(state, from, Amount(extra_need.0 + fee.0), now_ms)?;
        tx.inputs.clear();
        add_inputs(tx, &chosen);
        tx.pad_for_size();
        tx.fee = fee;
        let next = consensus::fee_for(fee_base, tx.size() + 2_420, escrowed);
        if next <= fee {
            break;
        }
        fee = next;
    }
    tx.fee = fee;
    for i in &mut tx.inputs {
        i.spend_sig.clear();
    }
    Ok(())
}

/// A transfer. Change is not listed: the state derives it deterministically to the sender.
pub fn build_transfer(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    to: &Address,
    amount: Amount,
    escrow: bool,
    memo: Option<Vec<u8>>,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    build_transfer_inner(state, keys, from, to, amount, escrow, memo, None, height, now_ms)
}

/// A transfer whose memo is sealed to the payee's payment code: `crate::memo::encrypt` produces
/// the ciphertext and the KEM blob, and only the payee's phrase opens it.
#[allow(clippy::too_many_arguments)]
pub fn build_transfer_with_code(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    to: &Address,
    amount: Amount,
    escrow: bool,
    text: &[u8],
    code: &crate::memo::PaymentCode,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    if code.address != *to {
        return Err(Error::Invalid("the payment code is for a different address".into()));
    }
    let (kem, sealed) = crate::memo::encrypt(code, text)?;
    build_transfer_inner(state, keys, from, to, amount, escrow, Some(sealed), Some(kem), height, now_ms)
}

#[allow(clippy::too_many_arguments)]
fn build_transfer_inner(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    to: &Address,
    amount: Amount,
    escrow: bool,
    memo: Option<Vec<u8>>,
    memo_kem: Option<Vec<u8>>,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    if amount == Amount::ZERO {
        return Err(Error::Invalid("amount must be positive".into()));
    }
    if to.network != state.network {
        return Err(Error::UnknownNetwork(to.network));
    }
    if let Some(m) = &memo {
        if m.len() > consensus::MAX_MEMO_BYTES {
            return Err(Error::Invalid("memo is limited to 64 bytes".into()));
        }
    }
    if escrow && to.kind == crate::AddressKind::Direct {
        return Err(Error::EscrowToDirect);
    }
    if !escrow && amount > state.escrow_threshold && !state.policy(from).destination_trusted(to, now_ms) {
        // Above the threshold, an untrusted payee must go through escrow, and only an Escrow
        // address may receive it. A trusted payee is paid immediately, whatever its type.
        return Err(match to.kind {
            crate::AddressKind::Direct => Error::DirectAboveThreshold,
            crate::AddressKind::Escrow => Error::PayeeCoolOff,
        });
    }
    let mut tx = Tx::new(TxKind::Transfer, state.network);
    tx.valid_until_height = height + 120;
    let mut out = if escrow { Output::escrowed(*to, amount, *from) } else { Output::immediate(*to, amount) };
    out.memo = memo;
    out.memo_kem = memo_kem;
    tx.outputs.push(out);
    settle_fee(state, &mut tx, from, amount, amount, escrow, now_ms)?;
    // Write the change explicitly. The chain would derive the same amount, but a transaction that
    // names its change is one a wallet can re-sign with a higher fee later (`bump_fee`); with the
    // change implicit there is nothing to take the difference from.
    let inputs = input_sum(state, &tx);
    let rest = inputs.saturating_sub(amount.0 + tx.fee.0);
    if rest > 0 {
        tx.outputs.push(Output::immediate(*from, Amount(rest)));
        // The extra output grew the transaction; pay for its bytes out of the change.
        let size_fee = consensus::fee_for(amount, tx.size() + 2_420, escrow);
        if size_fee > tx.fee {
            let diff = size_fee.0 - tx.fee.0;
            if diff >= rest {
                // Not worth carrying dust change: drop it and let the chain keep the remainder.
                tx.outputs.pop();
            } else {
                tx.fee = size_fee;
                if let Some(c) = tx.outputs.last_mut() {
                    c.amount = Amount(rest - diff);
                }
            }
        }
    }
    sign_ordinary(state, &mut tx, keys, from, now_ms)?;
    Ok(tx)
}

/// Re-sign a pending transfer with a higher fee, taking the difference from its change output.
///
/// The output set is otherwise unchanged, so the payee is not affected and the payment still does
/// what the user asked. A transaction with no change output is refused: reducing the payee's
/// amount is a different payment, and the wallet must not make it silently.
pub fn bump_fee(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    original: &Tx,
    extra: Amount,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    if extra == Amount::ZERO {
        return Err(Error::Invalid("a fee bump needs a positive amount".into()));
    }
    let mut tx = original.clone();
    tx.valid_until_height = height + 120;
    tx.inputs.iter_mut().for_each(|i| {
        i.spend_sig.clear();
        i.recovery_sig = None;
    });
    let change = tx
        .outputs
        .iter_mut()
        .find(|o| &o.address == from && matches!(o.release, crate::tx::Release::Immediate))
        .ok_or_else(|| Error::Invalid("this payment has no change output to raise the fee from".into()))?;
    if change.amount.0 <= extra.0 {
        return Err(Error::InsufficientInputs);
    }
    change.amount = Amount(change.amount.0 - extra.0);
    tx.fee = tx.fee.checked_add(extra)?;
    // A bumped tx must still pay at least the minimum for its new size and fee base.
    let paid: u64 = tx.outputs.iter().filter(|o| &o.address != from).map(|o| o.amount.0).sum();
    let min = consensus::fee_for(Amount(paid), tx.size(), tx.escrowed());
    if tx.fee < min {
        return Err(Error::FeeTooLow);
    }
    sign_ordinary(state, &mut tx, keys, from, now_ms)?;
    Ok(tx)
}

/// Take an escrowed payment back before it unlocks. Signed with the recovery key of the original
/// sender, and it freezes that address: this is the response to a compromised spend key.
pub fn build_reclaim(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    escrow: &[OutPoint],
    height: u64,
    _now_ms: u64,
) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Reclaim, state.network);
    tx.valid_until_height = height + 120;
    let mut total = 0u64;
    for op in escrow {
        let utxo = state.utxos.get(op).ok_or(Error::UtxoNotFound(0))?;
        if utxo.output.from != Some(*from) {
            return Err(Error::Invalid("this escrow was not sent by this address".into()));
        }
        total += utxo.output.amount.0;
        tx.inputs.push(Input::new(op.txid, op.index, 0));
    }
    tx.outputs.push(Output::immediate(*from, Amount(total)));
    tx.pad_for_size();
    let fee = consensus::fee_for(Amount::ZERO, tx.size() + 2_420, false);
    if total <= fee.0 {
        return Err(Error::InsufficientInputs);
    }
    tx.fee = fee;
    tx.outputs[0].amount = Amount(total - fee.0);
    for i in &mut tx.inputs {
        i.spend_sig.clear();
    }
    tx.sign_recovery_all(keys)?;
    Ok(tx)
}

/// Move every spendable output of an address to a fresh one, signed with the recovery key alone.
/// Escrowed outputs that have not unlocked stay where they are: they can still be reclaimed.
pub fn build_rotate(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    to: &Address,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let utxos = spendable(state, from, now_ms);
    if utxos.is_empty() {
        return Err(Error::InsufficientInputs);
    }
    if to == from {
        return Err(Error::Invalid("rotate to a fresh address".into()));
    }
    let total: u64 = utxos.iter().map(|u| u.output.amount.0).sum();
    let mut tx = Tx::new(TxKind::Rotate, state.network);
    tx.valid_until_height = height + 120;
    add_inputs(&mut tx, &utxos);
    tx.outputs.push(Output::immediate(*to, Amount(total)));
    tx.pad_for_size();
    let fee = consensus::fee_for(Amount::ZERO, tx.size() + 2_420 * tx.inputs.len(), false);
    if total <= fee.0 {
        return Err(Error::InsufficientInputs);
    }
    tx.fee = fee;
    tx.outputs[0].amount = Amount(total - fee.0);
    for i in &mut tx.inputs {
        i.spend_sig.clear();
    }
    tx.sign_recovery_all(keys)?;
    Ok(tx)
}

fn policy_tx(state: &ChainState, keys: &WalletKeys, from: &Address, action: Action, height: u64, now_ms: u64) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Policy, state.network);
    tx.valid_until_height = height + 120;
    tx.action = Some(action);
    settle_fee(state, &mut tx, from, Amount::ZERO, Amount::ZERO, false, now_ms)?;
    tx.sign_recovery_all(keys)?;
    Ok(tx)
}

pub fn build_trust(state: &ChainState, keys: &WalletKeys, from: &Address, payee: &Address, daily_cap: Amount, height: u64, now_ms: u64) -> Result<Tx> {
    policy_tx(state, keys, from, Action::Trust { address: *payee, daily_cap }, height, now_ms)
}

pub fn build_untrust(state: &ChainState, keys: &WalletKeys, from: &Address, payee: &Address, height: u64, now_ms: u64) -> Result<Tx> {
    policy_tx(state, keys, from, Action::Untrust { address: *payee }, height, now_ms)
}

pub fn build_global_cap(state: &ChainState, keys: &WalletKeys, from: &Address, cap: Amount, height: u64, now_ms: u64) -> Result<Tx> {
    policy_tx(state, keys, from, Action::SetGlobalCap { amount: cap }, height, now_ms)
}

/// Trust one of your own addresses with no cool-off. `own_keys` must hold the *recovery* key of
/// the target address: the chain checks that signature as proof of common ownership.
pub fn build_trust_self(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    own_keys: &WalletKeys,
    own: &Address,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Policy, state.network);
    tx.valid_until_height = height + 120;
    let own_ref = {
        // The proof key must be in `keys[]` before the txid is fixed.
        tx.keys.push(keys.public());
        tx.ensure_key(own_keys)?
    };
    tx.action = Some(Action::TrustSelf { address: *own, key_ref: own_ref, sig: vec![0u8; 2420] });
    settle_fee(state, &mut tx, from, Amount::ZERO, Amount::ZERO, false, now_ms)?;
    if let Some(Action::TrustSelf { sig, .. }) = &mut tx.action {
        sig.clear();
    }
    tx.sign_recovery_all(keys)?;
    tx.sign_action(own_keys)?;
    Ok(tx)
}

/// A pre-signed freeze for a watchtower: no inputs, fee from the reserve, recovery signature
/// inside the action. Valid at any height (no expiry) and refused once the address is frozen.
pub fn build_freeze_presigned(network: u8, keys: &WalletKeys, address: &Address) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Policy, network);
    let key_ref = tx.ensure_key(keys)?;
    tx.action = Some(Action::Freeze { address: *address, key_ref, sig: vec![0u8; 2420] });
    tx.fee_source = FeeSource::Reserve;
    let size = tx.size();
    tx.fee = consensus::fee_for(Amount::ZERO, size, false);
    if let Some(Action::Freeze { sig, .. }) = &mut tx.action {
        sig.clear();
    }
    tx.sign_action(keys)?;
    Ok(tx)
}

fn delegate_tx(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    action: Action,
    stake: Amount,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Delegate, state.network);
    tx.valid_until_height = height + 120;
    tx.action = Some(action);
    settle_fee(state, &mut tx, from, stake, stake, false, now_ms)?;
    // Return everything above stake + fee as explicit change, so exactly `stake` is bonded.
    let inputs = input_sum(state, &tx);
    let change = inputs.saturating_sub(stake.0 + tx.fee.0);
    if change > 0 {
        tx.outputs.push(Output::immediate(*from, Amount(change)));
        let size = tx.size() + 2_420;
        let fee = consensus::fee_for(stake, size, false);
        if fee > tx.fee {
            let extra = fee.0 - tx.fee.0;
            if change <= extra {
                return Err(Error::InsufficientInputs);
            }
            tx.fee = fee;
            tx.outputs[0].amount = Amount(change - extra);
        }
    }
    sign_ordinary(state, &mut tx, keys, from, now_ms)?;
    Ok(tx)
}

pub fn build_stake(state: &ChainState, keys: &WalletKeys, from: &Address, validator: [u8; 32], amount: Amount, height: u64, now_ms: u64) -> Result<Tx> {
    if amount == Amount::ZERO {
        return Err(Error::Invalid("amount must be positive".into()));
    }
    delegate_tx(state, keys, from, Action::Stake { validator }, amount, height, now_ms)
}

/// Register this node's identity as a validator with `bond` of self-stake.
pub fn build_register(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    validator_pubkey: Vec<u8>,
    reward: Address,
    bond: Amount,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    if bond < consensus::MIN_VALIDATOR_BOND {
        return Err(Error::Invalid(format!("a validator needs at least {}", consensus::MIN_VALIDATOR_BOND)));
    }
    delegate_tx(state, keys, from, Action::Register { pubkey: validator_pubkey, reward }, bond, height, now_ms)
}

pub fn build_unstake(state: &ChainState, keys: &WalletKeys, from: &Address, validator: [u8; 32], height: u64, now_ms: u64) -> Result<Tx> {
    staking_tx(state, keys, from, Action::Unstake { validator }, Some(validator), height, now_ms)
}

/// A staking action that pays its fee from liquid coins when the address has them, and
/// otherwise from its stake (`Action::FromStake`), so an address whose coins are all bonded can
/// still unstake or change its settings.
fn staking_tx(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    action: Action,
    fee_from: Option<[u8; 32]>,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let liquid = spendable_total(state, from, now_ms);
    // A 1.3 wallet writes protocol 5 transactions, which the mempool accepts before the fork
    // block; the fork block is the first one that applies them. With liquid WOK the ordinary
    // form pays the fee; with none the stake-paid form is the only way out.
    if liquid >= consensus::fee_for(Amount::ZERO, 12_000, false) {
        return delegate_tx(state, keys, from, action, Amount::ZERO, height, now_ms);
    }
    build_from_stake(state, keys, from, action, fee_from, height, now_ms)
}

/// The stake-paid form of a staking action. `fee_from` defaults to the largest delegation.
pub fn build_from_stake(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    action: Action,
    fee_from: Option<[u8; 32]>,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let rec = state.stakes.get(from).ok_or(Error::InsufficientInputs)?;
    let fee_from = match fee_from {
        Some(v) => v,
        None => {
            // Largest delegation first, but never one whose fee would leave an operator's own
            // self-bond just below the minimum: prefer another delegation when one exists.
            let est = consensus::fee_for(Amount::ZERO, 12_000, false).0;
            let mut candidates: Vec<([u8; 32], u64)> = rec.delegations.iter().map(|(v, a)| (*v, a.0)).collect();
            candidates.sort_by(|a, b| b.1.cmp(&a.1));
            let pick = candidates.iter().find(|(v, amt)| {
                if *amt <= est {
                    return false;
                }
                match state.validators.get(v) {
                    Some(val) if val.operator == *from => {
                        let left = val.self_bond.0.saturating_sub(est);
                        !(left > 0 && left < consensus::MIN_VALIDATOR_BOND.0)
                    }
                    _ => true,
                }
            });
            match pick {
                Some((v, _)) => *v,
                None => *candidates.first().map(|(v, _)| v).ok_or(Error::InsufficientInputs)?,
            }
        }
    };
    let with_recovery = needs_recovery(state, from, now_ms);
    if with_recovery && !keys.has_recovery() {
        return Err(Error::KeyFrozen);
    }
    let mut tx = Tx::new(TxKind::Delegate, state.network);
    tx.valid_until_height = height + 120;
    let key_ref = tx.ensure_key(keys)?;
    // Placeholder signatures of the real size, so the fee is computed on the final size.
    tx.action = Some(Action::FromStake {
        address: *from,
        key_ref,
        sig: vec![0u8; 2_420],
        recovery_sig: if with_recovery { Some(vec![0u8; 2_420]) } else { None },
        fee_from,
        action: Box::new(action),
    });
    tx.fee = consensus::fee_for(Amount::ZERO, tx.size() + 16, false);
    tx.sign_from_stake(keys, with_recovery)?;
    Ok(tx)
}

/// Spendable now, for the wallet's display.
pub fn spendable_total(state: &ChainState, from: &Address, now_ms: u64) -> Amount {
    Amount(spendable(state, from, now_ms).iter().map(|u| u.output.amount.0).sum())
}

/// Unstake `amount` of the delegation to `validator` (the rest stays bonded).
pub fn build_unstake_part(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    validator: [u8; 32],
    amount: Amount,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    if amount == Amount::ZERO {
        return Err(Error::Invalid("amount must be positive".into()));
    }
    staking_tx(state, keys, from, Action::UnstakePart { validator, amount }, Some(validator), height, now_ms)
}

/// Turn restaking of fee rewards on or off for `from`.
pub fn build_set_compound(state: &ChainState, keys: &WalletKeys, from: &Address, on: bool, height: u64, now_ms: u64) -> Result<Tx> {
    staking_tx(state, keys, from, Action::SetCompound { on }, None, height, now_ms)
}

/// Announce (or withdraw) `from` as a GPU prover: it joins the rotation for "prover of the day",
/// which gets a head start on each closed epoch's proof bounty. Announcing alone earns nothing.
pub fn build_prover_opt_in(state: &ChainState, keys: &WalletKeys, from: &Address, on: bool, height: u64, now_ms: u64) -> Result<Tx> {
    staking_tx(state, keys, from, Action::ProverOptIn { on }, None, height, now_ms)
}

/// A validator's heartbeat for the current epoch, signed with its identity key. No inputs, no fee.
pub fn build_heartbeat(state: &ChainState, identity: &crate::keys::IdentityKey) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Attest, state.network);
    tx.valid_until_height = state.height + 1_000;
    tx.action = Some(Action::Heartbeat { validator: identity.id(), epoch: state.epoch, sig: Vec::new() });
    let msg = crate::tx::signing_message(&tx.txid());
    let sig = identity.sign(crate::CTX_ATTEST, &msg)?;
    if let Some(Action::Heartbeat { sig: s, .. }) = &mut tx.action {
        *s = sig;
    }
    Ok(tx)
}
