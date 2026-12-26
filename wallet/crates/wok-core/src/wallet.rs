//! Wallet-side transaction building. Everything here is ordinary chain logic signed with keys that
//! only exist in memory after unlock; nothing about policy is decided here, the state decides.
//!
//! Spends that the chain requires a recovery co-signature for (a frozen address, or a spend inside
//! the 48 h after a policy change) are signed with both keys when `keys` carries the recovery key,
//! and refused with a clear error when it does not.

use crate::address::Address;
use crate::amount::Amount;
use crate::consensus::{self, COOLOFF_SECS, MAX_INPUTS};
use crate::error::{Error, Result};
use crate::hash::Hash32;
use crate::keys::{IdentityKey, WalletKeys};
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
    // A payment to the sender's own address is change: consensus charges it on size only
    // (`fee_base = against_global`, which skips outputs to the sender). Price it the same way.
    let fee_base = if to == from { Amount::ZERO } else { amount };
    let base = consensus::fee_for(fee_base, estimate, false);
    let fee = consensus::fee_for(fee_base, estimate, escrow);
    let mut policy = state.policy(from);
    policy.roll(now_ms);
    let remaining_dest = policy.remaining_destination(to, now_ms);
    let destination_trusted = policy.destination_trusted(to, now_ms);
    let premium = Amount(fee.0.saturating_sub(base.0));
    consensus::FeeQuote {
        fee,
        escrow_premium: if escrow { premium } else { Amount::ZERO },
        total: Amount(amount.0.saturating_add(fee.0)),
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

fn pick_inputs(state: &ChainState, from: &Address, need: Amount, returned: usize, now_ms: u64) -> Result<Vec<Utxo>> {
    let at_least = state.must_spend(from, returned, now_ms);
    let mut sum = 0u64;
    let mut picked = Vec::new();
    for utxo in spendable(state, from, now_ms) {
        if sum >= need.0 && picked.len() >= at_least {
            break;
        }
        sum += utxo.output.amount.0;
        picked.push(utxo);
    }
    if sum < need.0 {
        return Err(Error::InsufficientInputs);
    }
    if picked.len() > MAX_INPUTS {
        return Err(Error::Invalid(format!(
            "this amount is spread over more than {MAX_INPUTS} coins: send a smaller amount, or first send a part to yourself"
        )));
    }
    Ok(picked)
}

fn add_inputs(tx: &mut Tx, inputs: &[Utxo]) {
    for u in inputs {
        tx.inputs.push(Input::new(u.outpoint.txid, u.outpoint.index));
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

/// Which signatures of the sender a transaction will carry. The fee depends on them.
#[derive(Clone, Copy)]
struct Signers {
    spend: bool,
    recovery: bool,
}

impl Signers {
    fn ordinary(state: &ChainState, from: &Address, now_ms: u64) -> Self {
        Signers { spend: true, recovery: needs_recovery(state, from, now_ms) }
    }

    const RECOVERY: Signers = Signers { spend: false, recovery: true };
}

/// The minimum fee of `tx` at the size it will have once signed.
fn fee_at_size(tx: &Tx, fee_base: Amount, escrowed: bool, signers: Signers) -> Amount {
    consensus::fee_for(fee_base, tx.signed_size(signers.spend, signers.recovery), escrowed)
}

/// Choose the inputs and the fee together: more inputs make the transaction larger, which can
/// raise the fee, which can need another input.
#[allow(clippy::too_many_arguments)]
fn settle_fee(
    state: &ChainState,
    tx: &mut Tx,
    keys: &WalletKeys,
    from: &Address,
    fee_base: Amount,
    extra_need: Amount,
    escrowed: bool,
    signers: Signers,
    now_ms: u64,
) -> Result<()> {
    tx.set_sender(keys)?;
    tx.inputs.clear();
    // What comes back to the sender: payments to itself, and the change.
    let returned = 1 + tx.outputs.iter().filter(|o| o.address == *from).count();
    let mut fee = fee_at_size(tx, fee_base, escrowed, signers);
    loop {
        let chosen = pick_inputs(state, from, extra_need.checked_add(fee)?, returned, now_ms)?;
        tx.inputs.clear();
        add_inputs(tx, &chosen);
        let next = fee_at_size(tx, fee_base, escrowed, signers);
        if next <= fee {
            break;
        }
        // Strictly growing, and bounded by the input limit above.
        fee = next;
    }
    tx.fee = fee;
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
    build_transfer_inner(state, keys, from, to, amount, escrow, memo, None, height, now_ms, None)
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
    build_transfer_inner(state, keys, from, to, amount, escrow, Some(sealed), Some(kem), height, now_ms, None)
}

/// Use only the inputs reserved by a wallet quote. The chain still validates the full transaction.
#[allow(clippy::too_many_arguments)]
pub fn build_planned_transfer(
    state: &ChainState, keys: &WalletKeys, from: &Address, to: &Address, amount: Amount,
    escrow: bool, memo: Option<Vec<u8>>, code: Option<&crate::memo::PaymentCode>,
    inputs: &[OutPoint], reserve: bool, now_ms: u64,
) -> Result<Tx> {
    let (memo, kem) = match (code, memo) {
        (Some(c), Some(text)) if c.address == *to => {
            let (kem, sealed) = crate::memo::encrypt(c, &text)?;
            (Some(sealed), Some(kem))
        }
        (Some(_), Some(_)) => return Err(Error::Invalid("payment code address mismatch".into())),
        (_, plain) => (plain, None),
    };
    build_transfer_inner(state, keys, from, to, amount, escrow, memo, kem, state.height, now_ms, Some((inputs, reserve)))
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
    plan: Option<(&[OutPoint], bool)>,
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
    if !escrow && to != from && amount > state.escrow_threshold && !state.policy(from).destination_trusted(to, now_ms) {
        // Above the threshold, an untrusted payee must go through escrow, and only an Escrow
        // address may receive it. A trusted payee is paid immediately, whatever its type.
        // A payment to the sender's own address is change, not a payment to a payee.
        return Err(match to.kind {
            crate::AddressKind::Direct => Error::DirectAboveThreshold,
            crate::AddressKind::Escrow => Error::PayeeCoolOff,
        });
    }
    // Consensus charges a transfer on the value that leaves the sender: outputs addressed to the
    // sender are change and cost the minimum fee only. A self-send (a merge of coins) is priced
    // the same way here, so consolidation is not 50x more expensive than the chain requires.
    let fee_base = if to == from { Amount::ZERO } else { amount };
    let mut tx = Tx::new(TxKind::Transfer, state.network);
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = height + 120;
    let mut out = if escrow { Output::escrowed(*to, amount, *from) } else { Output::immediate(*to, amount) };
    out.memo = memo;
    out.memo_kem = memo_kem;
    tx.outputs.push(out);
    let signers = Signers::ordinary(state, from, now_ms);
    if let Some((ops, reserve)) = plan {
        tx.set_sender(keys)?;
        for op in ops {
            let u = state.utxos.get(op).ok_or(Error::InsufficientInputs)?;
            if u.output.address != *from || !u.output.release.spendable_at(now_ms) {
                return Err(Error::InsufficientInputs);
            }
            tx.inputs.push(Input::new(op.txid, op.index));
        }
        tx.fee = fee_at_size(&tx, fee_base, escrow, signers);
        if reserve {
            state.check_reserve(tx.fee, height + 1, now_ms)?;
            if input_sum(state, &tx) != amount.0 {
                return Err(Error::InsufficientInputs);
            }
            tx.fee_source = FeeSource::Reserve;
            sign_ordinary(state, &mut tx, keys, from, now_ms)?;
            return Ok(tx);
        }
        if input_sum(state, &tx) < amount.checked_add(tx.fee)?.0 {
            return Err(Error::InsufficientInputs);
        }
    } else {
        settle_fee(state, &mut tx, keys, from, fee_base, amount, escrow, signers, now_ms)?;
    }
    // Write the change explicitly. The chain would derive the same amount, but a transaction that
    // names its change is one a wallet can re-sign with a higher fee later (`bump_fee`); with the
    // change implicit there is nothing to take the difference from.
    let inputs = input_sum(state, &tx);
    let rest = inputs.saturating_sub(amount.0 + tx.fee.0);
    if rest > 0 {
        tx.outputs.push(Output::immediate(*from, Amount(rest)));
        // The extra output grew the transaction; pay for its bytes out of the change.
        let size_fee = fee_at_size(&tx, fee_base, escrow, signers);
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
    tx.clear_signatures();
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
    let min = fee_at_size(&tx, Amount(paid), tx.escrowed(), Signers::ordinary(state, from, now_ms));
    if tx.fee < min {
        return Err(Error::FeeTooLow);
    }
    if tx.fee > consensus::max_fee(min) {
        return Err(Error::FeeTooHigh);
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
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = height + 120;
    tx.set_sender(keys)?;
    let mut total = 0u64;
    for op in escrow {
        let utxo = state.utxos.get(op).ok_or(Error::UtxoNotFound(0))?;
        if utxo.output.from != Some(*from) {
            return Err(Error::Invalid("this escrow was not sent by this address".into()));
        }
        total += utxo.output.amount.0;
        tx.inputs.push(Input::new(op.txid, op.index));
    }
    tx.outputs.push(Output::immediate(*from, Amount(total)));
    let fee = fee_at_size(&tx, Amount::ZERO, false, Signers::RECOVERY);
    if total <= fee.0 {
        return Err(Error::InsufficientInputs);
    }
    tx.fee = fee;
    tx.outputs[0].amount = Amount(total - fee.0);
    tx.sign_recovery(keys)?;
    Ok(tx)
}

/// Move the spendable outputs of an address to a fresh one, signed with the recovery key alone.
/// One transaction takes `MAX_INPUTS` of them, so an address with more gets several, the largest
/// coins first. The old address is frozen from the first one on. Coins too small to pay for their
/// own move stay behind, and so do escrowed outputs that have not unlocked (they can still be
/// reclaimed).
pub fn build_rotate(state: &ChainState, keys: &WalletKeys, from: &Address, to: &Address, height: u64, now_ms: u64) -> Result<Vec<Tx>> {
    if to == from {
        return Err(Error::Invalid("rotate to a fresh address".into()));
    }
    let mut out = Vec::new();
    for utxos in spendable(state, from, now_ms).chunks(MAX_INPUTS) {
        let total: u64 = utxos.iter().map(|u| u.output.amount.0).sum();
        let mut tx = Tx::new(TxKind::Rotate, state.network);
        tx.genesis = state.genesis_hash;
        tx.valid_until_height = height + 120;
        tx.set_sender(keys)?;
        add_inputs(&mut tx, utxos);
        tx.outputs.push(Output::immediate(*to, Amount(total)));
        let fee = fee_at_size(&tx, Amount::ZERO, false, Signers::RECOVERY);
        if total <= fee.0 {
            break;
        }
        tx.fee = fee;
        tx.outputs[0].amount = Amount(total - fee.0);
        tx.sign_recovery(keys)?;
        out.push(tx);
    }
    if out.is_empty() {
        return Err(Error::InsufficientInputs);
    }
    Ok(out)
}

/// Merge the spendable outputs of an address: per chunk of at most `MAX_INPUTS` (256) coins, one
/// Transfer back to the same address with one output. Consensus treats an output to the sender as
/// change (fee on size only, no threshold, no daily cap), so this is the cheapest transaction the
/// chain allows: about the minimum fee for 256 coins. It needs only the spend key, and it is what
/// keeps the UTXO set proportional to the number of active addresses rather than to payments.
pub fn build_consolidate(state: &ChainState, keys: &WalletKeys, from: &Address, height: u64, now_ms: u64) -> Result<Vec<Tx>> {
    let mut out = Vec::new();
    let signers = Signers::ordinary(state, from, now_ms);
    for utxos in spendable(state, from, now_ms).chunks(MAX_INPUTS) {
        if utxos.len() < 2 {
            continue; // one coin is nothing to merge
        }
        let total: u64 = utxos.iter().map(|u| u.output.amount.0).sum();
        let mut tx = Tx::new(TxKind::Transfer, state.network);
        tx.genesis = state.genesis_hash;
        tx.valid_until_height = height + 120;
        tx.set_sender(keys)?;
        add_inputs(&mut tx, utxos);
        tx.outputs.push(Output::immediate(*from, Amount(total)));
        let fee = fee_at_size(&tx, Amount::ZERO, false, signers);
        if total <= fee.0 {
            break;
        }
        tx.fee = fee;
        tx.outputs[0].amount = Amount(total - fee.0);
        sign_ordinary(state, &mut tx, keys, from, now_ms)?;
        out.push(tx);
    }
    if out.is_empty() {
        return Err(Error::InsufficientInputs);
    }
    Ok(out)
}

fn policy_tx(state: &ChainState, keys: &WalletKeys, from: &Address, action: Action, height: u64, now_ms: u64) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Policy, state.network);
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = height + 120;
    tx.action = Some(action);
    settle_fee(state, &mut tx, keys, from, Amount::ZERO, Amount::ZERO, false, Signers::RECOVERY, now_ms)?;
    tx.sign_recovery(keys)?;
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

/// Admit a validator key while the chain has a registrar, or take the admission back. `keys` are
/// the registrar's, recovery key included.
pub fn build_admit(state: &ChainState, keys: &WalletKeys, from: &Address, validator: [u8; 32], on: bool, height: u64, now_ms: u64) -> Result<Tx> {
    policy_tx(state, keys, from, Action::Admit { validator, on }, height, now_ms)
}

/// End the admission phase for good. Only the registrar can.
pub fn build_open_registration(state: &ChainState, keys: &WalletKeys, from: &Address, height: u64, now_ms: u64) -> Result<Tx> {
    policy_tx(state, keys, from, Action::OpenRegistration, height, now_ms)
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
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = height + 120;
    let own_ref = {
        // The proof key must be in `keys[]` before the txid is fixed.
        tx.keys.push(keys.public());
        tx.ensure_key(own_keys)?
    };
    tx.action = Some(Action::TrustSelf { address: *own, key_ref: own_ref, sig: Vec::new() });
    settle_fee(state, &mut tx, keys, from, Amount::ZERO, Amount::ZERO, false, Signers::RECOVERY, now_ms)?;
    tx.sign_recovery(keys)?;
    tx.sign_action(own_keys)?;
    Ok(tx)
}

/// A freeze paid from the address's own liquid coins with its recovery key (WOK-42): the form
/// that still works when the fee reserve cannot pay (empty reserve, block or day allowance used
/// up). Spends ordinary outputs of `address` and freezes it in the same transaction.
pub fn build_freeze_paid(state: &ChainState, keys: &WalletKeys, address: &Address, height: u64, now_ms: u64) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Policy, state.network);
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = height + 120;
    tx.set_sender(keys)?;
    let key_ref = tx.ensure_key(keys)?;
    tx.action = Some(Action::Freeze { address: *address, key_ref, sig: Vec::new() });
    settle_fee(state, &mut tx, keys, address, Amount::ZERO, Amount::ZERO, false, Signers::RECOVERY, now_ms)?;
    tx.sign_recovery(keys)?;
    tx.sign_action(keys)?;
    Ok(tx)
}

/// A pre-signed freeze for a watchtower: no inputs, fee from the reserve, recovery signature
/// inside the action. Valid at any height of its chain (no expiry; bound to the genesis hash,
/// WOK-34) and refused once the address is frozen.
pub fn build_freeze_presigned(network: u8, genesis: Hash32, keys: &WalletKeys, address: &Address) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Policy, network);
    tx.genesis = genesis;
    let key_ref = tx.ensure_key(keys)?;
    tx.action = Some(Action::Freeze { address: *address, key_ref, sig: Vec::new() });
    tx.fee_source = FeeSource::Reserve;
    tx.fee = fee_at_size(&tx, Amount::ZERO, false, Signers { spend: false, recovery: false });
    tx.sign_action(keys)?;
    Ok(tx)
}

#[allow(clippy::too_many_arguments)]
fn delegate_tx(
    state: &ChainState,
    keys: &WalletKeys,
    identity: Option<&IdentityKey>,
    from: &Address,
    action: Action,
    stake: Amount,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Delegate, state.network);
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = height + 120;
    // Staking counts against the global daily cap unless the recovery key co-signs it (WOK-18).
    // When the caller holds the recovery key, co-sign staking actions so a large stake is the
    // deliberate act of the owner; a compromised spend key alone cannot move past the cap.
    let stakes = matches!(action, Action::Stake { .. } | Action::Register { .. } | Action::Activate { .. });
    let mut signers = Signers::ordinary(state, from, now_ms);
    if stakes && keys.has_recovery() {
        signers.recovery = true;
    }
    tx.action = Some(action);
    settle_fee(state, &mut tx, keys, from, stake, stake, false, signers, now_ms)?;
    // Return everything above stake + fee as explicit change, so exactly `stake` is bonded.
    let inputs = input_sum(state, &tx);
    let change = inputs.saturating_sub(stake.0 + tx.fee.0);
    if change > 0 {
        tx.outputs.push(Output::immediate(*from, Amount(change)));
        let fee = fee_at_size(&tx, stake, false, signers);
        if fee > tx.fee {
            let extra = fee.0 - tx.fee.0;
            if change <= extra {
                return Err(Error::InsufficientInputs);
            }
            tx.fee = fee;
            tx.outputs[0].amount = Amount(change - extra);
        }
    }
    if let Some(identity) = identity {
        tx.sign_register(identity)?;
    }
    if signers.recovery {
        if !keys.has_recovery() {
            return Err(Error::KeyFrozen);
        }
        tx.sign_both(keys)?;
    } else {
        tx.sign_spend(keys)?;
    }
    Ok(tx)
}

pub fn build_stake(state: &ChainState, keys: &WalletKeys, from: &Address, validator: [u8; 32], amount: Amount, height: u64, now_ms: u64) -> Result<Tx> {
    if amount == Amount::ZERO {
        return Err(Error::Invalid("amount must be positive".into()));
    }
    delegate_tx(state, keys, None, from, Action::Stake { validator }, amount, height, now_ms)
}

/// Register `identity` as a validator with `bond` of self-stake. The validator key signs too, which
/// proves the operator holds it.
#[allow(clippy::too_many_arguments)]
pub fn build_register(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    identity: &IdentityKey,
    reward: Address,
    bond: Amount,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    if bond < consensus::MIN_VALIDATOR_BOND {
        return Err(Error::Invalid(format!("a validator needs at least {}", consensus::MIN_VALIDATOR_BOND)));
    }
    let action = Action::Register { pubkey: identity.public_bytes(), reward, sig: Vec::new() };
    delegate_tx(state, keys, Some(identity), from, action, bond, height, now_ms)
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
    match delegate_tx(state, keys, None, from, action.clone(), Amount::ZERO, height, now_ms) {
        Err(Error::InsufficientInputs) => build_from_stake(state, keys, from, action, fee_from, height, now_ms),
        other => other,
    }
}

/// The stake-paid form of a staking action. `fee_from` defaults to the largest delegation that can
/// give up the fee. An operator bonded at exactly the minimum has none; turning restaking off is
/// then paid by the fee reserve, and everything else waits for the rewards that brings.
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
    let signers = Signers::ordinary(state, from, now_ms);
    if signers.recovery && !keys.has_recovery() {
        return Err(Error::KeyFrozen);
    }
    let mut tx = Tx::new(TxKind::Delegate, state.network);
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = height + 120;
    tx.set_sender(keys)?;
    let turning_off = matches!(action, Action::SetCompound { on: false });
    let stake_action = crate::tx::StakeAction::from_action(&action)
        .ok_or_else(|| Error::Invalid("this action cannot be paid from stake".into()))?;
    tx.action =
        Some(Action::FromStake { address: *from, nonce: rec.nonce, fee_from: [0; 32], action: stake_action });
    tx.fee = fee_at_size(&tx, Amount::ZERO, false, signers);
    let source = match fee_from {
        Some(v) => v,
        None => {
            let mut held: Vec<([u8; 32], u64)> = rec.delegations.iter().map(|(v, a)| (*v, a.0)).collect();
            held.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            let largest = held.first().ok_or(Error::InsufficientInputs)?.0;
            match held.iter().find(|(v, _)| state.stake_can_pay(from, v, tx.fee)) {
                Some((v, _)) => *v,
                None => {
                    if turning_off {
                        tx.fee_source = FeeSource::Reserve;
                    }
                    largest
                }
            }
        }
    };
    if let Some(Action::FromStake { fee_from, .. }) = &mut tx.action {
        *fee_from = source;
    }
    sign_ordinary(state, &mut tx, keys, from, now_ms)?;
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
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = state.height + 1_000;
    tx.action = Some(Action::Heartbeat { validator: identity.id(), epoch: state.epoch, sig: Vec::new() });
    let msg = crate::tx::signing_message(&tx.txid());
    let sig = identity.sign(crate::CTX_ATTEST, &msg)?;
    if let Some(Action::Heartbeat { sig: s, .. }) = &mut tx.action {
        *s = sig;
    }
    Ok(tx)
}

/// Move `amount` of `from`'s participation stake into a delegation to `validator`.
pub fn build_activate(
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
    staking_tx(state, keys, from, Action::Activate { validator, amount }, Some(crate::participation::PARTICIPATION), height, now_ms)
}

/// A validator's batch of enrolments for the current epoch, signed with its identity key.
pub fn build_join(state: &ChainState, identity: &IdentityKey, entries: Vec<crate::tx::JoinEntry>) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Attest, state.network);
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = state.height + 1_000;
    tx.action = Some(Action::Join { witness: identity.id(), epoch: state.epoch, entries, sig: Vec::new() });
    let signature = identity.sign(crate::CTX_ATTEST, &crate::tx::signing_message(&tx.txid()))?;
    if let Some(Action::Join { sig, .. }) = &mut tx.action {
        *sig = signature;
    }
    Ok(tx)
}

/// A wallet's attestation for the current epoch. `reveal` is its hash chain's value for that epoch.
pub fn build_attest(state: &ChainState, id: [u8; 32], reveal: crate::Hash32) -> Tx {
    let mut tx = Tx::new(TxKind::Attest, state.network);
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = state.height + 1_000;
    tx.action = Some(Action::Attest { id, epoch: state.epoch, checkpoint: state.epoch_checkpoint(), reveal });
    tx
}

// ------------------------------------------------------------------ native NFTs (protocol 4)

/// The minimum fee of an NFT transaction: the ordinary fee for its size (and its payment, if any)
/// plus the state fee a mint or a collection pays once.
#[allow(clippy::too_many_arguments)]
fn nft_tx(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    action: Action,
    fee_base: Amount,
    payments: Vec<Output>,
    state_fee: Amount,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let mut tx = Tx::new(TxKind::Nft, state.network);
    tx.genesis = state.genesis_hash;
    tx.valid_until_height = height + 120;
    tx.action = Some(action);
    let signers = Signers::ordinary(state, from, now_ms);
    if signers.recovery && !keys.has_recovery() {
        return Err(Error::KeyFrozen);
    }
    tx.set_sender(keys)?;
    let sent: u64 = payments.iter().map(|o| o.amount.0).sum();
    let returned = 1 + payments.iter().filter(|o| o.address == *from).count();
    let fee_at = |tx: &Tx| -> Amount {
        let base = consensus::fee_for(fee_base, tx.signed_size(signers.spend, signers.recovery), false);
        Amount(base.0.saturating_add(state_fee.0))
    };
    let mut fee = fee_at(&tx);
    loop {
        tx.inputs.clear();
        let chosen = pick_inputs(state, from, Amount(sent).checked_add(fee)?, returned, now_ms)?;
        add_inputs(&mut tx, &chosen);
        let inputs = input_sum(state, &tx);
        if inputs < sent.saturating_add(fee.0) {
            return Err(Error::InsufficientInputs);
        }
        let rest = inputs - sent - fee.0;
        tx.outputs = payments.clone();
        if rest > 0 {
            tx.outputs.push(Output::immediate(*from, Amount(rest)));
        }
        tx.fee = fee;
        let next = fee_at(&tx);
        if next <= fee {
            break;
        }
        // A larger input or the change output grew the transaction; price it and try again.
        fee = next;
    }
    sign_ordinary(state, &mut tx, keys, from, now_ms)?;
    Ok(tx)
}

/// Create a collection (`Action::CreateCollection`) and pay its state fee.
#[allow(clippy::too_many_arguments)]
pub fn build_nft_create_collection(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    name: &str,
    description: &str,
    cover_hash: crate::Hash32,
    max_supply: u64,
    open_mint: bool,
    mint_price: Amount,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    // The record's size does not depend on the value of its id or height: a zero id prices it.
    let provisional = crate::nft::NftCollection {
        id: crate::Hash32::ZERO,
        creator: *from,
        name: name.to_string(),
        description: description.to_string(),
        cover_hash,
        max_supply,
        minted: 0,
        open_mint,
        mint_price,
        created_height: height,
    };
    let state_fee = crate::nft::collection_fee_for(&provisional);
    let action = Action::CreateCollection {
        name: name.to_string(),
        description: description.to_string(),
        cover_hash,
        max_supply,
        open_mint,
        mint_price,
    };
    nft_tx(state, keys, from, action, Amount::ZERO, Vec::new(), state_fee, height, now_ms)
}

/// Mint one token (`Action::MintNft`). Its id is the id of the returned transaction. In an open
/// collection with a mint price, the price is paid to the creator in the same transaction.
#[allow(clippy::too_many_arguments)]
pub fn build_nft_mint(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    collection: Option<crate::Hash32>,
    title: &str,
    description: &str,
    pointer: &str,
    content_hash: crate::Hash32,
    content_size: u64,
    media_type: &str,
    transferable: bool,
    royalty_bps: u16,
    royalty_to: Address,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let mut payments = Vec::new();
    let mut fee_base = Amount::ZERO;
    if let Some(cid) = &collection {
        let c = state.collections.get(cid).ok_or_else(|| Error::Invalid("unknown collection".into()))?;
        if c.open_mint && c.mint_price != Amount::ZERO && *from != c.creator {
            payments.push(Output::immediate(c.creator, c.mint_price));
            fee_base = c.mint_price;
        }
    }
    let provisional = crate::nft::Nft {
        id: crate::Hash32::ZERO,
        owner: *from,
        creator: *from,
        collection,
        serial: 0,
        title: title.to_string(),
        description: description.to_string(),
        content_hash,
        content_size,
        media_type: media_type.to_string(),
        pointer: pointer.to_string(),
        transferable,
        royalty_bps,
        royalty_to,
        minted_height: height,
        updated_height: 0,
        listing: None,
    };
    let state_fee = crate::nft::nft_fee_for(&provisional);
    let action = Action::MintNft {
        title: title.to_string(),
        description: description.to_string(),
        pointer: pointer.to_string(),
        content_hash,
        content_size,
        media_type: media_type.to_string(),
        collection,
        transferable,
        royalty_bps,
        royalty_to,
    };
    nft_tx(state, keys, from, action, fee_base, payments, state_fee, height, now_ms)
}

pub fn build_nft_transfer(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    id: crate::Hash32,
    to: &Address,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    nft_tx(state, keys, from, Action::TransferNft { id, to: *to }, Amount::ZERO, Vec::new(), Amount::ZERO, height, now_ms)
}

pub fn build_nft_list(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    id: crate::Hash32,
    price: Amount,
    expires_height: u64,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    nft_tx(
        state,
        keys,
        from,
        Action::ListNft { id, price, expires_height },
        Amount::ZERO,
        Vec::new(),
        Amount::ZERO,
        height,
        now_ms,
    )
}

pub fn build_nft_unlist(state: &ChainState, keys: &WalletKeys, from: &Address, id: crate::Hash32, height: u64, now_ms: u64) -> Result<Tx> {
    nft_tx(state, keys, from, Action::UnlistNft { id }, Amount::ZERO, Vec::new(), Amount::ZERO, height, now_ms)
}

/// Buy a listed token. The outputs pay the seller (price less the royalty) and the royalty address;
/// the fee and the price come from the buyer's coins.
pub fn build_nft_buy(
    state: &ChainState, keys: &WalletKeys, from: &Address, id: crate::Hash32,
    expected_seller: Address, expected_price: Amount, height: u64, now_ms: u64,
) -> Result<Tx> {
    // Owner, listing and royalty, from either kind of token.
    let (owner, listing, royalty_bps, royalty_to) = match (state.nfts.get(&id), state.box_tokens.get(&id)) {
        (Some(n), _) => (n.owner, n.listing.clone(), n.royalty_bps, n.royalty_to),
        (None, Some(t)) => {
            let b = state.boxes.get(&t.mint_box).ok_or_else(|| Error::Invalid("unknown mint box".into()))?;
            (t.owner, t.listing.clone(), b.royalty_bps, b.creator)
        }
        _ => return Err(Error::Invalid("unknown NFT".into())),
    };
    let listing = listing.ok_or_else(|| Error::Invalid("this token is not for sale".into()))?;
    if owner != expected_seller || listing.price != expected_price {
        return Err(Error::Invalid("listing changed, refresh and confirm the new offer".into()));
    }
    let price = listing.price;
    let royalty = if royalty_bps > 0 && royalty_to != owner {
        crate::nft::royalty_of(price, royalty_bps)
    } else {
        Amount::ZERO
    };
    let mut payments = Vec::new();
    payments.push(Output::immediate(owner, Amount(price.0 - royalty.0)));
    if royalty.0 > 0 && royalty_to != *from {
        payments.push(Output::immediate(royalty_to, royalty));
    }
    nft_tx(state, keys, from, Action::BuyNft { id }, price, payments, Amount::ZERO, height, now_ms)
}

pub fn build_nft_update(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    id: crate::Hash32,
    description: &str,
    pointer: &str,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let n = state.nfts.get(&id).ok_or_else(|| Error::Invalid("unknown NFT".into()))?;
    nft_tx(
        state,
        keys,
        from,
        Action::UpdateNft { id, description: description.to_string(), pointer: pointer.to_string() },
        Amount::ZERO,
        Vec::new(),
        crate::nft::update_growth_fee(n, description, pointer),
        height,
        now_ms,
    )
}

pub fn build_nft_destroy(state: &ChainState, keys: &WalletKeys, from: &Address, id: crate::Hash32, height: u64, now_ms: u64) -> Result<Tx> {
    nft_tx(state, keys, from, Action::DestroyNft { id }, Amount::ZERO, Vec::new(), Amount::ZERO, height, now_ms)
}

// ------------------------------------------------------------------ mint boxes (protocol 5)

/// Create a mint-box collection (`crate::mintbox`). Its id is the id of the returned transaction.
#[allow(clippy::too_many_arguments)]
pub fn build_box_create(
    state: &ChainState,
    keys: &WalletKeys,
    from: &Address,
    name: &str,
    kind: crate::mintbox::BoxKind,
    package_hash: crate::Hash32,
    link: &str,
    supply: u32,
    price: Amount,
    royalty_bps: u16,
    height: u64,
    now_ms: u64,
) -> Result<Tx> {
    let b = crate::mintbox::MintBox::new(crate::Hash32::ZERO, *from, name, kind, package_hash, link, supply, price, royalty_bps)?;
    let action = Action::CreateMintBox { name: b.name.clone(), kind, package_hash, link: b.link.clone(), supply, price, royalty_bps };
    nft_tx(state, keys, from, action, Amount::ZERO, Vec::new(), crate::mintbox::box_fee_for(&b), height, now_ms)
}

/// Point a mint box to the folder's new address.
pub fn build_box_link(state: &ChainState, keys: &WalletKeys, from: &Address, id: crate::Hash32, link: &str, height: u64, now_ms: u64) -> Result<Tx> {
    let b = state.boxes.get(&id).ok_or_else(|| Error::Invalid("unknown mint box".into()))?;
    let fee = crate::mintbox::link_growth_fee(b, link);
    nft_tx(state, keys, from, Action::SetBoxLink { id, link: link.to_string() }, Amount::ZERO, Vec::new(), fee, height, now_ms)
}

/// Mint one token from a box, paying its price to the creator. The next block decides the artwork.
pub fn build_box_mint(state: &ChainState, keys: &WalletKeys, from: &Address, id: crate::Hash32, height: u64, now_ms: u64) -> Result<Tx> {
    let b = state.boxes.get(&id).ok_or_else(|| Error::Invalid("unknown mint box".into()))?;
    let price = if *from == b.creator { Amount::ZERO } else { b.price };
    let payments = if price == Amount::ZERO { Vec::new() } else { vec![Output::immediate(b.creator, price)] };
    let fee = crate::mintbox::token_fee_for(b.kind, from);
    nft_tx(state, keys, from, Action::MintFromBox { id }, price, payments, fee, height, now_ms)
}
