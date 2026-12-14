//! Consensus constants and the fee formula. These are chain rules: a wallet may be stricter than
//! what is here (extra warnings, lower caps) but never looser, and a block that disagrees with any
//! value below is invalid.

use crate::amount::{Amount, UNIT};

/// Above this, a payment is reversible for one hour through escrow. A protocol constant, fixed at
/// genesis; the WOK figure is repriced downward by versioned upgrade as the price rises.
pub const SPEND_THRESHOLD: Amount = Amount(5_000 * UNIT);

/// Floor for any transaction fee.
pub const MIN_FEE: Amount = Amount(100_000); // 0.001 WOK

/// Per-byte floor. ML-DSA signatures make a transfer ~4.6 kB, so this is what keeps a flood of
/// tiny transactions from being free.
pub const MIN_FEE_PER_BYTE: Amount = Amount(4); // 0.00000004 WOK / byte

/// Fee rate in basis points of the transferred amount. Only the launch rate is in force. The chain
/// cannot measure dollar volume, so each later step of the published schedule (0.03 % once the
/// network settles about $50 M a day, 0.01 % above $250 M) is a versioned upgrade that changes
/// this constant, exactly like a threshold repricing. The two later values are kept here as the
/// schedule's reference, not read by any rule.
pub const FEE_RATE_BPS_LAUNCH: u64 = 5; // 0.05 %
pub const FEE_RATE_BPS_50M: u64 = 3; // 0.03 %, by upgrade, at about $50 M/day
pub const FEE_RATE_BPS_250M: u64 = 1; // 0.01 %, by upgrade, above $250 M/day

/// Escrow premium multiplier on the base fee, paid entirely by the sender.
pub const ESCROW_PREMIUM_MULT: u64 = 10;

/// Escrow window before an escrowed output unlocks.
pub const ESCROW_SECS: u64 = 3_600;
/// A newly trusted payee cannot receive for this long.
pub const COOLOFF_SECS: u64 = 48 * 3_600;
/// Unbonding period for a validator or a delegator.
pub const UNBONDING_SECS: u64 = 30 * 24 * 3_600;

/// Default caps, in multiples of the spending threshold.
pub const DEST_CAP_MULT: u64 = 10;
pub const GLOBAL_CAP_MULT: u64 = 4;
pub const MAX_TRUSTED: usize = 32;

/// Of each block's fees, this share (basis points) goes to the protocol fee reserve instead of the
/// validators. The reserve exists for exactly one purpose: to pay the fee of a transaction whose
/// sender holds nothing liquid, so the chain cannot stall for want of a fee-paying coin. It is
/// funded only from fees, never from issuance, and it is part of the supply audit.
pub const FEE_RESERVE_BPS: u64 = 500; // 5 %

/// Caps on reserve-funded fees. A reserve spend is a transaction whose inputs cover its outputs
/// exactly, so all of the fee comes from the reserve: the sender moves coins, the protocol pays the
/// fee. These bounds keep a spammer from draining the reserve.
pub const RESERVE_MAX_FEE_PER_TX: Amount = Amount(5 * UNIT); // 5 WOK
pub const RESERVE_MAX_TXS_PER_BLOCK: u32 = 16;
/// At most 1 % of the reserve balance per day, so it lasts at least 100 days of abuse.
pub const RESERVE_DAILY_BPS: u64 = 100;

/// A transaction body (and the blocks that carry it) is kept for exactly this long, then deleted.
/// Headers outlive bodies. Archive retention is opt-in and never required for sync. This number is
/// the one the privacy claim rests on: do not make it configurable without changing the documents.
pub const BODY_RETENTION_DAYS: u64 = 30;
pub const BODY_RETENTION_SECS: u64 = BODY_RETENTION_DAYS * 24 * 3_600;
/// Headers are kept after their bodies are gone, at least this long, before checkpoint pruning.
pub const HEADER_RETENTION_SECS: u64 = 365 * 24 * 3_600;

/// Block production window.
pub const WINDOW_BASE_SECS: u64 = 60;
pub const WINDOW_MAX_SECS: u64 = 240;
pub const BLOCK_BYTE_CAP: usize = 8 * 1024 * 1024;
pub const MAX_TXS_PER_BLOCK: usize = 4_096;
pub const MAX_MEMO_BYTES: usize = 64;
pub const MAX_OUTPUTS: usize = 256;
pub const MAX_INPUTS: usize = 256;
/// Largest transaction a node accepts (256 inputs with signatures fit comfortably).
pub const MAX_TX_BYTES: usize = 1_024 * 1_024;

/// Committee limits and epoch length.
pub const COMMITTEE_MIN: usize = 7;
pub const COMMITTEE_MAX: usize = 64;
pub const EPOCH_BLOCKS: u64 = 1_000;

/// How long a leader may stay silent before the next ranked candidate takes the window.
pub const LEADER_TIMEOUT_SECS: u64 = 5;
/// How far ahead of a node's clock a block timestamp may be.
pub const MAX_CLOCK_DRIFT_MS: u64 = 120_000;
/// Equivocation evidence is accepted for this many blocks after the offence.
pub const EVIDENCE_MAX_AGE_BLOCKS: u64 = 100_000;

/// Minimum operator self-bond for a validator to be eligible for the committee. Priced identity:
/// a free identity would let one person register a million validators (design review §2.2).
pub const MIN_VALIDATOR_BOND: Amount = Amount(10_000 * UNIT);
/// No validator's selection weight may exceed this share of all staked WOK. Stake above the cap
/// earns no extra seats and no extra fees, so a large holder has a reason to spread delegation.
pub const MAX_STAKE_SHARE_BPS: u64 = 1_500; // 15 %
/// No weight curve. Stake counts linearly up to `MAX_STAKE_SHARE_BPS` and is capped there (see
/// `state::capped_weights`). The square-root knee that 1.1.0 shipped was removed on 2026-12-13: it
/// made every validator above 1 % of eligible stake earn less than its stake's share, so income did
/// not follow stake and APR fell with size. Splitting stake never yields more than proportional
/// weight under the cap; a holder above the cap spreads it to earn its full share, which is the
/// intended pressure.
pub const WEIGHT_IS_LINEAR: bool = true;
/// Of the validators' share of each block's fees (after the reserve's 5 %), this part goes to the
/// base pool instead of the committee. The pool is paid once per epoch to every *active* staker,
/// pro rata to plain stake (no cap, no curve), delegators included. Splitting stake across many
/// validators earns exactly nothing extra from it, so it cannot be farmed by Sybil validators.
pub const BASE_REWARD_BPS: u64 = 3_000; // 30 %
/// Operator commission on a committee seat's share, in basis points, the same for every
/// validator and fixed at genesis (`GenesisSpec::commission_bps`; this is its default). The rest
/// of the seat's share belongs to everyone bonded to the validator, pro rata: the operator's own
/// bond is paid in the block, delegators' parts collect in the validator's delegator pool and are
/// paid at the end of the epoch, so a block does not write one output per delegator.
pub const COMMISSION_BPS: u64 = 1_000; // 10 %

/// After a hard fork (see `crate::PROTOCOL`) the last transactions of the older protocol age out
/// over the 30-day body window (archive nodes drop them too); the fork is complete when they are
/// gone. The wallet counts down to it.
pub const FORK_SETTLE_MS: u64 = BODY_RETENTION_SECS * 1_000;
/// Share of every block's fees set aside for the epoch STARK: 12 % of the block's total fees,
/// taken beside the 5 % reserve and before the base pool and the committee split, collected per
/// epoch, and paid to
/// the first valid proof of that epoch. No proof, no payout: the bounty returns to the reserve
/// once the epoch's bodies are deleted. Decided 2026-12-13.
pub const PROVER_SHARE_BPS: u64 = 1_200; // 12 %
/// The "prover of the day" (drawn from opted-in provers) has this long after its epoch closes
/// to claim the bounty alone; after it anyone with a valid proof may.
pub const PROVER_HEAD_START_MS: u64 = 6 * 3_600 * 1_000;
/// Share of a validator's stake (and its delegators') moved to the fee reserve on proven
/// equivocation. Moved, not burned: supply is unchanged.
pub const SLASH_EQUIVOCATION_BPS: u64 = 5_000; // 50 %
/// An epoch ends after this many blocks or this much time, whichever comes first.
pub const EPOCH_MAX_MS: u64 = 24 * 3_600 * 1_000;
/// Committee sizing: one seat per this many transactions per minute in the last epoch.
pub const TX_PER_MIN_PER_SEAT: u64 = 250;
/// Committee resize step and hysteresis (§4.6).
pub const RESIZE_STEP_BPS: u64 = 5_000; // ±50 % per epoch
pub const RESIZE_HYSTERESIS_BPS: u64 = 2_000; // ignore changes under 20 %
/// Raising an address's global daily cap above the ordinary ceiling is allowed up to this
/// multiple of the threshold (exchanges, merchants), takes effect only after the 48 h cool-off,
/// and needs the recovery key. Lowering a cap is immediate.
pub const HIGH_CAP_MULT: u64 = 2_000;
/// Window soft-close backlog: below this many pending bytes the window closes at 60 s;
/// above it the window extends in 60 s steps to 240 s, or closes at the byte cap.
pub const WINDOW_BACKLOG_BYTES: usize = 2 * 1024 * 1024;

/// Weight of one validator: `stake`, capped by the caller at `MAX_STAKE_SHARE_BPS` of all eligible
/// stake. Linear, so income is proportional for everyone below the cap. Never zero for a staked
/// validator.
pub fn reward_weight(stake: u64, cap: u64) -> u64 {
    stake.min(cap).max(1)
}

/// Quorum for `n` committee members: `floor(2n/3) + 1`.
pub fn quorum(n: usize) -> usize {
    (2 * n) / 3 + 1
}

/// Committee size for an epoch, from the transaction rate of the previous epoch, the current size
/// (resize step and hysteresis), and the number of eligible validators.
pub fn committee_size_for(tx_per_min: u64, current: usize, eligible: usize) -> usize {
    let target = tx_per_min.div_ceil(TX_PER_MIN_PER_SEAT) as usize;
    let mut target = target.clamp(COMMITTEE_MIN, COMMITTEE_MAX);
    if current > 0 {
        let lo = (current * (10_000 - RESIZE_STEP_BPS as usize) / 10_000).max(COMMITTEE_MIN);
        let hi = (current * (10_000 + RESIZE_STEP_BPS as usize) / 10_000).clamp(COMMITTEE_MIN, COMMITTEE_MAX);
        let lo = lo.min(hi);
        target = target.clamp(lo, hi);
        let diff = target.abs_diff(current);
        if diff * 10_000 < current * RESIZE_HYSTERESIS_BPS as usize {
            target = current;
        }
    }
    target.min(eligible).max(1.min(eligible))
}

/// The fee for moving `amount` in a transaction of `bytes` bytes.
pub fn fee_for(amount: Amount, bytes: usize, escrowed: bool) -> Amount {
    let by_rate = amount.ceil_mul_div(FEE_RATE_BPS_LAUNCH, 10_000).unwrap_or(Amount(u64::MAX));
    let by_byte = Amount((bytes as u64).saturating_mul(MIN_FEE_PER_BYTE.0));
    let mut fee = by_rate.max(by_byte).max(MIN_FEE);
    if escrowed {
        fee = Amount(fee.0.saturating_mul(ESCROW_PREMIUM_MULT));
    }
    fee
}

/// What a wallet should show before signing: the fee, the premium, and the remaining allowance.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FeeQuote {
    pub fee: Amount,
    pub escrow_premium: Amount,
    pub total: Amount,
    pub threshold: Amount,
    pub escrowed: bool,
    /// True when the payee is in the sender's trusted set and past the 48 h cool-off, so an
    /// above-threshold payment to it may be immediate, to any address type.
    pub destination_trusted: bool,
    pub remaining_daily: Amount,
    pub remaining_destination: Option<Amount>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Amount;

    #[test]
    fn quorum_rule() {
        assert_eq!(quorum(7), 5);
        assert_eq!(quorum(9), 7);
        assert_eq!(quorum(64), 43);
    }

    #[test]
    fn committee_sizing() {
        assert_eq!(committee_size_for(0, 0, 100), 7);
        assert_eq!(committee_size_for(10_000, 0, 100), 40);
        assert_eq!(committee_size_for(100_000, 0, 100), 64);
        assert_eq!(committee_size_for(100_000, 8, 100), 12); // +50 % step
        assert_eq!(committee_size_for(0, 7, 3), 3); // never more than eligible
        assert_eq!(committee_size_for(2_000, 8, 100), 8); // hysteresis
    }

    #[test]
    fn weight_is_linear_up_to_the_cap() {
        let cap = 150_000;
        assert_eq!(reward_weight(5_000, cap), 5_000);
        assert_eq!(reward_weight(150_000, cap), 150_000);
        assert_eq!(reward_weight(250_000, cap), cap, "the cap binds, not a curve");
        assert_eq!(reward_weight(0, cap), 1, "a staked validator always counts");
    }

    #[test]
    fn minimum_fee_dominates_small_payments() {
        assert_eq!(fee_for(Amount::from_wok(1), 4_600, false), MIN_FEE);
        assert_eq!(fee_for(Amount::from_wok(1_000), 4_600, false).0, 50_000_000); // 0.5 WOK
        assert_eq!(fee_for(Amount::from_wok(1_000), 4_600, true).0, 500_000_000); // 10x premium, 5 WOK
    }
}
