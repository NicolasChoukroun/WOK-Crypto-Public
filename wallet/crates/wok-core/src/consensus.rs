//! Consensus constants and the fee formula. These are chain rules: a wallet may be stricter than
//! what is here (extra warnings, lower caps) but never looser, and a block that disagrees with any
//! value below is invalid.

use crate::amount::{Amount, UNIT};

/// Above this, a payment is reversible for one hour through escrow. A protocol constant, fixed at
/// genesis; the WOK figure is repriced downward by versioned upgrade as the price rises.
pub const SPEND_THRESHOLD: Amount = Amount(5_000 * UNIT);

/// Floor for any transaction fee.
pub const MIN_FEE: Amount = Amount(100_000); // 0.001 WOK

/// The most a transaction may pay in fees, as a multiple of its minimum fee (`fee_for`). Without
/// an upper bound a stolen spend key could turn a whole balance into fees in one transaction, and
/// the daily caps, which only count outputs, would not see it (WOK-06). Honest wallets pay the
/// minimum; a fee bump ("speed up") stays far below this bound.
pub const FEE_MAX_MULTIPLE: u64 = 100;

/// Upper bound on the fee of a transaction whose minimum fee is `min_fee`.
pub fn max_fee(min_fee: Amount) -> Amount {
    Amount(min_fee.0.saturating_mul(FEE_MAX_MULTIPLE))
}

/// Smallest balance or stake an address must hold for the reserve to pay for its pre-signed
/// emergency freeze (WOK-16): an address that holds nothing has nothing to freeze, and accepting
/// such freezes from freshly made keys let anyone use up the reserve's block and day allowances.
pub const MIN_FREEZE_VALUE: Amount = Amount(1 * UNIT);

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
/// Ordinary headers expire with bodies. Archive retention is opt-in and never required for sync. This number is
/// the one the privacy claim rests on: do not make it configurable without changing the documents.
pub const BODY_RETENTION_DAYS: u64 = 30;
pub const BODY_RETENTION_SECS: u64 = BODY_RETENTION_DAYS * 24 * 3_600;
/// Epoch checkpoints are stored separately. Keep the latest certified head for snapshots.
pub const HEADER_RETENTION_SECS: u64 = BODY_RETENTION_SECS;

/// Block production window.
pub const WINDOW_BASE_SECS: u64 = 60;
pub const WINDOW_MAX_SECS: u64 = 240;
pub const BLOCK_BYTE_CAP: usize = 8 * 1024 * 1024;
pub const MAX_TXS_PER_BLOCK: usize = 4_096;
pub const MAX_MEMO_BYTES: usize = 64;
pub const MAX_OUTPUTS: usize = 256;
pub const MAX_INPUTS: usize = 256;
/// Most spendable outputs a transaction may leave at one address, and, counted apart, most payments
/// still in escrow. Escrowed ones cannot be merged, so if they took the room of the others anyone could
/// block an address for an hour; the two together stay within twice this number.
///
/// The state then grows with the number of addresses, never with the number of payments. A payment
/// that would give its payee one more is refused until the payee merges. The sender itself is never
/// locked out: over the limit, it spends every coin it can (up to `MAX_INPUTS`) for one back. What
/// the chain pays out (rewards, finished unbonding, prover bounties) is not refused, so an address
/// can pass the limit that way and merges at its next spend. Hazard, accepted by the owner: anyone
/// can fill an address with 64 tiny outputs, and it cannot be paid again before it merges. With 64 tiny
/// escrows, it can take no other escrowed payment until they are released.
pub const MAX_UTXOS_PER_ADDRESS: usize = 64;
/// Largest transaction a node accepts (256 inputs with signatures fit comfortably).
pub const MAX_TX_BYTES: usize = 1_024 * 1_024;

/// Largest committee. Every eligible validator has a seat until there are more than this; then the
/// ones with the most stake do. There is no draw: a small sample of a large set can, with bad
/// luck, hand two thirds of the votes to someone who owns far less than two thirds of the stake.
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
/// No validator's fee and proposer weight may exceed this share of all eligible stake. Stake above
/// the cap earns no extra fees, so a large holder has a reason to spread delegation. The cap never
/// applies to *votes*: capping the votes of a large stake would hand the chain to whoever registers
/// a few small validators (see `has_quorum`).
pub const MAX_STAKE_SHARE_BPS: u64 = 1_500; // 15 %
/// Share of every block's fees for the basic pool: 20 % of the block's total fees, divided equally,
/// once per epoch, among every wallet that attested in that epoch (`Action::Attest`). No stake, bond
/// or fee is needed to earn it. What is left after the reserve (5 %), the prover (12 %) and this
/// pool, 63 %, goes to the validators on the committee and to everyone who delegated to them.
pub const BASIC_SHARE_BPS: u64 = 2_000; // 20 %

// ---- participation: every running wallet attests and is paid from the basic pool

/// How many attestations one epoch is sized for. While the network has no more tickets than this,
/// every wallet attests in every epoch; above it each epoch draws about this many, and stake buys
/// better odds (`tickets_for`).
pub const ATTESTERS_PER_EPOCH: u64 = 65_536;
/// New wallets the whole committee may enrol per epoch, divided between its members by weight. A
/// free wallet is free to duplicate, so this is the ceiling on how fast anyone, a dishonest
/// validator included, can add identities.
pub const JOINS_PER_EPOCH: u64 = 20_000;
/// Most enrolments in one `Action::Join`.
pub const MAX_JOINS_PER_TX: usize = 512;
/// Most enrolled wallets one payee address may name. The basic pool pays every wallet the same
/// flat share, so without this limit a single address could multiply its share by enrolling many
/// ids that all name it. Enrolment beyond this is refused by consensus (`validate_join`).
pub const MAX_PARTICIPANTS_PER_PAYEE: u64 = 4;
/// A wallet attests from the second epoch after the one it enrolled in: one whole epoch of tenure.
/// The seed of that epoch does not exist yet when it enrols, so an identity cannot be chosen to
/// win the draw.
pub const PARTICIPANT_TENURE_EPOCHS: u64 = 2;
/// A wallet that attested nothing for this many epochs is paid what it is owed and dropped. Scaled
/// up with the draw, to reduce removal when a wallet is rarely drawn.
pub const PARTICIPANT_ABSENCE_EPOCHS: u64 = 30;
/// Most wallets dropped at one epoch boundary.
pub const PARTICIPANT_PRUNE_MAX: usize = 20_000;
/// With restaking off, basic rewards wait until they reach this and are then paid in one output.
pub const MIN_LIQUID_PAYOUT: Amount = Amount(UNIT);
/// Stake that counts as "staking" and as "large" in the draw.
pub const STAKER_LEVEL: Amount = Amount(1_000 * UNIT);
pub const LARGE_STAKER_LEVEL: Amount = Amount(10_000 * UNIT);

/// Tickets in the draw for an epoch's attesters: 1 at the basic level, 2 from 1 000 WOK staked,
/// 4 from 10 000 WOK.
pub fn tickets_for(stake: Amount) -> u64 {
    if stake >= LARGE_STAKER_LEVEL {
        4
    } else if stake >= STAKER_LEVEL {
        2
    } else {
        1
    }
}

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
/// taken beside the 5 % reserve and the 20 % basic pool, collected per
/// epoch, and paid to
/// the first valid proof of that epoch. No proof, no payout: the bounty returns to the reserve
/// once the epoch's bodies are deleted. Decided 2026-12-13.
pub const PROVER_SHARE_BPS: u64 = 1_200; // 12 %
/// The "prover of the day" (drawn from opted-in provers) has this long after its epoch closes
/// to claim the bounty alone; after it anyone with a valid proof may.
pub const PROVER_HEAD_START_MS: u64 = 6 * 3_600 * 1_000;
/// Each epoch proof extends the one before it. When an epoch's bounty has been open this long and
/// nobody proved it, a later epoch may be proved on its own and start a new run
/// (`ChainState::may_restart_proofs`): 20 of the 30 days its bodies are kept, which leaves ten to
/// prove a later epoch before its own bodies go.
pub const PROOF_RESTART_MS: u64 = 20 * 24 * 3_600 * 1_000;
/// Share of a validator's stake (and its delegators') moved to the fee reserve on proven
/// equivocation. Moved, not burned: supply is unchanged.
pub const SLASH_EQUIVOCATION_BPS: u64 = 5_000; // 50 %
/// An epoch ends after this many blocks or this much time, whichever comes first.
pub const EPOCH_MAX_MS: u64 = 24 * 3_600 * 1_000;
/// The admission phase ends by itself at the first epoch that starts with this many eligible
/// validators: from then on anyone with the minimum bond may register. The registrar can end it
/// earlier (`Action::OpenRegistration`), never later.
pub const OPEN_REGISTRATION_AT: usize = 21;
/// Stake an address must hold to be in the draw for prover of the day. Without it the draw could
/// be filled with free addresses.
pub const MIN_PROVER_STAKE: Amount = Amount(1_000 * UNIT);
/// Smallest partial unstake, and the most unbonding entries one address may have open: every
/// entry is consensus state for 30 days.
pub const MIN_UNSTAKE: Amount = Amount(UNIT);
pub const MAX_UNBONDING_ENTRIES: usize = 32;
/// Raising an address's global daily cap above the ordinary ceiling is allowed up to this
/// multiple of the threshold (exchanges, merchants), takes effect only after the 48 h cool-off,
/// and needs the recovery key. Lowering a cap is immediate.
pub const HIGH_CAP_MULT: u64 = 2_000;
/// Window soft-close backlog: below this many pending bytes the window closes at 60 s;
/// above it the window extends in 60 s steps to 240 s, or closes at the byte cap.
pub const WINDOW_BACKLOG_BYTES: usize = 2 * 1024 * 1024;

/// Fee and proposer weight of one validator: `stake`, capped by the caller at `MAX_STAKE_SHARE_BPS` of all eligible
/// stake. Linear, so income is proportional for everyone below the cap. Never zero for a staked
/// validator.
pub fn reward_weight(stake: u64, cap: u64) -> u64 {
    stake.min(cap).max(1)
}

/// A quorum: strictly more than two thirds of the committee's voting power. Power is the stake
/// behind each member when the epoch began, uncapped, so finalising a block takes two thirds of the
/// stake, however many validators it is split into.
pub fn has_quorum(signed: u128, total: u128) -> bool {
    total > 0 && signed * 3 > total * 2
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
    fn a_quorum_is_more_than_two_thirds_of_the_stake() {
        assert!(!has_quorum(2, 3), "exactly two thirds is not enough");
        assert!(has_quorum(5, 7));
        assert!(!has_quorum(4, 7));
        assert!(has_quorum(1, 1));
        assert!(!has_quorum(0, 0));
        // Three validators at the minimum bond against one with 100 M.
        let (small, big) = (3 * MIN_VALIDATOR_BOND.0 as u128, 100_000_000 * UNIT as u128);
        assert!(!has_quorum(small, small + big));
        assert!(has_quorum(big, small + big));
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
