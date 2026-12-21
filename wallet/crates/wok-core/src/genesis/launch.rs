//! Main-network launch schedule shared by the plan builder and genesis import.
use super::*;
use crate::consensus;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn operator_name(label: &str) -> String {
    label
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Operator labels are declarations. They cannot establish actual independence.
/// Group actual committee votes after all genesis delegations, never capped fee weights.
pub fn check_launch_power(state: &ChainState) -> Result<()> {
    let mut groups = BTreeMap::<String, u128>::new();
    let mut total = 0u128;
    for seat in &state.committee {
        let label = state
            .validators
            .get(&seat.id)
            .and_then(|v| v.entity.as_deref())
            .unwrap_or_default();
        let name = operator_name(label);
        if name.is_empty() {
            return Err(Error::Genesis(
                "declare the controlling operator for each mainnet validator".into(),
            ));
        }
        total += seat.power as u128;
        *groups.entry(name).or_default() += seat.power as u128;
    }
    for (name, votes) in groups {
        if !consensus::has_quorum(total - votes, total) {
            return Err(Error::Genesis(format!("operator {name} has {votes}/{total} votes; each operator must hold less than one third at launch")));
        }
    }
    Ok(())
}

/// One line of the tokenomics schedule.
pub struct Bucket {
    pub key: &'static str,
    pub wok: u64,
    pub note: &'static str,
    /// Months before the first release, and the number of monthly releases. `None`: liquid.
    pub release: Option<(u64, u32)>,
    /// Delegated to the genesis validators from the first block instead of paid out.
    pub staked: bool,
}

/// 30.4375 days.
pub const MONTH_MS: u64 = 2_629_800_000;

/// The whole supply except the validators' own stake (`VALIDATOR_WOK`): 1,000,000,000 together.
pub const BUCKETS: [Bucket; 8] = [
    Bucket {
        key: "founder",
        wok: 350_000_000,
        note: "founder and team, staked from genesis: locked 12 months, then 36 monthly releases",
        release: Some((13, 36)),
        staked: true,
    },
    Bucket {
        key: "treasury",
        wok: 80_000_000,
        note: "treasury, liquid at launch",
        release: None,
        staked: false,
    },
    Bucket {
        key: "treasuryVesting",
        wok: 60_000_000,
        note: "treasury, 36 monthly releases",
        release: Some((1, 36)),
        staked: false,
    },
    Bucket {
        key: "strategic",
        wok: 60_000_000,
        note: "strategic and venture: locked 6 months, then 18 monthly releases",
        release: Some((7, 18)),
        staked: false,
    },
    Bucket {
        key: "community",
        wok: 25_000_000,
        note: "community and validator bootstrap, liquid at launch",
        release: None,
        staked: false,
    },
    Bucket {
        key: "communityVesting",
        wok: 215_000_000,
        note: "community and validator bootstrap, 24 monthly releases",
        release: Some((1, 24)),
        staked: false,
    },
    Bucket {
        key: "sale",
        wok: 150_000_000,
        note: "public sale and liquidity, liquid at launch",
        release: None,
        staked: false,
    },
    Bucket {
        key: "ecosystem",
        wok: 50_000_000,
        note: "ecosystem, audits and grants, 36 monthly releases",
        release: Some((1, 36)),
        staked: false,
    },
];

/// Split evenly between the genesis validators, out of the community allocation.
pub const VALIDATOR_WOK: u64 = 10_000_000;

/// The main network needs this many validators at genesis: with four equal ones, one can be off
/// without stopping the chain.
pub const MAIN_MIN_VALIDATORS: usize = 4;

pub const MAIN_RESERVE: Amount = Amount(UNIT / 10);
pub const REGISTRAR_NOTE: &str = "registrar fee float (from the treasury)";

impl Bucket {
    pub fn vesting(&self) -> Option<Vesting> {
        self.release.map(|(first, tranches)| Vesting {
            cliff_ms: first * MONTH_MS,
            tranches,
            interval_ms: MONTH_MS,
        })
    }
}

/// The placeholder opened while `network` has no genesis. Nobody holds the key of its validator or
/// of its coins: both are made from a hash, so it can never have a second block.
pub fn before_launch(network: u8, name: &str, image: [u32; 8]) -> GenesisSpec {
    let address = |what: &[u8]| Address {
        kind: AddressKind::Direct,
        hash: Hash32::tagged(b"wok/before-launch", &[what]).0,
        network,
    };
    let mut pubkey = vec![0u8; 1312];
    blake3::Hasher::new_derive_key("WOK before-launch validator, no private key exists")
        .finalize_xof()
        .fill(&mut pubkey);
    let bond = consensus::MIN_VALIDATOR_BOND;
    GenesisSpec {
        network,
        chain_name: format!("WOK {} (not launched yet)", name),
        timestamp_ms: 1_767_225_600_000,
        escrow_threshold: consensus::SPEND_THRESHOLD,
        fee_reserve_bps: consensus::FEE_RESERVE_BPS,
        initial_reserve: Amount::ZERO,
        // A main-network genesis must name a proof program (WOK-10); the waiting room names the
        // one this build has (or a fixed placeholder if it has none).
        proof_images: vec![image],
        commission_bps: consensus::COMMISSION_BPS,
        protocol: crate::PROTOCOL,
        epoch_blocks: default_epoch_blocks(),
        epoch_ms: default_epoch_ms(),
        registrar: None,
        allocations: vec![GenesisAllocation {
            address: address(b"supply"),
            amount: Amount(crate::amount::MAX_SUPPLY - bond.0),
            note: "placeholder".into(),
            vesting: None,
            stake_with: None,
        }],
        validators: vec![GenesisValidator {
            pubkey,
            reward: address(b"validator"),
            stake: bond,
            entity: None,
            locked_until_ms: None,
        }],
    }
}

impl GenesisSpec {
    /// Only the exact inert waiting room is exempt. It is never a launch file.
    pub fn is_main_placeholder(&self) -> bool {
        self.network == NETWORK_MAIN
            && self.validators.len() == 1
            && self.proof_images.len() == 1
            && *self == before_launch(NETWORK_MAIN, "main", self.proof_images[0])
    }

    pub(super) fn validate_main(&self) -> Result<()> {
        let bad = |msg: &str| Error::Genesis(msg.into());
        if self.is_main_placeholder() {
            return Ok(());
        }
        if self.chain_name.trim().is_empty()
            || self.timestamp_ms == 0
            || self.timestamp_ms.checked_add(48 * MONTH_MS).is_none()
        {
            return Err(bad("invalid mainnet chain name or launch date"));
        }
        if self.protocol != crate::PROTOCOL
            || self.escrow_threshold != consensus::SPEND_THRESHOLD
            || self.fee_reserve_bps != consensus::FEE_RESERVE_BPS
            || self.commission_bps != consensus::COMMISSION_BPS
            || self.initial_reserve != MAIN_RESERVE
            || self.proof_images.len() != 1
        {
            return Err(bad("mainnet requires the launch protocol, fee schedule, initial reserve and one proof program"));
        }
        let count = self.validators.len();
        if count < MAIN_MIN_VALIDATORS
            || count as u64 > VALIDATOR_WOK * UNIT / consensus::MIN_VALIDATOR_BOND.0
        {
            return Err(bad(
                "mainnet needs at least four validators with the minimum self-bond",
            ));
        }
        let registrar = self
            .registrar
            .ok_or_else(|| bad("mainnet requires a registrar"))?;
        let mut addresses = BTreeSet::new();
        let mut identities = BTreeSet::new();
        let public_dev = crate::keys::IdentityKey::from_seed([7; 32]).public_bytes();
        let each = VALIDATOR_WOK * UNIT / count as u64;
        for (i, v) in self.validators.iter().enumerate() {
            let stake = if i + 1 == count {
                VALIDATOR_WOK * UNIT - each * i as u64
            } else {
                each
            };
            if v.entity.as_deref().is_none_or(|e| e.trim().is_empty()) {
                return Err(bad(
                    "declare the controlling operator for each mainnet validator",
                ));
            }
            if v.pubkey.len() != 1312
                || v.pubkey == public_dev
                || !identities.insert(&v.pubkey)
                || !addresses.insert(v.reward)
                || v.stake.0 != stake
                || v.locked_until_ms.is_some()
            {
                return Err(bad(
                    "invalid mainnet validator, operator, reward address or bond",
                ));
            }
        }

        // Reconcile in atomic units. The last liquid treasury share funds the
        // reserve, and the registrar has a separate whole-WOK float.
        let targets: Vec<_> = (0..count as u32).collect();
        let mut rows = self.allocations.iter().peekable();
        for bucket in &BUCKETS {
            let mut total = 0u64;
            let vesting = bucket.vesting();
            while let Some(a) = rows.next_if(|a| a.note == bucket.note) {
                if a.address == registrar
                    || !addresses.insert(a.address)
                    || a.amount == Amount::ZERO
                    || a.vesting != vesting
                    || a.stake_with.as_ref() != bucket.staked.then_some(&targets)
                {
                    return Err(Error::Genesis(format!(
                        "invalid {} allocation or vesting schedule",
                        bucket.key
                    )));
                }
                let last_treasury =
                    bucket.key == "treasury" && rows.peek().is_none_or(|r| r.note != bucket.note);
                let gross = a.amount.0 + if last_treasury { MAIN_RESERVE.0 } else { 0 };
                if gross % UNIT != 0 {
                    return Err(bad(
                        "mainnet allocation shares must be whole WOK before the reserve deduction",
                    ));
                }
                total += gross;
            }
            if bucket.key == "treasury" {
                let r = rows.next().ok_or_else(|| bad("missing registrar float"))?;
                if total == 0
                    || r.address != registrar
                    || r.note != REGISTRAR_NOTE
                    || !addresses.insert(registrar)
                    || r.stake_with.is_some()
                    || r.vesting.is_some()
                    || r.amount.0 < UNIT
                    || r.amount.0 % UNIT != 0
                {
                    return Err(bad(
                        "mainnet requires a distinct liquid registrar float from treasury",
                    ));
                }
                total += r.amount.0;
            }
            if total != bucket.wok * UNIT {
                return Err(Error::Genesis(format!(
                    "wrong mainnet total for {}",
                    bucket.key
                )));
            }
        }
        if rows.next().is_some() {
            return Err(bad("unexpected mainnet allocation"));
        }
        Ok(())
    }
}
