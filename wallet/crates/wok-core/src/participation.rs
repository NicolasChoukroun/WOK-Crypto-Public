//! Participation: how every running wallet, with no stake and no bond, validates and is paid.
//!
//! 1. A wallet enrols once, for free. A validator on the committee lists it in an `Action::Join`
//!    (its address and the `tip` of a hash chain only the wallet can walk back). The chain limits
//!    how many wallets each validator may enrol per epoch; whom it accepts is the validator's own
//!    rule (a few per internet address, see `wok-net`).
//! 2. From the second epoch after that, the wallet attests once per epoch (`Action::Attest`): it
//!    names the block that opened the epoch and reveals the next value of its hash chain.
//! 3. When the epoch closes, the basic pool is divided equally among its attesters. The share is
//!    one number in the ledger (`ChainState::payouts`), not an output per wallet: each wallet's part
//!    is credited when it attests again, or when it is dropped for being away.
//! 4. A credited share becomes *participation stake*: bonded under [`PARTICIPATION`], which is no
//!    validator and has no vote, so millions of small wallets cannot shift consensus and need not
//!    pick a validator. `Action::Activate` turns it into a delegation; unstaking it takes the usual
//!    30 days. With restaking off the share is paid liquid instead.

use serde::{Deserialize, Serialize};

use crate::address::Address;
use crate::amount::Amount;
use crate::hash::Hash32;

/// The "validator" id that participation stake is held under in `Stake::delegations`. No validator
/// has it (an id is the hash of a key), so the stake carries no vote and cannot be slashed.
pub const PARTICIPATION: [u8; 32] = [0; 32];

/// Length of a wallet's hash chain in epochs, and of the era it belongs to. A chain covers its era
/// and the next one, so a wallet can attest for at least `CHAIN_ERA` epochs before it enrols again.
pub const CHAIN_LENGTH: u64 = 4_096;
pub const CHAIN_ERA: u64 = 2_048;

/// One enrolled wallet, in consensus state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Participant {
    pub address: Address,
    /// The epoch it enrolled in.
    pub since_epoch: u64,
    /// The last revealed value of its hash chain (the commitment at first), and its epoch.
    pub tip: Hash32,
    pub tip_epoch: u64,
    /// The epoch of an attestation whose share has not been credited yet.
    pub unpaid: Option<u64>,
    /// Credited but still too small to pay out (restaking off, `MIN_LIQUID_PAYOUT`).
    pub owed: Amount,
    /// Weight in the draw (`consensus::tickets_for`), taken when it last attested.
    pub tickets: u64,
}

/// One closed epoch's basic pool: what each attester gets, and how many have not been credited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochPayout {
    pub share: Amount,
    pub open: u64,
}

/// A participant's id commits to its payee and its hash chain, so nobody, the validator that
/// enrols it included, can register it with another payee.
pub fn participant_id(address: &Address, tip: &Hash32) -> [u8; 32] {
    let bytes = bincode::serialize(address).expect("address");
    Hash32::tagged(b"wok/participant/v1", &[&bytes, &tip.0]).0
}

/// One step of the hash chain, towards the past.
pub fn step(value: &Hash32) -> Hash32 {
    Hash32::tagged(b"wok/attest-chain/v1", &[&value.0])
}

/// Does `reveal` lead to `tip` in exactly `steps` steps?
pub fn leads_to(reveal: &Hash32, steps: u64, tip: &Hash32) -> bool {
    if steps == 0 || steps > CHAIN_LENGTH {
        return false;
    }
    let mut v = *reveal;
    for _ in 0..steps {
        v = step(&v);
    }
    v == *tip
}

/// The wallet's side: the values of one era's hash chain, from a secret only this node has.
pub struct HashChain {
    era: u64,
    /// `values[k]` belongs to epoch `era × CHAIN_ERA + k`.
    values: Vec<Hash32>,
}

impl HashChain {
    /// `secret` is the node's identity seed. The chain is bound to the network and the payee, so
    /// nothing revealed for one says anything about another.
    pub fn new(secret: &[u8; 32], genesis: &Hash32, address: &Address, era: u64) -> Self {
        let bytes = bincode::serialize(address).expect("address");
        let mut v = Hash32::tagged(b"wok/attest-seed/v1", &[secret, &genesis.0, &bytes, &era.to_le_bytes()]);
        let mut values = Vec::with_capacity(CHAIN_LENGTH as usize);
        for _ in 0..CHAIN_LENGTH {
            v = step(&v);
            values.push(v);
        }
        values.reverse();
        HashChain { era, values }
    }

    pub fn era_of(epoch: u64) -> u64 {
        epoch / CHAIN_ERA
    }

    pub fn era(&self) -> u64 {
        self.era
    }

    /// The value of `epoch`: committed to when enrolling in it, revealed when attesting for it.
    pub fn value(&self, epoch: u64) -> Option<Hash32> {
        let k = epoch.checked_sub(self.era * CHAIN_ERA)?;
        self.values.get(k as usize).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AddressKind, WalletKeys, NETWORK_DEV};

    #[test]
    fn a_later_value_leads_back_to_an_earlier_one_and_never_forward() {
        let a = WalletKeys::from_seeds([1; 32], [2; 32]).address(NETWORK_DEV, AddressKind::Direct);
        let c = HashChain::new(&[9; 32], &Hash32::of(b"g"), &a, 0);
        let (v5, v8) = (c.value(5).unwrap(), c.value(8).unwrap());
        assert!(leads_to(&v8, 3, &v5));
        assert!(!leads_to(&v8, 2, &v5));
        assert!(!leads_to(&v5, 3, &v8), "what was revealed says nothing about the next epoch");
        assert!(!leads_to(&v5, 0, &v5), "a public value is never accepted again");
        let next = HashChain::new(&[9; 32], &Hash32::of(b"g"), &a, 1);
        assert_ne!(next.value(CHAIN_ERA), c.value(CHAIN_ERA));
        assert!(c.value(CHAIN_LENGTH - 1).is_some() && c.value(CHAIN_LENGTH).is_none());
    }
}
