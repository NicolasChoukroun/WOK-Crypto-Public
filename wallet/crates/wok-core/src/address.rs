use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use bech32::{Bech32m, Hrp};
use bech32::primitives::decode::CheckedHrpstring;

use crate::error::{Error, Result};
use crate::hash::Hash32;

/// An address is *either* Direct or Escrow from the moment it is created, and the type is part of
/// the hash. A sender can therefore not push an escrowed payment onto a Direct receiver: the block
/// would not validate (§2.9 of the handoff).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AddressKind {
    Direct = 0,
    Escrow = 1,
}

impl AddressKind {
    pub fn code(self) -> u8 {
        self as u8
    }
    pub fn from_code(b: u8) -> Result<Self> {
        match b {
            0 => Ok(AddressKind::Direct),
            1 => Ok(AddressKind::Escrow),
            other => Err(Error::Address(format!("unknown address type {other}"))),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AddressKind::Direct => "direct",
            AddressKind::Escrow => "escrow",
        }
    }
}

/// Main-network prefix. Each network has its own prefix so an address from one network can never
/// be pasted into a wallet on another: the checksum covers the prefix, so the parse fails.
pub const HRP: &str = "wok";
pub const HRP_TEST: &str = "twok";
pub const HRP_DEV: &str = "dwok";

/// Human-readable prefix for a network id.
pub fn hrp_for(network: u8) -> &'static str {
    match network {
        crate::NETWORK_TEST => HRP_TEST,
        crate::NETWORK_DEV => HRP_DEV,
        _ => HRP,
    }
}

/// Network id for a prefix, if it is one of ours.
pub fn network_for_hrp(hrp: &str) -> Option<u8> {
    match hrp.to_ascii_lowercase().as_str() {
        HRP => Some(crate::NETWORK_MAIN),
        HRP_TEST => Some(crate::NETWORK_TEST),
        HRP_DEV => Some(crate::NETWORK_DEV),
        _ => None,
    }
}

/// `address = BLAKE3(spend_pk ‖ recovery_pk ‖ network_id ‖ type)`, printed as `wok1…` Bech32m.
/// Both public keys are hashed, so an attacker who holds the spend key still cannot swap the
/// recovery key: the address commits to both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Address {
    pub kind: AddressKind,
    pub hash: [u8; 32],
    /// The network the address belongs to. Committed in the hash and in the text prefix.
    pub network: u8,
}

impl Address {
    pub fn from_public_keys(spend_pk: &[u8], recovery_pk: &[u8], network: u8, kind: AddressKind) -> Self {
        let hash = Hash32::tagged(
            b"wok/address/v1",
            &[spend_pk, recovery_pk, &[network], &[kind.code()]],
        );
        Address { kind, hash: hash.0, network }
    }

    pub fn from_hash(kind: AddressKind, hash: [u8; 32], network: u8) -> Self {
        Address { kind, hash, network }
    }

    pub fn digest(&self) -> Hash32 {
        Hash32(self.hash)
    }

    /// The raw 33-byte payload (type byte followed by the digest) before Bech32m.
    pub fn payload(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = self.kind.code();
        out[1..].copy_from_slice(&self.hash);
        out
    }

    pub fn encode(&self) -> String {
        let hrp = Hrp::parse(hrp_for(self.network)).expect("static hrp");
        bech32::encode::<Bech32m>(hrp, &self.payload()).expect("33 bytes always fit")
    }

    pub fn parse(text: &str) -> Result<Self> {
        let s = text.trim();
        if s.is_empty() {
            return Err(Error::Address("empty address".into()));
        }
        if s.len() > 90 {
            return Err(Error::Address("address too long".into()));
        }
        // Bech32m only. `bech32::decode` accepts the old Bech32 checksum too, which is how a
        // Bitcoin-style string could otherwise be mistaken for a WOK address.
        let checked = CheckedHrpstring::new::<Bech32m>(s)
            .map_err(|e| Error::Address(format!("not a valid WOK address ({e})")))?;
        let network = network_for_hrp(&checked.hrp().to_string())
            .ok_or_else(|| Error::Address("wrong prefix (expected wok1…, twok1… or dwok1…)".into()))?;
        let (_hrp, data) = bech32::decode(s).map_err(|e| Error::Address(e.to_string()))?;
        if data.len() != 33 {
            return Err(Error::Address("wrong length for a WOK address".into()));
        }
        let kind = AddressKind::from_code(data[0])?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&data[1..]);
        Ok(Address { kind, hash, network })
    }

    /// A short middle-truncated form for menus and alerts. Full value is always available with
    /// `encode()`; the UI copies the full one.
    pub fn short(&self) -> String {
        let s = self.encode();
        if s.len() <= 22 {
            return s;
        }
        format!("{}…{}", &s[..14], &s[s.len() - 8..])
    }

    /// Direct addresses must be told what they accept, in the interface. The threshold is the
    /// chain's genesis value, passed in by the caller, never a compiled-in constant.
    pub fn accepts_up_to(&self, threshold: crate::Amount) -> Option<crate::Amount> {
        match self.kind {
            AddressKind::Direct => Some(threshold),
            AddressKind::Escrow => None,
        }
    }

    /// Parse and require a specific network.
    pub fn parse_for(text: &str, network: u8) -> Result<Self> {
        let a = Address::parse(text)?;
        if a.network != network {
            return Err(Error::Address(format!(
                "this address belongs to another network (prefix {}1…, this wallet uses {}1…)",
                hrp_for(a.network),
                hrp_for(network)
            )));
        }
        Ok(a)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl FromStr for Address {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Address::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(fill: u8) -> Vec<u8> {
        vec![fill; 1312]
    }

    #[test]
    fn round_trip_and_checksum() {
        let a = Address::from_public_keys(&pk(1), &pk(2), 1, AddressKind::Direct);
        let text = a.encode();
        assert!(text.starts_with("wok1"));
        assert_eq!(Address::parse(&text).unwrap(), a);

        // any single character change must fail the checksum
        let mut chars: Vec<char> = text.chars().collect();
        let last = chars.len() - 2;
        chars[last] = if chars[last] == 'q' { 'p' } else { 'q' };
        let broken: String = chars.into_iter().collect();
        assert!(Address::parse(&broken).is_err());
    }

    #[test]
    fn type_is_committed() {
        let d = Address::from_public_keys(&pk(1), &pk(2), 1, AddressKind::Direct);
        let e = Address::from_public_keys(&pk(1), &pk(2), 1, AddressKind::Escrow);
        assert_ne!(d.hash, e.hash);
        let back = Address::parse(&e.encode()).unwrap();
        assert_eq!(back.kind, AddressKind::Escrow);
    }

    #[test]
    fn network_is_committed() {
        let a = Address::from_public_keys(&pk(1), &pk(2), 1, AddressKind::Direct);
        let b = Address::from_public_keys(&pk(1), &pk(2), 2, AddressKind::Direct);
        assert_ne!(a.hash, b.hash);
    }

    #[test]
    fn rejects_wrong_prefix_and_length() {
        let a = Address::from_public_keys(&pk(1), &pk(2), 1, AddressKind::Direct);
        let text = a.encode();
        let swapped = text.replacen("wok1", "bc1", 1);
        let other = Address::from_public_keys(&pk(1), &pk(2), 2, AddressKind::Direct).encode();
        assert!(other.starts_with("twok1"));
        assert_eq!(Address::parse(&other).unwrap().network, 2);
        assert!(Address::parse_for(&other, 1).is_err());
        assert!(Address::parse(&swapped).is_err());
        assert!(Address::parse("wok1qqqq").is_err());
        assert!(Address::parse("hello").is_err());
    }
}
