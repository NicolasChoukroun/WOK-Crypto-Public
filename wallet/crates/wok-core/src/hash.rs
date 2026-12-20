use serde::{Deserialize, Serialize};
use std::fmt;

/// A 32-byte BLAKE3 digest. BLAKE3 is one of the two hashes the design review allows; it is fast
/// enough that a wallet can rescan its own outputs on every start without a visible delay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    pub const ZERO: Hash32 = Hash32([0u8; 32]);

    pub fn of(bytes: &[u8]) -> Self {
        Hash32(*blake3::hash(bytes).as_bytes())
    }

    /// Tagged hash: `H(tag || parts…)`. Tagging keeps two different uses of the same data from
    /// ever producing the same digest (transactions, blocks, attestations, addresses).
    pub fn tagged(tag: &[u8], parts: &[&[u8]]) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(&(tag.len() as u32).to_le_bytes());
        h.update(tag);
        for p in parts {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p);
        }
        Hash32(*h.finalize().as_bytes())
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let s = s.trim();
        // ASCII only before slicing: cutting a multi-byte character at a fixed byte index panics,
        // and this function is reachable from unauthenticated web requests (the Inspector API).
        if s.len() != 64 || !s.is_ascii() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Hash32(out))
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    /// `wok1q…`-style shortening for tables: the first 8 and last 6 hex characters.
    pub fn short(self) -> String {
        let h = self.to_hex();
        format!("{}…{}", &h[..8], &h[h.len() - 6..])
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Binary Merkle root over a list of digests. Empty list → zero hash; a single leaf is its own
/// root (this is what a block with one transaction needs).
pub fn merkle_root(hashes: &[Hash32]) -> Hash32 {
    if hashes.is_empty() {
        return Hash32::ZERO;
    }
    let mut level: Vec<Hash32> = hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next.push(Hash32::tagged(b"wok/merkle", &[&pair[0].0, &pair[1].0]));
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_changes_with_any_leaf() {
        let a = Hash32::of(b"a");
        let b = Hash32::of(b"b");
        let c = Hash32::of(b"c");
        assert_eq!(merkle_root(&[a]), a);
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[a, c]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }

    #[test]
    fn tagged_domain_separation() {
        assert_ne!(Hash32::tagged(b"x", &[b"1"]), Hash32::tagged(b"y", &[b"1"]));
        assert_ne!(Hash32::tagged(b"x", &[b"1", b"2"]), Hash32::tagged(b"x", &[b"12"]));
    }

    /// Non-ASCII input of 64 bytes used to panic while slicing a character in half (WOK-11).
    #[test]
    fn from_hex_refuses_non_ascii_without_panicking() {
        let sixty_four_bytes = format!("a{}", "€".repeat(21));
        assert_eq!(sixty_four_bytes.len(), 64);
        assert!(Hash32::from_hex(&sixty_four_bytes).is_none());
        assert!(Hash32::from_hex(&"é".repeat(32)).is_none());
        assert!(Hash32::from_hex(&"z".repeat(64)).is_none());
        assert!(Hash32::from_hex(&"0".repeat(63)).is_none());
        assert_eq!(Hash32::from_hex(&"ab".repeat(32)), Some(Hash32([0xab; 32])));
    }
}
