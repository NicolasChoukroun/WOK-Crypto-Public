//! Algebraic hash for the committed state trees: Poseidon2 over BabyBear.
//!
//! The five state roots in every header (`utxo_root`, `key_state_root`, `validator_root`,
//! `stake_root`, `globals_root`) are what the epoch STARK proves a transition between. A bitwise
//! hash such as BLAKE3 costs dozens of times more rows inside a STARK than an algebraic one, so
//! the state trees use Poseidon2 from launch; transaction ids, block hashes and every other
//! digest stay on BLAKE3 ([`crate::hash`]). Changing this file changes every state root, which is
//! a hard fork.
//!
//! Parameters (fixed, part of the protocol):
//!  * field BabyBear, p = 2^31 − 2^27 + 1;
//!  * permutation Poseidon2, width 16, S-box x^7, 8 full and 13 partial rounds, with the round
//!    constants of Plonky3 0.8.0 (`default_babybear_poseidon2_16`, Grain LFSR generated);
//!  * digest: 8 field elements, written as 8 little-endian `u32` (32 bytes, always canonical).
//!
//! Leaf hash (sponge, rate 8, capacity 8): the byte string
//! `len(tag) as u32 LE ‖ tag ‖ len(data) as u64 LE ‖ data ‖ 0x01 ‖ 0x00…` is padded to a multiple
//! of 24 bytes; every 3 bytes become one element (little-endian, < 2^24 < p); each block of 8
//! elements is added into state[0..8] and the state is permuted. The capacity starts at
//! state[8] = 1, so a sponge call can never equal a node compression (whose capacity is the right
//! child). The digest is state[0..8].
//!
//! Node compression (Merkle tree): state = left ‖ right, permute, digest = state[0..8] + left
//! (element-wise feed-forward, so the map is not invertible). One permutation per node, which is
//! what a hand-written AIR wants.
//!
//! Tree shape: the same binary tree as [`crate::hash::merkle_root`]: empty → zero digest, one
//! leaf → the leaf, an odd node at the end of a level moves up unchanged.

use std::sync::OnceLock;

use p3_baby_bear::{default_babybear_poseidon2_16, BabyBear, Poseidon2BabyBear};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;

use crate::hash::Hash32;

const WIDTH: usize = 16;
const RATE: usize = 8;
const BYTES_PER_ELEM: usize = 3;
const BLOCK_BYTES: usize = RATE * BYTES_PER_ELEM;

/// `BYTE[i][b]` is the field element of byte `b` at position `i`: `b · 256^i`. Making an element
/// from an integer takes a 64-bit remainder, which is slow in the zkVM (12 % of an epoch's cycles
/// before this table); two field additions give the same element.
static BYTE: [[BabyBear; 256]; BYTES_PER_ELEM] = {
    let mut t = [[BabyBear::new(0); 256]; BYTES_PER_ELEM];
    let mut i = 0;
    while i < BYTES_PER_ELEM {
        let mut b = 0;
        while b < 256 {
            t[i][b] = BabyBear::new((b as u32) << (8 * i));
            b += 1;
        }
        i += 1;
    }
    t
};

fn perm() -> &'static Poseidon2BabyBear<WIDTH> {
    static P: OnceLock<Poseidon2BabyBear<WIDTH>> = OnceLock::new();
    P.get_or_init(default_babybear_poseidon2_16)
}

fn digest_of(state: &[BabyBear; WIDTH]) -> Hash32 {
    let mut out = [0u8; 32];
    for i in 0..RATE {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].as_canonical_u32().to_le_bytes());
    }
    Hash32(out)
}

/// Read a digest back as field elements. A digest made here is always canonical; anything else
/// (for instance the zero digest of an empty tree) is reduced, which is deterministic.
fn elems_of(h: &Hash32) -> [BabyBear; RATE] {
    let mut e = [BabyBear::ZERO; RATE];
    for (i, x) in e.iter_mut().enumerate() {
        let v = u32::from_le_bytes(h.0[i * 4..i * 4 + 4].try_into().unwrap());
        *x = BabyBear::new(v);
    }
    e
}

/// Poseidon2 sponge hash of `data` under the domain tag `tag`.
///
/// On a node the roots are recomputed for every block over the whole state, and Poseidon2 is
/// about 40 times slower than BLAKE3 on a CPU, so leaf digests are memoised under a BLAKE3 key
/// of the same input. The memo changes no result; it is skipped inside the zkVM, where each
/// leaf is hashed once per epoch.
pub fn leaf(tag: &[u8], data: &[u8]) -> Hash32 {
    #[cfg(not(target_os = "zkvm"))]
    {
        use std::collections::HashMap;
        use std::sync::Mutex;
        // 262 144 leaves is a few MB: enough to make a block's repeated leaves free, without
        // letting the cache grow into a standing hundred-megabyte cost beside the state itself.
        const MEMO_MAX: usize = 1 << 18;
        static MEMO: OnceLock<Mutex<HashMap<[u8; 32], Hash32>>> = OnceLock::new();
        let key = Hash32::tagged(b"wok/state-hash-memo", &[tag, data]).0;
        let memo = MEMO.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(h) = memo.lock().ok().and_then(|m| m.get(&key).copied()) {
            return h;
        }
        let h = leaf_uncached(tag, data);
        if let Ok(mut m) = memo.lock() {
            if m.len() >= MEMO_MAX {
                m.clear();
            }
            m.insert(key, h);
        }
        h
    }
    #[cfg(target_os = "zkvm")]
    leaf_uncached(tag, data)
}

fn leaf_uncached(tag: &[u8], data: &[u8]) -> Hash32 {
    let mut bytes = Vec::with_capacity(13 + tag.len() + data.len() + BLOCK_BYTES);
    bytes.extend_from_slice(&(tag.len() as u32).to_le_bytes());
    bytes.extend_from_slice(tag);
    bytes.extend_from_slice(&(data.len() as u64).to_le_bytes());
    bytes.extend_from_slice(data);
    bytes.push(0x01);
    while bytes.len() % BLOCK_BYTES != 0 {
        bytes.push(0);
    }
    let p = perm();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[RATE] = BabyBear::ONE;
    for block in bytes.chunks(BLOCK_BYTES) {
        for i in 0..RATE {
            let c = &block[i * BYTES_PER_ELEM..(i + 1) * BYTES_PER_ELEM];
            state[i] += BYTE[0][c[0] as usize] + BYTE[1][c[1] as usize] + BYTE[2][c[2] as usize];
        }
        p.permute_mut(&mut state);
    }
    digest_of(&state)
}

/// Two-to-one compression of two child digests.
pub fn node(left: &Hash32, right: &Hash32) -> Hash32 {
    let l = elems_of(left);
    let r = elems_of(right);
    let mut state = [BabyBear::ZERO; WIDTH];
    state[..RATE].copy_from_slice(&l);
    state[RATE..].copy_from_slice(&r);
    perm().permute_mut(&mut state);
    for i in 0..RATE {
        state[i] += l[i];
    }
    digest_of(&state)
}

/// Binary Merkle root over Poseidon2 leaf digests.
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return Hash32::ZERO;
    }
    let mut level: Vec<Hash32> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next.push(node(&pair[0], &pair[1]));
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
    fn digests_are_canonical_and_domain_separated() {
        let a = leaf(b"wok/x", b"1");
        for i in 0..8 {
            let v = u32::from_le_bytes(a.0[i * 4..i * 4 + 4].try_into().unwrap());
            assert!(v < 0x7800_0001);
        }
        assert_ne!(a, leaf(b"wok/y", b"1"));
        assert_ne!(a, leaf(b"wok/x", b"1\0"));
        assert_ne!(leaf(b"", b""), Hash32::ZERO);
        // Exactly one block versus two blocks.
        assert_ne!(leaf(b"t", &[0u8; 10]), leaf(b"t", &[0u8; 11]));
    }

    #[test]
    fn merkle_is_order_and_leaf_sensitive() {
        let a = leaf(b"t", b"a");
        let b = leaf(b"t", b"b");
        let c = leaf(b"t", b"c");
        assert_eq!(merkle_root(&[a]), a);
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[a, c]));
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b]));
        assert_ne!(node(&a, &b), leaf(b"t", &[a.0, b.0].concat()));
    }

    #[test]
    fn the_byte_table_gives_the_element_of_the_integer() {
        for v in (0..1u32 << 24).step_by(251).chain([255, 256, 0xFFFF, 0x10000, 0xFF_FFFF]) {
            let sum = BYTE[0][(v & 255) as usize] + BYTE[1][(v >> 8 & 255) as usize] + BYTE[2][(v >> 16) as usize];
            assert_eq!(sum, BabyBear::new(v));
        }
    }

    /// Pins the parameters: if a dependency upgrade changed the round constants, every state root
    /// on the chain would change. This vector must never move.
    #[test]
    fn known_answer() {
        let h = leaf(b"wok/kat", b"WOK");
        assert_eq!(h.to_hex(), KAT_LEAF);
        let n = node(&h, &h);
        assert_eq!(n.to_hex(), KAT_NODE);
    }

    const KAT_LEAF: &str = "660ca64e7e8814485cefc3383a1a8a1b62d5196fc367002d9eee563da6d0501a";
    const KAT_NODE: &str = "94257f11e4a113706f08f94aeee6d26a93d38a1b645ca239a2eda57469ae220b";
}

#[cfg(test)]
mod bench {
    /// `cargo test --release -p wok-core state_hash::bench -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn root_of_100k_leaves() {
        let data = vec![7u8; 200];
        let t = std::time::Instant::now();
        let leaves: Vec<_> = (0..100_000u32).map(|i| super::leaf(b"wok/utxo/v3", &[&i.to_le_bytes()[..], &data].concat())).collect();
        let l = t.elapsed();
        let r = super::merkle_root(&leaves);
        let t2 = std::time::Instant::now();
        let again: Vec<_> = (0..100_000u32).map(|i| super::leaf(b"wok/utxo/v3", &[&i.to_le_bytes()[..], &data].concat())).collect();
        println!("memoised second pass: {:?}", t2.elapsed());
        assert_eq!(again, leaves);
        println!("100k leaves of 204 B: leaves {:?}, tree {:?}, root {}", l, t.elapsed() - l, r.short());
        let t = std::time::Instant::now();
        let b: Vec<_> = (0..100_000u32).map(|i| crate::hash::Hash32::tagged(b"wok/utxo/v2", &[&i.to_le_bytes()[..], &data])).collect();
        println!("BLAKE3 for comparison: {:?} ({})", t.elapsed(), b.len());
    }
}
