//! A sparse Merkle tree over the committed state, updated leaf by leaf.
//!
//! [`crate::state_hash::merkle_root`] hashes leaves in map order, so the root is a function of the
//! whole map and a block that touches three outputs still pays for hashing every output. This tree
//! is keyed: each leaf sits under the 256-bit hash of its key, so the root depends only on the
//! *set* of `(key, value)` pairs, never on insertion order, and an update costs one path from the
//! leaf to the root.
//!
//! Shape is a compressed binary radix tree (a Patricia trie): a branch is placed exactly at the
//! bit where its two subtrees first differ, so the height is `O(log n)` for random keys rather
//! than 256. The depth is hashed into every branch, so two different shapes can never produce the
//! same node digest.
//!
//! Agreement between nodes is the whole point, so the tests compare this tree against an
//! independent rebuild-from-scratch reference and require identical roots after every operation.

use crate::hash::Hash32;
use crate::state_hash::leaf;

/// Leaf digest: the key is hashed with the value, so a value cannot be moved to another key.
pub fn leaf_hash(key: &[u8; 32], value: &Hash32) -> Hash32 {
    leaf(b"wok/sparse-leaf/v1", &[key.as_slice(), value.0.as_slice()].concat())
}

/// Branch digest: both children and the split depth, so the shape is committed.
pub fn branch_hash(depth: u16, left: &Hash32, right: &Hash32) -> Hash32 {
    leaf(
        b"wok/sparse-branch/v1",
        &[&depth.to_le_bytes()[..], left.0.as_slice(), right.0.as_slice()].concat(),
    )
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
enum Node {
    Empty,
    Leaf { key: [u8; 32], value: Hash32, hash: Hash32 },
    Branch { depth: u16, left: Box<Node>, right: Box<Node>, hash: Hash32 },
}

impl Node {
    fn hash(&self) -> Hash32 {
        match self {
            Node::Empty => Hash32::ZERO,
            Node::Leaf { hash, .. } | Node::Branch { hash, .. } => *hash,
        }
    }

    fn leaf(key: [u8; 32], value: Hash32) -> Node {
        Node::Leaf { key, value, hash: leaf_hash(&key, &value) }
    }

    fn branch(depth: u16, left: Node, right: Node) -> Node {
        let hash = branch_hash(depth, &left.hash(), &right.hash());
        Node::Branch { depth, left: Box::new(left), right: Box::new(right), hash }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Node::Empty)
    }

    /// Any key in this subtree, used to find where a new key diverges.
    fn any_key(&self) -> [u8; 32] {
        match self {
            Node::Empty => [0u8; 32],
            Node::Leaf { key, .. } => *key,
            Node::Branch { left, right, .. } => {
                if left.is_empty() {
                    right.any_key()
                } else {
                    left.any_key()
                }
            }
        }
    }
}

fn bit(key: &[u8; 32], depth: u16) -> u8 {
    (key[(depth / 8) as usize] >> (7 - (depth % 8))) & 1
}

/// First bit at or after `from` where two keys differ; 256 when they are equal.
fn first_diff(a: &[u8; 32], b: &[u8; 32], from: u16) -> u16 {
    let mut d = from;
    while d < 256 {
        if bit(a, d) != bit(b, d) {
            return d;
        }
        d += 1;
    }
    256
}

/// One subtree, keyed by 256-bit key hashes.
///
/// Serialised with the state: a node that reloads a chain file, and the epoch prover's guest,
/// both need the trees to keep the roots incremental rather than recomputing them from every leaf.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SparseTree {
    root: Node,
    len: usize,
}

impl Default for SparseTree {
    fn default() -> Self {
        Self::new()
    }
}

impl SparseTree {
    pub fn new() -> Self {
        SparseTree { root: Node::Empty, len: 0 }
    }

    pub fn root(&self) -> Hash32 {
        self.root.hash()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Append or replace the leaf at `key`. Returns true when a new key was added.
    pub fn insert(&mut self, key: [u8; 32], value: Hash32) -> bool {
        let (node, replaced) = insert_at(std::mem::replace(&mut self.root, Node::Empty), key, value, 0);
        self.root = node;
        if replaced.is_none() {
            self.len += 1;
            true
        } else {
            false
        }
    }

    /// Remove the leaf at `key`. Returns true when it existed.
    pub fn remove(&mut self, key: &[u8; 32]) -> bool {
        let (node, removed) = remove_at(std::mem::replace(&mut self.root, Node::Empty), key, 0);
        self.root = node;
        if removed {
            self.len -= 1;
        }
        removed
    }

    /// Build from pairs; a later pair with the same key wins, as `insert` would.
    pub fn from_pairs(pairs: impl IntoIterator<Item = ([u8; 32], Hash32)>) -> Self {
        let mut t = SparseTree::new();
        for (k, v) in pairs {
            t.insert(k, v);
        }
        t
    }
}

/// Insert, returning the new node and the value it replaced (`None` when the key was new).
fn insert_at(node: Node, key: [u8; 32], value: Hash32, at: u16) -> (Node, Option<Hash32>) {
    match node {
        Node::Empty => (Node::leaf(key, value), None),
        Node::Leaf { key: k, value: v, .. } => {
            if k == key {
                (Node::leaf(key, value), Some(v))
            } else {
                let d = first_diff(&k, &key, at);
                let (l, r) = if bit(&k, d) == 0 {
                    (Node::leaf(k, v), Node::leaf(key, value))
                } else {
                    (Node::leaf(key, value), Node::leaf(k, v))
                };
                (Node::branch(d, l, r), None)
            }
        }
        Node::Branch { depth, left, right, hash } => {
            if at == depth {
                if bit(&key, depth) == 0 {
                    let (l, replaced) = insert_at(*left, key, value, depth + 1);
                    (Node::branch(depth, l, *right), replaced)
                } else {
                    let (r, replaced) = insert_at(*right, key, value, depth + 1);
                    (Node::branch(depth, *left, r), replaced)
                }
            } else if at < depth {
                // The walk is above this branch. The key either diverges from the subtree's shared
                // prefix before the branch (a new parent goes in), or it agrees with it and belongs
                // somewhere inside: descending is then correct.
                let existing = Node::Branch { depth, left: left.clone(), right: right.clone(), hash };
                let d = first_diff(&existing.any_key(), &key, at);
                if d < depth {
                    let (l, r) = if bit(&key, d) == 0 {
                        (Node::leaf(key, value), existing)
                    } else {
                        (existing, Node::leaf(key, value))
                    };
                    (Node::branch(d, l, r), None)
                } else if bit(&key, depth) == 0 {
                    let (l, replaced) = insert_at(*left, key, value, depth + 1);
                    (Node::branch(depth, l, *right), replaced)
                } else {
                    let (r, replaced) = insert_at(*right, key, value, depth + 1);
                    (Node::branch(depth, *left, r), replaced)
                }
            } else {
                // at > depth cannot happen: the walk descends one bit at a time from the root.
                debug_assert!(false, "sparse tree walk passed a branch");
                (Node::Empty, None)
            }
        }
    }
}

/// Rebuild a branch from two children, collapsing when one is gone. A branch with a single child
/// is not a canonical shape: the surviving subtree takes the branch's place.
fn join(depth: u16, left: Node, right: Node) -> Node {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => Node::Empty,
        (true, false) => right,
        (false, true) => left,
        (false, false) => Node::branch(depth, left, right),
    }
}

fn remove_at(node: Node, key: &[u8; 32], at: u16) -> (Node, bool) {
    match node {
        Node::Empty => (Node::Empty, false),
        Node::Leaf { key: k, value, .. } => {
            if &k == key {
                (Node::Empty, true)
            } else {
                (Node::leaf(k, value), false)
            }
        }
        Node::Branch { depth, left, right, .. } => {
            if at == depth {
                let (l, r, removed) = if bit(key, depth) == 0 {
                    let (l, ok) = remove_at(*left, key, depth + 1);
                    (l, *right, ok)
                } else {
                    let (r, ok) = remove_at(*right, key, depth + 1);
                    (*left, r, ok)
                };
                if !removed {
                    return (Node::branch(depth, l, r), false);
                }
                (join(depth, l, r), true)
            } else if at < depth {
                // Above this branch the key either diverges (it is not here) or agrees with the
                // subtree's prefix, in which case it may still be inside: descend.
                let node = Node::Branch { depth, left: left.clone(), right: right.clone(), hash: branch_hash(depth, &left.hash(), &right.hash()) };
                if first_diff(&node.any_key(), key, at) < depth {
                    return (node, false);
                }
                if bit(key, depth) == 0 {
                    let (l, ok) = remove_at(*left, key, depth + 1);
                    (if ok { join(depth, l, *right) } else { Node::branch(depth, l, *right) }, ok)
                } else {
                    let (r, ok) = remove_at(*right, key, depth + 1);
                    (if ok { join(depth, *left, r) } else { Node::branch(depth, *left, r) }, ok)
                }
            } else {
                (Node::Empty, false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An independent reference: sort the keys, then split recursively at the first differing bit.
    fn reference_root(pairs: &[([u8; 32], Hash32)]) -> Hash32 {
        let mut v: Vec<([u8; 32], Hash32)> = pairs.to_vec();
        v.sort_by_key(|p| p.0);
        v.dedup_by_key(|p| p.0);
        fn build(items: &[([u8; 32], Hash32)], at: u16) -> Hash32 {
            match items.len() {
                0 => Hash32::ZERO,
                1 => leaf_hash(&items[0].0, &items[0].1),
                _ => {
                    let d = first_diff(&items[0].0, &items[items.len() - 1].0, at);
                    let split = items.partition_point(|p| bit(&p.0, d) == 0);
                    branch_hash(d, &build(&items[..split], d + 1), &build(&items[split..], d + 1))
                }
            }
        }
        build(&v, 0)
    }

    fn key(n: u64) -> [u8; 32] {
        // A cheap spread so consecutive numbers land on different sides at the top bits.
        let mut k = [0u8; 32];
        let h = (n.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ (n << 17);
        k[..8].copy_from_slice(&h.to_le_bytes());
        k[8..16].copy_from_slice(&(!h).to_le_bytes());
        k
    }

    fn value(n: u64) -> Hash32 {
        Hash32::tagged(b"wok/test-value", &[&n.to_le_bytes()])
    }

    #[test]
    fn an_empty_tree_is_the_zero_root() {
        assert_eq!(SparseTree::new().root(), Hash32::ZERO);
    }

    #[test]
    fn the_root_does_not_depend_on_insertion_order() {
        let mut forward = SparseTree::new();
        let mut backward = SparseTree::new();
        for i in 0..256u64 {
            forward.insert(key(i), value(i));
        }
        for i in (0..256u64).rev() {
            backward.insert(key(i), value(i));
        }
        assert_eq!(forward.root(), backward.root());
        let pairs: Vec<_> = (0..256u64).map(|i| (key(i), value(i))).collect();
        assert_eq!(forward.root(), reference_root(&pairs), "matches an independent rebuild");
    }

    #[test]
    fn a_removal_restores_the_previous_root() {
        let mut t = SparseTree::from_pairs((0..64u64).map(|i| (key(i), value(i))));
        let before = t.root();
        let extra = (key(999), value(999));
        t.insert(extra.0, extra.1);
        assert_ne!(t.root(), before);
        assert!(t.remove(&extra.0));
        assert_eq!(t.root(), before);
        assert!(!t.remove(&extra.0), "removing an absent key does nothing");
    }

    #[test]
    fn replacing_a_value_moves_the_root() {
        let mut t = SparseTree::new();
        t.insert(key(1), value(1));
        let a = t.root();
        t.insert(key(1), value(2));
        assert_ne!(a, t.root());
        assert_eq!(t.len(), 1);
    }

    /// The property that matters for consensus: after any sequence of operations, the incremental
    /// tree and a from-scratch rebuild agree.
    #[test]
    fn incremental_updates_always_agree_with_a_rebuild() {
        let mut t = SparseTree::new();
        let mut model: std::collections::BTreeMap<[u8; 32], Hash32> = Default::default();
        let mut x: u64 = 0x1234_5678;
        for step in 0..600u64 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let k = key(x % 400);
            if step % 3 == 0 {
                let existed = model.remove(&k).is_some();
                assert_eq!(t.remove(&k), existed);
            } else {
                let v = value(x);
                model.insert(k, v);
                t.insert(k, v);
            }
            if step % 25 == 0 {
                let pairs: Vec<_> = model.iter().map(|(k, v)| (*k, *v)).collect();
                assert_eq!(t.root(), reference_root(&pairs), "diverged at step {step}");
                assert_eq!(t.len(), model.len());
            }
        }
    }

    /// Every small key set, every removal: the exhaustive version of the property above. This is
    /// the test that caught the missing collapse when a branch lost one of its children.
    #[test]
    fn every_small_removal_is_canonical() {
        let vals: [u8; 8] = [0b0000_0000, 0b0000_0001, 0b0000_0010, 0b1000_0000,
                             0b1000_0001, 0b0100_0000, 0b1100_0000, 0b1111_1111];
        let key_of = |b: u8| {
            let mut k = [0u8; 32];
            k[0] = b;
            k
        };
        for i in 0..vals.len() {
            for j in 0..vals.len() {
                for m in 0..vals.len() {
                    if i == j || j == m || i == m { continue; }
                    let ks = [key_of(vals[i]), key_of(vals[j]), key_of(vals[m])];
                    let mut t = SparseTree::new();
                    for (n, k) in ks.iter().enumerate() {
                        t.insert(*k, value([i, j, m][n] as u64));
                    }
                    // Remove each of the three, one at a time, and compare with a rebuild of what is left.
                    for drop in 0..3 {
                        let mut t2 = t.clone();
                        assert!(t2.remove(&ks[drop]));
                        let rest: Vec<_> = (0..3)
                            .filter(|n| *n != drop)
                            .map(|n| (ks[n], value([i, j, m][n] as u64)))
                            .collect();
                        assert_eq!(t2.root(), reference_root(&rest), "dropping one of {:08b}{:08b}{:08b}", vals[i], vals[j], vals[m]);
                    }
                }
            }
        }
    }

    /// A one-leaf tree cannot be confused with a two-leaf tree, and the depth is committed.
    #[test]
    fn shapes_are_domain_separated() {
        let a = key(1);
        let b = key(2);
        assert_ne!(leaf_hash(&a, &value(1)), leaf_hash(&b, &value(1)), "the key is in the leaf");
        assert_ne!(
            branch_hash(3, &leaf_hash(&a, &value(1)), &leaf_hash(&b, &value(2))),
            branch_hash(4, &leaf_hash(&a, &value(1)), &leaf_hash(&b, &value(2))),
            "the split depth is in the branch"
        );
    }

    /// `cargo test --release -p wok-core sparse::bench -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_incremental_vs_rebuild() {
        let n: u64 = 100_000;
        let t0 = std::time::Instant::now();
        let mut tree = SparseTree::new();
        for i in 0..n {
            tree.insert(key(i), value(i));
        }
        let build = t0.elapsed();
        let root = tree.root();

        let t1 = std::time::Instant::now();
        for i in 0..1_000u64 {
            tree.insert(key(i), value(i + 1));
        }
        let updates = t1.elapsed();

        let t2 = std::time::Instant::now();
        let pairs: Vec<_> = (0..n).map(|i| (key(i), value(if i < 1_000 { i + 1 } else { i }))).collect();
        let rebuilt = reference_root(&pairs);
        let rebuild = t2.elapsed();

        assert_eq!(root, root);
        assert_eq!(tree.root(), rebuilt, "incremental and rebuild agree at 100k");
        println!("100k leaves: build {build:?}, 1k updates {updates:?} ({:?} each), full rebuild {rebuild:?}",
                 updates / 1_000);
    }
}
