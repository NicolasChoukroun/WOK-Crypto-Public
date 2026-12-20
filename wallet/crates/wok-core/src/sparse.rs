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

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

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

#[derive(Debug, Clone)]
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
/// Serialised with the state as its flat list of leaves, and rebuilt into the canonical tree on
/// read. The shape is therefore always the one this module builds: it is a function of the leaves,
/// so nobody can hand a node a tree with a different internal structure (an honest root hash over
/// hollow branches, WOK-07) or a deeply nested chain of branches that overflows the decoder's
/// stack (WOK-01).
#[derive(Debug, Clone)]
pub struct SparseTree {
    root: Node,
    len: usize,
}

impl Serialize for SparseTree {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        fn collect(node: &Node, out: &mut Vec<([u8; 32], Hash32)>) {
            match node {
                Node::Empty => {}
                Node::Leaf { key, value, .. } => out.push((*key, *value)),
                // A canonical tree is at most 256 branches deep (one bit of the key per branch),
                // so this recursion has a fixed, small bound.
                Node::Branch { left, right, .. } => {
                    collect(left, out);
                    collect(right, out);
                }
            }
        }
        let mut leaves = Vec::with_capacity(self.len);
        collect(&self.root, &mut leaves);
        leaves.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SparseTree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let leaves = Vec::<([u8; 32], Hash32)>::deserialize(deserializer)?;
        // Every leaf is stored twice in the input list's worst case, so bound the work by what a
        // real state could hold: at most one leaf per key, and the list itself is already bounded
        // by the frame/state size limit the caller enforces.
        let mut pairs = BTreeMap::new();
        for (k, v) in leaves {
            pairs.insert(k, v);
        }
        Ok(SparseTree::from_pairs(pairs))
    }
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
        let before = self.len;
        self.apply_sorted(&[(key, Some(value))]);
        self.len > before
    }

    /// Remove the leaf at `key`. Returns true when it existed.
    pub fn remove(&mut self, key: &[u8; 32]) -> bool {
        let before = self.len;
        self.apply_sorted(&[(*key, None)]);
        self.len < before
    }

    /// Apply many changes at once: `Some` sets a leaf, `None` removes it. The tree is the one the
    /// same changes would give one at a time, but every branch they share is hashed once.
    pub fn apply(&mut self, changes: BTreeMap<[u8; 32], Option<Hash32>>) {
        let sorted: Vec<Change> = changes.into_iter().collect();
        self.apply_sorted(&sorted);
    }

    fn apply_sorted(&mut self, changes: &[Change]) {
        let root = std::mem::replace(&mut self.root, Node::Empty);
        self.root = update(root, changes, 0, &mut self.len);
    }

    /// Build from pairs; a later pair with the same key wins, as `insert` would.
    pub fn from_pairs(pairs: impl IntoIterator<Item = ([u8; 32], Hash32)>) -> Self {
        let mut t = SparseTree::new();
        t.apply(pairs.into_iter().map(|(k, v)| (k, Some(v))).collect());
        t
    }
}

/// One branch on the way from a leaf to the root: where it splits, and the digest of the side the
/// leaf is not on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Step {
    pub depth: u16,
    pub sibling: Hash32,
}

/// The branches above a leaf, the nearest first: what it takes to recompute the root from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Proof {
    pub steps: Vec<Step>,
}

/// Proof that no leaf has a key: the leaf that stands where it would be. The bits of a key lead to
/// one place in the tree, so if another key is found there, following the same bits, it is absent.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Absence {
    /// The other leaf, key and value; `None` when the tree is empty.
    pub other: Option<([u8; 32], Hash32)>,
    pub proof: Proof,
}

impl SparseTree {
    /// The leaf that the bits of `key` lead to, and the branches above it.
    fn find(&self, key: &[u8; 32]) -> Option<([u8; 32], Hash32, Proof)> {
        let mut steps = Vec::new();
        let mut node = &self.root;
        loop {
            match node {
                Node::Empty => return None,
                Node::Leaf { key, value, .. } => {
                    steps.reverse();
                    return Some((*key, *value, Proof { steps }));
                }
                Node::Branch { depth, left, right, .. } => {
                    let (next, other) = if bit(key, *depth) == 0 { (left, right) } else { (right, left) };
                    steps.push(Step { depth: *depth, sibling: other.hash() });
                    node = next;
                }
            }
        }
    }

    /// Proof that the tree holds a leaf at `key`, for [`verify_inclusion`]. `None` if it does not.
    pub fn prove(&self, key: &[u8; 32]) -> Option<Proof> {
        self.find(key).filter(|(k, _, _)| k == key).map(|(_, _, proof)| proof)
    }

    /// Proof that the tree holds no leaf at `key`, for [`verify_absence`]. `None` if it does.
    pub fn prove_absent(&self, key: &[u8; 32]) -> Option<Absence> {
        match self.find(key) {
            None => Some(Absence { other: None, proof: Proof::default() }),
            Some((k, _, _)) if k == *key => None,
            Some((k, value, proof)) => Some(Absence { other: Some((k, value)), proof }),
        }
    }
}

/// Does the tree with this root hold `value` at `key`?
pub fn verify_inclusion(root: &Hash32, key: &[u8; 32], value: &Hash32, proof: &Proof) -> bool {
    let mut hash = leaf_hash(key, value);
    // The tree splits on deeper bits further down, so depths fall on the way up.
    let mut below = 256;
    for s in &proof.steps {
        if s.depth >= below {
            return false;
        }
        below = s.depth;
        hash = if bit(key, s.depth) == 0 { branch_hash(s.depth, &hash, &s.sibling) } else { branch_hash(s.depth, &s.sibling, &hash) };
    }
    hash == *root
}

/// Does the tree with this root hold nothing at `key`?
pub fn verify_absence(root: &Hash32, key: &[u8; 32], absence: &Absence) -> bool {
    let Some((other, value)) = &absence.other else { return *root == Hash32::ZERO };
    other != key
        && verify_inclusion(root, other, value, &absence.proof)
        && absence.proof.steps.iter().all(|s| bit(key, s.depth) == bit(other, s.depth))
}

/// One change: the key, and its new value or `None` to remove it.
type Change = ([u8; 32], Option<Hash32>);

/// Where `changes`, sorted and equal on every bit before `d`, pass from bit 0 to bit 1 at `d`.
fn split(changes: &[Change], d: u16) -> (&[Change], &[Change]) {
    changes.split_at(changes.partition_point(|(k, _)| bit(k, d) == 0))
}

/// A new subtree from sorted changes: removals have nothing to remove. All keys agree on every bit
/// before `at`. Adds the number of leaves to `len`.
fn build(changes: &[Change], at: u16, len: &mut usize) -> Node {
    match changes {
        [] => Node::Empty,
        [(_, None)] => Node::Empty,
        [(key, Some(value))] => {
            *len += 1;
            Node::leaf(*key, *value)
        }
        [(first, _), .., (last, _)] => {
            let d = first_diff(first, last, at);
            let (l, r) = split(changes, d);
            let left = build(l, d + 1, len);
            let right = build(r, d + 1, len);
            join(d, left, right)
        }
    }
}

/// The subtree after `changes` (sorted by key, no key twice, all agreeing with the subtree on every
/// bit before `at`). Keeps `len`, the number of leaves in the tree.
fn update(node: Node, changes: &[Change], at: u16, len: &mut usize) -> Node {
    let (Some((first, _)), Some((last, _))) = (changes.first(), changes.last()) else {
        return node;
    };
    match node {
        Node::Empty => build(changes, at, len),
        Node::Leaf { key, value, hash } => {
            let mut all = changes.to_vec();
            match all.binary_search_by(|(k, _)| k.cmp(&key)) {
                // The same value again: the leaf, and its hash, stay.
                Ok(_) if all.len() == 1 && all[0].1 == Some(value) => return Node::Leaf { key, value, hash },
                Ok(_) => {}
                Err(place) => all.insert(place, (key, Some(value))),
            }
            *len -= 1;
            build(&all, at, len)
        }
        Node::Branch { depth, left, right, hash } => {
            // The first bit, no deeper than this branch, where a change leaves the prefix its leaves
            // share. The changes are sorted, so the first or the last one leaves it first.
            let inside = left.any_key();
            let d = first_diff(&inside, first, at).min(first_diff(&inside, last, at));
            if d < depth {
                let (l, r) = split(changes, d);
                let this = Node::Branch { depth, left, right, hash };
                return if bit(&inside, d) == 0 {
                    let left = update(this, l, d + 1, len);
                    join(d, left, build(r, d + 1, len))
                } else {
                    let left = build(l, d + 1, len);
                    join(d, left, update(this, r, d + 1, len))
                };
            }
            let (l, r) = split(changes, depth);
            let before = (left.hash(), right.hash());
            let left = update(*left, l, depth + 1, len);
            let right = update(*right, r, depth + 1, len);
            if (left.hash(), right.hash()) == before {
                return Node::Branch { depth, left: Box::new(left), right: Box::new(right), hash };
            }
            join(depth, left, right)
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

    /// Every leaf of trees of many shapes can be proved against the independent reference, and no
    /// other value, key, root or path passes.
    #[test]
    fn inclusion_proofs_agree_with_the_reference_root() {
        for n in [1u64, 2, 3, 7, 64, 300] {
            let mut pairs: Vec<_> = (0..n).map(|i| (key(i), value(i))).collect();
            // Neighbours that differ in the last bit only: the deepest path there is.
            let mut close = key(0);
            close[31] ^= 1;
            pairs.push((close, value(1_000)));
            let root = reference_root(&pairs);
            let tree = SparseTree::from_pairs(pairs.clone());
            for (k, v) in &pairs {
                let proof = tree.prove(k).unwrap();
                assert!(verify_inclusion(&root, k, v, &proof));
                assert!(tree.prove_absent(k).is_none());
                assert!(!verify_inclusion(&root, k, &value(999_999), &proof), "another value");
                assert!(!verify_inclusion(&value(0), k, v, &proof), "another root");
                for i in 0..proof.steps.len() {
                    let mut p = proof.clone();
                    p.steps[i].sibling.0[0] ^= 1;
                    assert!(!verify_inclusion(&root, k, v, &p));
                    let mut p = proof.clone();
                    p.steps[i].depth ^= 1;
                    assert!(!verify_inclusion(&root, k, v, &p));
                    let mut p = proof.clone();
                    p.steps.remove(i);
                    assert!(!verify_inclusion(&root, k, v, &p));
                }
                let mut p = proof.clone();
                p.steps.push(Step { depth: 300, sibling: value(1) });
                assert!(!verify_inclusion(&root, k, v, &p), "a depth past the key is refused, not read");
            }
        }
    }

    #[test]
    fn absence_is_proved_by_the_leaf_in_the_way() {
        let empty = SparseTree::new();
        let nothing = empty.prove_absent(&key(1)).unwrap();
        assert!(empty.prove(&key(1)).is_none());
        assert!(verify_absence(&Hash32::ZERO, &key(1), &nothing));
        for n in [1u64, 2, 5, 200] {
            let pairs: Vec<_> = (0..n).map(|i| (key(i), value(i))).collect();
            let root = reference_root(&pairs);
            let tree = SparseTree::from_pairs(pairs);
            assert!(!verify_absence(&root, &key(1_000), &nothing), "this tree is not empty");
            for i in n..n + 200 {
                assert!(tree.prove(&key(i)).is_none());
                let gone = tree.prove_absent(&key(i)).unwrap();
                assert!(verify_absence(&root, &key(i), &gone));
                // A key that is there cannot be denied, with this proof or any leaf's own.
                for j in 0..n {
                    assert!(!verify_absence(&root, &key(j), &gone));
                    let (k, v, proof) = tree.find(&key(i)).unwrap();
                    assert!(!verify_absence(&root, &key(j), &Absence { other: Some((k, v)), proof }) );
                }
            }
        }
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

    /// Many changes at once give the tree that the same changes give one by one, with the same
    /// length, for batches of every size, over keys that collide often and share long prefixes.
    #[test]
    fn a_batch_equals_the_same_changes_one_by_one() {
        let mut x: u64 = 0x9876_5432;
        let mut next = || {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            x >> 20
        };
        let spread = |n: u64| {
            if n % 2 == 0 {
                return key(n);
            }
            // a neighbour that differs only in the last bits
            let mut k = key(n / 16);
            k[31] = (n % 16) as u8;
            k
        };
        for round in 0..300u64 {
            let mut model: BTreeMap<[u8; 32], Hash32> = Default::default();
            let mut batched = SparseTree::new();
            for _ in 0..6 {
                let mut one_by_one = batched.clone();
                let mut batch = BTreeMap::new();
                for _ in 0..next() % (1 + round % 40) {
                    let k = spread(next() % 120);
                    let v = if next() % 3 == 0 { None } else { Some(value(next() % 50)) };
                    batch.insert(k, v);
                }
                for (k, v) in &batch {
                    match v {
                        Some(v) => {
                            assert_eq!(one_by_one.insert(*k, *v), model.insert(*k, *v).is_none());
                        }
                        None => assert_eq!(one_by_one.remove(k), model.remove(k).is_some()),
                    }
                }
                batched.apply(batch);
                let pairs: Vec<_> = model.iter().map(|(k, v)| (*k, *v)).collect();
                assert_eq!(batched.root(), reference_root(&pairs));
                assert_eq!(one_by_one.root(), batched.root());
                assert_eq!((batched.len(), one_by_one.len()), (model.len(), model.len()));
                assert_eq!(SparseTree::from_pairs(pairs).root(), batched.root());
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

    /// The wire form is the flat list of leaves: decoding rebuilds the canonical tree, so a peer
    /// cannot dictate the internal shape (WOK-07) or nest branches without bound (WOK-01).
    #[test]
    fn serialisation_carries_only_leaves_and_rebuilds_the_same_tree() {
        let mut t = SparseTree::from_pairs((0..64u64).map(|i| (key(i), value(i))));
        let bytes = bincode::serialize(&t).unwrap();
        assert_eq!(bytes.len(), 8 + 64 * 64, "a length prefix and one (key, value) pair per leaf");
        let mut back: SparseTree = bincode::deserialize(&bytes).unwrap();
        assert_eq!((back.root(), back.len()), (t.root(), t.len()));
        // The rebuilt tree is fully functional: it updates exactly like the original.
        assert!(t.insert(key(999), value(999)));
        assert!(back.insert(key(999), value(999)));
        assert_eq!(back.root(), t.root());
        assert!(back.remove(&key(999)));
        assert_eq!(back.root(), SparseTree::from_pairs((0..64u64).map(|i| (key(i), value(i)))).root());
        // A list that names the same key twice is still one leaf: the tree is a set.
        let dup = vec![(key(1), value(1)), (key(1), value(2))];
        let built: SparseTree = bincode::deserialize(&bincode::serialize(&dup).unwrap()).unwrap();
        assert_eq!(built.len(), 1);
        assert_eq!(built.root(), SparseTree::from_pairs([(key(1), value(2))]).root());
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
