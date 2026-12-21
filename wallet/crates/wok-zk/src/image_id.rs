// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0xeeb1ff1b, 0x79784053, 0x19fdabf9, 0xdef45b57, 0xb5a68b7a, 0x1fe634cd, 0x27590f72, 0xef4f3c70];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "8b6426f0fddbbae13b3dd9db17594f8e4c4c00228b62798fd2f8c2649dfee323";
