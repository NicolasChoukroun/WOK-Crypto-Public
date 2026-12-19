// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x911dc747, 0x4643f1e5, 0x2e0a577a, 0xd7f5d3ce, 0xb238b0c6, 0x051472ae, 0xa53308e0, 0xd8ebb322];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "63524a2dd4d2a2c524f963c9c0cb432ec7fe8182f0a42e5775cd12c01502ebf7";
