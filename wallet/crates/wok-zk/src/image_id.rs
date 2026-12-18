// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0xfd34119e, 0xabe09ecb, 0x898f1e6a, 0xa6a78625, 0xa23c403c, 0x70489ec5, 0x0f8c00f1, 0xdf1af31c];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "b3f61f20a09752c88a908d3c7392957a1e2c1066b07986f6543673021ad5b100";
