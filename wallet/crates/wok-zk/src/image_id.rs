// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x67b7d12b, 0x3d5a557e, 0xb0a0d2cb, 0xef607b13, 0x82dd157a, 0x11aa464c, 0xf466c73a, 0x12b871dc];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "4a5eb4dcf6b244b81d18571ae9c4edf108425ccc9dc111060288cf02ec553539";
