// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0xa811a2b2, 0xad153387, 0x9ad469d8, 0x0e8c388a, 0xc6646edb, 0xa16800f0, 0xa774ec44, 0xb478312f];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "01a1cec210506f8d0e19632e2eaa06f8bebfa38eb1bb5416019376c0af2fa1ea";
