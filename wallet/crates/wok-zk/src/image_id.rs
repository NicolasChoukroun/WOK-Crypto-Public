// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x56328761, 0xeb1019a4, 0xb6a151ba, 0xa079d3e3, 0x8f92d84b, 0xad3becff, 0xc997a7a3, 0x59812470];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "7e7845f0de58fd2c00fb74ebdd779b5be6d0f06892d2d4a9e29d8fe0e02cc93a";
