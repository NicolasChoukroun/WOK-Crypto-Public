// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x772b0c0e, 0x5f5352da, 0x773f125e, 0xd39b5a9c, 0xdff4ae4f, 0x605dc5e7, 0x633fb4c9, 0x509d4547];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "b20544e88b11a2f584a4981a041d309718357ee198cfa4f1596f44cee6a20f1f";
