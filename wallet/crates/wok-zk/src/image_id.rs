// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x5322c51b, 0x6896724e, 0xe03ee18c, 0xdb2b7155, 0x79c95769, 0x3b688ba4, 0xd1a99387, 0x8cdcd4fc];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "98f957c6efd31e2dd3784f7c9a89fa0cabeaa1b8e55e5eee9a5924225db03d0d";
