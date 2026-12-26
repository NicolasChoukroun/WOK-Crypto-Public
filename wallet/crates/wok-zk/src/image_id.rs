// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x58e25cfc, 0xb3846ed1, 0x65045aea, 0x16499786, 0x81d5fed7, 0x800f1d7c, 0x1a9f2b1c, 0xc88ffdb0];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "265629624abda2c774998e83818a09ebe8c159813824a145f19023175cebf657";
