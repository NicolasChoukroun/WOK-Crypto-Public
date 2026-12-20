// Written by `wok-prover pin` (scripts/build-prover.sh --write-id) from the guest in
// wallet/zk/methods/guest. Changing the guest or wok-core changes this id, and every node must
// agree on it: it is a protocol constant, released together with zk/guest-bin/wok-epoch.bin.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x120207d6, 0xb8c3be2f, 0xc4d58207, 0x7a62d4a1, 0xb41f636b, 0x81828c4b, 0xa8272bc9, 0x035f8903];
/// The sources that guest was built from (`guest_sources`). A test compares it with the tree,
/// so a change of the rules cannot ship with the old guest.
#[allow(dead_code)]
pub const GUEST_SOURCES: &str = "a3b5d42da446c69162ef42c0ab5e2e29bad2a388e7527c86e13cc8c4584ec841";
