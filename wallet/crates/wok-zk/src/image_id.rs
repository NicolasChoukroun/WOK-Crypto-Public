// Written by `wok-prover image-id --write` from the guest in wallet/zk/methods/guest.
// Changing the guest or wok-core changes this id, and every node must agree on it: it is a
// protocol constant, released together with the guest binary it was computed from.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x986880a7, 0x9833825b, 0x4ca994b6, 0xa3d38fa6, 0xfb6fca5c, 0xba5c8e5d, 0xb3e0be72, 0x87d631b2];
