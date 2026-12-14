// Written by `wok-prover image-id --write` from the guest in wallet/zk/methods/guest.
// Changing the guest or wok-core changes this id, and every node must agree on it: it is a
// protocol constant, released together with the guest binary it was computed from.
pub const EPOCH_IMAGE_ID: [u32; 8] = [0x756d3729, 0x2a4cae63, 0x14ec2f8c, 0x4801ecac, 0x01f7df39, 0x3aaf34cb, 0xaaabe749, 0xb2a5ea66];
