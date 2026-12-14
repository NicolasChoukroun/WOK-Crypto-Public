//! WOK — post-quantum payments chain.
//!
//! This crate is the consensus and wallet core. It holds no I/O and no async code, so the same
//! rules run inside the desktop wallet, inside the headless node and inside the tests.
//!
//! Hard rules from `WOK-BUILD-HANDOFF.md` that are enforced here:
//!  * no elliptic-curve signature anywhere: ML-DSA-44 only;
//!  * fixed supply, no mint, fees recycled to validators;
//!  * five transaction kinds from the handoff, plus `Policy`, without which the trusted-payee
//!    rules of §4.7 could never change on chain (documented in `docs/PROTOCOL.md`);
//!  * the spending threshold, the 48 h cool-off and the daily caps are consensus rules, not
//!    wallet settings.

pub mod address;
pub mod amount;
pub mod block;
pub mod consensus;
pub mod epoch_proof;
pub mod error;
pub mod genesis;
pub mod hash;
pub mod keys;
pub mod legacy;
pub mod memo;
pub mod mnemonic;
pub mod sparse;
pub mod state;
pub mod state_hash;
pub mod tx;
pub mod vault;
pub mod wallet;

pub use address::{Address, AddressKind};
pub use amount::{Amount, MAX_SUPPLY, UNIT};
pub use block::{Attestation, Block, BlockHeader, DoubleSign, QuorumCertificate, Vote, VoteKind};
pub use error::{Error, Result};
pub use hash::{merkle_root, Hash32};
pub use keys::{PublicKeyBundle, SignatureBytes, WalletKeys};
pub use mnemonic::SeedPhrase;
pub use state::{ChainState, CommitteeMember, KeyPolicy, OutPoint, TxRecord, Utxo};
pub use tx::{Action, FeeSource, Input, Output, Release, Tx, TxKind};

/// The consensus protocol this release runs. Every hard fork raises it by one, and it is written
/// as the version of every header and transaction this release produces (and announced at the
/// handshake). How a fork rolls out, for every fork:
///
/// - The chain records the protocol it runs (`ChainState::protocol`). A block written in a higher
///   protocol than the chain's, but not above this release's, moves the chain to it for good
///   (`ChainState::enter_protocol`); that block is the fork. Rules new in protocol N are gated on
///   `state.protocol >= N`, so a node replays the history before a fork on the rules of its day.
/// - From the fork block on, a block or transaction of an older protocol is refused by
///   consensus. Before it, a new node's mempool already takes only the new protocol, so its first
///   block is the fork; old blocks from old producers are still valid, which keeps the chain
///   running while validators upgrade (the fork needs a quorum of upgraded validators).
/// - The handshake takes peers at or above the chain's protocol. A node meeting a peer whose
///   protocol is above its own marks itself outdated, and its wallet stops and asks for the new
///   version. After the fork block, peers of an older protocol are turned away.
/// - The fork is complete one body window (30 days) later, when no node holds a transaction of
///   the older protocol any more (archive nodes drop them too); wallets count down to it.
/// Protocol 5 was release 1.3.0. Protocol 6 (release 1.3.1) gated the follow-up fixes: the
/// FromStake self-bond rule, delegator-pool settlement at every delegation change, the base pool
/// paid before the delegator pools, and jailed validators excluded from the committee split.
pub const PROTOCOL: u16 = 6;
/// Header and transaction version written by release 1.2 and earlier, which ran protocol 4.
pub const PROTOCOL_VERSION: u16 = 1;
/// The protocol a release up to 1.2 ran, the one version 1 stands for.
pub const LEGACY_PROTOCOL: u16 = 4;

/// The protocol a header or transaction version stands for.
pub fn protocol_of(version: u16) -> u16 {
    if version == PROTOCOL_VERSION {
        LEGACY_PROTOCOL
    } else {
        version
    }
}
/// Historical protocol number checks are written against the chain's state so a node can replay
/// the history before a fork under the rules of its day (protocol 4 = 1.2, 5 = 1.3.0, 6 = 1.3.1).
/// Main network id, mixed into every address and every signed message.
pub const NETWORK_MAIN: u8 = 1;
/// Test network id. Wallets on a different id can never talk to the main network by accident.
pub const NETWORK_TEST: u8 = 2;
/// Development network id (single machine, throw-away keys).
pub const NETWORK_DEV: u8 = 3;

/// Domain separation for transaction signatures. A signature produced for one purpose can never
/// be replayed as another: the context is part of the FIPS 204 signature.
pub const CTX_TX: &[u8] = b"WOK-TX-v1";
pub const CTX_ATTEST: &[u8] = b"WOK-ATTEST-v1";
pub const CTX_PEER: &[u8] = b"WOK-PEER-v1";

/// A link the shell may hand to the operating system: http, https or mailto, at most 2 KiB, with
/// no whitespace or control character. The shell opens it with an argument-only API (never a
/// shell), but the shape is checked here so the rule is testable without a desktop toolchain.
pub fn safe_link(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://") || url.starts_with("mailto:"))
        && url.len() <= 2_048
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[cfg(test)]
mod link_tests {
    use super::safe_link;

    #[test]
    fn only_plain_links_pass() {
        assert!(safe_link("https://wok-os.com/whitepaper"));
        assert!(safe_link("http://127.0.0.1:9780/v1/info"));
        assert!(safe_link("mailto:hello@wok-os.com"));
        // Shell metacharacters are not rejected by themselves (no shell is used), but whitespace
        // and control characters are, and so is a non-web scheme.
        assert!(!safe_link("javascript:alert(1)"));
        assert!(!safe_link("file:///C:/Windows/System32/calc.exe"));
        assert!(!safe_link("https://example.com/&calc.exe\n"));
        assert!(!safe_link("https://example.com/a b"));
        assert!(!safe_link(&format!("https://example.com/{}", "a".repeat(3_000))));
    }
}
