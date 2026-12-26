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
pub mod history;
pub mod keys;
pub mod memo;
pub mod mnemonic;
pub mod mintbox;
pub mod nft;
pub mod participation;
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
pub use nft::{Listing, MintRequest, Nft, NftCollection};
pub use state::{ChainState, CommitteeMember, KeyPolicy, OutPoint, TxRecord, Utxo};
pub use tx::{Action, FeeSource, Input, Output, Release, StakeAction, Tx, TxKind};

/// The consensus protocol this release runs. Protocol 4 adds native NFTs (`crate::nft`),
/// protocol 5 mint boxes (`crate::mintbox`).
/// A chain born on protocol 3 (1 and 2 ran only on test networks, before one proof covered the
/// chain from genesis) forks to this one when the first block written in it is certified. Every later hard fork
/// raises it by one, and it is written as the version of every header and transaction this
/// release produces (and announced at the handshake). How a fork rolls out, for every fork:
///
/// - The chain records the protocol it runs (`ChainState::protocol`, part of the state root). A
///   block written in a higher protocol than the chain's, but not above this release's, moves the
///   chain to it for good (`ChainState::enter_protocol`); that block is the fork. Rules new in
///   protocol N are gated on `state.protocol >= N`, so a node replays the history before a fork on
///   the rules of its day.
/// - From the fork block on, a block or transaction of an older protocol is refused by
///   consensus. Before it, a new node's mempool already takes only the new protocol, so its first
///   block is the fork; old blocks from old producers are still valid, which keeps the chain
///   running while validators upgrade (the fork needs a quorum of upgraded validators).
/// - The handshake takes peers at or above the chain's protocol. Validators running the new
///   release sign an upgrade notice; a wallet that holds notices from more than a third of the
///   voting power knows it is outdated, stops and asks for the new version. One peer's word is
///   never enough.
/// - The fork is complete one body window (30 days) later, when no node holds a transaction of
///   the older protocol any more (archive nodes drop them too); wallets count down to it.
pub const PROTOCOL: u16 = 5;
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

/// A link the shell may hand to the operating system: http, https or mailto, at most 2 KiB, made
/// only of characters an RFC 3986 URI may contain. Whitespace, control characters, quotes and
/// backslashes are never part of a link and are refused here: the Windows opener (rundll32) does
/// not follow Rust's argument quoting, so a quote must never reach it. The shape is checked here
/// so the rule is testable without a desktop toolchain.
pub fn safe_link(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://") || url.starts_with("mailto:"))
        && url.len() <= 2_048
        && url.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&()*+,;=%".contains(&b))
}

#[cfg(test)]
mod link_tests {
    use super::safe_link;

    #[test]
    fn only_plain_links_pass() {
        assert!(safe_link("https://wok-os.com/whitepaper"));
        assert!(safe_link("http://127.0.0.1:9780/v1/info"));
        assert!(safe_link("mailto:hello@wok-os.com"));
        assert!(safe_link("https://example.com/path?q=1&x=%20#top"));
        // A non-web scheme, whitespace, control characters, quotes and backslashes are refused.
        assert!(!safe_link("javascript:alert(1)"));
        assert!(!safe_link("file:///C:/Windows/System32/calc.exe"));
        assert!(!safe_link("https://example.com/&calc.exe\n"));
        assert!(!safe_link("https://example.com/a b"));
        assert!(!safe_link("https://example.com/\"quoted\""));
        assert!(!safe_link("https://example.com/a\\b"));
        assert!(!safe_link("https://example.com/a'b"));
        assert!(!safe_link(&format!("https://example.com/{}", "a".repeat(3_000))));
    }
}
