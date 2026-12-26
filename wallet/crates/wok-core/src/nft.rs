//! Native NFTs (protocol 4): a title deed kept in consensus state, the artwork kept off chain.
//!
//! The chain stores one small record per token — owner, creator, a short title and description,
//! the BLAKE3 hash of the file, and the commercial fields (transferability, royalty, listing) —
//! and never the file itself. The hash lives in the committed `trees.nft` sparse tree (folded into
//! `globals_root` from protocol 4 on), so ownership is proved like any other piece of state and
//! any node can check the bytes it serves against the deed. The record is current-only: after the
//! 30-day body window nothing says who owned the token before, or what the description used to be.
//!
//! There are no smart contracts and no per-collection code. Every operation is one of a fixed list
//! of `Action` variants inside a `TxKind::Nft` transaction (see `docs/NATIVE-NFTS.md`). Signatures
//! follow the usual spend rules: the sender of the transaction is the authority its action names
//! (minter, owner, buyer or creator), and a frozen address must co-sign with its recovery key.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::address::Address;
use crate::amount::Amount;
use crate::error::{Error, Result};
use crate::hash::Hash32;
use crate::state::{ChainState, KeyPolicy};
use crate::tx::{Action, Release, Tx};
use crate::UNIT;

/// State fee charged once when a record is created: 1 WOK plus 0.01 WOK per byte of the record.
/// A transfer's size fee pays for a body that is deleted after 30 days; this pays for state that
/// lives forever.
pub const NFT_STATE_FEE_BASE: Amount = Amount(UNIT);
pub const NFT_STATE_FEE_PER_BYTE: Amount = Amount(1_000_000); // 0.01 WOK

pub const NFT_MAX_TITLE_BYTES: usize = 64;
pub const NFT_MAX_DESCRIPTION_BYTES: usize = 256;
pub const NFT_MAX_POINTER_BYTES: usize = 128;
pub const NFT_MAX_MEDIA_TYPE_BYTES: usize = 48;
pub const NFT_MAX_COLLECTION_NAME_BYTES: usize = 64;
pub const NFT_MAX_COLLECTION_DESCRIPTION_BYTES: usize = 256;
/// Royalty ceiling: 10 % of a sale.
pub const NFT_MAX_ROYALTY_BPS: u16 = 1_000;
/// Largest file a token may claim to carry (the file is off chain; this only bounds the claim).
pub const NFT_MAX_CONTENT_BYTES: u64 = 64 * 1024 * 1024;
/// Tokens an address may have minted and not destroyed.
pub const NFT_MAX_PER_CREATOR: u64 = 1_024;
/// Collections one address may create.
pub const NFT_MAX_COLLECTIONS_PER_CREATOR: u64 = 64;
/// Largest declared supply of a collection.
pub const NFT_MAX_COLLECTION_SUPPLY: u64 = 1_000_000;

/// A fixed-price offer written by the token's owner. `expires_height == 0` means no expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub price: Amount,
    pub expires_height: u64,
}

/// One token: the title deed. The id is the id of the transaction that minted it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nft {
    pub id: Hash32,
    pub owner: Address,
    pub creator: Address,
    /// Collection this token belongs to, if any.
    pub collection: Option<Hash32>,
    /// 1-based number inside the collection; 0 for a standalone token.
    pub serial: u32,
    pub title: String,
    pub description: String,
    /// BLAKE3 of the artwork. `Hash32::ZERO` means the token has no file (text only).
    pub content_hash: Hash32,
    pub content_size: u64,
    pub media_type: String,
    /// An untrusted hint where a copy was announced. Empty, or a `safe_link` URL.
    pub pointer: String,
    /// False: soulbound — never transferred, listed or sold.
    pub transferable: bool,
    pub royalty_bps: u16,
    pub royalty_to: Address,
    pub minted_height: u64,
    /// The height of the last creator update; 0 while the description is still the minted one.
    pub updated_height: u64,
    pub listing: Option<Listing>,
}

/// A named series. Only the creator mints into a closed collection; an open one lets anyone mint
/// at `mint_price`, paid to the creator in the minting transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftCollection {
    pub id: Hash32,
    pub creator: Address,
    pub name: String,
    pub description: String,
    /// BLAKE3 of the cover artwork, or `Hash32::ZERO`.
    pub cover_hash: Hash32,
    /// 0 means no limit.
    pub max_supply: u64,
    /// Ever minted: never decreases (destroying a token does not free its serial).
    pub minted: u64,
    pub open_mint: bool,
    /// Paid to the creator on each open mint; must be zero when `open_mint` is false.
    pub mint_price: Amount,
    pub created_height: u64,
}

/// What one validated NFT transaction changes. Produced by validation, consumed by `apply`, so a
/// block and the mempool agree by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftOp {
    PutCollection(NftCollection),
    PutNft(Nft),
    Destroy { id: Hash32, creator: Address },
    // Mint boxes (`crate::mintbox`).
    CreateBox(crate::mintbox::MintBox),
    BoxLink { id: Hash32, link: String },
    MintFromBox { id: Hash32, owner: Address },
    PutBoxToken(crate::mintbox::BoxToken),
    DropBoxToken(Hash32),
}

/// Result of validating the action of a `TxKind::Nft` transaction.
#[derive(Debug, Clone)]
pub(crate) struct NftCheck {
    /// Separate, exactly validated sale royalty. Never the seller's proceeds or buyer's change.
    pub royalty_recipient: Option<Address>,
    /// What leaves the sender as a payment (a purchase price or an open-mint price): the 0.05 %
    /// rate is charged on it, and it is what the payment-safety rules apply to.
    pub fee_base: Amount,
    /// Paid once on top of the ordinary fee; zero for everything but a mint or a collection.
    pub state_fee: Amount,
    pub ops: Vec<NftOp>,
}

// ---- tree keys and leaves -------------------------------------------------------------------

pub fn nft_key(id: &[u8; 32]) -> [u8; 32] {
    Hash32::tagged(b"wok/nft-key/v1", &[id]).0
}

pub fn nft_leaf(n: &Nft) -> Hash32 {
    crate::state_hash::leaf(b"wok/nft/v1", &bincode::serialize(n).expect("nft"))
}

pub fn collection_key(id: &[u8; 32]) -> [u8; 32] {
    Hash32::tagged(b"wok/nft-collection-key/v1", &[id]).0
}

pub fn collection_leaf(c: &NftCollection) -> Hash32 {
    crate::state_hash::leaf(b"wok/nft-collection/v1", &bincode::serialize(c).expect("collection"))
}

/// The id a mint (or a collection) will have: the id of the transaction that creates it.
pub fn nft_id(txid: &Hash32) -> Hash32 {
    *txid
}

/// The state fee for a new NFT record: `NFT_STATE_FEE_BASE + NFT_STATE_FEE_PER_BYTE × size`.
pub fn nft_fee_for(n: &Nft) -> Amount {
    let size = bincode::serialized_size(n).unwrap_or(u64::MAX);
    Amount(NFT_STATE_FEE_BASE.0.saturating_add(NFT_STATE_FEE_PER_BYTE.0.saturating_mul(size)))
}

/// Only the two variable-length strings change size. Their length prefixes are fixed.
pub fn update_growth_fee(n: &Nft, description: &str, pointer: &str) -> Amount {
    let growth = (description.len() + pointer.len()).saturating_sub(n.description.len() + n.pointer.len());
    Amount(NFT_STATE_FEE_PER_BYTE.0.saturating_mul(growth as u64))
}

/// The state fee for a new collection record.
pub fn collection_fee_for(c: &NftCollection) -> Amount {
    let size = bincode::serialized_size(c).unwrap_or(u64::MAX);
    Amount(NFT_STATE_FEE_BASE.0.saturating_add(NFT_STATE_FEE_PER_BYTE.0.saturating_mul(size)))
}

/// The royalty a sale at `price` owes: `floor(price × bps / 10 000)`.
pub fn royalty_of(price: Amount, bps: u16) -> Amount {
    Amount(((price.0 as u128) * (bps as u128) / 10_000) as u64)
}

// ---- the web mint request: `wok:nft-mint?collection=…&title=…&hash=…` --------------------------

/// What a web page's Mint button asks the wallet to mint. It is a *request*, not a transaction:
/// the wallet shows it, checks the file against `content_hash`, and only then signs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintRequest {
    /// Name of the collection to mint into (created first, with `max_supply`, if the wallet does
    /// not hold it yet).
    pub collection: String,
    pub max_supply: u64,
    pub title: String,
    pub description: String,
    pub pointer: String,
    /// BLAKE3 of the artwork, or `Hash32::ZERO` for a text-only token.
    pub content_hash: Hash32,
    pub content_size: u64,
    pub media_type: String,
    pub transferable: bool,
    pub royalty_bps: u16,
}

const MINT_LINK_PREFIX: &str = "wok:nft-mint?";

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(a), Some(b)) => {
                    out.push((a << 4) | b);
                    i += 3;
                }
                _ => {
                    out.push(bytes[i]);
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parse the text a web page button hands to the wallet, `wok:nft-mint?…`.
pub fn parse_mint_request(text: &str) -> Result<MintRequest> {
    let text = text.trim();
    let query = text
        .strip_prefix(MINT_LINK_PREFIX)
        .or_else(|| text.strip_prefix("wok://nft-mint?"))
        .ok_or_else(|| Error::Invalid("not a wok:nft-mint request".into()))?;
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        fields.insert(k.to_string(), percent_decode(v));
    }
    let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
    let collection = get("collection");
    let title = get("title");
    if collection.trim().is_empty() || title.trim().is_empty() {
        return Err(Error::Invalid("a mint request needs a collection and a title".into()));
    }
    let hash_text = get("hash");
    let content_hash = if hash_text.is_empty() || hash_text.eq_ignore_ascii_case("text") {
        Hash32::ZERO
    } else {
        Hash32::from_hex(&hash_text).ok_or_else(|| Error::Invalid("hash is 64 hex characters".into()))?
    };
    let content_size: u64 = match get("size") {
        s if s.is_empty() => 0,
        s => s.parse().map_err(|_| Error::Invalid("size is a number".into()))?,
    };
    let max_supply: u64 = match get("maxSupply") {
        s if s.is_empty() => 1,
        s => s.parse().map_err(|_| Error::Invalid("maxSupply is a number".into()))?,
    };
    let royalty_bps: u16 = match get("royaltyBps") {
        s if s.is_empty() => 0,
        s => s.parse().map_err(|_| Error::Invalid("royaltyBps is a number".into()))?,
    };
    let transferable = match get("transferable").as_str() {
        "" | "1" | "true" => true,
        "0" | "false" => false,
        _ => return Err(Error::Invalid("transferable is 0 or 1".into())),
    };
    let req = MintRequest {
        collection,
        max_supply,
        title,
        description: get("description"),
        pointer: get("pointer"),
        content_hash,
        content_size,
        media_type: get("type"),
        transferable,
        royalty_bps,
    };
    // The same field rules as the transaction, checked before the wallet shows the request.
    check_text(&req.collection, NFT_MAX_COLLECTION_NAME_BYTES)?;
    check_text(&req.title, NFT_MAX_TITLE_BYTES)?;
    check_text(&req.description, NFT_MAX_DESCRIPTION_BYTES)?;
    check_pointer(&req.pointer)?;
    check_media_type(&req.media_type, req.content_hash != Hash32::ZERO)?;
    if req.royalty_bps > NFT_MAX_ROYALTY_BPS {
        return Err(Error::Invalid(format!("royalty is at most {NFT_MAX_ROYALTY_BPS} bps")));
    }
    Ok(req)
}

/// The canonical text of a request, the one a web page puts in its Mint button.
pub fn mint_request_link(r: &MintRequest) -> String {
    let mut s = String::from(MINT_LINK_PREFIX);
    let hash = if r.content_hash == Hash32::ZERO { "text".to_string() } else { r.content_hash.to_hex() };
    let pairs = [
        ("collection", r.collection.clone()),
        ("maxSupply", r.max_supply.to_string()),
        ("title", r.title.clone()),
        ("description", r.description.clone()),
        ("pointer", r.pointer.clone()),
        ("hash", hash),
        ("size", r.content_size.to_string()),
        ("type", r.media_type.clone()),
        ("transferable", if r.transferable { "1".into() } else { "0".into() }),
        ("royaltyBps", r.royalty_bps.to_string()),
    ];
    s.push_str(&pairs.iter().map(|(k, v)| format!("{k}={}", percent_encode(v))).collect::<Vec<_>>().join("&"));
    s
}

#[cfg(test)]
mod request_tests {
    use super::*;

    #[test]
    fn a_mint_request_round_trips() {
        let r = MintRequest {
            collection: "Crystalis".into(),
            max_supply: 1,
            title: "Crystalis".into(),
            description: "First light on WOK & more".into(),
            pointer: "https://wok.nikkoid.com/crystalis.png".into(),
            content_hash: Hash32::of(b"crystalis"),
            content_size: 12_345,
            media_type: "image/png".into(),
            transferable: true,
            royalty_bps: 500,
        };
        let link = mint_request_link(&r);
        assert!(link.starts_with("wok:nft-mint?collection=Crystalis"));
        assert_eq!(parse_mint_request(&link).unwrap(), r);
        let text_only = MintRequest { content_hash: Hash32::ZERO, content_size: 0, media_type: String::new(), ..r };
        assert_eq!(parse_mint_request(&mint_request_link(&text_only)).unwrap(), text_only);
    }

    #[test]
    fn a_bad_mint_request_is_refused() {
        assert!(parse_mint_request("https://example.com/?collection=a&title=b").is_err());
        assert!(parse_mint_request("wok:nft-mint?title=Crystalis").is_err());
        assert!(parse_mint_request("wok:nft-mint?collection=C&title=T&hash=zz").is_err());
        assert!(parse_mint_request("wok:nft-mint?collection=C&title=T&hash=00").is_err());
        assert!(parse_mint_request("wok:nft-mint?collection=C&title=T&pointer=javascript%3Aalert(1)").is_err());
        assert!(parse_mint_request("wok:nft-mint?collection=C&title=T&royaltyBps=5000").is_err());
        assert!(parse_mint_request(&format!("wok:nft-mint?collection=C&title={}", "x".repeat(65))).is_err());
        // A request with no hash is a text-only token.
        let t = parse_mint_request("wok:nft-mint?collection=C&title=Hello+WOK").unwrap();
        assert_eq!((t.content_hash, t.content_size, t.max_supply, t.transferable), (Hash32::ZERO, 0, 1, true));
        assert_eq!(t.title, "Hello WOK");
    }
}

// ---- field checks ---------------------------------------------------------------------------

fn check_text(field: &str, max: usize) -> Result<()> {
    if field.len() > max {
        return Err(Error::Invalid(format!("{field} is {max} bytes at most")));
    }
    Ok(())
}

/// A pointer is a display hint only. It must be empty or a link the wallet would open anyway.
fn check_pointer(pointer: &str) -> Result<()> {
    if pointer.len() > NFT_MAX_POINTER_BYTES {
        return Err(Error::Invalid(format!("pointer is {NFT_MAX_POINTER_BYTES} bytes at most")));
    }
    if !pointer.is_empty() && !crate::safe_link(pointer) {
        return Err(Error::Invalid("pointer must be empty or an http(s) link".into()));
    }
    Ok(())
}

fn check_media_type(media_type: &str, has_content: bool) -> Result<()> {
    if !has_content {
        if !media_type.is_empty() {
            return Err(Error::Invalid("a token with no content has no media type".into()));
        }
        return Ok(());
    }
    if media_type.is_empty() || media_type.len() > NFT_MAX_MEDIA_TYPE_BYTES {
        return Err(Error::Invalid(format!("media type is 1 to {NFT_MAX_MEDIA_TYPE_BYTES} bytes")));
    }
    if !media_type.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'-' | b'.')) {
        return Err(Error::Invalid("media type is a MIME type such as image/png".into()));
    }
    Ok(())
}

/// Check a payment of the sender's that is not a `Transfer` output: the same threshold, trusted
/// payee and daily-cap rules apply, so a stolen key cannot spend more than it could by transfer.
pub(crate) fn charge_payment(
    policy: &mut KeyPolicy,
    threshold: Amount,
    dest: Address,
    approval_amount: Amount,
    amount: Amount,
    now_ms: u64,
) -> Result<()> {
    let trusted = policy.trusted.get(&dest).filter(|t| t.mature(now_ms)).cloned();
    if approval_amount > threshold && trusted.is_none() {
        return Err(match dest.kind {
            crate::address::AddressKind::Direct => Error::DirectAboveThreshold,
            crate::address::AddressKind::Escrow => Error::PayeeCoolOff,
        });
    }
    if let Some(entry) = trusted {
        let spent = policy.spent_to(&dest, now_ms);
        if spent.saturating_add(amount.0) > entry.daily_cap.0 {
            return Err(Error::DestinationCap);
        }
        policy.spent.add_dest(now_ms, dest, amount);
    }
    policy.spent.add_global(now_ms, amount);
    if policy.spent_global(now_ms) > policy.global_cap.0 {
        return Err(Error::GlobalCap);
    }
    Ok(())
}

pub(crate) fn check_listing(price: Amount, expires_height: u64, height: u64) -> Result<()> {
    if price == Amount::ZERO {
        return Err(Error::Invalid("a listing needs a positive price".into()));
    }
    if expires_height != 0 && expires_height <= height {
        return Err(Error::Invalid("a listing must expire after the block that makes it".into()));
    }
    Ok(())
}

/// The payment rules of a purchase, the same for every kind of token. Returns the price and who
/// receives a separate royalty, if anybody.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_sale(
    tx: &Tx,
    buyer: &Address,
    policy: &mut KeyPolicy,
    threshold: Amount,
    owner: &Address,
    listing: &Listing,
    royalty_bps: u16,
    royalty_to: &Address,
    height: u64,
    now_ms: u64,
) -> Result<(Amount, Option<Address>)> {
    if listing.expires_height != 0 && height > listing.expires_height {
        return Err(Error::Invalid("this listing has expired".into()));
    }
    if owner == buyer {
        return Err(Error::Invalid("the owner cannot buy its own token".into()));
    }
    let price = listing.price;
    let royalty = if royalty_bps > 0 && royalty_to != owner { royalty_of(price, royalty_bps) } else { Amount::ZERO };
    let seller_gets = Amount(price.0 - royalty.0);
    let royalty_paid = royalty.0 > 0 && royalty_to != buyer;
    // What the buyer must pay: the seller its share, the royalty to its address, and nothing else
    // but change back to itself.
    let mut owe: BTreeMap<Address, u64> = BTreeMap::new();
    *owe.entry(*owner).or_default() += seller_gets.0;
    if royalty_paid {
        *owe.entry(*royalty_to).or_default() += royalty.0;
    }
    let mut seen: BTreeMap<Address, Vec<u64>> = BTreeMap::new();
    for out in tx.outputs.iter().filter(|o| o.address != *buyer) {
        seen.entry(out.address).or_default().push(out.amount.0);
    }
    let expected: BTreeMap<Address, Vec<u64>> = owe.into_iter().map(|(a, v)| (a, vec![v])).collect();
    if seen != expected {
        return Err(Error::Invalid("a purchase pays the seller and the royalty exactly; the rest is change".into()));
    }
    // Require trust based on gross price, but count only actual external payments against
    // destination and global spending caps.
    charge_payment(policy, threshold, *owner, price, seller_gets, now_ms)?;
    if royalty_paid {
        charge_payment(policy, threshold, *royalty_to, royalty, royalty, now_ms)?;
    }
    Ok((price, royalty_paid.then_some(*royalty_to)))
}

impl ChainState {
    /// Validate the action of a `TxKind::Nft` transaction. The caller has already resolved the
    /// sender, checked its signatures (including the recovery co-signature when frozen), and
    /// applied `policy.roll(now_ms)`.
    pub(crate) fn validate_nft(
        &self,
        tx: &Tx,
        sender: &Address,
        action: &Action,
        policy: &mut KeyPolicy,
        height: u64,
        now_ms: u64,
    ) -> Result<NftCheck> {
        // NFT transactions pay immediately: no escrow, no lock.
        for out in &tx.outputs {
            if !matches!(out.release, Release::Immediate) {
                return Err(Error::Invalid("an NFT transaction pays immediately".into()));
            }
        }
        if let Some(check) = self.validate_box(tx, sender, action, policy, height, now_ms)? {
            return Ok(check);
        }
        let threshold = self.escrow_threshold;
        let txid = tx.txid();
        let change_only = tx.outputs.iter().all(|o| o.address == *sender);
        let mut check = NftCheck { royalty_recipient: None, fee_base: Amount::ZERO, state_fee: Amount::ZERO, ops: Vec::new() };

        match action {
            Action::CreateCollection { name, description, cover_hash, max_supply, open_mint, mint_price } => {
                if !change_only {
                    return Err(Error::Invalid("the only output of a collection creation is change".into()));
                }
                check_text(name, NFT_MAX_COLLECTION_NAME_BYTES)?;
                check_text(description, NFT_MAX_COLLECTION_DESCRIPTION_BYTES)?;
                if name.trim().is_empty() {
                    return Err(Error::Invalid("a collection needs a name".into()));
                }
                if *max_supply > NFT_MAX_COLLECTION_SUPPLY {
                    return Err(Error::Invalid(format!(
                        "a collection holds at most {NFT_MAX_COLLECTION_SUPPLY} tokens"
                    )));
                }
                // Whoever mints into an open collection chooses the artwork and the royalty, so the
                // creator controls neither. Mint boxes replace it.
                if *open_mint && tx.version >= crate::mintbox::MINT_BOX_PROTOCOL {
                    return Err(Error::Invalid("a collection open to everyone is a mint box".into()));
                }
                if !*open_mint && *mint_price != Amount::ZERO {
                    return Err(Error::Invalid("a closed collection has no mint price".into()));
                }
                let made = self.collection_creators.get(sender).copied().unwrap_or(0);
                if made >= NFT_MAX_COLLECTIONS_PER_CREATOR {
                    return Err(Error::Invalid("this address has created the most collections allowed".into()));
                }
                let c = NftCollection {
                    id: txid,
                    creator: *sender,
                    name: name.clone(),
                    description: description.clone(),
                    cover_hash: *cover_hash,
                    max_supply: *max_supply,
                    minted: 0,
                    open_mint: *open_mint,
                    mint_price: *mint_price,
                    created_height: height,
                };
                check.state_fee = collection_fee_for(&c);
                check.ops.push(NftOp::PutCollection(c));
            }
            Action::MintNft {
                title,
                description,
                pointer,
                content_hash,
                content_size,
                media_type,
                collection,
                transferable,
                royalty_bps,
                royalty_to,
            } => {
                check_text(title, NFT_MAX_TITLE_BYTES)?;
                check_text(description, NFT_MAX_DESCRIPTION_BYTES)?;
                if title.trim().is_empty() {
                    return Err(Error::Invalid("a token needs a title".into()));
                }
                check_pointer(pointer)?;
                let has_content = *content_hash != Hash32::ZERO;
                check_media_type(media_type, has_content)?;
                if has_content {
                    if *content_size == 0 || *content_size > NFT_MAX_CONTENT_BYTES {
                        return Err(Error::Invalid(format!(
                            "content size is 1 to {NFT_MAX_CONTENT_BYTES} bytes"
                        )));
                    }
                } else if *content_size != 0 {
                    return Err(Error::Invalid("a token with no content has size 0".into()));
                }
                if *royalty_bps > NFT_MAX_ROYALTY_BPS {
                    return Err(Error::Invalid(format!("royalty is at most {NFT_MAX_ROYALTY_BPS} bps")));
                }
                if royalty_to.network != self.network {
                    return Err(Error::UnknownNetwork(royalty_to.network));
                }
                let made = self.nft_creators.get(sender).copied().unwrap_or(0);
                if made >= NFT_MAX_PER_CREATOR {
                    return Err(Error::Invalid("this address has minted the most tokens allowed".into()));
                }

                let mut serial: u32 = 0;
                let mut updated_collection: Option<NftCollection> = None;
                match collection {
                    Some(cid) => {
                        let c = self.collections.get(cid).ok_or(Error::Invalid("unknown collection".into()))?;
                        if c.max_supply != 0 && c.minted >= c.max_supply {
                            return Err(Error::Invalid("this collection is full".into()));
                        }
                        if !c.open_mint && *sender != c.creator {
                            return Err(Error::Invalid("only the collection's creator may mint into it".into()));
                        }
                        if c.open_mint && c.mint_price != Amount::ZERO && *sender != c.creator {
                            // The mint price is a payment to the creator.
                            let mut paid = 0u64;
                            let mut funded = false;
                            for out in &tx.outputs {
                                if out.address == *sender {
                                    continue;
                                }
                                if out.address == c.creator && out.amount == c.mint_price && !funded {
                                    funded = true;
                                    paid = out.amount.0;
                                } else {
                                    return Err(Error::Invalid(
                                        "an open mint pays the collection's mint price to its creator".into(),
                                    ));
                                }
                            }
                            if !funded {
                                return Err(Error::Invalid("the mint price was not paid to the creator".into()));
                            }
                            charge_payment(policy, threshold, c.creator, c.mint_price, Amount(paid), now_ms)?;
                            check.fee_base = Amount(paid);
                        } else if !change_only {
                            return Err(Error::Invalid("the only output of this mint is change".into()));
                        }
                        let next = c.minted + 1;
                        serial = u32::try_from(next).map_err(|_| Error::Invalid("collection serial overflow".into()))?;
                        let mut c2 = c.clone();
                        c2.minted = next;
                        updated_collection = Some(c2);
                    }
                    None => {
                        if !change_only {
                            return Err(Error::Invalid("the only output of this mint is change".into()));
                        }
                    }
                }

                let n = Nft {
                    id: nft_id(&txid),
                    owner: *sender,
                    creator: *sender,
                    collection: *collection,
                    serial,
                    title: title.clone(),
                    description: description.clone(),
                    content_hash: *content_hash,
                    content_size: *content_size,
                    media_type: media_type.clone(),
                    pointer: pointer.clone(),
                    transferable: *transferable,
                    royalty_bps: *royalty_bps,
                    royalty_to: *royalty_to,
                    minted_height: height,
                    updated_height: 0,
                    listing: None,
                };
                check.state_fee = nft_fee_for(&n);
                if let Some(c) = updated_collection {
                    check.ops.push(NftOp::PutCollection(c));
                }
                check.ops.push(NftOp::PutNft(n));
            }
            Action::TransferNft { id, to } => {
                let n = self.nft(id)?;
                if n.owner != *sender {
                    return Err(Error::Invalid("only the token's owner may transfer it".into()));
                }
                if !n.transferable {
                    return Err(Error::Invalid("this token is soulbound and cannot be transferred".into()));
                }
                if to.network != self.network {
                    return Err(Error::UnknownNetwork(to.network));
                }
                if *to == n.owner {
                    return Err(Error::Invalid("the token already belongs to this address".into()));
                }
                if !change_only {
                    return Err(Error::Invalid("the only output of a transfer is change".into()));
                }
                let mut n2 = n.clone();
                n2.owner = *to;
                n2.listing = None;
                check.ops.push(NftOp::PutNft(n2));
            }
            Action::ListNft { id, price, expires_height } => {
                let n = self.nft(id)?;
                if n.owner != *sender {
                    return Err(Error::Invalid("only the token's owner may list it".into()));
                }
                if !n.transferable {
                    return Err(Error::Invalid("a soulbound token cannot be listed".into()));
                }
                check_listing(*price, *expires_height, height)?;
                if !change_only {
                    return Err(Error::Invalid("the only output of a listing is change".into()));
                }
                let mut n2 = n.clone();
                n2.listing = Some(Listing { price: *price, expires_height: *expires_height });
                check.ops.push(NftOp::PutNft(n2));
            }
            Action::UnlistNft { id } => {
                let n = self.nft(id)?;
                if n.owner != *sender {
                    return Err(Error::Invalid("only the token's owner may withdraw its listing".into()));
                }
                if n.listing.is_none() {
                    return Err(Error::Invalid("this token is not listed".into()));
                }
                if !change_only {
                    return Err(Error::Invalid("the only output of this action is change".into()));
                }
                let mut n2 = n.clone();
                n2.listing = None;
                check.ops.push(NftOp::PutNft(n2));
            }
            Action::BuyNft { id } => {
                let n = self.nft(id)?;
                let listing = n.listing.clone().ok_or(Error::Invalid("this token is not for sale".into()))?;
                if !n.transferable {
                    return Err(Error::Invalid("a soulbound token cannot be bought".into()));
                }
                (check.fee_base, check.royalty_recipient) = check_sale(
                    tx, sender, policy, threshold, &n.owner, &listing, n.royalty_bps, &n.royalty_to, height, now_ms,
                )?;
                let mut n2 = n.clone();
                n2.owner = *sender;
                n2.listing = None;
                check.ops.push(NftOp::PutNft(n2));
            }
            Action::UpdateNft { id, description, pointer } => {
                let n = self.nft(id)?;
                if n.creator != *sender {
                    return Err(Error::Invalid("only the token's creator may update it".into()));
                }
                check_text(description, NFT_MAX_DESCRIPTION_BYTES)?;
                check_pointer(pointer)?;
                if !change_only {
                    return Err(Error::Invalid("the only output of an update is change".into()));
                }
                let mut n2 = n.clone();
                check.state_fee = update_growth_fee(n, description, pointer);
                n2.description = description.clone();
                n2.pointer = pointer.clone();
                n2.updated_height = height;
                check.ops.push(NftOp::PutNft(n2));
            }
            Action::DestroyNft { id } => {
                let n = self.nft(id)?;
                if n.owner != *sender {
                    return Err(Error::Invalid("only the token's owner may destroy it".into()));
                }
                if !change_only {
                    return Err(Error::Invalid("the only output of a destruction is change".into()));
                }
                check.ops.push(NftOp::Destroy { id: *id, creator: n.creator });
            }
            _ => return Err(Error::Invalid("wrong action for an NFT transaction".into())),
        }
        Ok(check)
    }

    fn nft(&self, id: &Hash32) -> Result<&Nft> {
        self.nfts.get(id).ok_or_else(|| Error::Invalid("unknown NFT".into()))
    }

    /// Apply the changes a validated NFT transaction planned. The record helpers keep the sparse
    /// tree and the per-creator counters in step with the maps.
    pub(crate) fn apply_nft(&mut self, ops: &[NftOp], _height: u64, _now_ms: u64) -> Result<()> {
        for op in ops {
            match op {
                NftOp::PutCollection(c) => {
                    let fresh = !self.collections.contains_key(&c.id);
                    self.put_collection(c.clone());
                    if fresh {
                        let n = self.collection_creators.entry(c.creator).or_default();
                        *n += 1;
                    }
                }
                NftOp::PutNft(n) => {
                    let fresh = !self.nfts.contains_key(&n.id);
                    self.put_nft(n.clone());
                    if fresh {
                        let c = self.nft_creators.entry(n.creator).or_default();
                        *c += 1;
                    }
                }
                NftOp::Destroy { id, creator } => {
                    if self.drop_nft(id).is_some() {
                        if let Some(c) = self.nft_creators.get_mut(creator) {
                            *c = c.saturating_sub(1);
                        }
                        if self.nft_creators.get(creator) == Some(&0) {
                            self.nft_creators.remove(creator);
                        }
                    }
                }
                other => self.apply_box(other)?,
            }
        }
        Ok(())
    }
}
