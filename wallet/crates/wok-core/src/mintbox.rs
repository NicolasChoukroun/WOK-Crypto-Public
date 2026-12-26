//! Mint-box collections (protocol 5): the buyer mints without knowing the artwork, and the next
//! block decides it. See `docs/NATIVE-NFTS.md` §12.
//!
//! The creator hosts everything: one folder at an `https://` address with a details file
//! (`collection.json`) that names every other file by its BLAKE3. The chain keeps the hash of that
//! details file, a link to the folder, and per token only what ownership and the draw need. No
//! node ever fetches, runs or checks artwork.
//!
//! Two kinds of box, one mechanism:
//! - `Generated`: the token receives a 32-byte seed; the creator's generator turns it into a picture.
//! - `Pictures`: the token receives the number of one of the creator's finished pictures. Each is
//!   given out once. One bit per picture records which are gone, and is dropped at the last one.
//!
//! **The draw.** A token minted in block `h` has no artwork until block `h + 1` starts. Its seed is
//! `H("wok/nft-seed/v1", hash of block h, token id, minter)`: the hash of the block a mint is in does
//! not exist when the mint is signed, so nobody can work out the result before paying. The validator
//! that produces block `h` can try variants of its own block; that is the known limit of the draw.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::address::Address;
use crate::amount::Amount;
use crate::error::{Error, Result};
use crate::hash::Hash32;
use crate::nft::{
    self, Listing, NftCheck, NftOp, NFT_MAX_COLLECTIONS_PER_CREATOR, NFT_MAX_COLLECTION_NAME_BYTES,
    NFT_MAX_COLLECTION_SUPPLY, NFT_MAX_ROYALTY_BPS, NFT_STATE_FEE_BASE, NFT_STATE_FEE_PER_BYTE,
};
use crate::state::{ChainState, KeyPolicy};
use crate::tx::{Action, Tx};

/// First protocol with mint boxes.
pub const MINT_BOX_PROTOCOL: u16 = 5;
/// Longest link to the creator's folder.
pub const BOX_MAX_LINK_BYTES: usize = 128;
/// Largest stack of finished pictures: its bits take 1 250 bytes until the box is sold out.
pub const BOX_MAX_PICTURES: u32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoxKind {
    /// Artwork drawn by the creator's generator from the token's seed.
    Generated,
    /// Finished pictures, each given to one token.
    Pictures,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintBox {
    /// Id of the transaction that created it.
    pub id: Hash32,
    /// Receives the mint price and the royalties.
    pub creator: Address,
    pub name: String,
    pub kind: BoxKind,
    /// BLAKE3 of `collection.json`. Never changes, so neither does any file it names.
    pub package_hash: Hash32,
    /// The creator's folder. The only field the creator may change.
    pub link: String,
    /// Tokens this box can ever mint; 0 means no limit (`Generated` only).
    pub supply: u32,
    /// Ever minted: never decreases.
    pub minted: u32,
    pub price: Amount,
    pub royalty_bps: u16,
    /// `Pictures`: bit `i` is set once picture `i` is given out. Empty for `Generated`, and once
    /// every picture is gone.
    pub taken: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Art {
    /// Minted in the latest block: the next one decides.
    Pending,
    Seed(Hash32),
    /// Position of the picture in `collection.json`, from 0.
    Picture(u32),
}

/// One token of a mint box. Its id is `token_id(mint_box, serial)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxToken {
    pub mint_box: Hash32,
    /// From 1.
    pub serial: u32,
    pub owner: Address,
    pub art: Art,
    pub listing: Option<Listing>,
}

impl BoxToken {
    pub fn id(&self) -> Hash32 {
        token_id(&self.mint_box, self.serial)
    }
}

pub fn token_id(mint_box: &Hash32, serial: u32) -> Hash32 {
    Hash32::tagged(b"wok/box-token/v1", &[&mint_box.0, &serial.to_le_bytes()])
}

pub fn seed(mint_block: &Hash32, token: &Hash32, minter: &Address) -> Hash32 {
    let who = bincode::serialize(minter).expect("address");
    Hash32::tagged(b"wok/nft-seed/v1", &[&mint_block.0, &token.0, &who])
}

pub fn box_key(id: &[u8; 32]) -> [u8; 32] {
    Hash32::tagged(b"wok/mint-box-key/v1", &[id]).0
}
pub fn box_leaf(b: &MintBox) -> Hash32 {
    crate::state_hash::leaf(b"wok/mint-box/v1", &bincode::serialize(b).expect("mint box"))
}
pub fn token_key(id: &[u8; 32]) -> [u8; 32] {
    Hash32::tagged(b"wok/box-token-key/v1", &[id]).0
}
pub fn token_leaf(t: &BoxToken) -> Hash32 {
    crate::state_hash::leaf(b"wok/box-token/v1", &bincode::serialize(t).expect("box token"))
}

fn state_fee(bytes: u64) -> Amount {
    Amount(NFT_STATE_FEE_BASE.0.saturating_add(NFT_STATE_FEE_PER_BYTE.0.saturating_mul(bytes)))
}

/// Charged once to the creator, for the record as it is created (picture bits included).
pub fn box_fee_for(b: &MintBox) -> Amount {
    state_fee(bincode::serialized_size(b).unwrap_or(u64::MAX))
}

/// Charged once to the minter, for the record as it will be after the draw.
pub fn token_fee_for(kind: BoxKind, owner: &Address) -> Amount {
    let art = match kind {
        BoxKind::Generated => Art::Seed(Hash32::ZERO),
        BoxKind::Pictures => Art::Picture(0),
    };
    let t = BoxToken { mint_box: Hash32::ZERO, serial: 1, owner: *owner, art, listing: None };
    state_fee(bincode::serialized_size(&t).unwrap_or(u64::MAX))
}

/// A longer link pays for the bytes it adds.
pub fn link_growth_fee(b: &MintBox, link: &str) -> Amount {
    Amount(NFT_STATE_FEE_PER_BYTE.0.saturating_mul(link.len().saturating_sub(b.link.len()) as u64))
}

pub fn check_link(link: &str) -> Result<()> {
    if link.len() > BOX_MAX_LINK_BYTES || !link.starts_with("https://") || !link.ends_with('/') || !crate::safe_link(link) {
        return Err(Error::Invalid(format!(
            "the folder link is an https:// address of at most {BOX_MAX_LINK_BYTES} bytes that ends with /"
        )));
    }
    Ok(())
}

/// Position of the `nth` clear bit among the first `len`.
fn nth_free(taken: &[u8], len: u32, mut nth: u32) -> Option<u32> {
    for (i, byte) in taken.iter().enumerate() {
        let base = i as u32 * 8;
        let width = len.saturating_sub(base).min(8);
        let mask = if width == 8 { 0xFF } else { (1u8 << width) - 1 };
        let mut free = !byte & mask;
        let n = free.count_ones();
        if nth >= n {
            nth -= n;
            continue;
        }
        for _ in 0..nth {
            free &= free - 1;
        }
        return Some(base + free.trailing_zeros());
    }
    None
}

impl MintBox {
    /// Validated fields of a new box, with nothing minted.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: Hash32,
        creator: Address,
        name: &str,
        kind: BoxKind,
        package_hash: Hash32,
        link: &str,
        supply: u32,
        price: Amount,
        royalty_bps: u16,
    ) -> Result<Self> {
        if name.trim().is_empty() || name.len() > NFT_MAX_COLLECTION_NAME_BYTES {
            return Err(Error::Invalid(format!("a collection name is 1 to {NFT_MAX_COLLECTION_NAME_BYTES} bytes")));
        }
        if package_hash == Hash32::ZERO {
            return Err(Error::Invalid("a mint box needs the hash of its collection.json".into()));
        }
        check_link(link)?;
        if royalty_bps > NFT_MAX_ROYALTY_BPS {
            return Err(Error::Invalid(format!("royalty is at most {NFT_MAX_ROYALTY_BPS} bps")));
        }
        let taken = match kind {
            BoxKind::Generated if supply as u64 > NFT_MAX_COLLECTION_SUPPLY => {
                return Err(Error::Invalid(format!("a collection holds at most {NFT_MAX_COLLECTION_SUPPLY} tokens")));
            }
            BoxKind::Generated => Vec::new(),
            BoxKind::Pictures if supply == 0 || supply > BOX_MAX_PICTURES => {
                return Err(Error::Invalid(format!("a stack holds 1 to {BOX_MAX_PICTURES} pictures")));
            }
            BoxKind::Pictures => vec![0; supply.div_ceil(8) as usize],
        };
        Ok(MintBox {
            id,
            creator,
            name: name.to_string(),
            kind,
            package_hash,
            link: link.to_string(),
            supply,
            minted: 0,
            price,
            royalty_bps,
            taken,
        })
    }

    pub fn sold_out(&self) -> bool {
        self.supply != 0 && self.minted >= self.supply
    }

    /// Decide one token's artwork from its seed. `None` only if the record is damaged.
    fn draw(&mut self, seed: Hash32) -> Option<Art> {
        if self.kind == BoxKind::Generated {
            return Some(Art::Seed(seed));
        }
        let gone: u32 = self.taken.iter().map(|b| b.count_ones()).sum();
        let left = self.supply.checked_sub(gone).filter(|n| *n > 0)?;
        // 128 bits reduced to at most 10 000 choices: the bias is far below anything observable.
        let r = u128::from_le_bytes(seed.0[..16].try_into().ok()?);
        let at = nth_free(&self.taken, self.supply, (r % left as u128) as u32)?;
        self.taken[at as usize / 8] |= 1 << (at % 8);
        if left == 1 {
            self.taken = Vec::new();
        }
        Some(Art::Picture(at))
    }
}

impl ChainState {
    /// The first step of a block: decide the artwork of every token minted in the block before,
    /// in mint order. `self.head` is still that block's hash.
    pub(crate) fn reveal_boxes(&mut self) -> Result<()> {
        if self.box_pending.is_empty() {
            return Ok(());
        }
        let broken = || Error::Invalid("a pending token has no mint box".into());
        let mut touched: BTreeSet<Hash32> = BTreeSet::new();
        for id in std::mem::take(&mut self.box_pending) {
            let mut t = self.box_tokens.get(&id).cloned().ok_or_else(broken)?;
            let s = seed(&self.head, &id, &t.owner);
            let b = self.boxes.get_mut(&t.mint_box).ok_or_else(broken)?;
            t.art = b.draw(s).ok_or_else(broken)?;
            if b.kind == BoxKind::Pictures {
                touched.insert(b.id);
            }
            self.put_box_token(t);
        }
        // A box that drew many tokens is hashed once.
        for id in touched {
            let b = self.boxes[&id].clone();
            self.put_box(b);
        }
        Ok(())
    }

    /// Validate an action on a mint box or one of its tokens. `Ok(None)`: the action concerns an
    /// ordinary NFT, `validate_nft` goes on.
    pub(crate) fn validate_box(
        &self,
        tx: &Tx,
        sender: &Address,
        action: &Action,
        policy: &mut KeyPolicy,
        height: u64,
        now_ms: u64,
    ) -> Result<Option<NftCheck>> {
        let threshold = self.escrow_threshold;
        let change_only = tx.outputs.iter().all(|o| o.address == *sender);
        let only_change = || Err(Error::Invalid("the only output of this action is change".into()));
        let mut check = NftCheck { royalty_recipient: None, fee_base: Amount::ZERO, state_fee: Amount::ZERO, ops: Vec::new() };

        let new_rules = matches!(action, Action::CreateMintBox { .. } | Action::SetBoxLink { .. } | Action::MintFromBox { .. });
        if new_rules && tx.version < MINT_BOX_PROTOCOL {
            return Err(Error::Invalid(format!("mint boxes start with protocol {MINT_BOX_PROTOCOL}")));
        }
        match action {
            Action::CreateMintBox { name, kind, package_hash, link, supply, price, royalty_bps } => {
                if !change_only {
                    return only_change();
                }
                if self.collection_creators.get(sender).copied().unwrap_or(0) >= NFT_MAX_COLLECTIONS_PER_CREATOR {
                    return Err(Error::Invalid("this address has created the most collections allowed".into()));
                }
                let b = MintBox::new(tx.txid(), *sender, name, *kind, *package_hash, link, *supply, *price, *royalty_bps)?;
                check.state_fee = box_fee_for(&b);
                check.ops.push(NftOp::CreateBox(b));
            }
            Action::SetBoxLink { id, link } => {
                let b = self.mint_box(id)?;
                if b.creator != *sender {
                    return Err(Error::Invalid("only the collection's creator may move its folder".into()));
                }
                if !change_only {
                    return only_change();
                }
                check_link(link)?;
                check.state_fee = link_growth_fee(b, link);
                check.ops.push(NftOp::BoxLink { id: *id, link: link.clone() });
            }
            Action::MintFromBox { id } => {
                let b = self.mint_box(id)?;
                if b.sold_out() {
                    return Err(Error::Invalid("this collection is sold out".into()));
                }
                if b.minted == u32::MAX {
                    return Err(Error::Invalid("collection serial overflow".into()));
                }
                if b.price == Amount::ZERO || *sender == b.creator {
                    if !change_only {
                        return only_change();
                    }
                } else {
                    let mut paid = tx.outputs.iter().filter(|o| o.address != *sender);
                    let right = paid.next().is_some_and(|o| o.address == b.creator && o.amount == b.price);
                    if !right || paid.next().is_some() {
                        return Err(Error::Invalid("a mint pays the collection's price to its creator, once".into()));
                    }
                    nft::charge_payment(policy, threshold, b.creator, b.price, b.price, now_ms)?;
                    check.fee_base = b.price;
                }
                check.state_fee = token_fee_for(b.kind, sender);
                check.ops.push(NftOp::MintFromBox { id: *id, owner: *sender });
            }
            Action::TransferNft { id, .. }
            | Action::ListNft { id, .. }
            | Action::UnlistNft { id }
            | Action::BuyNft { id }
            | Action::UpdateNft { id, .. }
            | Action::DestroyNft { id } => {
                let Some(t) = self.box_tokens.get(id) else { return Ok(None) };
                if t.art == Art::Pending {
                    return Err(Error::Invalid("this token is revealed by the next block".into()));
                }
                let mut t2 = t.clone();
                if let Action::BuyNft { .. } = action {
                    let b = self.mint_box(&t.mint_box)?;
                    let listing = t.listing.as_ref().ok_or(Error::Invalid("this token is not for sale".into()))?;
                    (check.fee_base, check.royalty_recipient) = nft::check_sale(
                        tx, sender, policy, threshold, &t.owner, listing, b.royalty_bps, &b.creator, height, now_ms,
                    )?;
                    t2.owner = *sender;
                    t2.listing = None;
                    check.ops.push(NftOp::PutBoxToken(t2));
                    return Ok(Some(check));
                }
                if t.owner != *sender {
                    return Err(Error::Invalid("only the token's owner may do this".into()));
                }
                if !change_only {
                    return only_change();
                }
                match action {
                    Action::TransferNft { to, .. } => {
                        if to.network != self.network {
                            return Err(Error::UnknownNetwork(to.network));
                        }
                        if *to == t.owner {
                            return Err(Error::Invalid("the token already belongs to this address".into()));
                        }
                        t2.owner = *to;
                        t2.listing = None;
                    }
                    Action::ListNft { price, expires_height, .. } => {
                        nft::check_listing(*price, *expires_height, height)?;
                        t2.listing = Some(Listing { price: *price, expires_height: *expires_height });
                    }
                    Action::UnlistNft { .. } => {
                        if t2.listing.take().is_none() {
                            return Err(Error::Invalid("this token is not listed".into()));
                        }
                    }
                    Action::DestroyNft { .. } => {
                        check.ops.push(NftOp::DropBoxToken(*id));
                        return Ok(Some(check));
                    }
                    _ => return Err(Error::Invalid("a token from a mint box has no text to update".into())),
                }
                check.ops.push(NftOp::PutBoxToken(t2));
            }
            _ => return Ok(None),
        }
        Ok(Some(check))
    }

    fn mint_box(&self, id: &Hash32) -> Result<&MintBox> {
        self.boxes.get(id).ok_or_else(|| Error::Invalid("unknown mint box".into()))
    }

    pub(crate) fn apply_box(&mut self, op: &NftOp) -> Result<()> {
        match op {
            NftOp::CreateBox(b) => {
                *self.collection_creators.entry(b.creator).or_default() += 1;
                self.put_box(b.clone());
            }
            NftOp::BoxLink { id, link } => {
                let mut b = self.mint_box(id)?.clone();
                b.link = link.clone();
                self.put_box(b);
            }
            NftOp::MintFromBox { id, owner } => {
                let mut b = self.mint_box(id)?.clone();
                b.minted += 1;
                let t = BoxToken { mint_box: *id, serial: b.minted, owner: *owner, art: Art::Pending, listing: None };
                self.box_pending.push(t.id());
                self.put_box(b);
                self.put_box_token(t);
            }
            NftOp::PutBoxToken(t) => self.put_box_token(t.clone()),
            NftOp::DropBoxToken(id) => self.drop_box_token(id),
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_draw_hands_out_every_picture_once() {
        let owner = Address { kind: crate::AddressKind::Direct, hash: [1; 32], network: crate::NETWORK_DEV };
        for supply in [1u32, 7, 8, 9, 200] {
            let mut b = MintBox::new(
                Hash32::of(b"box"), owner, "Stack", BoxKind::Pictures, Hash32::of(b"p"), "https://a.example/x/", supply,
                Amount::ZERO, 0,
            )
            .unwrap();
            let mut seen = BTreeSet::new();
            for i in 0..supply {
                let Some(Art::Picture(p)) = b.draw(Hash32::of(&i.to_le_bytes())) else { panic!("no picture") };
                assert!(p < supply && seen.insert(p), "picture {p} given twice or out of range");
            }
            assert!(b.taken.is_empty(), "the bits go when the last picture does");
        }
    }

    #[test]
    fn the_nth_free_bit() {
        assert_eq!(nth_free(&[0b0000_0101, 0], 12, 0), Some(1));
        assert_eq!(nth_free(&[0b0000_0101, 0], 12, 6), Some(8));
        assert_eq!(nth_free(&[0b0000_0101, 0], 12, 9), Some(11));
        assert_eq!(nth_free(&[0b0000_0101, 0], 12, 10), None);
    }

    #[test]
    fn a_folder_link_is_plain_https() {
        assert!(check_link("https://art.example/fractals/").is_ok());
        for bad in ["", "http://art.example/f/", "https://art.example/f", "ftp://a/", "https://a.example/a b/"] {
            assert!(check_link(bad).is_err(), "{bad}");
        }
        assert!(check_link(&format!("https://a.example/{}/", "x".repeat(128))).is_err());
    }
}
