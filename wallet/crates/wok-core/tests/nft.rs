//! Native NFTs (protocol 4). Crystalis — one token, one collection — is the first one minted, and
//! the tests walk its whole life: collection, mint, inclusion proof, transfer, sale with royalty,
//! listing rules, creator update, destruction, keys and fees.

use wok_core::block::{apply_block, header_for, leader, Attestation, Block, QuorumCertificate, Vote, VoteKind};
use wok_core::consensus;
use wok_core::error::Error;
use wok_core::genesis::{self, GenesisSpec, GenesisValidator};
use wok_core::keys::{IdentityKey, WalletKeys};
use wok_core::nft::{
    self, NFT_MAX_COLLECTION_SUPPLY, NFT_MAX_COLLECTIONS_PER_CREATOR, NFT_MAX_PER_CREATOR, NFT_MAX_ROYALTY_BPS,
    NFT_STATE_FEE_BASE,
};
use wok_core::mintbox::{self, Art, BoxKind};
use wok_core::sparse;
use wok_core::state::{ChainState, KeyPolicy, TrustEntry};
use wok_core::tx::{Action, Release};
use wok_core::wallet;
use wok_core::{Address, AddressKind, Amount, Hash32, Tx, TxKind, NETWORK_DEV, UNIT};

fn founder() -> WalletKeys {
    WalletKeys::from_seeds([0xA5; 32], [0xA6; 32])
}
fn user(n: u8) -> WalletKeys {
    WalletKeys::from_seeds([n; 32], [n.wrapping_add(100); 32])
}
fn addr(k: &WalletKeys) -> Address {
    k.address(NETWORK_DEV, AddressKind::Direct)
}

struct Net {
    state: ChainState,
    now: u64,
    ids: Vec<IdentityKey>,
}

impl Net {
    fn new(n: u8) -> Self {
        let ids: Vec<IdentityKey> = (0..n).map(|i| IdentityKey::from_seed([0x30 + i; 32])).collect();
        let mut spec = GenesisSpec::dev();
        spec.epoch_ms = 60_000;
        let each = 100_000_000 * UNIT / n as u64;
        spec.validators = ids
            .iter()
            .enumerate()
            .map(|(i, v)| GenesisValidator {
                pubkey: v.public_bytes(),
                reward: addr(&user(200 + i as u8)),
                stake: Amount(each),
                entity: None,
                locked_until_ms: None,
            })
            .collect();
        let (_, mut state) = genesis::build(&spec).unwrap();
        state.policies.get_mut(&addr(&founder())).unwrap().global_cap = Amount::from_wok(10_000_000);
        state.rebuild_trees();
        Net { state, now: spec.timestamp_ms + 2_000, ids }
    }

    fn commit(&mut self, txs: Vec<Tx>) -> wok_core::Result<()> {
        let st = &self.state;
        let l = leader(st.epoch_seed, st.height + 1, 0, &st.committee).unwrap().id;
        let header = header_for(st, &txs, &[], l, 0, self.now)?;
        let mut block = Block { header, txs, evidence: Vec::new(), qc: None };
        let (digest, h) = (block.hash(), block.header.height);
        let signers = st
            .committee
            .iter()
            .map(|m| {
                let key = self.ids.iter().find(|k| k.id() == m.id).unwrap();
                let v = Vote::sign(&st.genesis_hash, VoteKind::Precommit, h, 0, digest, key).unwrap();
                Attestation { validator: m.id, signature: v.signature }
            })
            .collect();
        block.qc = Some(QuorumCertificate { height: h, round: 0, block: digest, signers });
        // In a debug build this checks every root, the supply and the epoch prover's way.
        apply_block(&mut self.state, &block, self.now)?;
        assert_eq!(self.state.supply_now(), self.state.total_supply);
        self.now += 1_000;
        Ok(())
    }

    fn pay(&mut self, to: Address, wok: u64) {
        let tx = wallet::build_transfer(
            &self.state, &founder(), &addr(&founder()), &to, Amount::from_wok(wok), false, None,
            self.state.height, self.now,
        )
        .unwrap();
        self.commit(vec![tx]).unwrap();
    }
}

fn crystallis_hash() -> Hash32 {
    Hash32::of(b"Crystalis - artwork of the first native token of WOK")
}

/// Create the Crystalis collection (one of one, closed) and mint the token to its creator.
fn mint_crystalis(net: &mut Net) -> (Hash32, Hash32) {
    let k = founder();
    let a = addr(&k);
    let create = wallet::build_nft_create_collection(
        &net.state, &k, &a, "Crystalis", "The first token minted on WOK", Hash32::of(b"crystalis cover"), 1, false,
        Amount::ZERO, net.state.height, net.now,
    )
    .unwrap();
    let collection = create.txid();
    net.commit(vec![create]).unwrap();
    assert_eq!(net.state.collections[&collection].minted, 0);

    let mint = wallet::build_nft_mint(
        &net.state, &k, &a, Some(collection), "Crystalis", "First light on WOK", "", crystallis_hash(), 123_456,
        "image/png", true, 500, a, net.state.height, net.now,
    )
    .unwrap();
    let id = mint.txid();
    net.commit(vec![mint]).unwrap();
    (collection, id)
}

/// The Crystalis artwork bundled in the wallet is the file the website publishes, and the hash
/// written in the Crystalis page is really its BLAKE3. `scripts/crystalis-set.ps1` keeps the three
/// copies and the page in step; this test fails if one of them is changed without the others.
#[test]
fn the_crystalis_artwork_and_the_website_page_agree() {
    let wallet = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let Ok(art) = std::fs::read(wallet.join("public/crystalis.png")) else { return };
    let Ok(page) = std::fs::read_to_string(wallet.join("../../Website/crystalis.html")) else { return };
    // The page of the mint-box series (scripts/pages/crystalis.html) carries no artwork hash.
    let Some(idx) = page.find("hash: '") else { return };
    let hex = &page[idx + 7..idx + 7 + 64];
    assert_eq!(Hash32::of(&art).to_hex(), hex, "the page's hash is the BLAKE3 of the artwork");
    let sidx = page.find("size: '").expect("the CRYSTALIS block has a size");
    let rest = &page[sidx + 7..];
    let end = rest.find('\'').unwrap();
    assert_eq!(art.len().to_string(), &rest[..end], "the page's size is the artwork's length");
    let web = std::fs::read(wallet.join("../../Website/img/crystalis.png")).expect("Website/img/crystalis.png");
    assert_eq!(web, art, "the website and the wallet bundle the same artwork");
}

#[test]
fn crystalis_is_the_first_native_nft() {
    let mut net = Net::new(4);
    let k = founder();
    let a = addr(&k);
    let root_before = net.state.globals_root();
    let nft_root_before = net.state.trees.nft.root();

    let (collection, id) = mint_crystalis(&mut net);

    // The collection.
    let c = &net.state.collections[&collection];
    assert_eq!((c.creator, c.name.as_str(), c.max_supply, c.minted), (a, "Crystalis", 1, 1));
    assert!(!c.open_mint);
    assert_eq!(c.id, collection);

    // The token: id = mint tx id, serial 1 of 1, owned by its creator.
    let n = &net.state.nfts[&id];
    assert_eq!(n.id, id);
    assert_eq!((n.owner, n.creator), (a, a));
    assert_eq!((n.collection, n.serial), (Some(collection), 1));
    assert_eq!(n.title, "Crystalis");
    assert_eq!(n.description, "First light on WOK");
    assert_eq!(n.content_hash, crystallis_hash());
    assert_eq!((n.content_size, n.media_type.as_str()), (123_456, "image/png"));
    assert!(n.transferable);
    assert_eq!((n.royalty_bps, n.royalty_to), (500, a));
    assert_eq!(n.minted_height, net.state.height);
    assert_eq!(n.updated_height, 0);
    assert!(n.listing.is_none());
    assert_eq!(net.state.nft_creators[&a], 1);
    assert_eq!(net.state.collection_creators[&a], 1);

    // The record is small: a few hundred bytes, the same order as one coin.
    let bytes = bincode::serialized_size(n).unwrap();
    assert!(bytes < 400, "a title deed is {bytes} bytes");
    assert!(nft::nft_fee_for(n).0 >= NFT_STATE_FEE_BASE.0);

    // The committed tree: the incremental root matches a rebuild, and the token has an inclusion
    // proof against it.
    assert!(net.state.trees_match());
    assert_ne!(net.state.trees.nft.root(), nft_root_before);
    assert_ne!(net.state.globals_root(), root_before);
    let key = nft::nft_key(&id.0);
    let proof = net.state.trees.nft.prove(&key).expect("the token is in the tree");
    assert!(sparse::verify_inclusion(&net.state.trees.nft.root(), &key, &nft::nft_leaf(n), &proof));
    // The collection sits in the same tree under its own key space.
    let ckey = nft::collection_key(&collection.0);
    let cproof = net.state.trees.nft.prove(&ckey).unwrap();
    assert!(sparse::verify_inclusion(&net.state.trees.nft.root(), &ckey, &nft::collection_leaf(c), &cproof));

    // Nothing was minted: the token is a record, not money.
    assert_eq!(net.state.supply_now(), net.state.total_supply);
}

#[test]
fn a_mint_and_a_collection_must_pay_their_state_fee() {
    let mut net = Net::new(4);
    let k = founder();
    let a = addr(&k);

    // Collection: lower the fee to the ordinary minimum and re-sign. The chain refuses it.
    let mut create = wallet::build_nft_create_collection(
        &net.state, &k, &a, "Crystalis", "The first token minted on WOK", Hash32::ZERO, 1, false, Amount::ZERO,
        net.state.height, net.now,
    )
    .unwrap();
    let full_fee = create.fee;
    let provisional = nft::NftCollection {
        id: Hash32::ZERO,
        creator: a,
        name: "Crystalis".into(),
        description: "The first token minted on WOK".into(),
        cover_hash: Hash32::ZERO,
        max_supply: 1,
        minted: 0,
        open_mint: false,
        mint_price: Amount::ZERO,
        created_height: net.state.height + 1,
    };
    let state_fee = nft::collection_fee_for(&provisional);
    assert!(full_fee.0 > state_fee.0, "the fee carries the state fee on top of the size fee");
    assert!(matches!(net.state.check_mempool(&create, net.now), Ok(())));
    create.fee = consensus::MIN_FEE;
    create.clear_signatures();
    create.sign_spend(&k).unwrap();
    assert_eq!(net.state.check_mempool(&create, net.now), Err(Error::FeeTooLow));
    assert!(matches!(net.commit(vec![create]), Err(Error::FeeTooLow)));

    // Put a real collection on chain, then try the same on the mint.
    let create = wallet::build_nft_create_collection(
        &net.state, &k, &a, "Crystalis", "The first token minted on WOK", Hash32::ZERO, 1, false, Amount::ZERO,
        net.state.height, net.now,
    )
    .unwrap();
    let collection = create.txid();
    net.commit(vec![create]).unwrap();
    let mut mint = wallet::build_nft_mint(
        &net.state, &k, &a, Some(collection), "Crystalis", "", "", crystallis_hash(), 100, "image/png", true, 0, a,
        net.state.height, net.now,
    )
    .unwrap();
    let due = mint.fee.0;
    assert!(due > NFT_STATE_FEE_BASE.0, "the mint fee includes the state fee");
    mint.fee = Amount(due - 1);
    mint.clear_signatures();
    mint.sign_spend(&k).unwrap();
    assert_eq!(net.state.check_mempool(&mint, net.now), Err(Error::FeeTooLow));
}

#[test]
fn a_token_moves_between_owners_and_a_listing_clears_on_transfer() {
    let mut net = Net::new(4);
    let (collection, id) = mint_crystalis(&mut net);
    let (k1, k2) = (user(1), user(2));
    let (a1, a2) = (addr(&k1), addr(&k2));
    net.pay(a1, 50);
    net.pay(a2, 50);

    // A stranger cannot move the token, though it can pay the fee.
    let steal = wallet::build_nft_transfer(&net.state, &k1, &a1, id, &a2, net.state.height, net.now).unwrap();
    assert!(matches!(net.state.check_mempool(&steal, net.now), Err(Error::Invalid(_))));
    assert!(matches!(net.commit(vec![steal]), Err(Error::Invalid(_))));

    // The owner can, and the collection remembers it.
    let give = wallet::build_nft_transfer(&net.state, &founder(), &addr(&founder()), id, &a1, net.state.height, net.now).unwrap();
    net.commit(vec![give]).unwrap();
    let n = &net.state.nfts[&id];
    assert_eq!((n.owner, n.creator, n.collection.unwrap()), (a1, addr(&founder()), collection));
    assert!(n.listing.is_none());

    // The old owner has lost it.
    let stale = wallet::build_nft_transfer(&net.state, &founder(), &addr(&founder()), id, &a2, net.state.height, net.now).unwrap();
    assert!(matches!(net.state.check_mempool(&stale, net.now), Err(Error::Invalid(_))));

    // List, then unlist.
    let list = wallet::build_nft_list(&net.state, &k1, &a1, id, Amount::from_wok(25), 0, net.state.height, net.now).unwrap();
    net.commit(vec![list]).unwrap();
    assert_eq!(net.state.nfts[&id].listing.as_ref().unwrap().price, Amount::from_wok(25));
    let unlist = wallet::build_nft_unlist(&net.state, &k1, &a1, id, net.state.height, net.now).unwrap();
    net.commit(vec![unlist]).unwrap();
    assert!(net.state.nfts[&id].listing.is_none());
    assert!(matches!(
        net.state.check_mempool(&wallet::build_nft_unlist(&net.state, &k1, &a1, id, net.state.height, net.now).unwrap(), net.now),
        Err(Error::Invalid(_))
    ));

    // A transfer withdraws the listing: the new owner can still give it away.
    let list = wallet::build_nft_list(&net.state, &k1, &a1, id, Amount::from_wok(25), 0, net.state.height, net.now).unwrap();
    net.commit(vec![list]).unwrap();
    let give = wallet::build_nft_transfer(&net.state, &k1, &a1, id, &a2, net.state.height, net.now).unwrap();
    net.commit(vec![give]).unwrap();
    assert_eq!(net.state.nfts[&id].owner, a2);
    assert!(net.state.nfts[&id].listing.is_none());
    // The listing went with the token: the previous owner cannot buy it back at the old price,
    // and a buy transaction for a token that is not for sale does not even build.
    assert!(matches!(
        wallet::build_nft_buy(&net.state, &k1, &a1, id, a2, Amount::from_wok(1), net.state.height, net.now),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn freezing_a_seller_revokes_prior_listings_even_after_reload() {
    let mut net = Net::new(4);
    let (_, id) = mint_crystalis(&mut net);
    let (seller, buyer) = (addr(&founder()), addr(&user(2)));
    net.pay(buyer, 100);
    let price = Amount::from_wok(25);
    let list = |net: &Net| wallet::build_nft_list(
        &net.state, &founder(), &seller, id, price, 0, net.state.height, net.now,
    ).unwrap();
    net.commit(vec![list(&net)]).unwrap();
    let buy = wallet::build_nft_buy(&net.state, &user(2), &buyer, id, seller, price, net.state.height, net.now).unwrap();
    net.state.check_mempool(&buy, net.now).unwrap();
    net.state = ChainState::decode(&bincode::serialize(&net.state).unwrap()).unwrap();
    let freeze = wallet::build_freeze_paid(&net.state, &founder(), &seller, net.state.height, net.now).unwrap();
    assert!(net.commit(vec![freeze.clone(), buy.clone()]).is_err());
    net.commit(vec![freeze]).unwrap();
    assert!(net.state.policy(&seller).frozen);
    assert!(net.state.nfts[&id].listing.is_none());
    assert!(net.state.check_mempool(&buy, net.now).is_err());
    assert!(net.commit(vec![buy]).is_err());
    assert_eq!(net.state.nfts[&id].owner, seller);
    // Recovery can still authorize a fresh sale.
    net.commit(vec![list(&net)]).unwrap();
    let fresh = wallet::build_nft_buy(&net.state, &user(2), &buyer, id, seller, price, net.state.height, net.now).unwrap();
    net.commit(vec![fresh]).unwrap();
    assert_eq!(net.state.nfts[&id].owner, buyer);
}

#[test]
fn a_full_royalty_recipient_is_paid_once_without_blocking_a_sale() {
    let mut net = Net::new(4);
    let (_, id) = mint_crystalis(&mut net);
    let (creator, seller, buyer) = (addr(&founder()), addr(&user(1)), addr(&user(2)));
    net.pay(seller, 50);
    net.pay(buyer, 2_000);
    net.pay(addr(&user(3)), 500);
    let gift = wallet::build_nft_transfer(&net.state, &founder(), &creator, id, &seller, net.state.height, net.now).unwrap();
    net.commit(vec![gift]).unwrap();
    let price = Amount::from_wok(1_000);
    let list = wallet::build_nft_list(&net.state, &user(1), &seller, id, price, 0, net.state.height, net.now).unwrap();
    net.commit(vec![list]).unwrap();
    for _ in net.state.outputs_held(&creator, net.now)..consensus::MAX_UTXOS_PER_ADDRESS {
        let payment = wallet::build_transfer(
            &net.state, &user(3), &addr(&user(3)), &creator, Amount::from_wok(1), false, None, net.state.height, net.now,
        ).unwrap();
        net.commit(vec![payment]).unwrap();
    }
    assert!(!net.state.can_receive(&creator, 1, false, net.now));
    let buy = wallet::build_nft_buy(&net.state, &user(2), &buyer, id, seller, price, net.state.height, net.now).unwrap();
    let before = |a| net.state.balance(&a).0.0;
    let (liquid, proceeds, debit) = (before(creator), before(seller), before(buyer));
    net.state.check_mempool(&buy, net.now).unwrap();
    net.commit(vec![buy.clone()]).unwrap();
    assert_eq!(net.state.nfts[&id].owner, buyer);
    assert_eq!(net.state.balance(&seller).0.0, proceeds + 950 * UNIT);
    assert_eq!(net.state.balance(&buyer).0.0, debit - price.0 - buy.fee.0);
    net.state = ChainState::decode(&bincode::serialize(&net.state).unwrap()).unwrap();
    assert_eq!(net.state.balance(&creator), (Amount(liquid), Amount::from_wok(50)));
    assert_eq!(net.state.policy(&creator).pending_royalties, Amount::from_wok(50));
    assert_eq!(net.state.outputs_held(&creator, net.now), consensus::MAX_UTXOS_PER_ADDRESS);
    assert!(net.state.check_mempool(&buy, net.now).is_err());
    let merge = wallet::build_consolidate(&net.state, &founder(), &creator, net.state.height, net.now).unwrap();
    let fees: u64 = merge.iter().map(|t| t.fee.0).sum();
    net.commit(merge).unwrap();
    assert_eq!(net.state.policy(&creator).pending_royalties, Amount::ZERO);
    assert_eq!(net.state.balance(&creator), (Amount(liquid + 50 * UNIT - fees), Amount::ZERO));
    assert!(net.state.trees_match());
}

#[test]
fn a_sale_pays_the_seller_the_royalty_and_moves_the_token() {
    let mut net = Net::new(4);
    let (_, id) = mint_crystalis(&mut net);
    let (k1, k2) = (user(1), user(2));
    let (a1, a2) = (addr(&k1), addr(&k2));
    net.pay(a1, 50);
    net.pay(a2, 2_000);
    // Founder gifts Crystalis to user 1; the creator keeps the 5 % royalty.
    let give = wallet::build_nft_transfer(&net.state, &founder(), &addr(&founder()), id, &a1, net.state.height, net.now).unwrap();
    net.commit(vec![give]).unwrap();
    let list = wallet::build_nft_list(&net.state, &k1, &a1, id, Amount::from_wok(1_000), 0, net.state.height, net.now).unwrap();
    net.commit(vec![list]).unwrap();

    let before = |net: &Net, a: &Address| net.state.balance(a).0;
    let (seller0, founder0, buyer0) = (before(&net, &a1), before(&net, &addr(&founder())), before(&net, &a2));
    let buy = wallet::build_nft_buy(&net.state, &k2, &a2, id, a1, Amount::from_wok(1000), net.state.height, net.now).unwrap();
    let recipient = addr(&founder());
    for (seller, price) in [(a1, 999), (recipient, 1000)] {
        assert!(wallet::build_nft_buy(&net.state, &k2, &a2, id, seller, Amount::from_wok(price), net.state.height, net.now).is_err());
    }
    let policy = net.state.policies.entry(a2).or_insert_with(KeyPolicy::fresh);
    policy.trusted.insert(recipient, TrustEntry { since_ms: 0, daily_cap: Amount::from_wok(49) });
    net.state.rebuild_trees();
    assert_eq!(net.state.check_mempool(&buy, net.now), Err(Error::DestinationCap));
    net.state.policies.get_mut(&a2).unwrap().trusted.get_mut(&recipient).unwrap().daily_cap = Amount::from_wok(50);
    net.state.rebuild_trees();
    // The outputs: 950 to the seller, 50 (5 %) to the royalty address, the rest back to the buyer.
    let paid: Vec<(Address, u64)> = buy
        .outputs
        .iter()
        .filter(|o| o.address != a2)
        .map(|o| (o.address, o.amount.0))
        .collect();
    assert_eq!(paid.len(), 2);
    assert!(paid.contains(&(a1, Amount::from_wok(950).0)));
    assert!(paid.contains(&(addr(&founder()), Amount::from_wok(50).0)));
    assert!(buy.outputs.iter().all(|o| matches!(o.release, Release::Immediate)));
    net.commit(vec![buy.clone()]).unwrap();
    assert_eq!(net.state.policy(&a2).spent_to(&recipient, net.now), Amount::from_wok(50).0);
    assert_eq!(net.state.policy(&a2).spent_global(net.now), Amount::from_wok(1000).0);

    assert_eq!(net.state.nfts[&id].owner, a2);
    assert!(net.state.nfts[&id].listing.is_none());
    assert_eq!(before(&net, &a1).0, seller0.0 + Amount::from_wok(950).0);
    assert_eq!(before(&net, &addr(&founder())).0, founder0.0 + Amount::from_wok(50).0);
    assert_eq!(buyer0.0 - before(&net, &a2).0, Amount::from_wok(1_000).0 + buy.fee.0);
    // The seller's listing fee was the only other cost to the seller.
    assert!(buy.fee.0 < Amount::from_wok(1).0);
}

#[test]
fn a_purchase_above_the_threshold_needs_a_trusted_payee_and_listings_expire() {
    let mut net = Net::new(4);
    let (_, id) = mint_crystalis(&mut net);
    let (k1, k2) = (user(1), user(2));
    let (a1, a2) = (addr(&k1), addr(&k2));
    net.pay(a1, 50);
    // Two payments under the threshold: the faucet has no reason to trust user 2.
    net.pay(a2, 4_000);
    net.pay(a2, 4_000);
    let give = wallet::build_nft_transfer(&net.state, &founder(), &addr(&founder()), id, &a1, net.state.height, net.now).unwrap();
    net.commit(vec![give]).unwrap();

    // At 6 000 WOK the price is above the 5 000 WOK threshold, and the seller is a Direct address
    // the buyer never trusted: the purchase is refused, like any untrusted payment that large.
    let list = wallet::build_nft_list(&net.state, &k1, &a1, id, Amount::from_wok(6_000), 0, net.state.height, net.now).unwrap();
    net.commit(vec![list]).unwrap();
    let buy = wallet::build_nft_buy(&net.state, &k2, &a2, id, a1, Amount::from_wok(6000), net.state.height, net.now).unwrap();
    assert_eq!(net.state.check_mempool(&buy, net.now), Err(Error::DirectAboveThreshold));

    // Trusted and mature, but with a destination cap under the price: refused by the cap.
    net.state.policies.entry(a2).or_insert_with(KeyPolicy::fresh).trusted.insert(
        a1,
        TrustEntry { since_ms: 0, daily_cap: Amount::from_wok(5_000) },
    );
    net.state.rebuild_trees();
    assert_eq!(net.state.check_mempool(&buy, net.now), Err(Error::DestinationCap));

    // A cap that covers it: the sale goes through and charges the 24 h window.
    net.state.policies.entry(a2).or_insert_with(KeyPolicy::fresh).trusted.insert(
        a1,
        TrustEntry { since_ms: 0, daily_cap: Amount::from_wok(10_000) },
    );
    net.state.rebuild_trees();
    assert!(net.state.check_mempool(&buy, net.now).is_ok());
    net.commit(vec![buy]).unwrap();
    assert_eq!(net.state.nfts[&id].owner, a2);
    assert_eq!(net.state.policy(&a2).spent_global(net.now), Amount::from_wok(6_000).0);

    // A listing with an expiry height cannot be bought after it. (The owner is the buyer here, so
    // first move the token to a third address.)
    let k3 = user(3);
    let a3 = addr(&k3);
    net.pay(a3, 50);
    let give = wallet::build_nft_transfer(&net.state, &k2, &a2, id, &a3, net.state.height, net.now).unwrap();
    net.commit(vec![give]).unwrap();
    let list = wallet::build_nft_list(
        &net.state, &k3, &a3, id, Amount::from_wok(10), net.state.height + 2, net.state.height, net.now,
    )
    .unwrap();
    net.commit(vec![list]).unwrap();
    // Two empty blocks later the expiry height has passed.
    net.commit(vec![]).unwrap();
    net.commit(vec![]).unwrap();
    let late = wallet::build_nft_buy(&net.state, &k2, &a2, id, a3, Amount::from_wok(10), net.state.height, net.now).unwrap();
    assert!(matches!(net.state.check_mempool(&late, net.now), Err(Error::Invalid(_))));
}

#[test]
fn collection_limits_and_soulbound_tokens() {
    let mut net = Net::new(4);
    let k = founder();
    let a = addr(&k);
    let (k1, k2) = (user(1), user(2));
    let (a1, a2) = (addr(&k1), addr(&k2));
    net.pay(a1, 500);
    net.pay(a2, 500);

    // Closed collection, one of one: a stranger cannot mint, and the second mint is refused.
    let (collection, _) = mint_crystalis(&mut net);
    let theirs = wallet::build_nft_mint(
        &net.state, &k1, &a1, Some(collection), "Copy", "", "", crystallis_hash(), 10, "image/png", true, 0, a1,
        net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&theirs, net.now), Err(Error::Invalid(_))));
    let second = wallet::build_nft_mint(
        &net.state, &k, &a, Some(collection), "Crystalis II", "", "", crystallis_hash(), 10, "image/png", true, 0, a,
        net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&second, net.now), Err(Error::Invalid(_))));

    // Soulbound: never transferred, listed or sold.
    let bound = wallet::build_nft_mint(
        &net.state, &k, &a, None, "Bound to WOK", "", "", Hash32::ZERO, 0, "", false, 0, a, net.state.height, net.now,
    )
    .unwrap();
    let bound_id = bound.txid();
    net.commit(vec![bound]).unwrap();
    let n = &net.state.nfts[&bound_id];
    assert!(n.title == "Bound to WOK" && n.description.is_empty() && n.content_hash == Hash32::ZERO);
    assert!(matches!(
        net.state.check_mempool(&wallet::build_nft_transfer(&net.state, &k, &a, bound_id, &a1, net.state.height, net.now).unwrap(), net.now),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        net.state.check_mempool(&wallet::build_nft_list(&net.state, &k, &a, bound_id, Amount::from_wok(1), 0, net.state.height, net.now).unwrap(), net.now),
        Err(Error::Invalid(_))
    ));

    // An open collection let each minter choose the artwork and the royalty: it is a mint box now.
    let open = wallet::build_nft_create_collection(
        &net.state, &k, &a, "Crystals", "An open series", Hash32::ZERO, 0, true, Amount::from_wok(3), net.state.height,
        net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&open, net.now), Err(Error::Invalid(_))));

    // Refusals of malformed or over-cap creations.
    let bad_supply = wallet::build_nft_create_collection(
        &net.state, &k, &a, "Too many", "", Hash32::ZERO, NFT_MAX_COLLECTION_SUPPLY + 1, false, Amount::ZERO,
        net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&bad_supply, net.now), Err(Error::Invalid(_))));
    let closed_priced = wallet::build_nft_create_collection(
        &net.state, &k, &a, "Closed priced", "", Hash32::ZERO, 1, false, Amount::from_wok(1), net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&closed_priced, net.now), Err(Error::Invalid(_))));

    let long_title = "x".repeat(nft::NFT_MAX_TITLE_BYTES + 1);
    let bad_title = wallet::build_nft_mint(
        &net.state, &k2, &a2, None, &long_title, "", "", Hash32::ZERO, 0, "", true, 0, a2, net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&bad_title, net.now), Err(Error::Invalid(_))));
    let bad_pointer = wallet::build_nft_mint(
        &net.state, &k2, &a2, None, "Ptr", "", "javascript:alert(1)", Hash32::ZERO, 0, "", true, 0, a2,
        net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&bad_pointer, net.now), Err(Error::Invalid(_))));
    let bad_royalty = wallet::build_nft_mint(
        &net.state, &k2, &a2, None, "Roy", "", "", Hash32::ZERO, 0, "", true, NFT_MAX_ROYALTY_BPS + 1, a2,
        net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&bad_royalty, net.now), Err(Error::Invalid(_))));
    let no_hash_with_size = wallet::build_nft_mint(
        &net.state, &k2, &a2, None, "Ghost", "", "", Hash32::ZERO, 10, "image/png", true, 0, a2, net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&no_hash_with_size, net.now), Err(Error::Invalid(_))));

    // Per-creator caps, checked against the counters.
    net.state.nft_creators.insert(a2, NFT_MAX_PER_CREATOR);
    net.state.collection_creators.insert(a2, NFT_MAX_COLLECTIONS_PER_CREATOR);
    net.state.rebuild_trees();
    let over_tokens = wallet::build_nft_mint(
        &net.state, &k2, &a2, None, "One too many", "", "", Hash32::ZERO, 0, "", true, 0, a2, net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&over_tokens, net.now), Err(Error::Invalid(_))));
    let over_collections = wallet::build_nft_create_collection(
        &net.state, &k2, &a2, "One too many", "", Hash32::ZERO, 1, false, Amount::ZERO, net.state.height, net.now,
    )
    .unwrap();
    assert!(matches!(net.state.check_mempool(&over_collections, net.now), Err(Error::Invalid(_))));
}

#[test]
fn a_buyer_receiving_the_royalty_spends_only_the_seller_share() {
    let mut net = Net::new(4);
    let (_, id) = mint_crystalis(&mut net);
    let buyer = founder();
    let seller = user(1);
    let (a, b) = (addr(&buyer), addr(&seller));
    net.pay(b, 50);
    let gift = wallet::build_nft_transfer(&net.state, &buyer, &a, id, &b, net.state.height, net.now).unwrap();
    net.commit(vec![gift]).unwrap();
    let price = Amount::from_wok(1000);
    let list = wallet::build_nft_list(&net.state, &seller, &b, id, price, 0, net.state.height, net.now).unwrap();
    net.commit(vec![list]).unwrap();
    let before = net.state.policy(&a).spent_global(net.now);
    let buy = wallet::build_nft_buy(&net.state, &buyer, &a, id, b, price, net.state.height, net.now).unwrap();
    net.commit(vec![buy]).unwrap();
    assert_eq!(net.state.policy(&a).spent_global(net.now) - before, Amount::from_wok(950).0);
}

#[test]
fn metadata_growth_requires_the_additional_state_fee() {
    let mut net = Net::new(4);
    let (_, id) = mint_crystalis(&mut net);
    let k = founder();
    let a = addr(&k);
    let description = "é".repeat(128);
    let pointer = format!("https://{}", "a".repeat(120));
    let fee = nft::update_growth_fee(&net.state.nfts[&id], &description, &pointer);
    assert!(fee.0 > 0);
    let update = wallet::build_nft_update(&net.state, &k, &a, id, &description, &pointer, net.state.height, net.now).unwrap();
    let mut cheap = update.clone();
    cheap.fee.0 -= fee.0;
    cheap.outputs[0].amount.0 += fee.0;
    cheap.clear_signatures();
    cheap.sign_spend(&k).unwrap();
    assert_eq!(net.state.check_mempool(&cheap, net.now), Err(Error::FeeTooLow));
    net.commit(vec![update]).unwrap();
    assert_eq!(nft::update_growth_fee(&net.state.nfts[&id], "", ""), Amount::ZERO);
}

#[test]
fn the_creator_updates_the_text_and_the_owner_destroys_the_token() {
    let mut net = Net::new(4);
    let (collection, id) = mint_crystalis(&mut net);
    let (k1, k2) = (user(1), user(2));
    let (a1, a2) = (addr(&k1), addr(&k2));
    net.pay(a1, 50);
    net.pay(a2, 50);
    let give = wallet::build_nft_transfer(&net.state, &founder(), &addr(&founder()), id, &a1, net.state.height, net.now).unwrap();
    net.commit(vec![give]).unwrap();

    // Only the creator edits the description and the pointer; the owner cannot.
    let theirs = wallet::build_nft_update(&net.state, &k1, &a1, id, "mine now", "", net.state.height, net.now).unwrap();
    assert!(matches!(net.state.check_mempool(&theirs, net.now), Err(Error::Invalid(_))));
    let update = wallet::build_nft_update(
        &net.state, &founder(), &addr(&founder()), id, "First light on WOK, revised",
        "https://wok.nikkoid.com/crystalis", net.state.height, net.now,
    )
    .unwrap();
    net.commit(vec![update]).unwrap();
    let n = &net.state.nfts[&id];
    assert_eq!(n.description, "First light on WOK, revised");
    assert_eq!(n.pointer, "https://wok.nikkoid.com/crystalis");
    assert_eq!(n.title, "Crystalis");
    assert_eq!(n.content_hash, crystallis_hash());
    assert_eq!(n.updated_height, net.state.height);
    assert_eq!(n.owner, a1);

    // The owner destroys it; the creator cannot; the collection's count of minted tokens stays.
    let not_owner = wallet::build_nft_destroy(&net.state, &founder(), &addr(&founder()), id, net.state.height, net.now).unwrap();
    assert!(matches!(net.state.check_mempool(&not_owner, net.now), Err(Error::Invalid(_))));
    let destroy = wallet::build_nft_destroy(&net.state, &k1, &a1, id, net.state.height, net.now).unwrap();
    net.commit(vec![destroy]).unwrap();
    assert!(!net.state.nfts.contains_key(&id));
    assert!(net.state.trees_match());
    assert!(net.state.trees.nft.prove_absent(&nft::nft_key(&id.0)).is_some());
    assert_eq!(net.state.collections[&collection].minted, 1, "a serial is never reused");
    assert_eq!(net.state.nft_creators.get(&addr(&founder())).copied().unwrap_or(0), 0);
}

#[test]
fn a_frozen_address_needs_its_recovery_key_for_nfts() {
    let mut net = Net::new(4);
    let (_, id) = mint_crystalis(&mut net);
    let (k1, k2) = (user(1), user(2));
    let (a1, a2) = (addr(&k1), addr(&k2));
    net.pay(a1, 50);
    net.pay(a2, 50);
    let give = wallet::build_nft_transfer(&net.state, &founder(), &addr(&founder()), id, &a1, net.state.height, net.now).unwrap();
    net.commit(vec![give]).unwrap();

    // Freeze user 1's address: its coins and its tokens now need the recovery key.
    net.state.policies.entry(a1).or_insert_with(KeyPolicy::fresh).frozen = true;
    net.state.rebuild_trees();

    let spend_only = WalletKeys::spend_only([1u8; 32], WalletKeys::recovery_public([101u8; 32]));
    assert_eq!(addr(&spend_only), a1);
    assert!(matches!(
        wallet::build_nft_transfer(&net.state, &spend_only, &a1, id, &a2, net.state.height, net.now),
        Err(Error::KeyFrozen)
    ));

    // A spend-only signature is refused even when the fee is paid.
    let mut tx = wallet::build_nft_transfer(&net.state, &k1, &a1, id, &a2, net.state.height, net.now).unwrap();
    tx.recovery_sig = None;
    tx.clear_signatures();
    tx.sign_spend(&k1).unwrap();
    assert_eq!(net.state.check_mempool(&tx, net.now), Err(Error::KeyFrozen));

    // With both keys the recovery path works: the token moves to user 2.
    let ok = wallet::build_nft_transfer(&net.state, &k1, &a1, id, &a2, net.state.height, net.now).unwrap();
    assert!(ok.recovery_sig.is_some());
    net.commit(vec![ok]).unwrap();
    assert_eq!(net.state.nfts[&id].owner, a2);
}

#[test]
fn a_protocol_3_chain_forks_with_the_first_block_of_this_protocol() {
    let ids: Vec<IdentityKey> = (0..4).map(|i| IdentityKey::from_seed([0x30 + i; 32])).collect();
    let mut spec = GenesisSpec::dev();
    spec.protocol = 3;
    spec.epoch_ms = 60_000;
    spec.validators = ids
        .iter()
        .enumerate()
        .map(|(i, v)| GenesisValidator {
            pubkey: v.public_bytes(),
            reward: addr(&user(200 + i as u8)),
            stake: Amount(25_000_000 * UNIT),
            entity: None,
            locked_until_ms: None,
        })
        .collect();
    let (_, mut state) = genesis::build(&spec).unwrap();
    assert_eq!(state.protocol, 3);
    let root3 = state.globals_root();
    // The protocol-4 leaf adds the NFT tree and counters: same state, different root.
    state.protocol = 4;
    let root4 = state.globals_root();
    assert_ne!(root4, root3);
    // Protocol 5 adds the tokens waiting for their artwork.
    state.protocol = 5;
    assert_ne!(state.globals_root(), root4);
    state.protocol = 3;

    // A transaction of this protocol is not valid under protocol 3 rules.
    let k = founder();
    let a = addr(&k);
    let mut tx = Tx::new(TxKind::Nft, NETWORK_DEV);
    tx.genesis = state.genesis_hash;
    assert_eq!(tx.version, wok_core::PROTOCOL);
    tx.action = Some(Action::CreateCollection {
        name: "Crystalis".into(),
        description: String::new(),
        cover_hash: Hash32::ZERO,
        max_supply: 1,
        open_mint: false,
        mint_price: Amount::ZERO,
    });
    assert!(matches!(state.validate(&tx, 1, state.head_time_ms + 1_000), Err(Error::Version(wok_core::PROTOCOL))));

    // The first certified block in this protocol is the fork; from then on the NFT rules run.
    let mut net = Net { state, now: spec.timestamp_ms + 2_000, ids };
    net.state.policies.get_mut(&a).unwrap().global_cap = Amount::from_wok(10_000_000);
    net.state.rebuild_trees();
    net.commit(vec![]).unwrap();
    assert_eq!(net.state.protocol, wok_core::PROTOCOL);
    assert_eq!(net.state.height, 1);

    let (collection, id) = mint_crystalis(&mut net);
    assert_eq!(net.state.nfts[&id].collection, Some(collection));
    assert_eq!(net.state.nfts[&id].serial, 1);
}

// ------------------------------------------------------------------ mint boxes (protocol 5)

const FOLDER: &str = "https://art.example/box/";

fn open_box(net: &mut Net, kind: BoxKind, supply: u32, price: u64) -> Hash32 {
    let k = founder();
    let tx = wallet::build_box_create(
        &net.state, &k, &addr(&k), "Any art", kind, Hash32::of(b"collection.json"), FOLDER, supply,
        Amount::from_wok(price), 500, net.state.height, net.now,
    )
    .unwrap();
    let id = tx.txid();
    net.commit(vec![tx]).unwrap();
    id
}

fn refused(net: &Net, tx: &Tx, why: &str) {
    let e = net.state.check_mempool(tx, net.now).unwrap_err();
    assert!(format!("{e}").contains(why), "{e}");
}

fn mint(net: &Net, k: &WalletKeys, id: Hash32) -> Tx {
    wallet::build_box_mint(&net.state, k, &addr(k), id, net.state.height, net.now).unwrap()
}

#[test]
fn a_generated_token_gets_its_seed_from_the_block_after_its_mint() {
    let mut net = Net::new(4);
    let (k, k1) = (founder(), user(1));
    let (a, a1) = (addr(&k), addr(&k1));
    net.pay(a1, 500);
    let id = open_box(&mut net, BoxKind::Generated, 0, 10);
    let creator_had = net.state.balance(&a).0 .0;

    let tx = mint(&net, &k1, id);
    net.commit(vec![tx]).unwrap();
    let mint_block = net.state.head;
    let first = mintbox::token_id(&id, 1);
    assert_eq!(net.state.box_tokens[&first].art, Art::Pending);
    assert_eq!(net.state.box_pending, vec![first]);
    assert_eq!(net.state.balance(&a).0 .0, creator_had + Amount::from_wok(10).0);
    // Nothing can be done with it before it has its artwork.
    let early = wallet::build_nft_transfer(&net.state, &k1, &a1, first, &a, net.state.height, net.now).unwrap();
    assert!(matches!(net.state.check_mempool(&early, net.now), Err(Error::Invalid(_))));

    // An empty block is enough to reveal, and the seed is the published formula.
    net.commit(vec![]).unwrap();
    let seed = mintbox::seed(&mint_block, &first, &a1);
    assert_eq!(net.state.box_tokens[&first].art, Art::Seed(seed));
    assert!(net.state.box_pending.is_empty());

    // The same address gets another seed next time, and a sale changes neither.
    let tx = mint(&net, &k1, id);
    net.commit(vec![tx]).unwrap();
    net.commit(vec![]).unwrap();
    let second = &net.state.box_tokens[&mintbox::token_id(&id, 2)];
    assert!(second.art != Art::Seed(seed) && second.art != Art::Pending);
    let give = wallet::build_nft_transfer(&net.state, &k1, &a1, first, &a, net.state.height, net.now).unwrap();
    net.commit(vec![give]).unwrap();
    let t = &net.state.box_tokens[&first];
    assert_eq!((t.owner, t.art), (a, Art::Seed(seed)));

    let bytes = bincode::serialized_size(t).unwrap();
    assert!(bytes <= 125, "a mint-box token is {bytes} bytes");
}

#[test]
fn a_picture_stack_gives_every_picture_once_then_is_sold_out() {
    let mut net = Net::new(4);
    let (k, k1, k2) = (founder(), user(1), user(2));
    net.pay(addr(&k1), 500);
    net.pay(addr(&k2), 500);
    let id = open_box(&mut net, BoxKind::Pictures, 5, 0);
    // Several mints in one block, then more while the first ones are being revealed.
    let block = vec![mint(&net, &k, id), mint(&net, &k1, id), mint(&net, &k2, id)];
    net.commit(block).unwrap();
    let block = vec![mint(&net, &k1, id), mint(&net, &k2, id)];
    net.commit(block).unwrap();
    assert_eq!(net.state.box_pending.len(), 2);
    let late = mint(&net, &k1, id);
    assert!(matches!(net.state.check_mempool(&late, net.now), Err(Error::Invalid(_))));
    net.commit(vec![]).unwrap();
    let mut got: Vec<u32> = net
        .state
        .box_tokens
        .values()
        .map(|t| match t.art {
            Art::Picture(p) => p,
            other => panic!("{other:?}"),
        })
        .collect();
    got.sort();
    assert_eq!(got, [0, 1, 2, 3, 4]);
    let b = &net.state.boxes[&id];
    assert!(b.sold_out() && b.taken.is_empty());

    // Destroying a token frees neither its number nor its picture.
    let t = net.state.box_tokens.values().find(|t| t.owner == addr(&k1)).unwrap().id();
    let gone = wallet::build_nft_destroy(&net.state, &k1, &addr(&k1), t, net.state.height, net.now).unwrap();
    net.commit(vec![gone]).unwrap();
    assert!(!net.state.box_tokens.contains_key(&t));
    refused(&net, &mint(&net, &k1, id), "sold out");
}

#[test]
fn a_mint_box_token_is_sold_with_the_royalty_its_collection_fixed() {
    let mut net = Net::new(4);
    let (k, k1, k2) = (founder(), user(1), user(2));
    let (a, a1, a2) = (addr(&k), addr(&k1), addr(&k2));
    net.pay(a1, 500);
    net.pay(a2, 500);
    let id = open_box(&mut net, BoxKind::Generated, 10, 1);
    let tx = mint(&net, &k1, id);
    net.commit(vec![tx]).unwrap();
    net.commit(vec![]).unwrap();
    let t = mintbox::token_id(&id, 1);
    let list = |net: &Net| wallet::build_nft_list(&net.state, &k1, &a1, t, Amount::from_wok(100), 0, net.state.height, net.now).unwrap();
    let tx = list(&net);
    net.commit(vec![tx]).unwrap();
    // A listing survives a restart, and a freeze withdraws it.
    let bytes = bincode::serialize(&net.state).unwrap();
    net.state = ChainState::decode(&bytes).unwrap();
    let freeze = wallet::build_nft_unlist(&net.state, &k1, &a1, t, net.state.height, net.now).unwrap();
    net.commit(vec![freeze]).unwrap();
    assert!(net.state.box_tokens[&t].listing.is_none());
    let tx = list(&net);
    net.commit(vec![tx]).unwrap();

    let (creator, seller) = (net.state.balance(&a).0 .0, net.state.balance(&a1).0 .0);
    let buy = wallet::build_nft_buy(&net.state, &k2, &a2, t, a1, Amount::from_wok(100), net.state.height, net.now).unwrap();
    // The royalty cannot be left out.
    let mut cheat = buy.clone();
    cheat.outputs.iter_mut().filter(|o| o.address == a).for_each(|o| o.address = a2);
    cheat.sign_spend(&k2).unwrap();
    refused(&net, &cheat, "royalty exactly");
    net.commit(vec![buy]).unwrap();
    assert_eq!(net.state.box_tokens[&t].owner, a2);
    assert_eq!(net.state.balance(&a).0 .0, creator + Amount::from_wok(5).0);
    assert_eq!(net.state.balance(&a1).0 .0, seller + Amount::from_wok(95).0);
}

#[test]
fn a_mint_box_refuses_what_it_should() {
    let mut net = Net::new(4);
    let (k, k1) = (founder(), user(1));
    let (a, a1) = (addr(&k), addr(&k1));
    net.pay(a1, 500);
    let id = open_box(&mut net, BoxKind::Generated, 3, 10);
    let make = |kind, supply, link: &str, bps| {
        wallet::build_box_create(
            &net.state, &k, &a, "Bad", kind, Hash32::of(b"p"), link, supply, Amount::ZERO, bps, net.state.height, net.now,
        )
    };
    assert!(make(BoxKind::Pictures, 0, FOLDER, 0).is_err());
    assert!(make(BoxKind::Pictures, mintbox::BOX_MAX_PICTURES + 1, FOLDER, 0).is_err());
    assert!(make(BoxKind::Generated, 1, "http://art.example/", 0).is_err());
    assert!(make(BoxKind::Generated, 1, FOLDER, NFT_MAX_ROYALTY_BPS + 1).is_err());

    // Unpaid mint: change only.
    let mut free = mint(&net, &k1, id);
    let paid = free.outputs.iter().filter(|o| o.address == a).map(|o| o.amount.0).sum::<u64>();
    assert_eq!(paid, Amount::from_wok(10).0);
    free.outputs.iter_mut().for_each(|o| o.address = a1);
    free.sign_spend(&k1).unwrap();
    refused(&net, &free, "price to its creator");

    // Only the creator moves the folder; the hash stays.
    let to = "https://elsewhere.example/box/";
    let theirs = wallet::build_box_link(&net.state, &k1, &a1, id, to, net.state.height, net.now).unwrap();
    refused(&net, &theirs, "only the collection's creator");
    let ours = wallet::build_box_link(&net.state, &k, &a, id, to, net.state.height, net.now).unwrap();
    net.commit(vec![ours]).unwrap();
    assert_eq!(net.state.boxes[&id].link, to);
    assert_eq!(net.state.boxes[&id].package_hash, Hash32::of(b"collection.json"));

    // The rules start with protocol 5.
    let mut old = mint(&net, &k1, id);
    old.version = 4;
    old.sign_spend(&k1).unwrap();
    let e = net.state.validate_as(&old, net.state.height + 1, net.now, 4).unwrap_err();
    assert!(format!("{e}").contains("start with protocol 5"), "{e}");
}
