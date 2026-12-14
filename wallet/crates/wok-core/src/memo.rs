//! Encrypted memos, post-quantum, without changing the address format.
//!
//! A memo is stored on chain and survives for the retention window, so a plaintext memo is public.
//! This module gives a payee a **payment code**: their usual address plus an ML-KEM-768
//! encapsulation key derived deterministically from their spend phrase. A payer encapsulates a
//! fresh shared secret to it, encrypts the memo with ChaCha20-Poly1305, and puts the KEM
//! ciphertext in a new output field. Only the payee's decapsulation key opens it.
//!
//! Why a payment code rather than the address alone: ML-DSA keys are signatures, not key exchange,
//! and the only elliptic-curve operation allowed in WOK is X25519 inside the transport hybrid. A
//! signature key cannot be turned into a shared secret, so the payee has to publish a KEM key.
//! The address itself is unchanged, so an ordinary address still works — it just carries a public
//! memo.
//!
//! What this does **not** hide: the amount, the parties and the timing. It says nothing about
//! who paid whom; it only keeps the note itself private. That is the honest description, and the
//! interface uses it.

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{B32, Encoded, EncodedSizeUser, KemCore, MlKem768};

use crate::address::{Address, AddressKind};
use crate::error::{Error, Result};
use crate::hash::Hash32;

/// Sizes of the ML-KEM-768 pieces, part of the wire format.
pub const EK_BYTES: usize = 1_184;
pub const DK_SEED: usize = 64;
pub const KEM_CT_BYTES: usize = 1_088;
/// The KEM ciphertext plus the 12-byte AEAD nonce: what `Output::memo_kem` carries.
pub const MEMO_KEM_BYTES: usize = KEM_CT_BYTES + 12;
/// Longest memo this scheme encrypts: the 64-byte memo field minus the AEAD tag.
pub const MEMO_MAX: usize = 64 - 16;

type Ek = <MlKem768 as KemCore>::EncapsulationKey;
type Dk = <MlKem768 as KemCore>::DecapsulationKey;

fn keys_from_seed(seed: &[u8; DK_SEED]) -> (Dk, Ek) {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..]);
    <MlKem768 as KemCore>::generate_deterministic(&B32::from(d), &B32::from(z))
}

/// The 64-byte ML-KEM seed for an address's memo key, derived from its spend seed. Deterministic,
/// so the key is rebuilt from the phrase and never stored.
pub fn memo_seed(spend_seed: &[u8; 32], index: u32) -> [u8; DK_SEED] {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"wok/memo/v1"), spend_seed);
    let mut out = [0u8; DK_SEED];
    hk.expand(&index.to_le_bytes(), &mut out).expect("64 bytes");
    out
}

/// The encapsulation key to publish, and the decapsulation key to receive. Both are derived from
/// the same seed, so the wallet can answer "what is my payment code" without storing anything.
pub fn memo_public_key(spend_seed: &[u8; 32], index: u32) -> Vec<u8> {
    let (_, ek) = keys_from_seed(&memo_seed(spend_seed, index));
    ek.as_bytes().to_vec()
}

/// A payee's address plus the KEM key an encrypted memo is sealed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentCode {
    pub address: Address,
    pub ek: Vec<u8>,
}

impl PaymentCode {
    pub fn new(address: Address, ek: Vec<u8>) -> Result<Self> {
        if ek.len() != EK_BYTES {
            return Err(Error::Invalid(format!("a payment code needs a {EK_BYTES}-byte key")));
        }
        Ok(PaymentCode { address, ek })
    }

    fn hrp(&self) -> &'static str {
        match self.address.network {
            crate::NETWORK_TEST => "twokpay",
            crate::NETWORK_DEV => "dwokpay",
            _ => "wokpay",
        }
    }

    /// `wokpay1…`: kind byte, address hash and the KEM key, base32 with a 4-byte checksum.
    ///
    /// Not bech32: its 90-character limit cannot hold a 1 184-byte post-quantum key, and the
    /// address it carries is already a bech32 string the wallet checks on its own.
    pub fn encode(&self) -> String {
        let mut payload = Vec::with_capacity(33 + EK_BYTES);
        payload.extend_from_slice(&self.address.payload());
        payload.extend_from_slice(&self.ek);
        let check = Hash32::tagged(b"wok/payment-code/v1", &[&payload]);
        payload.extend_from_slice(&check.0[..4]);
        format!("{}1{}", self.hrp(), base32(&payload))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let s = text.trim().to_ascii_lowercase();
        let (prefix, body) = s
            .split_once('1')
            .ok_or_else(|| Error::Address("this is not a WOK payment code".into()))?;
        let network = match prefix {
            "wokpay" => crate::NETWORK_MAIN,
            "twokpay" => crate::NETWORK_TEST,
            "dwokpay" => crate::NETWORK_DEV,
            _ => return Err(Error::Address("this is not a WOK payment code".into())),
        };
        let data = unbase32(body).ok_or_else(|| Error::Address("payment code is not base32".into()))?;
        if data.len() != 33 + EK_BYTES + 4 {
            return Err(Error::Address("wrong length for a WOK payment code".into()));
        }
        let (payload, check) = data.split_at(33 + EK_BYTES);
        let want = Hash32::tagged(b"wok/payment-code/v1", &[payload]);
        if want.0[..4] != *check {
            return Err(Error::Address("payment code checksum failed (a character was mistyped)".into()));
        }
        let kind = AddressKind::from_code(payload[0])?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&payload[1..33]);
        PaymentCode::new(Address { kind, hash, network }, payload[33..].to_vec())
    }

    /// Accept either a bare address or a payment code: a payer who has only the address can still
    /// pay, with a public memo.
    pub fn parse_either(text: &str, network: u8) -> Result<(Address, Option<Self>)> {
        let s = text.trim();
        if s.starts_with("wokpay1") || s.starts_with("twokpay1") || s.starts_with("dwokpay1") {
            let code = PaymentCode::parse(s)?;
            if code.address.network != network {
                return Err(Error::UnknownNetwork(code.address.network));
            }
            Ok((code.address, Some(code)))
        } else {
            Ok((Address::parse_for(s, network)?, None))
        }
    }
}

/// RFC 4648 lowercase base32, no padding: case-insensitive, no ambiguous symbol set needed because
/// the checksum catches a mistyped character.
fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = chunk.len();
        let bits = u64::from(buf[0]) << 32
            | u64::from(buf[1]) << 24
            | u64::from(buf[2]) << 16
            | u64::from(buf[3]) << 8
            | u64::from(buf[4]);
        // n bytes carry ceil(n*8/5) characters.
        // 5 bytes carry 8 characters; shorter tails carry 2, 4, 5 or 7.
        for i in 0..[0usize, 2, 4, 5, 7, 8][n] {
            let shift = 35 - i * 5;
            out.push(A[((bits >> shift) & 31) as usize] as char);
        }
    }
    out
}

fn unbase32(text: &str) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut nbits = 0u32;
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    for c in text.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        bits = (bits << 5) | u64::from(v);
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((bits >> nbits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn aead_key(shared: &[u8], kem_ct: &[u8]) -> [u8; 32] {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&Hash32::tagged(b"wok/memo-salt/v1", &[kem_ct]).0), shared);
    let mut key = [0u8; 32];
    hk.expand(b"wok/memo/aead/v1", &mut key).expect("32 bytes");
    key
}

/// Encrypt `plaintext` to `code`. Returns the bytes for `Output::memo_kem` and for `Output::memo`.
pub fn encrypt(code: &PaymentCode, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if plaintext.is_empty() || plaintext.len() > MEMO_MAX {
        return Err(Error::Invalid(format!("an encrypted memo must be 1 to {MEMO_MAX} bytes")));
    }
    let ek_encoded = Encoded::<Ek>::try_from(code.ek.as_slice())
        .map_err(|_| Error::Invalid("the payment code's key is malformed".into()))?;
    let ek = Ek::from_bytes(&ek_encoded);
    let (ct, shared) = ek
        .encapsulate(&mut rand::rngs::OsRng)
        .map_err(|_| Error::Invalid("memo encapsulation failed".into()))?;

    let kem_ct = ct.as_slice().to_vec();
    let key = aead_key(shared.as_slice(), &kem_ct);
    let mut nonce = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&key));
    let sealed = cipher
        .encrypt(
            chacha20poly1305::Nonce::from_slice(&nonce),
            Payload { msg: plaintext, aad: b"wok-memo-v1" },
        )
        .map_err(|_| Error::Invalid("memo encryption failed".into()))?;

    let mut memo_kem = kem_ct;
    memo_kem.extend_from_slice(&nonce);
    Ok((memo_kem, sealed))
}

/// Open a memo with the address's decapsulation seed. `None` when the memo is not for this key.
pub fn decrypt(seed: &[u8; DK_SEED], memo_kem: &[u8], memo: &[u8]) -> Option<Vec<u8>> {
    if memo_kem.len() != MEMO_KEM_BYTES || memo.len() < 17 {
        return None;
    }
    let (dk, _) = keys_from_seed(seed);
    let ct_bytes = &memo_kem[..KEM_CT_BYTES];
    let nonce = &memo_kem[KEM_CT_BYTES..];
    let ct: ml_kem::Ciphertext<MlKem768> = ct_bytes.try_into().ok()?;
    let shared = dk.decapsulate(&ct).ok()?;
    let key = aead_key(shared.as_slice(), ct_bytes);
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&key));
    cipher
        .decrypt(
            chacha20poly1305::Nonce::from_slice(nonce),
            Payload { msg: memo, aad: b"wok-memo-v1" },
        )
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::WalletKeys;

    fn code_for(index: u32) -> (PaymentCode, [u8; DK_SEED]) {
        let spend_seed = [7u8; 32];
        let addr = WalletKeys::from_seeds(spend_seed, [9u8; 32]).address(crate::NETWORK_DEV, AddressKind::Direct);
        let seed = memo_seed(&spend_seed, index);
        let ek = memo_public_key(&spend_seed, index);
        (PaymentCode::new(addr, ek).unwrap(), seed)
    }

    #[test]
    fn a_memo_opens_only_with_the_payees_key() {
        let (code, seed) = code_for(0);
        let (kem, memo) = encrypt(&code, b"invoice 4711").unwrap();
        assert_eq!(kem.len(), MEMO_KEM_BYTES);
        assert_eq!(decrypt(&seed, &kem, &memo).unwrap(), b"invoice 4711");
        // Another address's key does not open it, and neither does a tampered memo.
        let other = memo_seed(&[8u8; 32], 0);
        assert!(decrypt(&other, &kem, &memo).is_none());
        let mut broken = memo.clone();
        broken[0] ^= 1;
        assert!(decrypt(&seed, &kem, &broken).is_none());
    }

    #[test]
    fn the_ciphertext_does_not_contain_the_text() {
        let (code, _) = code_for(0);
        let (kem, memo) = encrypt(&code, b"bank account 12345").unwrap();
        let hay = [kem.as_slice(), memo.as_slice()].concat();
        assert!(!hay.windows(10).any(|w| w == b"bank accou"));
    }

    #[test]
    fn a_payment_code_round_trips_and_carries_its_address() {
        let (code, _) = code_for(0);
        let text = code.encode();
        assert!(text.starts_with("dwokpay1"));
        let back = PaymentCode::parse(&text).unwrap();
        assert_eq!(back, code);
        // A bare address still parses, without a payment code.
        let (a, none) = PaymentCode::parse_either(&code.address.encode(), crate::NETWORK_DEV).unwrap();
        assert_eq!(a, code.address);
        assert!(none.is_none());
        // A payment code on another network is refused.
        assert!(PaymentCode::parse_either(&text, crate::NETWORK_MAIN).is_err());
    }

    #[test]
    fn the_same_phrase_gives_the_same_key_on_any_machine() {
        assert_eq!(memo_public_key(&[7u8; 32], 0), memo_public_key(&[7u8; 32], 0));
        assert_ne!(memo_public_key(&[7u8; 32], 0), memo_public_key(&[7u8; 32], 1));
    }

    #[test]
    fn size_limits_are_enforced() {
        let (code, _) = code_for(0);
        assert!(encrypt(&code, b"").is_err());
        assert!(encrypt(&code, &vec![b'x'; MEMO_MAX + 1]).is_err());
        assert!(encrypt(&code, &vec![b'x'; MEMO_MAX]).is_ok());
    }
}
