use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::keys::WalletKeys;

/// A 24-word seed. The words are the *only* backup: the expanded ML-DSA keys are kilobytes and are
/// regenerated from the words on a clean device. 24 words of BIP-39 carry 256 bits of entropy.
#[derive(Clone)]
pub struct SeedPhrase {
    mnemonic: Mnemonic,
}

impl SeedPhrase {
    pub fn generate() -> Self {
        let mut entropy = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut entropy);
        SeedPhrase { mnemonic: Mnemonic::from_entropy_in(Language::English, &entropy).expect("32 bytes") }
    }

    /// A deterministic phrase from 32 bytes of entropy (test bots, vector tests).
    pub fn from_entropy(entropy: [u8; 32]) -> Result<Self> {
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .map_err(|e| Error::Invalid(format!("bad seed entropy: {e}")))?;
        Ok(SeedPhrase { mnemonic })
    }

    pub fn from_words(text: &str) -> Result<Self> {
        let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
            .map_err(|e| Error::Invalid(format!("not a valid 24-word phrase: {e}")))?;
        if mnemonic.word_count() != 24 {
            return Err(Error::Invalid(format!(
                "expected 24 words, got {}",
                mnemonic.word_count()
            )));
        }
        Ok(SeedPhrase { mnemonic })
    }

    pub fn words(&self) -> Vec<String> {
        self.mnemonic.words().map(|w| w.to_string()).collect()
    }

    pub fn phrase(&self) -> String {
        self.mnemonic.to_string()
    }

    pub fn entropy(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.mnemonic.to_entropy().as_slice());
        out
    }

    /// Master secret for this wallet. HKDF-SHA256 with a fixed salt means the same words always
    /// rebuild the same keys, on any platform, forever.
    pub fn master(&self) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(b"wok/master/v1"), &self.entropy());
        let mut okm = [0u8; 32];
        hk.expand(b"wok wallet root", &mut okm).expect("32 bytes");
        okm
    }

    fn child(&self, label: &str, index: u32) -> [u8; 32] {
        let master = self.master();
        let hk = Hkdf::<Sha256>::new(Some(b"wok/address/v1"), &master);
        let mut out = [0u8; 32];
        hk.expand(format!("{label}/{index}").as_bytes(), &mut out).expect("32 bytes");
        out
    }

    /// Spend-key seed for address `index`, from the *spend* phrase.
    pub fn spend_seed(&self, index: u32) -> [u8; 32] {
        self.child("spend", index)
    }

    /// Recovery-key seed for address `index`. Called on the *recovery* phrase, which is a
    /// separate 24 words kept off the device; on a legacy wallet it is the same phrase.
    pub fn recovery_seed(&self, index: u32) -> [u8; 32] {
        self.child("recovery", index)
    }

    /// Public recovery key for address `index`, computed from this (recovery) phrase.
    pub fn recovery_pk(&self, index: u32) -> Vec<u8> {
        WalletKeys::recovery_public(self.recovery_seed(index))
    }

    /// Legacy single-phrase derivation: spend and recovery from the same words. Kept so a 1.0.0
    /// wallet still opens; the interface tells its owner to move to a two-phrase wallet.
    pub fn derive(&self, index: u32) -> WalletKeys {
        WalletKeys::from_seeds(self.spend_seed(index), self.recovery_seed(index))
    }

    /// Everyday keys: spend key from this phrase, recovery *public* key supplied.
    pub fn derive_spend(&self, index: u32, recovery_pk: Vec<u8>) -> WalletKeys {
        WalletKeys::spend_only(self.spend_seed(index), recovery_pk)
    }
}

impl std::fmt::Debug for SeedPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the words through a debug formatter: logs are not a safe place for a seed.
        write!(f, "SeedPhrase(<24 words redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn generate_is_24_words() {
        let s = SeedPhrase::generate();
        assert_eq!(s.words().len(), 24);
        assert_eq!(SeedPhrase::from_words(&s.phrase()).unwrap().entropy(), s.entropy());
    }

    #[test]
    fn deterministic_derivation() {
        let s = SeedPhrase::from_words(VECTOR).unwrap();
        let a = s.derive(0);
        let b = SeedPhrase::from_words(VECTOR).unwrap().derive(0);
        assert_eq!(a.public(), b.public());
        assert_ne!(a.public(), s.derive(1).public());
        assert_eq!(s.words().len(), 24);
    }

    #[test]
    fn rejects_bad_phrases() {
        assert!(SeedPhrase::from_words("abandon abandon abandon").is_err());
        let mut bad = VECTOR.replace("art", "zoo");
        assert!(SeedPhrase::from_words(&bad).is_err());
        bad = VECTOR.to_string();
        bad.push_str(" abandon");
        assert!(SeedPhrase::from_words(&bad).is_err());
    }

    #[test]
    fn debug_never_leaks() {
        let s = SeedPhrase::from_words(VECTOR).unwrap();
        let text = format!("{s:?}");
        assert!(!text.contains("abandon"));
    }
}
