use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa44, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::address::{Address, AddressKind};
use crate::error::{Error, Result};

/// The two public keys an address commits to, in the shape the wire format carries (`keys[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PublicKeyBundle {
    pub spend_pk: Vec<u8>,
    pub recovery_pk: Vec<u8>,
}

impl PublicKeyBundle {
    pub fn address(&self, network: u8, kind: AddressKind) -> Address {
        Address::from_public_keys(&self.spend_pk, &self.recovery_pk, network, kind)
    }

    /// True when both keys have the FIPS 204 ML-DSA-44 public-key size. Checked before any
    /// decoding work so a malformed transaction cannot make a node allocate wildly.
    pub fn sane(&self) -> bool {
        self.spend_pk.len() == 1312 && self.recovery_pk.len() == 1312
    }
}

pub type SignatureBytes = Vec<u8>;

/// The in-memory keys of one address. The spend key lives here after unlock. The recovery key is
/// normally *absent*: only its public half is kept, and the private half is derived from the
/// separate recovery phrase for the one operation that needs it, then dropped. A device that
/// holds the spend key therefore cannot freeze-bypass, reclaim, rotate or change policy alone.
pub struct WalletKeys {
    pub spend: SigningKey<MlDsa44>,
    recovery: Option<SigningKey<MlDsa44>>,
    recovery_pk: Vec<u8>,
    spend_seed: zeroize::Zeroizing<[u8; 32]>,
    recovery_seed: Option<zeroize::Zeroizing<[u8; 32]>>,
}

impl WalletKeys {
    /// Both private keys present (tests, legacy single-phrase wallets, a recovery session).
    pub fn from_seeds(spend_seed: [u8; 32], recovery_seed: [u8; 32]) -> Self {
        let spend = SigningKey::<MlDsa44>::from_seed(&ml_dsa::Seed::from(spend_seed));
        let recovery = SigningKey::<MlDsa44>::from_seed(&ml_dsa::Seed::from(recovery_seed));
        let recovery_pk = recovery.verifying_key().encode().to_vec();
        WalletKeys {
            spend,
            recovery: Some(recovery),
            recovery_pk,
            spend_seed: zeroize::Zeroizing::new(spend_seed),
            recovery_seed: Some(zeroize::Zeroizing::new(recovery_seed)),
        }
    }

    /// The everyday form: spend key plus the *public* recovery key only.
    pub fn spend_only(spend_seed: [u8; 32], recovery_pk: Vec<u8>) -> Self {
        let spend = SigningKey::<MlDsa44>::from_seed(&ml_dsa::Seed::from(spend_seed));
        WalletKeys {
            spend,
            recovery: None,
            recovery_pk,
            spend_seed: zeroize::Zeroizing::new(spend_seed),
            recovery_seed: None,
        }
    }

    /// Public key of a recovery seed, for storing next to the spend key.
    pub fn recovery_public(recovery_seed: [u8; 32]) -> Vec<u8> {
        SigningKey::<MlDsa44>::from_seed(&ml_dsa::Seed::from(recovery_seed)).verifying_key().encode().to_vec()
    }

    /// Attach the private recovery key for one operation. Refuses a key that does not match the
    /// address's committed recovery public key.
    pub fn with_recovery(&self, recovery_seed: [u8; 32]) -> crate::Result<WalletKeys> {
        if Self::recovery_public(recovery_seed) != self.recovery_pk {
            return Err(Error::Invalid("this recovery phrase does not belong to this address".into()));
        }
        Ok(WalletKeys::from_seeds(*self.spend_seed, recovery_seed))
    }

    pub fn has_recovery(&self) -> bool {
        self.recovery.is_some()
    }

    /// A second copy of the same keys (same recovery availability).
    pub fn duplicate(&self) -> WalletKeys {
        match &self.recovery_seed {
            Some(r) => WalletKeys::from_seeds(*self.spend_seed, **r),
            None => WalletKeys::spend_only(*self.spend_seed, self.recovery_pk.clone()),
        }
    }

    /// Drop the seeds. The expanded keys are dropped with the struct.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.spend_seed.zeroize();
        if let Some(r) = self.recovery_seed.as_mut() {
            r.zeroize();
        }
        self.recovery_seed = None;
        self.recovery = None;
    }

    pub fn public(&self) -> PublicKeyBundle {
        PublicKeyBundle { spend_pk: self.spend.verifying_key().encode().to_vec(), recovery_pk: self.recovery_pk.clone() }
    }

    pub fn address(&self, network: u8, kind: AddressKind) -> Address {
        self.public().address(network, kind)
    }

    pub fn sign_spend(&self, ctx: &[u8], message: &[u8]) -> Result<SignatureBytes> {
        sign_with(&self.spend, ctx, message)
    }

    pub fn sign_recovery(&self, ctx: &[u8], message: &[u8]) -> Result<SignatureBytes> {
        let key = self
            .recovery
            .as_ref()
            .ok_or_else(|| Error::Invalid("this needs the recovery phrase, which is not stored on this device".into()))?;
        sign_with(key, ctx, message)
    }
}

/// Deterministic ML-DSA signature (FIPS 204 `Sign` with rnd = 0). Deterministic signing makes a
/// re-sent transaction byte-identical, which is what the mempool deduplication relies on.
pub fn sign_with(key: &SigningKey<MlDsa44>, ctx: &[u8], message: &[u8]) -> Result<SignatureBytes> {
    if message.len() > 65_535 {
        return Err(Error::Invalid("message too long to sign".into()));
    }
    let sig = key
        .expanded_key()
        .sign_deterministic(message, ctx)
        .map_err(|_| Error::BadSignature)?;
    Ok(sig.encode().to_vec())
}

pub fn verify_with(pk: &[u8], ctx: &[u8], message: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 1312 || sig.len() != 2420 {
        return false;
    }
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa44>::try_from(pk) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa44>::decode(&encoded);
    let Ok(signature) = ml_dsa::Signature::<MlDsa44>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(message, ctx, &signature)
}

/// A node/validator identity. Separate from wallet keys: a server that only validates needs an
/// identity to sign its handshake and its attestations, not a spending key.
pub struct IdentityKey {
    pub key: SigningKey<MlDsa44>,
}

impl IdentityKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        IdentityKey { key: SigningKey::<MlDsa44>::from_seed(&ml_dsa::Seed::from(seed)) }
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        self.key.verifying_key().encode().to_vec()
    }

    pub fn id(&self) -> [u8; 32] {
        crate::Hash32::tagged(b"wok/validator/v1", &[&self.public_bytes()]).0
    }

    pub fn sign(&self, ctx: &[u8], message: &[u8]) -> Result<SignatureBytes> {
        sign_with(&self.key, ctx, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CTX_TX, NETWORK_TEST};

    #[test]
    fn sign_verify_and_domain() {
        let k = WalletKeys::from_seeds([7u8; 32], [9u8; 32]);
        let msg = b"the transaction digest";
        let sig = k.sign_spend(CTX_TX, msg).unwrap();
        assert_eq!(sig.len(), 2420);
        let pk = &k.public().spend_pk;
        assert!(verify_with(pk, CTX_TX, msg, &sig));
        assert!(!verify_with(pk, CTX_TX, b"other", &sig));
        assert!(!verify_with(pk, b"WOK-ATTEST-v1", msg, &sig));
        assert!(!verify_with(&pk[..1311], CTX_TX, msg, &sig));
        assert!(!verify_with(pk, CTX_TX, msg, &sig[..100]));
    }

    #[test]
    fn deterministic() {
        let k = WalletKeys::from_seeds([1u8; 32], [2u8; 32]);
        assert_eq!(k.sign_spend(CTX_TX, b"x").unwrap(), k.sign_spend(CTX_TX, b"x").unwrap());
    }

    #[test]
    fn keys_bind_the_address() {
        let k = WalletKeys::from_seeds([3u8; 32], [4u8; 32]);
        let a = k.address(NETWORK_TEST, AddressKind::Direct);
        let mut b = k.public();
        b.recovery_pk[100] ^= 1;
        assert_ne!(a, b.address(NETWORK_TEST, AddressKind::Direct));
    }
}
