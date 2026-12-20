//! The at-rest wallet file: the 24 words sealed with Argon2id + ChaCha20-Poly1305.
//!
//! The OS keychain is the preferred store; this file is the portable fallback and the backup path.
//! The recovery key must never live on the same machine as the spend key in normal use — the
//! wallet warns, but the file necessarily holds both because both are derived from the seed.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::mnemonic::SeedPhrase;

pub const VAULT_VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 64 MiB, 3 passes: a desktop unlock in well under a second, an expensive guess.
        KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 1 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u16,
    pub network: u8,
    pub kind: u8,
    pub address: String,
    pub created_ms: u64,
    pub kdf: KdfParams,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
    /// Argon2id output check, so a wrong password is reported as such rather than as a corrupt file.
    pub check: String,
}

fn derive_key(password: &str, salt: &[u8], params: &KdfParams) -> Result<[u8; 32]> {
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| Error::Vault(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| Error::Vault(e.to_string()))?;
    Ok(key)
}

fn aad(network: u8, kind: u8, address: &str) -> Vec<u8> {
    format!("wok-vault-v1|{network}|{kind}|{address}").into_bytes()
}

pub fn seal(
    phrase: &SeedPhrase,
    password: &str,
    network: u8,
    kind: u8,
    address: &str,
    created_ms: u64,
) -> Result<VaultFile> {
    if password.len() < 8 {
        return Err(Error::Vault("password must be at least 8 characters".into()));
    }
    let params = KdfParams::default();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);
    let key = derive_key(password, &salt, &params)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let plaintext = phrase.phrase().into_bytes();
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &plaintext, aad: &aad(network, kind, address) },
        )
        .map_err(|_| Error::Vault("encryption failed".into()))?;
    let check = crate::Hash32::tagged(b"wok/vault-check", &[&key]).to_hex();
    Ok(VaultFile {
        version: VAULT_VERSION,
        network,
        kind,
        address: address.to_string(),
        created_ms,
        kdf: params,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ct),
        check,
    })
}

/// Re-seal the same vault with a new password: fresh salt and nonce, same phrase, same address
/// and creation time (WOK-44). The caller writes the returned file atomically.
pub fn change_password(file: &VaultFile, old_password: &str, new_password: &str) -> Result<VaultFile> {
    let phrase = open(file, old_password)?;
    seal(&phrase, new_password, file.network, file.kind, &file.address, file.created_ms)
}

pub fn open(file: &VaultFile, password: &str) -> Result<SeedPhrase> {
    if file.version != VAULT_VERSION {
        return Err(Error::Vault(format!("vault version {} is not supported", file.version)));
    }
    // The KDF parameters come from a file on disk. Bound them before handing them to Argon2: a
    // modified file asking for a four-gigabyte allocation would hang or kill the process.
    let k = &file.kdf;
    if !(8_192..=262_144).contains(&k.m_cost_kib) || !(1..=10).contains(&k.t_cost) || !(1..=4).contains(&k.p_cost) {
        return Err(Error::Vault("the vault's key-derivation parameters are out of range".into()));
    }
    let salt = hex::decode(&file.salt).map_err(|_| Error::Vault("bad salt".into()))?;
    let nonce = hex::decode(&file.nonce).map_err(|_| Error::Vault("bad nonce".into()))?;
    if nonce.len() != 12 {
        return Err(Error::Vault("bad nonce length".into()));
    }
    let ct = hex::decode(&file.ciphertext).map_err(|_| Error::Vault("bad ciphertext".into()))?;
    let key = derive_key(password, &salt, &file.kdf)?;
    let expected = crate::Hash32::tagged(b"wok/vault-check", &[&key]).to_hex();
    if expected != file.check {
        return Err(Error::Vault("wrong password".into()));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &ct, aad: &aad(file.network, file.kind, &file.address) },
        )
        .map_err(|_| Error::Vault("the file was modified or the password is wrong".into()))?;
    let text = String::from_utf8(plain).map_err(|_| Error::Vault("corrupt plaintext".into()))?;
    SeedPhrase::from_words(&text)
}

impl VaultFile {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("vault is serialisable")
    }

    pub fn from_json(text: &str) -> Result<Self> {
        serde_json::from_str(text).map_err(|e| Error::Vault(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_password() {
        let phrase = SeedPhrase::generate();
        let file = seal(&phrase, "correct horse battery", 3, 0, "wok1test", 1).unwrap();
        let json = file.to_json();
        let back = VaultFile::from_json(&json).unwrap();
        assert_eq!(open(&back, "correct horse battery").unwrap().entropy(), phrase.entropy());
        assert!(open(&back, "wrong password!").is_err());
        assert!(seal(&phrase, "short", 3, 0, "wok1test", 1).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let phrase = SeedPhrase::generate();
        let mut file = seal(&phrase, "correct horse battery", 3, 0, "wok1test", 1).unwrap();
        let mut bytes = hex::decode(&file.ciphertext).unwrap();
        bytes[0] ^= 1;
        file.ciphertext = hex::encode(bytes);
        assert!(open(&file, "correct horse battery").is_err());
    }
}
