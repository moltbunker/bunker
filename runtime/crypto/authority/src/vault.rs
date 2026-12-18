use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::kit::{self, Entropy};
use crate::{Denied, Result};

// Fixed layouts, with no attacker-controlled sizes or KDF parameters.
// The header (magic, 16-byte salt, 24-byte nonce) is AEAD associated data.
// The first layout seals a random signing seed, which no kit can bring back.
// The second seals the 16 bytes of the recovery kit, and the keys come from
// those.
const SEED: &[u8; 8] = b"BKAUTH01";
const KIT: &[u8; 8] = b"BKAUTH02";
const HEADER: usize = 8 + 16 + 24;
pub(super) const SIZES: [usize; 2] = [HEADER + 32 + 16, HEADER + 16 + 16];

fn cipher(header: &[u8], phrase: &[u8]) -> Result<XChaCha20Poly1305> {
    let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| Denied)?;
    // Allocate and wipe the entire 64 MiB Argon2 workspace explicitly.
    let mut blocks = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(params.block_count())
        .map_err(|_| Denied)?;
    blocks.resize(params.block_count(), Block::default());
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(phrase, &header[8..24], &mut key[..], blocks.as_mut_slice())
        .map_err(|_| Denied)?;
    XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| Denied)
}

fn seal(magic: &[u8; 8], secret: &[u8], phrase: &[u8]) -> Result<Vec<u8>> {
    let mut data = vec![0u8; HEADER + secret.len() + 16];
    data[..8].copy_from_slice(magic);
    getrandom::fill(&mut data[8..HEADER]).map_err(|_| Denied)?;
    let cipher = cipher(&data[..HEADER], phrase)?;
    let (header, rest) = data.split_at_mut(HEADER);
    let (body, end) = rest.split_at_mut(secret.len());
    body.copy_from_slice(secret);
    let nonce = XNonce::try_from(&header[24..]).map_err(|_| Denied)?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, header, body.into())
        .map_err(|_| Denied)?;
    end.copy_from_slice(&tag);
    Ok(data)
}

fn open(magic: &[u8; 8], data: &[u8], secret: &mut [u8], phrase: &[u8]) -> Result<()> {
    if data.len() != HEADER + secret.len() + 16 || !data.starts_with(magic) {
        return Err(Denied);
    }
    let cipher = cipher(&data[..HEADER], phrase)?;
    let nonce = XNonce::try_from(&data[24..HEADER]).map_err(|_| Denied)?;
    let tag = Tag::try_from(&data[HEADER + secret.len()..]).map_err(|_| Denied)?;
    secret.copy_from_slice(&data[HEADER..HEADER + secret.len()]);
    cipher
        .decrypt_inout_detached(&nonce, &data[..HEADER], secret.into(), &tag)
        .map_err(|_| Denied)
}

fn signer(entropy: &[u8; 16]) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&*kit::owner(entropy)?))
}

/// A new vault with a new kit.
pub(super) fn create(phrase: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut entropy[..]).map_err(|_| Denied)?;
    restore(phrase, &entropy)
}

/// The public owner key that a kit brings back.
pub(super) fn pin(entropy: &[u8; 16]) -> Result<[u8; 32]> {
    Ok(signer(entropy)?.verifying_key().to_bytes())
}

/// A new vault for the keys of a kit that exists.
pub(super) fn restore(phrase: &[u8], entropy: &[u8; 16]) -> Result<(Vec<u8>, [u8; 32])> {
    Ok((seal(KIT, entropy, phrase)?, pin(entropy)?))
}

pub(super) fn has_kit(data: &[u8]) -> bool {
    data.starts_with(KIT)
}

/// A vault from before the kit. Anything else that fails to open is damaged.
pub(super) fn older(data: &[u8]) -> bool {
    data.starts_with(SEED) && data.len() == SIZES[0]
}

/// The kit of a vault that has one.
pub(super) fn kit(data: &[u8], phrase: &[u8]) -> Result<Entropy> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    open(KIT, data, &mut entropy[..], phrase)?;
    Ok(entropy)
}

pub(super) fn unlock(data: &[u8], phrase: &[u8]) -> Result<SigningKey> {
    if has_kit(data) {
        return signer(&*kit(data, phrase)?);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    open(SEED, data, &mut seed[..], phrase)?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &[u8] = b"synthetic test vault input";

    fn refuses_changes(data: &[u8], secret: usize) {
        assert!(unlock(data, b"different test input").is_err());
        for offset in [0, 7, 8, 24, HEADER, HEADER + secret, data.len() - 1] {
            let mut changed = data.to_vec();
            changed[offset] ^= 1;
            assert!(unlock(&changed, PHRASE).is_err());
        }
        assert!(unlock(&data[..data.len() - 1], PHRASE).is_err());
    }

    #[test]
    fn vault_rejects_mismatched_passphrase_and_modified_fields() {
        let (data, pin) = create(PHRASE).unwrap();
        assert_eq!(data.len(), SIZES[1]);
        let key = unlock(&data, PHRASE).unwrap();
        assert_eq!(key.verifying_key().as_bytes(), &pin);
        let entropy = kit(&data, PHRASE).unwrap();
        assert!(!data.windows(16).any(|w| w == &entropy[..]));
        assert!(!data.windows(PHRASE.len()).any(|w| w == PHRASE));
        let (other, second_pin) = create(PHRASE).unwrap();
        assert_ne!(pin, second_pin);
        assert_ne!(data[8..24], other[8..24]);
        assert_ne!(data[24..HEADER], other[24..HEADER]);
        refuses_changes(&data, 16);
    }

    #[test]
    fn a_kit_brings_the_same_key_back() {
        let (data, pin) = create(PHRASE).unwrap();
        let entropy = kit(&data, PHRASE).unwrap();
        let (again, same) = restore(b"another synthetic input", &entropy).unwrap();
        assert_eq!(pin, same);
        assert_ne!(data, again);
        assert!(unlock(&again, PHRASE).is_err());
        let key = unlock(&again, b"another synthetic input").unwrap();
        assert_eq!(key.verifying_key().as_bytes(), &pin);
    }

    // Vaults made before the kit hold a random seed. They still open, and
    // they have no kit.
    #[test]
    fn an_older_vault_still_opens_and_has_no_kit() {
        let seed = [7u8; 32];
        let data = seal(SEED, &seed, PHRASE).unwrap();
        assert_eq!(data.len(), SIZES[0]);
        assert_eq!(unlock(&data, PHRASE).unwrap().as_bytes(), &seed);
        assert!(kit(&data, PHRASE).is_err());
        refuses_changes(&data, 32);
        // Neither layout opens under the other's name.
        let mut renamed = data.clone();
        renamed[..8].copy_from_slice(KIT);
        assert!(unlock(&renamed, PHRASE).is_err());
    }
}
