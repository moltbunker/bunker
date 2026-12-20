//! The recovery kit: twelve words that bring the owner's keys back on another
//! computer. The words follow BIP39 (English list, 128 bits and four check
//! bits, no extra passphrase). Owner and data keys use independent labels.
//! The local EVM account uses a separate BIP32 derivation path.

use hmac::digest::{FixedOutput, Output};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{Denied, Result};

pub(super) const WORDS: usize = 12;
pub(super) type Entropy = Zeroizing<[u8; 16]>;

// 2048 lowercase words in alphabetical order, one per line.
const LIST: &str = include_str!("english.txt");
const BITS: usize = 11;

pub(super) fn word(index: u16) -> &'static str {
    LIST.lines().nth(usize::from(index)).unwrap_or_default()
}

pub(super) fn index(word: &[u8]) -> Option<u16> {
    let at = LIST.lines().position(|w| w.as_bytes() == word)?;
    u16::try_from(at).ok()
}

// The 128 bits, then the first four bits of their SHA-256.
fn checked(entropy: &[u8; 16]) -> Zeroizing<[u8; 17]> {
    let mut all = Zeroizing::new([0u8; 17]);
    all[..16].copy_from_slice(entropy);
    all[16] = Sha256::digest(entropy)[0] & 0xf0;
    all
}

pub(super) fn indexes(entropy: &[u8; 16]) -> Zeroizing<[u16; WORDS]> {
    let all = checked(entropy);
    let mut out = Zeroizing::new([0u16; WORDS]);
    for (i, slot) in out.iter_mut().enumerate() {
        for bit in i * BITS..(i + 1) * BITS {
            *slot = *slot << 1 | u16::from(all[bit / 8] >> (7 - bit % 8) & 1);
        }
    }
    out
}

/// Refuses a word outside the list and words whose check bits are wrong.
pub(super) fn entropy(indexes: &[u16; WORDS]) -> Result<Entropy> {
    let mut all = Zeroizing::new([0u8; 17]);
    for (i, index) in indexes.iter().enumerate() {
        if *index >= 2048 {
            return Err(Denied);
        }
        for b in 0..BITS {
            let bit = i * BITS + b;
            if index >> (BITS - 1 - b) & 1 == 1 {
                all[bit / 8] |= 1 << (7 - bit % 8);
            }
        }
    }
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&all[..16]);
    if all[..] != checked(&out)[..] {
        return Err(Denied);
    }
    Ok(out)
}

fn mac(key: &[u8]) -> Result<Hmac<Sha512>> {
    Hmac::<Sha512>::new_from_slice(key).map_err(|_| Denied)
}

// BIP39: PBKDF2-HMAC-SHA512 of the words joined by single spaces, with the
// salt "mnemonic", 2048 rounds and one 64-byte block.
pub(super) fn seed(entropy: &[u8; 16]) -> Result<Zeroizing<[u8; 64]>> {
    let mut sentence = Zeroizing::new(Vec::with_capacity(WORDS * 9));
    for (i, index) in indexes(entropy).iter().enumerate() {
        if i > 0 {
            sentence.push(b' ');
        }
        sentence.extend_from_slice(word(*index).as_bytes());
    }
    let keyed = mac(&sentence)?;
    let mut round = Output::<Hmac<Sha512>>::default();
    let mut first = keyed.clone();
    first.update(b"mnemonic");
    first.update(&1u32.to_be_bytes());
    first.finalize_into(&mut round);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&round);
    for _ in 1..2048 {
        let mut next = keyed.clone();
        next.update(&round);
        next.finalize_into(&mut round);
        for (o, r) in out.iter_mut().zip(round.iter()) {
            *o ^= r;
        }
    }
    round.as_mut_slice().zeroize();
    Ok(out)
}

// HKDF-SHA512 with the salt "bunker/kit/v1", the label as info and 32 bytes
// out, which is one HMAC block.
fn key(entropy: &[u8; 16], label: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut block = Output::<Hmac<Sha512>>::default();
    let mut extract = mac(b"bunker/kit/v1")?;
    extract.update(&seed(entropy)?[..]);
    extract.finalize_into(&mut block);
    let mut expand = mac(&block)?;
    expand.update(label);
    expand.update(&[1]);
    expand.finalize_into(&mut block);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&block[..32]);
    block.as_mut_slice().zeroize();
    Ok(out)
}

/// The Ed25519 seed of the owner key.
pub(super) fn owner(entropy: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    key(entropy, b"owner")
}

// The storage labels include a network, a fixed-size agent ID and the
// purpose of each key. None of the storage keys can derive a sibling.
pub(super) enum StorageKey {
    Writer,
    Data,
    Local,
}

pub(super) fn storage(
    entropy: &[u8; 16],
    agent: &[u8; 32],
    purpose: StorageKey,
) -> Result<Zeroizing<[u8; 32]>> {
    let role: &[u8] = match purpose {
        StorageKey::Writer => b"writer",
        StorageKey::Data => b"data",
        StorageKey::Local => b"local",
    };
    let label = [b"bunker/storage/v1\0wasm\0".as_slice(), agent, role].concat();
    key(entropy, &label)
}

/// The X25519 secret of one agent's data key in one epoch: HMAC-SHA512
/// under the data key. The data key itself never leaves this function.
pub(super) fn agent(
    entropy: &[u8; 16],
    agent: &[u8; 32],
    epoch: u64,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut block = Output::<Hmac<Sha512>>::default();
    let mut derive = mac(&key(entropy, b"data")?[..])?;
    derive.update(b"bunker/agent-data/v1\0");
    derive.update(agent);
    derive.update(&epoch.to_be_bytes());
    derive.finalize_into(&mut block);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&block[..32]);
    block.as_mut_slice().zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sentence(entropy: &[u8; 16]) -> String {
        let words: Vec<_> = indexes(entropy).iter().map(|i| word(*i)).collect();
        words.join(" ")
    }

    fn typed(text: &str) -> Result<Entropy> {
        let mut found = [0u16; WORDS];
        let words: Vec<_> = text.split(' ').collect();
        if words.len() != WORDS {
            return Err(Denied);
        }
        for (slot, w) in found.iter_mut().zip(words) {
            *slot = index(w.as_bytes()).ok_or(Denied)?;
        }
        entropy(&found)
    }

    #[test]
    fn words_follow_the_published_vectors() {
        assert_eq!(LIST.lines().count(), 2048);
        assert_eq!(
            (word(0), word(2047), index(b"zoo")),
            ("abandon", "zoo", Some(2047))
        );
        for (bytes, text) in [
            (
                [0x00; 16],
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            ),
            (
                [0x7f; 16],
                "legal winner thank year wave sausage worth useful legal winner thank yellow",
            ),
            (
                [0x80; 16],
                "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            ),
            (
                [0xff; 16],
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            ),
        ] {
            assert_eq!(sentence(&bytes), text);
            assert_eq!(typed(text).unwrap()[..], bytes);
        }
    }

    #[test]
    fn changed_words_are_refused() {
        assert!(typed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo").is_err());
        assert!(typed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo").is_err());
        assert!(typed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong wrong").is_err());
        assert!(typed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo Wrong").is_err());
        assert!(typed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wron").is_err());
        assert!(typed("wrong zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo").is_err());
        assert!(entropy(&[2048; WORDS]).is_err());
    }

    // The seed is the BIP39 one for no passphrase. The owner seed was worked
    // out apart from this code, with Python's hashlib and hmac.
    #[test]
    fn keys_follow_the_written_derivation() {
        let hex = |data: &[u8]| crate::hex(data);
        assert_eq!(
            hex(&seed(&[0; 16]).unwrap()[..]),
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1\
             9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        );
        assert_eq!(
            hex(&owner(&[0; 16]).unwrap()[..]),
            "d5029d15cb047da2f558edcf78f265c46fea7904125355d62a2516175b8e3303"
        );
        assert_eq!(
            hex(&owner(&[0x7f; 16]).unwrap()[..]),
            "de7605e79af3af51db7f6769d9bad9fb53897cb8da80e017b3c215d90143815d"
        );
        assert_ne!(
            key(&[0; 16], b"owner").unwrap()[..],
            key(&[0; 16], b"data").unwrap()[..]
        );
    }

    // The data key of the 0x7f kit and the keys of agent 0x11.. in three
    // epochs, worked out apart from this code with Python's hashlib and hmac.
    // The public halves come from Go's crypto/ecdh.
    #[test]
    fn agent_keys_follow_the_written_derivation() {
        let hex = |data: &[u8]| crate::hex(data);
        assert_eq!(
            hex(&key(&[0x7f; 16], b"data").unwrap()[..]),
            "547e0625edbe536c12bd8522938ae217ca1c54b54fd21ab43d3d6ccd631bc58d"
        );
        for (epoch, secret, public) in [
            (
                1,
                "851b526fb265b4ad585d552dda8ca30653f7bdd50cca1432b84f5a93543b8761",
                "5652d7dd73cb3d46ad63fdac39e6d3eefeaaea5e0a676cab2572511b7ccf0b17",
            ),
            (
                2,
                "f8609a7b3b16f006e2c98efe723b88f4d93bb296622e8afd70b22d3f0b2dd0d6",
                "1e1f4203fba1100b1258d4f96b5f42b5d2516cf4bef1491ff3b65b7c8dc3d825",
            ),
            (
                i64::MAX as u64,
                "774661ec02709776c46a106a3ce68bebbe45bb11e956dabb95b6feb200fb9c95",
                "4f244d3601423937b4fb6f05934912406ceeb98b7e6471dfea4a179cedb9a90d",
            ),
        ] {
            let derived = agent(&[0x7f; 16], &[0x11; 32], epoch).unwrap();
            assert_eq!(hex(&derived[..]), secret, "epoch {epoch}");
            assert_eq!(hex(&crate::hpke::public(&derived)), public, "epoch {epoch}");
        }
    }
}
