//! HPKE in base mode (RFC 9180) for the one suite the node uses to wrap
//! keys: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305.
//! Only a single 32-byte key is sealed or opened, with no associated data.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hmac::digest::{FixedOutput, Output};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{Denied, Result};

/// The sender's public key, the sealed key and its tag.
pub(super) const WRAP: usize = 32 + 32 + 16;

const KEM: &[u8] = b"KEM\x00\x20";
const SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";

type Secret = Zeroizing<[u8; 32]>;

fn extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Result<Secret> {
    let mut mac = Hmac::<Sha256>::new_from_slice(salt).map_err(|_| Denied)?;
    for part in [b"HPKE-v1", suite, label, ikm] {
        mac.update(part);
    }
    let mut block = Output::<Hmac<Sha256>>::default();
    mac.finalize_into(&mut block);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&block);
    block.as_mut_slice().zeroize();
    Ok(out)
}

// One HMAC block is enough for every length used here.
fn expand(suite: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let length = u16::try_from(out.len()).map_err(|_| Denied)?;
    if out.len() > 32 {
        return Err(Denied);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(prk).map_err(|_| Denied)?;
    for part in [
        &length.to_be_bytes()[..],
        b"HPKE-v1",
        suite,
        label,
        info,
        &[1],
    ] {
        mac.update(part);
    }
    let mut block = Output::<Hmac<Sha256>>::default();
    mac.finalize_into(&mut block);
    out.copy_from_slice(&block[..out.len()]);
    block.as_mut_slice().zeroize();
    Ok(())
}

/// The public half of an X25519 secret.
pub(super) fn public(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

// The shared secret of the key exchange. A point of low order gives all
// zeros, which is refused.
fn shared(secret: &[u8; 32], theirs: &[u8; 32], enc: &[u8; 32], to: &[u8; 32]) -> Result<Secret> {
    let dh = Zeroizing::new(MontgomeryPoint(*theirs).mul_clamped(*secret).to_bytes());
    if dh.iter().fold(0, |all, byte| all | byte) == 0 {
        return Err(Denied);
    }
    let prk = extract(KEM, b"", b"eae_prk", &dh[..])?;
    let mut context = [0u8; 64];
    context[..32].copy_from_slice(enc);
    context[32..].copy_from_slice(to);
    let mut out = Zeroizing::new([0u8; 32]);
    expand(KEM, &prk, b"shared_secret", &context, &mut out[..])?;
    Ok(out)
}

fn schedule(shared: &[u8; 32], info: &[u8]) -> Result<(ChaCha20Poly1305, Nonce)> {
    let mut context = [0u8; 65];
    context[1..33].copy_from_slice(&extract(SUITE, b"", b"psk_id_hash", b"")?[..]);
    context[33..].copy_from_slice(&extract(SUITE, b"", b"info_hash", info)?[..]);
    let secret = extract(SUITE, shared, b"secret", b"")?;
    let mut key = Zeroizing::new([0u8; 32]);
    expand(SUITE, &secret, b"key", &context, &mut key[..])?;
    let mut nonce = [0u8; 12];
    expand(SUITE, &secret, b"base_nonce", &context, &mut nonce)?;
    Ok((
        ChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| Denied)?,
        Nonce::from(nonce),
    ))
}

fn seal_from(sender: &[u8; 32], to: &[u8; 32], info: &[u8], key: &[u8; 32]) -> Result<[u8; WRAP]> {
    let enc = public(sender);
    let shared = shared(sender, to, &enc, to)?;
    let (cipher, nonce) = schedule(&shared, info)?;
    let mut wrap = [0u8; WRAP];
    wrap[..32].copy_from_slice(&enc);
    wrap[32..64].copy_from_slice(key);
    let (body, end) = wrap[32..].split_at_mut(32);
    let tag = cipher
        .encrypt_inout_detached(&nonce, b"", body.into())
        .map_err(|_| Denied)?;
    end.copy_from_slice(&tag);
    Ok(wrap)
}

/// Seals a 32-byte key so that only the holder of `to` can open it.
pub(super) fn seal(to: &[u8; 32], info: &[u8], key: &[u8; 32]) -> Result<[u8; WRAP]> {
    let mut sender = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut sender[..]).map_err(|_| Denied)?;
    seal_from(&sender, to, info, key)
}

/// Opens a key sealed to the public half of `secret` under the same info.
pub(super) fn open(secret: &[u8; 32], info: &[u8], wrap: &[u8; WRAP]) -> Result<Secret> {
    let enc: [u8; 32] = wrap[..32].try_into().map_err(|_| Denied)?;
    let shared = shared(secret, &enc, &enc, &public(secret))?;
    let (cipher, nonce) = schedule(&shared, info)?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&wrap[32..64]);
    let tag = Tag::try_from(&wrap[64..]).map_err(|_| Denied)?;
    cipher
        .decrypt_inout_detached(&nonce, b"", (&mut key[..]).into(), &tag)
        .map_err(|_| Denied)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::bytes32;

    // RFC 9180 appendix A.2.1 gives the input keying material of both sides.
    fn derived(ikm: &str) -> [u8; 32] {
        let prk = extract(KEM, b"", b"dkp_prk", &bytes32(ikm).unwrap()).unwrap();
        let mut secret = [0u8; 32];
        expand(KEM, &prk, b"sk", b"", &mut secret).unwrap();
        secret
    }

    #[test]
    fn keys_and_the_wrap_follow_rfc_9180() {
        let sender = derived("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
        let secret = derived("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
        let enc =
            bytes32("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a").unwrap();
        let to =
            bytes32("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a").unwrap();
        assert_eq!(
            secret,
            bytes32("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb").unwrap()
        );
        assert_eq!((public(&sender), public(&secret)), (enc, to));
        let shared = shared(&sender, &to, &enc, &to).unwrap();
        assert_eq!(
            *shared,
            bytes32("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7").unwrap()
        );
        assert_eq!(*super::shared(&secret, &enc, &enc, &to).unwrap(), *shared);
    }

    // Sealed by Go's crypto/hpke to the RFC's recipient with the info below.
    const GO_WRAP: &str = "cf88a6eb8b7b96fa9d1cc0772c11c282a3c0b0da25641ac95418102ab93021450f97996dabf13b057c9a2fffa076ed9f1980b104bfc13b5ea2fba3089ca2a27b50625434339f7447a5e4edcb64a020f1";

    #[test]
    fn a_wrap_from_the_node_opens_and_a_changed_one_does_not() {
        let secret =
            bytes32("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb").unwrap();
        let mut wrap = [0u8; WRAP];
        crate::approval::decode_hex(GO_WRAP, &mut wrap).unwrap();
        let key: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        assert_eq!(*open(&secret, b"bunker test info", &wrap).unwrap(), key);
        assert!(open(&secret, b"bunker test inf0", &wrap).is_err());
        for at in [0, 31, 32, 63, 64, 79] {
            let mut changed = wrap;
            changed[at] ^= 1;
            assert!(
                open(&secret, b"bunker test info", &changed).is_err(),
                "byte {at}"
            );
        }
        let mut other = secret;
        other[1] ^= 1;
        assert!(open(&other, b"bunker test info", &wrap).is_err());
    }

    // Sealed here from the RFC's sender key to the RFC's recipient. Go's
    // crypto/hpke opens it with the recipient key and gives back the key.
    const RUST_WRAP: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a5ad6069b32db0d703ab145ae38865942a9d85462f6ceaf315ecfc5173b2c31a22585d822994f0b42b0a11a9ebb329397";

    #[test]
    fn a_wrap_made_here_is_the_one_the_node_opens() {
        let sender = derived("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
        let to =
            bytes32("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a").unwrap();
        let key: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        let wrap = seal_from(&sender, &to, b"bunker test info", &key).unwrap();
        assert_eq!(crate::hex(&wrap), RUST_WRAP);
    }

    #[test]
    fn a_sealed_key_opens_only_for_its_holder() {
        let secret = [7u8; 32];
        let key = [9u8; 32];
        let wrap = seal(&public(&secret), b"info", &key).unwrap();
        assert_eq!(*open(&secret, b"info", &wrap).unwrap(), key);
        assert_ne!(wrap, seal(&public(&secret), b"info", &key).unwrap());
        assert!(open(&[8u8; 32], b"info", &wrap).is_err());
        // A point of low order would give every sender the same secret.
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(seal(&[0u8; 32], b"info", &key).is_err() && seal(&one, b"info", &key).is_err());
    }
}
