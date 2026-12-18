pub(super) mod https;
pub(super) mod wasm;

use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use minicbor::{Decoder, Encoder};

use crate::{Denied, Result};

const DOMAIN: &str = "bunker/plan-authorization";
const PROTECTED: &[u8] = &[0xa1, 0x01, 0x32]; // {1: -19}, RFC 9864 Ed25519

pub(super) enum Request<'a> {
    Plan(Plan<'a>),
    Release(crate::release::Release),
}

pub(super) struct Plan<'a> {
    pin: [u8; 32],
    network: &'a str,
    digest: [u8; 32],
    expires: u64,
}

impl From<minicbor::encode::Error<std::convert::Infallible>> for Denied {
    fn from(_: minicbor::encode::Error<std::convert::Infallible>) -> Self {
        Denied
    }
}

pub(super) fn decode_hex(hex: &str, out: &mut [u8]) -> Result<()> {
    if hex.len() != out.len() * 2
        || !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Denied);
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| Denied)?;
    }
    Ok(())
}

pub(super) fn bytes32(hex: &str) -> Result<[u8; 32]> {
    let mut out = [0; 32];
    decode_hex(hex, &mut out)?;
    Ok(out)
}

pub(super) fn valid_network(network: &str) -> bool {
    (1..=64).contains(&network.len())
        && network.as_bytes()[0].is_ascii_alphanumeric()
        && network
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

impl<'a> Plan<'a> {
    pub(super) fn parse(
        pin: &str,
        network: &'a str,
        digest: &str,
        expiry: &str,
        now: u64,
    ) -> Result<Self> {
        if !valid_network(network)
            || expiry.starts_with('0')
            || !expiry.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Denied);
        }
        let request = Self {
            pin: bytes32(pin)?,
            network,
            digest: bytes32(digest)?,
            expires: expiry.parse().map_err(|_| Denied)?,
        };
        request.check_expiry(now)?;
        Ok(request)
    }

    fn check_expiry(&self, now: u64) -> Result<()> {
        if self.expires > i64::MAX as u64 || !(1..=3600).contains(&self.expires.saturating_sub(now))
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn payload(&self, owner: &[u8; 32], now: u64) -> Result<Vec<u8>> {
        self.check_expiry(now)?;
        if owner != &self.pin {
            return Err(Denied);
        }
        let mut payload = Encoder::new(Vec::new());
        payload.map(6)?;
        payload.u8(1)?.str(DOMAIN)?;
        payload.u8(2)?.u8(1)?;
        payload.u8(3)?.str(self.network)?;
        payload.u8(4)?.bytes(owner)?;
        payload.u8(5)?.bytes(&self.digest)?;
        payload.u8(6)?.u64(self.expires)?;
        Ok(payload.into_writer())
    }
}

impl Request<'_> {
    // Closed COSE_Sign1 profile. Both typed requests recheck the owner and
    // time after unlock. There is no signing entry point for arbitrary bytes.
    pub(super) fn sign(&self, key: &SigningKey, now: u64) -> Result<Vec<u8>> {
        let owner = key.verifying_key();
        let payload = match self {
            Self::Plan(plan) => plan.payload(owner.as_bytes(), now)?,
            Self::Release(release) => release.payload(owner.as_bytes(), now)?,
        };

        sign_payload(key, &payload)
    }
}

pub(super) struct Retirement {
    owner: [u8; 32],
    agent: [u8; 32],
    generation: u64,
    digest: [u8; 32],
}

impl Retirement {
    pub(super) fn parse(
        pin: &str,
        network: &str,
        agent: &str,
        generation: &str,
        digest: &str,
    ) -> Result<Self> {
        if network != "research"
            || !(1..=19).contains(&generation.len())
            || generation.starts_with('0')
            || !generation.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(Denied);
        }
        let request = Self {
            owner: bytes32(pin)?,
            agent: bytes32(agent)?,
            generation: generation.parse().map_err(|_| Denied)?,
            digest: bytes32(digest)?,
        };
        if request.owner == [0; 32]
            || request.agent == [0; 32]
            || request.digest == [0; 32]
            || request.generation > i64::MAX as u64
        {
            return Err(Denied);
        }
        Ok(request)
    }

    // As with activation, discard the signing key before any journal I/O.
    // A prepared signature can leave this function only after durable retirement.
    pub(super) fn issue(self, path: &Path, key: SigningKey) -> Result<Vec<u8>> {
        if key.verifying_key().as_bytes() != &self.owner {
            return Err(Denied);
        }
        let mut payload = Encoder::new(Vec::new());
        payload.map(7)?;
        payload.u8(1)?.str("bunker/retire-release")?;
        payload.u8(2)?.u8(1)?;
        payload.u8(3)?.str("research")?;
        payload.u8(4)?.bytes(&self.owner)?;
        payload.u8(5)?.bytes(&self.agent)?;
        payload.u8(6)?.u64(self.generation)?;
        payload.u8(7)?.bytes(&self.digest)?;
        let signed = sign_payload(&key, &payload.into_writer())?;
        drop(key);
        crate::issuance::retire(path, self.owner, self.agent, self.generation, self.digest)?;
        Ok(signed)
    }
}

pub(super) fn sign_build(
    request: &crate::build_grant::Review,
    key: &SigningKey,
    now: u64,
) -> Result<Vec<u8>> {
    let records = request.payloads(key.verifying_key().as_bytes(), now)?;
    let mut out = Encoder::new(Vec::new());
    out.array(5)?
        .str("bunker/paper-build-approval")?
        .u8(1)?
        .bytes(&records.review)?
        .bytes(&sign_payload(key, &records.head)?)?
        .bytes(&sign_payload(key, &records.grant)?)?;
    Ok(out.into_writer())
}

pub(super) fn sign_recovery(
    request: &crate::recovery::Review,
    key: &SigningKey,
    now: u64,
) -> Result<Vec<u8>> {
    sign_payload(key, request.payload(key.verifying_key().as_bytes(), now)?)
}

pub(super) fn sign_backup(
    request: &crate::backup::Review<'_>,
    key: &SigningKey,
    now: u64,
) -> Result<Vec<u8>> {
    sign_payload(key, &request.payload(key.verifying_key().as_bytes(), now)?)
}

pub(super) fn sign_activation(
    request: &crate::activation::Activation,
    key: &SigningKey,
    now_ms: u64,
) -> Result<Vec<u8>> {
    let schedule = request.payload(key.verifying_key().as_bytes(), now_ms)?;
    let mut payload = Encoder::new(Vec::new());
    payload.map(5)?;
    payload.u8(1)?.str("bunker/paper-launch-approval")?;
    payload.u8(2)?.u8(request.version())?;
    payload.u8(3)?;
    // Embed only the typed and independently reconstructed schedule.
    payload.writer_mut().extend_from_slice(&schedule);
    payload.u8(4)?.bytes(&request.digest())?;
    payload.u8(5)?.bytes(&request.evidence())?;
    sign_payload(key, &payload.into_writer())
}

fn signature_input(payload: &[u8]) -> Result<Vec<u8>> {
    let mut input = Encoder::new(Vec::new());
    input
        .array(4)?
        .str("Signature1")?
        .bytes(PROTECTED)?
        .bytes(&[])?
        .bytes(payload)?;
    Ok(input.into_writer())
}

pub(super) fn sign_payload(key: &SigningKey, payload: &[u8]) -> Result<Vec<u8>> {
    let input = signature_input(payload)?;
    let sig = key.try_sign(&input).map_err(|_| Denied)?;
    key.verifying_key()
        .verify_strict(&input, &sig)
        .map_err(|_| Denied)?;
    envelope(payload, &sig)
}

fn envelope(payload: &[u8], sig: &Signature) -> Result<Vec<u8>> {
    let mut out = Encoder::new(Vec::new());
    out.array(4)?
        .bytes(PROTECTED)?
        .map(0)?
        .bytes(payload)?
        .bytes(&sig.to_bytes())?;
    Ok(out.into_writer())
}

// Verify the closed COSE profile before any typed evidence is decoded.
pub(super) fn verify(raw: &[u8], public: &[u8; 32], limit: usize) -> Result<Vec<u8>> {
    if raw.len() > limit {
        return Err(Denied);
    }
    let mut d = Decoder::new(raw);
    if d.array()? != Some(4) || d.bytes()? != PROTECTED || d.map()? != Some(0) {
        return Err(Denied);
    }
    let payload = d.bytes()?;
    let sig = Signature::from_bytes(d.bytes()?.try_into().map_err(|_| Denied)?);
    if payload.is_empty() || d.position() != raw.len() || envelope(payload, &sig)? != raw {
        return Err(Denied);
    }
    let key = VerifyingKey::from_bytes(public).map_err(|_| Denied)?;
    if key.to_edwards().compress().as_bytes() != public {
        return Err(Denied);
    }
    key.verify_strict(&signature_input(payload)?, &sig)
        .map_err(|_| Denied)?;
    Ok(payload.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use sha2::{Digest, Sha256};

    #[test]
    fn retirement_requires_exact_research_pins_and_canonical_generation() {
        let valid = "ab".repeat(32);
        let parse = Retirement::parse;
        for generation in ["1", "256", "9223372036854775807"] {
            assert!(parse(&valid, "research", &valid, generation, &valid).is_ok());
        }
        for generation in [
            "",
            "0",
            "01",
            " 1",
            "1\n",
            "+1",
            "-1",
            "1.0",
            "1e2",
            "９",
            "9223372036854775808",
            "18446744073709551616",
        ] {
            assert!(parse(&valid, "research", &valid, generation, &valid).is_err());
        }
        for network in ["Research", "", "test-net", "research\0", "research "] {
            assert!(parse(&valid, network, &valid, "1", &valid).is_err());
        }
        for digest in [
            "00".repeat(32),
            "00".repeat(31),
            "ff".repeat(33),
            "Ff".repeat(32),
            "é".repeat(32),
        ] {
            assert!(parse(&digest, "research", &valid, "1", &valid).is_err());
            assert!(parse(&valid, "research", &digest, "1", &valid).is_err());
            assert!(parse(&valid, "research", &valid, "1", &digest).is_err());
        }
    }

    #[test]
    fn matches_independent_go_cose_fixture() {
        let seed = Sha256::digest(b"bunker-v1-synthetic-owner");
        let key = SigningKey::from_bytes(&seed.into());
        let pin = "dec0d063bc517bb1dde4c69332eeeb5add944eb01beab2282b8706e490fb02a4";
        let digest = "e579f3f3e45592a50195ef05370cfb9d7b0f7560d45efadae34fd06ba7c4bec9";
        let now = 1_800_000_000;
        let request =
            Request::Plan(Plan::parse(pin, "fixture-1", digest, "1800000001", now).unwrap());
        let signed = request.sign(&key, now).unwrap();
        let public = bytes32(pin).unwrap();
        let decoded = verify(&signed, &public, signed.len()).unwrap();
        assert_eq!(sign_payload(&key, &decoded).unwrap(), signed);
        assert!(verify(&signed, &[0; 32], signed.len()).is_err());
        assert!(verify(&signed, &public, signed.len() - 1).is_err());
        for i in 0..signed.len() {
            let mut altered = signed.clone();
            altered[i] ^= 1;
            assert!(verify(&altered, &public, signed.len()).is_err());
            assert!(verify(&signed[..i], &public, signed.len()).is_err());
        }
        for invalid in [
            [&[0x98, 4][..], &signed[1..]].concat(),
            [&signed[..], &[0]].concat(),
            sign_payload(&key, &[]).unwrap(),
        ] {
            assert!(verify(&invalid, &public, invalid.len()).is_err());
        }
        assert_eq!(
            hex(&signed),
            include_str!("../../../../node/internal/records/testdata/plan.hex").trim()
        );
        assert!(
            request
                .sign(&SigningKey::from_bytes(&[1; 32]), now)
                .is_err()
        );
        assert!(request.sign(&key, now + 1).is_err());
        assert!(request.sign(&key, now - 3600).is_err());
    }

    #[test]
    fn exact_identifiers_and_expiry_only() {
        let id = "ab".repeat(32);
        for bad in [
            "",
            "+1",
            "-1",
            "0",
            "011",
            "10",
            "9",
            "3611",
            "18446744073709551616",
        ] {
            assert!(Plan::parse(&id, "scope", &id, bad, 10).is_err());
        }
        for bad in ["", ".bad", "non/ascii", "😐", "x\n", &"x".repeat(65)] {
            assert!(Plan::parse(&id, bad, &id, "11", 10).is_err());
        }
        for bad in ["", "0", &id[..63], &id.to_uppercase(), &"z".repeat(64)] {
            assert!(Plan::parse(bad, "scope", &id, "11", 10).is_err());
            assert!(Plan::parse(&id, "scope", bad, "11", 10).is_err());
        }
        assert!(Plan::parse(&id, "s.c-o_p3", &id, "3610", 10).is_ok());
    }
}
