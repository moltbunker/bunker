//! Two owner actions for a stateless, public WASM application. Each provider
//! listens on this computer or at one named IPv4 address of another.
//! A release pins the reviewed bytes and placement. Activation additionally
//! needs three fresh, signed storage and canary claims from those identities.
//! The signatures do not establish honest execution or distinct operators.
use std::net::Ipv4Addr;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use super::{bytes32, decode_hex, sign_payload, verify};
use crate::{Denied, Result, activation::Wire, issuance, now};

type Hash = [u8; 32];
const NETWORK: &str = "wasm";
const MAX_RELEASE: usize = 8_000;
const MAX_PACKET: usize = 12_288;
// Versions 1 and 2 carry a program of up to 2 MiB. Version 3 names the
// agent's memory and carries up to 64 MiB.
const FIRST_SIZE: u64 = 2 * 1024 * 1024;
const MAX_SIZE: u64 = 64 * 1024 * 1024;
const MAX_MEMORY: u64 = 4 * 1024 * 1024 * 1024;
const MEMORY_PAGE: u64 = 65_536;
const TRANSFER: u64 = 16_384;
const MAX_PIECES: u64 = 128;
// One signature covers a run of up to 366 days. Inside it a provider's
// readiness stands for an hour at most, and never past the end of the run.
const MAX_RUN: u64 = 366 * 86_400;
const LEASE: u64 = 3_600;

// One hash covers a piece. A piece is one transfer for a small program and
// doubles until 128 hashes cover the whole program.
fn pieces(size: u64) -> u64 {
    let mut piece = TRANSFER;
    while size.div_ceil(piece) > MAX_PIECES {
        piece *= 2;
    }
    size.div_ceil(piece)
}

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Denied) }
}

fn from_hex(raw: &str, max: usize) -> Result<Vec<u8>> {
    require(!raw.is_empty() && raw.len() <= max * 2)?;
    let mut bytes = vec![0; raw.len() / 2];
    decode_hex(raw, &mut bytes)?;
    Ok(bytes)
}

fn valid_key(raw: &Hash) -> Result<()> {
    let key = VerifyingKey::from_bytes(raw).map_err(|_| Denied)?;
    require(!key.is_weak() && key.to_edwards().compress().as_bytes() == raw)
}

// Where one provider listens: on this computer, or at one named IPv4 address
// of another. Never a wildcard, another loopback address, multicast,
// link-local or broadcast, and never a name to look up.
fn host(text: &str) -> bool {
    text == "127.0.0.1"
        || text.parse::<Ipv4Addr>().is_ok_and(|ip| {
            ip.to_string() == text
                && !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_link_local()
                && !ip.is_broadcast()
        })
}

fn endpoint(address: &str) -> bool {
    let Some((name, rest)) = address
        .strip_prefix("/ip4/")
        .and_then(|rest| rest.split_once('/'))
    else {
        return false;
    };
    let port = rest
        .strip_prefix("tcp/")
        .or_else(|| rest.strip_prefix("udp/")?.strip_suffix("/quic-v1"));
    host(name)
        && port.is_some_and(|s| {
            (4..=5).contains(&s.len())
                && !s.starts_with('0')
                && s.bytes().all(|b| b.is_ascii_digit())
                && s.parse::<u16>().is_ok_and(|n| n >= 1024)
        })
}

struct Release {
    owner: Hash,
    agent: Hash,
    generation: u64,
    previous: Hash,
    digest: Hash,
    component: Hash,
    size: u64,
    peers: [Hash; 3],
    issued: u64,
    expires: u64,
}

impl Release {
    fn parse(raw: &[u8], owner: Hash, digest: Hash, at: u64) -> Result<Self> {
        require(raw.len() <= MAX_RELEASE && digest == Hash::from(Sha256::digest(raw)))?;
        valid_key(&owner)?;
        let fields = Decoder::new(raw).map()?.ok_or(Denied)?;
        let (mut r, version) = Wire::versioned(raw, fields, "bunker/wasm-release")?;
        require(matches!((fields, version), (18, 1) | (19, 2) | (20, 3)))?;
        require(r.text(3)? == NETWORK && r.hash(4)? == owner)?;
        let agent = r.hash(5)?;
        let generation = r.uint(6)?;
        let previous: Hash = r.bytes(7)?.try_into().map_err(|_| Denied)?;
        require(
            (1..=i64::MAX as u64).contains(&generation)
                && (generation == 1) == (previous == [0; 32]),
        )?;
        let component = r.hash(8)?;
        let size = r.uint(9)?;
        let limit = if version == 3 { MAX_SIZE } else { FIRST_SIZE };
        require((8..=limit).contains(&size))?;
        let count = pieces(size);
        r.array(10, count)?;
        for _ in 0..count {
            let hash = r.hash_item()?;
            require(count != 1 || hash == component)?;
        }
        // The pin commits to a locally reviewed rebuild receipt. Verification
        // of the build and its public test remains the operator's responsibility.
        r.hash(11)?;
        for route in r.texts::<8>(12, 1)? {
            require(
                route.len() <= 63
                    && route.as_bytes()[0].is_ascii_lowercase()
                    && route
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
            )?;
        }
        require(r.bytes(13)?.len() <= 1024)?;
        r.hash(14)?;
        r.array(15, 3)?;
        let mut peers = [[0; 32]; 3];
        for i in 0..3 {
            let key = r.hash_item()?;
            require(key != owner && !peers[..i].contains(&key))?;
            valid_key(&key)?;
            peers[i] = key;
        }
        let mut addresses = r.texts::<3>(16, 3)?;
        require(addresses.iter().copied().all(endpoint))?;
        let issued = r.uint(17)?;
        let expires = r.uint(18)?;
        if version >= 2 {
            // A spare can serve only its named slot. Initial activation
            // still requires readiness and retention from all primaries.
            let mut keys = peers.to_vec();
            let mut last = 0;
            for (slot, key, address) in r.spares(19)? {
                require(slot > last && slot <= 3 && key != owner && !keys.contains(&key))?;
                valid_key(&key)?;
                require(endpoint(address) && !addresses.contains(&address))?;
                keys.push(key);
                addresses.push(address);
                last = slot;
            }
        }
        if version == 3 {
            let memory = r.uint(20)?;
            require((MEMORY_PAGE..=MAX_MEMORY).contains(&memory) && memory % MEMORY_PAGE == 0)?;
        }
        r.finish()?;
        require(
            issued > 0
                && issued <= at
                && at < expires
                && expires - issued <= MAX_RUN
                && expires <= (i64::MAX as u64) / 1000,
        )?;
        Ok(Self {
            owner,
            agent,
            generation,
            previous,
            digest,
            component,
            size,
            peers,
            issued,
            expires,
        })
    }

    fn ready_until(&self, evidence: &[u8], peer: &Hash, at: u64) -> Result<u64> {
        let bytes = verify(evidence, peer, 1024)?;
        let mut r = Wire::record(&bytes, 9, "bunker/wasm-ready")?;
        require(
            r.text(3)? == NETWORK
                && r.hash(4)? == *peer
                && r.hash(5)? == self.digest
                && r.hash(6)? == self.component
                && r.uint(7)? == self.size,
        )?;
        let observed = r.uint(8)?;
        require(
            observed >= self.issued
                && observed <= at
                && at - observed <= 120
                && r.uint(9)? == (observed + LEASE).min(self.expires),
        )?;
        r.finish()?;
        // Whole-second timestamps. An age of 120 is the last admitted second.
        Ok((observed + 121).min(self.expires))
    }

    fn activation(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new(Vec::new());
        e.map(9)?;
        e.u8(1)?.str("bunker/wasm-activation")?;
        e.u8(2)?.u8(1)?;
        e.u8(3)?.str(NETWORK)?;
        e.u8(4)?.bytes(&self.owner)?;
        e.u8(5)?.bytes(&self.agent)?;
        e.u8(6)?.u64(self.generation)?;
        e.u8(7)?.bytes(&self.digest)?;
        e.u8(8)?.u64(self.issued)?;
        e.u8(9)?.u64(self.expires)?;
        Ok(e.into_writer())
    }

    // Separate the private journal index from the paper network. Its HTTPS
    // and retirement commands may never match a WASM activation or review.
    fn journal_owner(&self) -> Hash {
        Sha256::new()
            .chain_update(b"bunker/wasm-owner/v1\0")
            .chain_update(self.owner)
            .finalize()
            .into()
    }
}

pub(crate) struct Request {
    release: Release,
    payload: Vec<u8>,
    activation: Option<Hash>,
    checked: u64,
    deadline: u64,
}

impl Request {
    pub(crate) fn release(
        pin: &str,
        digest: &str,
        component: &str,
        raw: &str,
        at: u64,
    ) -> Result<Self> {
        let payload = from_hex(raw, MAX_RELEASE)?;
        let release = Release::parse(&payload, bytes32(pin)?, bytes32(digest)?, at)?;
        require(release.component == bytes32(component)?)?;
        Ok(Self {
            deadline: release.expires,
            release,
            payload,
            activation: None,
            checked: at,
        })
    }

    pub(crate) fn activate(
        pin: &str,
        digest: &str,
        activation: &str,
        raw: &str,
        at: u64,
    ) -> Result<Self> {
        let owner = bytes32(pin)?;
        let raw = from_hex(raw, MAX_PACKET)?;
        let mut d = Decoder::new(&raw);
        require(d.array()? == Some(2))?;
        let signed = d.bytes()?;
        let release = Release::parse(&verify(signed, &owner, 8192)?, owner, bytes32(digest)?, at)?;
        require(d.array()? == Some(3))?;
        let mut packet = Encoder::new(Vec::new());
        packet.array(2)?.bytes(signed)?.array(3)?;
        let mut deadline = release.expires;
        for peer in &release.peers {
            let item = d.bytes()?;
            deadline = deadline.min(release.ready_until(item, peer, at)?);
            packet.bytes(item)?;
        }
        require(d.position() == raw.len() && packet.into_writer() == raw)?;
        let payload = release.activation()?;
        let activation = bytes32(activation)?;
        require(activation == Hash::from(Sha256::digest(&payload)))?;
        Ok(Self {
            release,
            payload,
            activation: Some(activation),
            checked: at,
            deadline,
        })
    }

    // Obtain the key only after validating the complete request. A failed
    // durability or clock check always withholds the signature.
    pub(crate) fn issue(self, path: &Path, key: SigningKey) -> Result<Vec<u8>> {
        let r = &self.release;
        let signed_at = now()?;
        require(
            key.verifying_key().as_bytes() == &r.owner
                && self.checked <= signed_at
                && signed_at < self.deadline,
        )?;
        let signed = sign_payload(&key, &self.payload)?;
        drop(key);
        let owner = r.journal_owner();
        if let Some(activation) = self.activation {
            issuance::commit(
                path,
                &issuance::Decision {
                    owner,
                    agent: r.agent,
                    generation: r.generation,
                    previous: r.previous,
                    release: r.digest,
                    activation,
                    starts_ms: r.issued * 1000,
                    ends_ms: r.expires * 1000,
                    retry_only: false,
                },
            )?;
        } else {
            issuance::review(path, owner, r.agent, r.generation, r.previous, r.digest)?;
        }
        let finished = now()?;
        require(signed_at <= finished && finished < self.deadline)?;
        Ok(signed)
    }
}

#[cfg(test)]
mod tests;
