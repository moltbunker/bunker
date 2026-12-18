//! Closed launch gate for the research paper fixture. The caller pins a
//! release and schedule independently and must durably prevent conflicting
//! activations. Peer signatures attest to claims, never physical independence,
//! continued availability or correct execution by a dishonest provider.

mod evidence;
mod schedule;
mod wire;

use minicbor::Decoder;
use sha2::{Digest, Sha256};

use crate::approval::{bytes32, decode_hex, verify};
use crate::release::Release;
use crate::{Denied, Result, hex};

pub(crate) use wire::Wire;

type Hash = [u8; 32];

const NETWORK: &str = "research";
const PLAN: &str = "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f";
const MAX_PACKET: usize = 32768;
// Keep the original reservation floor across upgrades and rollback.
const MIN_STORAGE: u64 = 29_083;

#[derive(Clone, Copy)]
struct Component {
    digest: &'static str,
    size: u64,
    chunks: [&'static str; 2],
}

// Two reviewed Rust builds of the same paper component with guest opt-level
// "s" and "z". A release must match one complete tuple.
const REFERENCE: Component = Component {
    digest: "9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb",
    size: 29_083,
    chunks: [
        "8be9f5f16a0c1232495667e9983430b19cc3ea56b0b9172aa22f8f2ba8aac658",
        "9b698ee10303e93f249a2de63aff4e33a7e95c1ed8eedb4823c7989f80648a26",
    ],
};
const COMPACT: Component = Component {
    digest: "0786b0824767417272f9c9dfcfb10706eef1500dc5153d55de1c41a90bb94d93",
    size: 21_584,
    chunks: [
        "0a84337ad315a706febc93ac9a1befab9c4d8b3ab6e40c00529d44b2343a8c03",
        "e3ed3462c9bf1cf1008854d65250c319812155835408a32de986e1d8fe1e7f5a",
    ],
};

#[derive(Clone, Copy)]
enum Profile {
    Fixed = 1,
    Standby = 2,
}

impl Profile {
    fn members(self) -> usize {
        match self {
            Self::Fixed => 3,
            Self::Standby => 4,
        }
    }
}

fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(Denied) }
}

fn hash(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

struct Scope {
    owner: Hash,
    agent: Hash,
    generation: u64,
    previous: Hash,
    release: Hash,
    component: Component,
    starts: u64,
    ends: u64,
}

impl Scope {
    fn parse(pin: &str, expected: &str, signed: &[u8], now_ms: u64) -> Result<Self> {
        let owner = bytes32(pin)?;
        let raw = verify(signed, &owner, 8320)?;
        let payload = hex(&raw);
        let component = [REFERENCE, COMPACT]
            .into_iter()
            .find(|c| {
                Release::parse(pin, NETWORK, expected, c.digest, &payload, now_ms / 1000).is_ok()
            })
            .ok_or(Denied)?;

        // Release::parse has already checked all 20 fields, including exact
        // canonical bytes, keys, world, corpus, limits and release digest.
        // Project only checked fields and pin this profile's additional data.
        let mut d = Decoder::new(&raw);
        d.map()?;
        for _ in 1..=4 {
            d.u8()?;
            d.skip()?;
        }
        require(d.u8()? == 5)?;
        let agent = d.bytes()?.try_into().map_err(|_| Denied)?;
        require(d.u8()? == 6)?;
        let generation = d.u64()?;
        require(d.u8()? == 7)?;
        let previous = d.bytes()?.try_into().map_err(|_| Denied)?;
        require(d.u8()? == 8 && d.bytes()? == bytes32(PLAN)?)?;
        require(d.u8()? == 9)?;
        d.bytes()?;
        require(d.u8()? == 10 && d.bytes()? == bytes32(component.digest)?)?;
        require(d.u8()? == 11 && d.u64()? == component.size)?;
        require(d.u8()? == 12 && d.array()? == Some(2))?;
        for chunk in component.chunks {
            require(d.bytes()? == bytes32(chunk)?)?;
        }
        for _ in 13..=18 {
            d.u8()?;
            d.skip()?;
        }
        require(d.u8()? == 19)?;
        let issued = d.u64()?;
        require(d.u8()? == 20)?;
        let expires = d.u64()?;
        require(expires <= i64::MAX as u64 / 1000 && expires - issued <= 28_800)?;
        Ok(Self {
            owner,
            agent,
            generation,
            previous,
            release: hash(&raw),
            component,
            starts: issued * 1000,
            ends: expires * 1000,
        })
    }
}

pub(super) struct Activation {
    profile: Profile,
    scope: Scope,
    schedule: Vec<u8>,
    starts_ms: u64,
    ends_ms: u64,
    checked_ms: u64,
    evidence: evidence::Evidence,
    packet_digest: Hash,
}

impl Activation {
    pub(super) fn parse(
        pin: &str,
        network: &str,
        expected_release: &str,
        expected_schedule: &str,
        packet_hex: &str,
        now_ms: u64,
    ) -> Result<Self> {
        require(network == NETWORK && (2..=2 * MAX_PACKET).contains(&packet_hex.len()))?;
        let expected = bytes32(expected_schedule)?;
        let mut input = vec![0; packet_hex.len() / 2];
        decode_hex(packet_hex, &mut input)?;
        let (mut packet, version) = Wire::versioned(&input, 5, "bunker/paper-launch")?;
        let profile = match version {
            1 => Profile::Fixed,
            2 => Profile::Standby,
            _ => return Err(Denied),
        };
        let release = packet.bytes(3)?;
        let schedule = packet.bytes(4)?;
        // Reserve room for the signed evidence wrapper under the Go cap.
        require(schedule.len() <= 4096 - 256 && hash(schedule) == expected)?;
        let scope = Scope::parse(pin, expected_release, release, now_ms)?;
        let placement = schedule::parse(schedule, &scope, profile, now_ms)?;
        let evidence = evidence::check(&mut packet, &scope, &placement, now_ms)?;
        packet.finish()?;
        Ok(Self {
            profile,
            scope,
            schedule: schedule.to_vec(),
            starts_ms: placement.issued,
            ends_ms: placement.expires,
            checked_ms: now_ms,
            evidence,
            packet_digest: hash(&input),
        })
    }

    pub(super) fn payload(&self, owner: &Hash, now_ms: u64) -> Result<Vec<u8>> {
        // Every lower bound was satisfied at parse time. Reject clock
        // rollback and the earliest exclusive end of any required window.
        require(
            *owner == self.scope.owner
                && self.checked_ms <= now_ms
                && now_ms < self.evidence.deadline_ms,
        )?;
        Ok(self.schedule.clone())
    }

    pub(super) fn version(&self) -> u8 {
        self.profile as u8
    }
    pub(super) fn agent(&self) -> Hash {
        self.scope.agent
    }
    pub(super) fn generation(&self) -> u64 {
        self.scope.generation
    }
    pub(super) fn previous(&self) -> Hash {
        self.scope.previous
    }
    pub(super) fn release_id(&self) -> Hash {
        self.scope.release
    }
    pub(super) fn digest(&self) -> Hash {
        hash(&self.schedule)
    }
    pub(super) fn evidence(&self) -> Hash {
        self.packet_digest
    }
    pub(super) fn starts_ms(&self) -> u64 {
        self.starts_ms
    }
    pub(super) fn ends_ms(&self) -> u64 {
        self.ends_ms
    }
    // The journal must enforce this flag before a signature is returned.
    pub(super) fn retry_only(&self) -> bool {
        self.evidence.retry_only
    }

    // Both versions consume the same journal position. The full schedule
    // and final expiry remain binding after the signing window closes.
    pub(super) fn decision(&self) -> crate::issuance::Decision {
        crate::issuance::Decision {
            owner: self.scope.owner,
            agent: self.agent(),
            generation: self.generation(),
            previous: self.previous(),
            release: self.release_id(),
            activation: self.digest(),
            starts_ms: self.starts_ms(),
            ends_ms: self.ends_ms(),
            retry_only: self.retry_only(),
        }
    }
}

#[cfg(test)]
mod tests;
