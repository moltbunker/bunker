//! Permission to store one exact encrypted checkpoint on both named leases
//! at zero cost. Recovery keys, retention evidence and subsequent placements
//! require independent authorization.

use ed25519_dalek::VerifyingKey;
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use crate::approval::{bytes32, decode_hex, valid_network};
use crate::{Denied, Result};

type Hash = [u8; 32];
const DOMAIN: &str = "bunker/backup-placement";
const MAX_PACKET: usize = 1024;
const MAX_SIGNED: u64 = i64::MAX as u64;

pub(super) struct Review<'a> {
    network: &'a str,
    owner: Hash,
    requester: Hash,
    providers: [Hash; 2],
    leases: [Hash; 2],
    stream: Hash,
    revision: u64,
    checkpoint: Hash,
    object: Hash,
    size: u64,
    starts: u64,
    ends: u64,
    checked: u64,
}

fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(Denied) }
}

fn hash(d: &mut Decoder<'_>, field: u8) -> Result<Hash> {
    require(d.u8()? == field)?;
    let value: Hash = d.bytes()?.try_into().map_err(|_| Denied)?;
    require(value != [0; 32])?;
    Ok(value)
}

fn number(d: &mut Decoder<'_>, field: u8) -> Result<u64> {
    require(d.u8()? == field)?;
    Ok(d.u64()?)
}

impl<'a> Review<'a> {
    pub(super) fn parse(
        pin: &str,
        network: &'a str,
        digest: &str,
        packet: &str,
        now: u64,
    ) -> Result<Self> {
        require(valid_network(network) && (2..=2 * MAX_PACKET).contains(&packet.len()))?;
        let mut raw = vec![0; packet.len() / 2];
        decode_hex(packet, &mut raw)?;
        require(Hash::from(Sha256::digest(&raw)) == bytes32(digest)?)?;
        let mut d = Decoder::new(&raw);
        require(d.map()? == Some(16))?;
        require(d.u8()? == 1 && d.str()? == DOMAIN)?;
        require(d.u8()? == 2 && d.u8()? == 1)?;
        require(d.u8()? == 3 && d.str()? == network)?;
        let review = Self {
            network,
            owner: hash(&mut d, 4)?,
            requester: hash(&mut d, 5)?,
            providers: [hash(&mut d, 6)?, hash(&mut d, 7)?],
            leases: [hash(&mut d, 8)?, hash(&mut d, 9)?],
            stream: hash(&mut d, 10)?,
            revision: number(&mut d, 11)?,
            checkpoint: hash(&mut d, 12)?,
            object: hash(&mut d, 13)?,
            size: number(&mut d, 14)?,
            starts: number(&mut d, 15)?,
            ends: number(&mut d, 16)?,
            checked: now,
        };
        require(d.position() == raw.len() && review.owner == bytes32(pin)?)?;
        require(review.leases[0] != review.leases[1])?;
        require((1..=MAX_SIGNED).contains(&review.revision))?;
        require((46..=3_569_514).contains(&review.size))?;
        let [b, c] = review.providers;
        let roles = [review.owner, review.requester, b, c];
        for (i, public) in roles.iter().enumerate() {
            let key = VerifyingKey::from_bytes(public).map_err(|_| Denied)?;
            require(!key.is_weak() && key.to_edwards().compress().as_bytes() == public)?;
            require(!roles[..i].contains(public))?;
        }
        require(review.payload(&review.owner, now)? == raw)?;
        Ok(review)
    }

    pub(super) fn check_time(&self, last: u64, now: u64) -> Result<()> {
        require(
            self.starts > 0
                && self.starts <= self.checked
                && self.checked <= last
                && last <= now
                && now < self.ends
                && self.ends <= MAX_SIGNED
                && self.ends - self.starts <= 28_800,
        )
    }

    pub(super) fn payload(&self, owner: &Hash, now: u64) -> Result<Vec<u8>> {
        require(owner == &self.owner)?;
        self.check_time(self.checked, now)?;
        self.canonical()
    }

    fn canonical(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new(Vec::new());
        e.map(16)?;
        e.u8(1)?.str(DOMAIN)?;
        e.u8(2)?.u8(1)?;
        e.u8(3)?.str(self.network)?;
        e.u8(4)?.bytes(&self.owner)?;
        e.u8(5)?.bytes(&self.requester)?;
        e.u8(6)?.bytes(&self.providers[0])?;
        e.u8(7)?.bytes(&self.providers[1])?;
        e.u8(8)?.bytes(&self.leases[0])?;
        e.u8(9)?.bytes(&self.leases[1])?;
        e.u8(10)?.bytes(&self.stream)?;
        e.u8(11)?.u64(self.revision)?;
        e.u8(12)?.bytes(&self.checkpoint)?;
        e.u8(13)?.bytes(&self.object)?;
        e.u8(14)?.u64(self.size)?;
        e.u8(15)?.u64(self.starts)?;
        e.u8(16)?.u64(self.ends)?;
        Ok(e.into_writer())
    }
}

#[cfg(test)]
mod tests;
