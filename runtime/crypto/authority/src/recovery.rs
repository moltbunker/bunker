//! Owner review of a dedicated checkpoint signer and recovery recipients.
//! The operator pins the exact packet. The writer must independently enforce
//! the current policy and stream head before exporting any private state.

use ed25519_dalek::VerifyingKey;
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use crate::approval::{bytes32, decode_hex, valid_network};
use crate::{Denied, Result};

type Hash = [u8; 32];
const DOMAIN: &str = "bunker/recovery-authority";
const MAX_PACKET: usize = 1024;
const MAX_SIGNED: u64 = i64::MAX as u64;

pub(super) struct Review {
    owner: Hash,
    checked: u64,
    expires: u64,
    canonical: Vec<u8>,
}

fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(Denied) }
}

fn nonzero(d: &mut Decoder<'_>) -> Result<Hash> {
    let value: Hash = d.bytes()?.try_into().map_err(|_| Denied)?;
    require(value != [0; 32])?;
    Ok(value)
}

// X25519 normally masks the top bit and reduces u modulo p. A signed
// recipient list must give each key just one spelling. In little-endian
// order the canonical low-order inputs are 0, 1, p-1 and these two u values.
pub(super) fn check_recipient(x: Hash) -> Result<()> {
    let mut one = [0; 32];
    one[0] = 1;
    let mut p_minus_one = [0xff; 32];
    p_minus_one[0] = 0xec;
    p_minus_one[31] = 0x7f;
    require(
        x.iter().rev().gt(one.iter().rev())
            && x.iter().rev().lt(p_minus_one.iter().rev())
            && x != bytes32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")?
            && x != bytes32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")?,
    )
}

impl Review {
    pub(super) fn parse(
        pin: &str,
        network: &str,
        digest: &str,
        packet: &str,
        now: u64,
    ) -> Result<Self> {
        require(valid_network(network) && (2..=2 * MAX_PACKET).contains(&packet.len()))?;
        let mut raw = vec![0; packet.len() / 2];
        decode_hex(packet, &mut raw)?;
        require(Hash::from(Sha256::digest(&raw)) == bytes32(digest)?)?;
        let owner = bytes32(pin)?;
        let mut d = Decoder::new(&raw);
        let fields = d.map()?.ok_or(Denied)?;
        require(matches!(fields, 16 | 17))?;
        require(d.u8()? == 1 && d.str()? == DOMAIN)?;
        require(d.u8()? == 2 && d.u8()? == 1)?;
        require(d.u8()? == 3 && d.str()? == network)?;
        let mut e = Encoder::new(Vec::new());
        e.map(fields)?;
        e.u8(1)?.str(DOMAIN)?;
        e.u8(2)?.u8(1)?;
        e.u8(3)?.str(network)?;

        // Owner, writer audience and dedicated checkpoint signing key.
        // A recipient may reuse neither the literal bytes nor the X25519
        // public key converted from one of these signing identities.
        let mut roles = [[0; 32]; 3];
        let mut converted = [[0; 32]; 3];
        for (i, field) in (4..=6).enumerate() {
            require(d.u8()? == field)?;
            let public = nonzero(&mut d)?;
            let key = VerifyingKey::from_bytes(&public).map_err(|_| Denied)?;
            require(!key.is_weak() && key.to_edwards().compress().to_bytes() == public)?;
            require(!roles[..i].contains(&public))?;
            roles[i] = public;
            converted[i] = key.to_montgomery().to_bytes();
            e.u8(field)?.bytes(&public)?;
        }
        require(roles[0] == owner)?;
        // Agent, stream, program, release, state schema and policy head.
        for field in 7..=12 {
            require(d.u8()? == field)?;
            e.u8(field)?.bytes(&nonzero(&mut d)?)?;
        }
        require(d.u8()? == 13)?;
        let generation = d.u64()?;
        require((1..=MAX_SIGNED).contains(&generation))?;
        require(d.u8()? == 14)?;
        let starts = d.u64()?;
        require(d.u8()? == 15)?;
        let expires = d.u64()?;
        require(
            starts > 0
                && starts <= now
                && now < expires
                && expires <= MAX_SIGNED
                && expires - starts <= 86_400,
        )?;
        e.u8(13)?.u64(generation)?;
        e.u8(14)?.u64(starts)?;
        e.u8(15)?.u64(expires)?;

        require(d.u8()? == 16)?;
        let count = d.array()?.ok_or(Denied)?;
        require((1..=4).contains(&count))?;
        e.u8(16)?.array(count)?;
        let mut previous = [0; 32];
        for _ in 0..count {
            let recipient = nonzero(&mut d)?;
            require(previous < recipient)?;
            check_recipient(recipient)?;
            require(!roles.contains(&recipient) && !converted.contains(&recipient))?;
            e.bytes(&recipient)?;
            previous = recipient;
        }
        // Only a later policy can identify one committed event from a
        // previous generation. The writer checks its history against this pin.
        if fields == 17 {
            require(generation > 1 && d.u8()? == 17)?;
            let historical_event = nonzero(&mut d)?;
            e.u8(17)?.bytes(&historical_event)?;
        }
        let canonical = e.into_writer();
        require(d.position() == raw.len() && canonical == raw)?;
        Ok(Self {
            owner,
            checked: now,
            expires,
            canonical,
        })
    }

    pub(super) fn check_time(&self, last: u64, now: u64) -> Result<()> {
        require(self.checked <= last && last <= now && now < self.expires)
    }

    pub(super) fn payload(&self, owner: &Hash, now: u64) -> Result<&[u8]> {
        require(owner == &self.owner)?;
        self.check_time(self.checked, now)?;
        Ok(&self.canonical)
    }
}

#[cfg(test)]
mod tests;
