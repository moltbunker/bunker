//! One public research/paper-index build binding. The operator independently
//! recomputes the resource from the frozen recipe (including plan and revision)
//! and checks continuity against its pinned policy head. The outer review hash
//! correlates the response and is never a substitute for those checks.

use ed25519_dalek::VerifyingKey;
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use crate::approval::{bytes32, decode_hex};
use crate::{Denied, Result};

type Hash = [u8; 32];
const NETWORK: &str = "research";
const DOMAIN: &str = "bunker/paper-build-review";
const MAX_REVIEW: usize = 512;

pub(super) struct Review {
    owner: Hash,
    audience: Hash,
    author: Hash,
    builder: Hash,
    plan: Hash,
    revision: Hash,
    resource: Hash,
    input: u32,
    generation: u64,
    previous: Hash,
    id: Hash,
    starts: u64,
    expires: u64,
    checked: u64,
}

pub(super) struct Payloads {
    pub review: Hash,
    pub head: Vec<u8>,
    pub grant: Vec<u8>,
}

fn field(d: &mut Decoder<'_>) -> Result<Hash> {
    d.bytes()?.try_into().map_err(|_| Denied)
}

impl Review {
    pub(super) fn parse(
        pin: &str,
        network: &str,
        digest: &str,
        packet: &str,
        now: u64,
    ) -> Result<Self> {
        if network != NETWORK || !(2..=2 * MAX_REVIEW).contains(&packet.len()) {
            return Err(Denied);
        }
        let mut raw = vec![0; packet.len() / 2];
        decode_hex(packet, &mut raw)?;
        if Hash::from(Sha256::digest(&raw)) != bytes32(digest)? {
            return Err(Denied);
        }
        let mut d = Decoder::new(&raw);
        if d.array()? != Some(16) || d.str()? != DOMAIN || d.u8()? != 1 || d.str()? != NETWORK {
            return Err(Denied);
        }
        let review = Self {
            owner: field(&mut d)?,
            audience: field(&mut d)?,
            author: field(&mut d)?,
            builder: field(&mut d)?,
            plan: field(&mut d)?,
            revision: field(&mut d)?,
            resource: field(&mut d)?,
            input: d.u32()?,
            generation: d.u64()?,
            previous: field(&mut d)?,
            id: field(&mut d)?,
            starts: d.u64()?,
            expires: d.u64()?,
            checked: now,
        };
        if d.position() != raw.len()
            || review.canonical()? != raw
            || review.owner != bytes32(pin)?
            || [review.plan, review.revision, review.resource, review.id].contains(&[0; 32])
            || !(1..=262_144).contains(&review.input)
            || !(1..=i64::MAX as u64).contains(&review.generation)
            || (review.generation == 1) != (review.previous == [0; 32])
        {
            return Err(Denied);
        }
        review.check_time(now, now)?;
        let roles = [review.owner, review.audience, review.author, review.builder];
        for (i, public) in roles.iter().enumerate() {
            let key = VerifyingKey::from_bytes(public).map_err(|_| Denied)?;
            if roles[..i].contains(public)
                || key.is_weak()
                || key.to_edwards().compress().as_bytes() != public
            {
                return Err(Denied);
            }
        }
        Ok(review)
    }

    pub(super) fn check_time(&self, last: u64, now: u64) -> Result<()> {
        if self.starts == 0
            || self.starts > self.checked
            || self.checked > last
            || last > now
            || now >= self.expires
            || self.expires > i64::MAX as u64
            || self.expires - self.starts > 3600
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn canonical(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new(Vec::new());
        e.array(16)?
            .str(DOMAIN)?
            .u8(1)?
            .str(NETWORK)?
            .bytes(&self.owner)?
            .bytes(&self.audience)?
            .bytes(&self.author)?
            .bytes(&self.builder)?
            .bytes(&self.plan)?
            .bytes(&self.revision)?
            .bytes(&self.resource)?
            .u32(self.input)?
            .u64(self.generation)?
            .bytes(&self.previous)?
            .bytes(&self.id)?
            .u64(self.starts)?
            .u64(self.expires)?;
        Ok(e.into_writer())
    }

    // Mirror policy.Binding in both records. No delegation, dispatch,
    // monetary allowance or caller-selected destination can be encoded.
    fn binding(&self, out: &mut Encoder<Vec<u8>>) -> Result<()> {
        let mut destination = Encoder::new(Vec::new());
        destination
            .array(4)?
            .str("bunker/build-destination")?
            .u8(1)?
            .str("research/paper-index")?
            .bytes(&self.builder)?;
        out.map(4)?;
        out.u8(1)?.map(5)?;
        out.u8(1)?.str("build")?;
        out.u8(2)?.u8(1)?; // Build
        out.u8(3)?.u8(1)?; // Public
        out.u8(4)?.bytes(&self.resource)?;
        out.u8(5)?
            .bytes(&Sha256::digest(destination.into_writer()))?;
        out.u8(2)?.u8(7)?; // Plan | Admission | Invocation
        out.u8(3)?.map(6)?;
        out.u8(1)?.u32(self.input)?;
        for k in 2..=6 {
            out.u8(k)?.u8(0)?;
        }
        out.u8(4)?.u8(0)?;
        Ok(())
    }

    pub(super) fn payloads(&self, owner: &Hash, now: u64) -> Result<Payloads> {
        self.check_time(self.checked, now)?;
        if owner != &self.owner {
            return Err(Denied);
        }
        let mut head = Encoder::new(Vec::new());
        head.map(3)?;
        head.u8(1)?.str("bunker/policy-head")?;
        head.u8(2)?.u8(1)?;
        head.u8(3)?.map(7)?;
        head.u8(1)?.str(NETWORK)?;
        head.u8(2)?.bytes(&self.audience)?;
        head.u8(3)?.u64(self.generation)?;
        head.u8(4)?.bytes(&self.previous)?;
        head.u8(5)?.u64(self.starts)?;
        head.u8(6)?.u64(self.expires)?;
        head.u8(7)?.array(1)?;
        self.binding(&mut head)?;
        let head = head.into_writer();

        let mut grant = Encoder::new(Vec::new());
        grant.map(3)?;
        grant.u8(1)?.str("bunker/capability-grant")?;
        grant.u8(2)?.u8(1)?;
        grant.u8(3)?.map(11)?;
        grant.u8(1)?.str(NETWORK)?;
        grant.u8(2)?.bytes(&self.audience)?;
        grant.u8(3)?.bytes(&Sha256::digest(&head))?;
        grant.u8(4)?.u64(self.generation)?;
        grant.u8(5)?.bytes(&self.id)?;
        grant.u8(6)?.bytes(&[0; 32])?;
        grant.u8(7)?.bytes(owner)?;
        grant.u8(8)?.bytes(&self.author)?;
        grant.u8(9)?.u64(self.starts)?;
        grant.u8(10)?.u64(self.expires)?;
        grant.u8(11)?;
        self.binding(&mut grant)?;
        Ok(Payloads {
            review: Sha256::digest(self.canonical()?).into(),
            head,
            grant: grant.into_writer(),
        })
    }
}

#[cfg(test)]
mod tests;
