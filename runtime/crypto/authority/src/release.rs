//! Owner approval of one reviewed public release. The caller must pin both
//! hashes independently. This process neither loads nor activates a component.

use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use crate::approval::{bytes32, decode_hex};
use crate::{Denied, Result};

const DOMAIN: &str = "bunker/public-release";
const WIT: &str = "65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67";
const CORPUS: &str = "f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e";
const LIMITS: [u64; 8] = [262144, 0, 65536, 0, 67108864, 10000000, 1000, 2];
const MAX_PAYLOAD: usize = 8192;
const MAX_SIGNED: u64 = i64::MAX as u64;

impl From<minicbor::decode::Error> for Denied {
    fn from(_: minicbor::decode::Error) -> Self {
        Denied
    }
}

fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(Denied) }
}

pub(super) struct Release {
    owner: [u8; 32],
    pub(super) agent: [u8; 32],
    pub(super) generation: u64,
    pub(super) previous: [u8; 32],
    issued: u64,
    expires: u64,
    canonical: Vec<u8>,
}

impl Release {
    pub(super) fn parse(
        pin: &str,
        network: &str,
        expected_release: &str,
        expected_component: &str,
        payload: &str,
        now: u64,
    ) -> Result<Self> {
        require(
            (1..=63).contains(&network.len())
                && network.as_bytes()[0].is_ascii_lowercase()
                && network
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        )?;
        require((2..=2 * MAX_PAYLOAD).contains(&payload.len()))?;
        let mut bytes = vec![0; payload.len() / 2];
        decode_hex(payload, &mut bytes)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        require(digest == bytes32(expected_release)?)?;
        let owner = bytes32(pin)?;
        let component = bytes32(expected_component)?;

        let mut d = Decoder::new(&bytes);
        require(d.map()? == Some(20))?;
        require(d.u8()? == 1 && d.str()? == DOMAIN)?;
        require(d.u8()? == 2 && d.u64()? == 1)?;
        require(d.u8()? == 3 && d.str()? == network)?;
        require(d.u8()? == 4 && nonzero(&mut d)? == owner)?;
        require(d.u8()? == 5)?;
        let agent = nonzero(&mut d)?;
        require(d.u8()? == 6)?;
        let generation = d.u64()?;
        require((1..=MAX_SIGNED).contains(&generation))?;
        require(d.u8()? == 7)?;
        let previous: &[u8; 32] = d.bytes()?.try_into().map_err(|_| Denied)?;
        require((*previous == [0; 32]) == (generation == 1))?;
        require(d.u8()? == 8)?;
        let plan = nonzero(&mut d)?;
        require(d.u8()? == 9)?;
        let evidence = nonzero(&mut d)?;
        require(d.u8()? == 10 && nonzero(&mut d)? == component)?;
        require(d.u8()? == 11)?;
        let size = d.u64()?;
        require((8..=2_097_152).contains(&size))?;
        let count = size.div_ceil(16_384);
        require(d.u8()? == 12 && d.array()? == Some(count))?;

        // Encode from checked fields and protocol constants. Only the bounded
        // chunk list varies in length. Never allocate from a CBOR length.
        let mut e = Encoder::new(Vec::new());
        e.map(20)?;
        e.u8(1)?.str(DOMAIN)?;
        e.u8(2)?.u8(1)?;
        e.u8(3)?.str(network)?;
        e.u8(4)?.bytes(&owner)?;
        e.u8(5)?.bytes(&agent)?;
        e.u8(6)?.u64(generation)?;
        e.u8(7)?.bytes(previous)?;
        e.u8(8)?.bytes(&plan)?;
        e.u8(9)?.bytes(&evidence)?;
        e.u8(10)?.bytes(&component)?;
        e.u8(11)?.u64(size)?;
        e.u8(12)?.array(count)?;
        for _ in 0..count {
            e.bytes(&nonzero(&mut d)?)?;
        }

        let wit = bytes32(WIT)?;
        let corpus = bytes32(CORPUS)?;
        let route = format!("/{network}/paper-index/1");
        require(d.u8()? == 13 && nonzero(&mut d)? == wit)?;
        require(d.u8()? == 14 && nonzero(&mut d)? == corpus)?;
        require(d.u8()? == 15 && d.str()? == "paper-index")?;
        require(d.u8()? == 16 && d.str()? == route)?;
        require(
            d.u8()? == 17
                && d.array()? == Some(2)
                && d.str()? == "search"
                && d.str()? == "document",
        )?;
        require(d.u8()? == 18 && d.map()? == Some(8))?;
        e.u8(13)?.bytes(&wit)?;
        e.u8(14)?.bytes(&corpus)?;
        e.u8(15)?.str("paper-index")?;
        e.u8(16)?.str(&route)?;
        e.u8(17)?.array(2)?.str("search")?.str("document")?;
        e.u8(18)?.map(8)?;
        for (key, value) in (1u8..).zip(LIMITS) {
            require(d.u8()? == key && d.u64()? == value)?;
            e.u8(key)?.u64(value)?;
        }
        require(d.u8()? == 19)?;
        let issued = d.u64()?;
        require(d.u8()? == 20)?;
        let expires = d.u64()?;
        e.u8(19)?.u64(issued)?;
        e.u8(20)?.u64(expires)?;
        let canonical = e.into_writer();
        require(d.position() == bytes.len() && canonical == bytes)?;
        let release = Self {
            owner,
            agent,
            generation,
            previous: *previous,
            issued,
            expires,
            canonical,
        };
        release.check_time(now)?;
        Ok(release)
    }

    fn check_time(&self, now: u64) -> Result<()> {
        require(
            self.issued > 0
                && self.issued <= now
                && now < self.expires
                && self.expires <= MAX_SIGNED
                && self.expires - self.issued <= 86_400,
        )
    }

    pub(super) fn payload(&self, owner: &[u8; 32], now: u64) -> Result<Vec<u8>> {
        require(owner == &self.owner)?;
        self.check_time(now)?;
        Ok(self.canonical.clone())
    }
}

fn nonzero(d: &mut Decoder<'_>) -> Result<[u8; 32]> {
    let value = d.bytes()?.try_into().map_err(|_| Denied)?;
    require(value != [0; 32])?;
    Ok(value)
}

#[cfg(test)]
mod tests;
