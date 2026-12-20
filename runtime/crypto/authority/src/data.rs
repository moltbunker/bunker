//! Each agent's data key. It comes from the recovery kit, so only a vault
//! with a kit has one and the kit brings every one back. The owner signs a
//! record with the public half and the nodes that may hold the private half,
//! if any. See protocol/agent-data.md.

use ed25519_dalek::SigningKey;
use minicbor::Encoder;
use sha2::{Digest, Sha256};

use crate::approval::{bytes32, decode_hex, sign_payload, valid_network};
use crate::recovery::check_recipient;
use crate::{Denied, Result, hpke, kit};

const DOMAIN: &str = "bunker/agent-data";
const WRAP_INFO: &[u8] = b"bunker/agent-data/key/v1\0";
const MAX_HOLDERS: usize = 4;
const MAX_INFO: usize = 128;
// A request is signed soon after it is made, or not at all.
const FRESH: u64 = 300;
const MAX_SIGNED: u64 = i64::MAX as u64;

fn number(text: &str) -> Result<u64> {
    if !(1..=19).contains(&text.len())
        || text.starts_with('0')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Denied);
    }
    let value = text.parse().map_err(|_| Denied)?;
    if value > MAX_SIGNED {
        return Err(Denied);
    }
    Ok(value)
}

// Both keys of a kit, checked against the owner key the request names.
fn keys(
    entropy: &kit::Entropy,
    owner: &[u8; 32],
    agent: &[u8; 32],
    epoch: u64,
) -> Result<(SigningKey, zeroize::Zeroizing<[u8; 32]>)> {
    let key = SigningKey::from_bytes(&*kit::owner(entropy)?);
    if key.verifying_key().as_bytes() != owner {
        return Err(Denied);
    }
    Ok((key, kit::agent(entropy, agent, epoch)?))
}

/// The record for one agent and epoch, and who may hold its private half.
pub(crate) struct Grant<'a> {
    owner: [u8; 32],
    network: &'a str,
    agent: [u8; 32],
    epoch: u64,
    issued: u64,
    holders: Vec<[u8; 32]>,
}

impl<'a> Grant<'a> {
    /// `holders` is `-` for none, or up to four X25519 keys in rising order.
    pub(crate) fn parse(
        pin: &str,
        network: &'a str,
        agent: &str,
        epoch: &str,
        issued: &str,
        holders: &str,
        now: u64,
    ) -> Result<Self> {
        let mut list = Vec::new();
        if holders != "-" {
            if !holders.len().is_multiple_of(64)
                || !(1..=MAX_HOLDERS).contains(&(holders.len() / 64))
            {
                return Err(Denied);
            }
            let mut previous = [0; 32];
            for at in (0..holders.len()).step_by(64) {
                let holder = bytes32(holders.get(at..at + 64).ok_or(Denied)?)?;
                check_recipient(holder)?;
                if previous >= holder {
                    return Err(Denied);
                }
                list.push(holder);
                previous = holder;
            }
        }
        let request = Self {
            owner: bytes32(pin)?,
            network,
            agent: bytes32(agent)?,
            epoch: number(epoch)?,
            issued: number(issued)?,
            holders: list,
        };
        if !valid_network(network) || request.owner == [0; 32] || request.agent == [0; 32] {
            return Err(Denied);
        }
        request.check_time(now)?;
        Ok(request)
    }

    // Display only fields that parse has checked and normalized. The owner
    // daemon must still match each box to its signed hosting list.
    pub(crate) fn review(&self, fd: rustix::fd::BorrowedFd<'_>) -> Result<()> {
        let (title, warning) = if self.holders.is_empty() {
            (
                "Stop sharing this agent's data key",
                "New data will use a new key. This cannot take back data or keys a node already copied.",
            )
        } else {
            (
                "Share this agent's data key",
                "This agent can open its own data while you're away. The people running its node could see it.",
            )
        };
        crate::terminal::tell(
            fd,
            &format!(
                "\n{title}\nOwner  {}\nAgent  {}\nNetwork  {}\nEpoch  {}\nNode boxes  {}\n{warning}\nPress Ctrl-C to cancel.\n",
                crate::hex(&self.owner),
                crate::hex(&self.agent),
                self.network,
                self.epoch,
                self.holders.len()
            ),
        )?;
        for holder in &self.holders {
            crate::terminal::tell(fd, &format!("  {}\n", crate::hex(holder)))?;
        }
        Ok(())
    }

    fn check_time(&self, now: u64) -> Result<()> {
        if self.issued > now || now - self.issued > FRESH {
            return Err(Denied);
        }
        Ok(())
    }

    fn payload(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        let mut p = Encoder::new(Vec::new());
        p.map(9)?;
        p.u8(1)?.str(DOMAIN)?;
        p.u8(2)?.u8(1)?;
        p.u8(3)?.str(self.network)?;
        p.u8(4)?.bytes(&self.owner)?;
        p.u8(5)?.bytes(&self.agent)?;
        p.u8(6)?.u64(self.epoch)?;
        p.u8(7)?.bytes(key)?;
        p.u8(8)?.array(self.holders.len() as u64)?;
        for holder in &self.holders {
            p.bytes(holder)?;
        }
        p.u8(9)?.u64(self.issued)?;
        Ok(p.into_writer())
    }

    /// The signed record, then one wrapped copy of the private half for each
    /// holder, in the order of the record.
    pub(crate) fn issue(self, entropy: &kit::Entropy, now: fn() -> Result<u64>) -> Result<Vec<u8>> {
        let (signer, secret) = keys(entropy, &self.owner, &self.agent, self.epoch)?;
        let public = hpke::public(&secret);
        check_recipient(public)?;
        // A holder is a node's own encryption key: never this agent's key,
        // and never the owner's signing key in either form.
        let converted = signer.verifying_key().to_montgomery().to_bytes();
        if self
            .holders
            .iter()
            .any(|h| *h == public || *h == self.owner || *h == converted)
        {
            return Err(Denied);
        }
        let payload = self.payload(&public)?;
        self.check_time(now()?)?;
        let signed = sign_payload(&signer, &payload)?;
        drop(signer);
        let digest = Sha256::digest(&payload);
        let mut out = Encoder::new(Vec::new());
        out.array(2)?.bytes(&signed)?;
        out.array(self.holders.len() as u64)?;
        for holder in &self.holders {
            let info = [WRAP_INFO, &digest[..], &holder[..]].concat();
            out.bytes(&hpke::seal(holder, &info, &secret)?)?;
        }
        self.check_time(now()?)?;
        Ok(out.into_writer())
    }
}

/// One key that was sealed to an agent's data key, for the owner to open.
pub(crate) struct Opening {
    owner: [u8; 32],
    agent: [u8; 32],
    epoch: u64,
    info: Vec<u8>,
    wrap: [u8; hpke::WRAP],
}

impl Opening {
    pub(crate) fn parse(
        pin: &str,
        agent: &str,
        epoch: &str,
        info: &str,
        wrap: &str,
    ) -> Result<Self> {
        if !info.len().is_multiple_of(2) || !(1..=MAX_INFO).contains(&(info.len() / 2)) {
            return Err(Denied);
        }
        let mut request = Self {
            owner: bytes32(pin)?,
            agent: bytes32(agent)?,
            epoch: number(epoch)?,
            info: vec![0; info.len() / 2],
            wrap: [0; hpke::WRAP],
        };
        decode_hex(info, &mut request.info)?;
        decode_hex(wrap, &mut request.wrap)?;
        if request.owner == [0; 32] || request.agent == [0; 32] {
            return Err(Denied);
        }
        Ok(request)
    }

    pub(crate) fn open(self, entropy: &kit::Entropy) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let (signer, secret) = keys(entropy, &self.owner, &self.agent, self.epoch)?;
        drop(signer);
        hpke::open(&secret, &self.info, &self.wrap)
    }
}

#[cfg(test)]
mod tests {
    use minicbor::Decoder;

    use super::*;
    use crate::approval;

    const AGENT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    // The kit of sixteen 0x7f bytes, whose owner seed is a known answer.
    const KIT: [u8; 16] = [0x7f; 16];

    fn pin() -> String {
        let key = SigningKey::from_bytes(&kit::owner(&KIT).unwrap());
        crate::hex(key.verifying_key().as_bytes())
    }

    fn fixed() -> Result<u64> {
        Ok(1_800_000_000)
    }

    fn holder(seed: u8) -> ([u8; 32], [u8; 32]) {
        ([seed; 32], hpke::public(&[seed; 32]))
    }

    #[test]
    fn a_record_names_the_key_and_only_its_holders_get_it() {
        let (mut a, mut b) = (holder(3), holder(4));
        if a.1 > b.1 {
            core::mem::swap(&mut a, &mut b);
        }
        let holders = crate::hex(&a.1) + &crate::hex(&b.1);
        let entropy = kit::Entropy::new(KIT);
        let grant = Grant::parse(
            &pin(),
            "wasm",
            AGENT,
            "2",
            "1800000000",
            &holders,
            fixed().unwrap(),
        )
        .unwrap();
        let reply = grant.issue(&entropy, fixed).unwrap();

        let mut d = Decoder::new(&reply);
        assert_eq!(d.array().unwrap(), Some(2));
        let signed = d.bytes().unwrap();
        let owner = approval::bytes32(&pin()).unwrap();
        let payload = approval::verify(signed, &owner, 512).unwrap();
        let secret = kit::agent(&KIT, &approval::bytes32(AGENT).unwrap(), 2).unwrap();
        let mut p = Decoder::new(&payload);
        assert_eq!(p.map().unwrap(), Some(9));
        assert_eq!((p.u8().unwrap(), p.str().unwrap()), (1, DOMAIN));
        assert_eq!((p.u8().unwrap(), p.u8().unwrap()), (2, 1));
        assert_eq!((p.u8().unwrap(), p.str().unwrap()), (3, "wasm"));
        assert_eq!((p.u8().unwrap(), p.bytes().unwrap()), (4, &owner[..]));
        assert_eq!(p.u8().unwrap(), 5);
        p.skip().unwrap();
        assert_eq!((p.u8().unwrap(), p.u64().unwrap()), (6, 2));
        assert_eq!(
            (p.u8().unwrap(), p.bytes().unwrap()),
            (7, &hpke::public(&secret)[..])
        );
        assert_eq!((p.u8().unwrap(), p.array().unwrap()), (8, Some(2)));

        assert_eq!(d.array().unwrap(), Some(2));
        let digest = Sha256::digest(&payload);
        for (private, public) in [a, b] {
            let wrap: [u8; hpke::WRAP] = d.bytes().unwrap().try_into().unwrap();
            let info = [WRAP_INFO, &digest[..], &public[..]].concat();
            assert_eq!(*hpke::open(&private, &info, &wrap).unwrap(), *secret);
            // Not for another node, and not under another record.
            assert!(hpke::open(&[5; 32], &info, &wrap).is_err());
            assert!(
                hpke::open(
                    &private,
                    &[WRAP_INFO, &[0; 32], &public[..]].concat(),
                    &wrap
                )
                .is_err()
            );
        }
        assert_eq!(d.position(), reply.len());
    }

    #[test]
    fn each_agent_and_epoch_has_its_own_key() {
        let agent = approval::bytes32(AGENT).unwrap();
        let first = kit::agent(&KIT, &agent, 1).unwrap();
        assert_ne!(*first, *kit::agent(&KIT, &agent, 2).unwrap());
        assert_ne!(*first, *kit::agent(&KIT, &[0x22; 32], 1).unwrap());
        assert_ne!(*first, *kit::agent(&[0; 16], &agent, 1).unwrap());
        assert_eq!(*first, *kit::agent(&KIT, &agent, 1).unwrap());
        assert_ne!(*first, *kit::owner(&KIT).unwrap());
    }

    #[test]
    fn requests_that_are_stale_misordered_or_name_a_signing_key_are_refused() {
        let now = fixed().unwrap();
        let (_, a) = holder(3);
        let (_, b) = holder(4);
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        let parse = |issued: &str, holders: &str| {
            Grant::parse(&pin(), "wasm", AGENT, "1", issued, holders, now)
        };
        assert!(parse("1800000000", "-").is_ok());
        assert!(parse("1799999700", "-").is_ok());
        for issued in ["1799999699", "1800000001", "01800000000", ""] {
            assert!(parse(issued, "-").is_err(), "{issued}");
        }
        // The same key with its unused top bit set, and a point of low order.
        let mut alias = low;
        alias[31] |= 0x80;
        let (low, high) = (crate::hex(&low), crate::hex(&high));
        assert!(parse("1800000000", &(low.clone() + &high)).is_ok());
        for holders in [
            high.clone() + &low,
            low.clone() + &low,
            String::new(),
            low[..62].to_string(),
            low.repeat(5),
            "00".repeat(32),
            low.to_uppercase(),
            crate::hex(&alias),
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800".into(),
        ] {
            assert!(parse("1800000000", &holders).is_err(), "{holders}");
        }
        for (network, agent, epoch) in [
            ("", AGENT, "1"),
            ("wasm", &"00".repeat(32)[..], "1"),
            ("wasm", AGENT, "0"),
            ("wasm", AGENT, "9223372036854775808"),
        ] {
            assert!(Grant::parse(&pin(), network, agent, epoch, "1800000000", "-", now).is_err());
        }

        // The agent's own key, and the owner's signing key as an encryption
        // key, are never holders. Another owner's pin is refused.
        let entropy = kit::Entropy::new(KIT);
        let own = hpke::public(&kit::agent(&KIT, &approval::bytes32(AGENT).unwrap(), 1).unwrap());
        let signer = SigningKey::from_bytes(&kit::owner(&KIT).unwrap());
        for key in [own, signer.verifying_key().to_montgomery().to_bytes()] {
            let grant = parse("1800000000", &crate::hex(&key)).unwrap();
            assert!(grant.issue(&entropy, fixed).is_err());
        }
        let other =
            Grant::parse(&"22".repeat(32), "wasm", AGENT, "1", "1800000000", "-", now).unwrap();
        assert!(other.issue(&entropy, fixed).is_err());
        // The clock moved on while the vault was being opened.
        let late = parse("1800000000", "-").unwrap();
        assert!(late.issue(&entropy, || Ok(1_800_000_301)).is_err());
    }

    // About half of all owner keys, as written, are also canonical X25519
    // keys, unlike the 0x7f kit's. Such a key is refused as a holder too.
    #[test]
    fn the_owner_key_as_written_is_never_a_holder() {
        let (kit, owner) = (0u8..=255)
            .map(|b| {
                let key = SigningKey::from_bytes(&kit::owner(&[b; 16]).unwrap());
                ([b; 16], key.verifying_key().to_bytes())
            })
            .find(|(_, owner)| check_recipient(*owner).is_ok())
            .unwrap();
        let owner = crate::hex(&owner);
        let grant = Grant::parse(
            &owner,
            "wasm",
            AGENT,
            "1",
            "1800000000",
            &owner,
            1_800_000_000,
        );
        assert!(
            grant
                .unwrap()
                .issue(&kit::Entropy::new(kit), fixed)
                .is_err()
        );
    }

    #[test]
    fn the_owner_opens_what_was_sealed_to_an_agent() {
        let entropy = kit::Entropy::new(KIT);
        let agent = approval::bytes32(AGENT).unwrap();
        let public = hpke::public(&kit::agent(&KIT, &agent, 1).unwrap());
        let wrap = crate::hex(&hpke::seal(&public, b"item", &[6; 32]).unwrap());
        let open = |agent: &str, epoch: &str, info: &str| {
            Opening::parse(&pin(), agent, epoch, info, &wrap).and_then(|o| o.open(&entropy))
        };
        assert_eq!(*open(AGENT, "1", "6974656d").unwrap(), [6; 32]);
        assert!(open(AGENT, "2", "6974656d").is_err());
        assert!(open(&"22".repeat(32), "1", "6974656d").is_err());
        assert!(open(AGENT, "1", "6974656e").is_err());
        assert!(open(AGENT, "1", "").is_err());
        assert!(open(AGENT, "1", &"00".repeat(129)).is_err());
    }
}
