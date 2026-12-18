//! Short-lived HTTPS approval for the two public paper-index routes.

use std::path::Path;

use ed25519_dalek::SigningKey;
use minicbor::Encoder;

use super::{bytes32, sign_payload};
use crate::{Denied, Result, issuance, now_ms};

pub(crate) struct Binding<'a> {
    owner: [u8; 32],
    agent: [u8; 32],
    release: [u8; 32],
    activation: [u8; 32],
    host: &'a str,
    expires_ms: u64,
}

fn valid_host(host: &str) -> bool {
    fn label(s: &str) -> bool {
        (1..=63).contains(&s.len())
            && !s.starts_with('-')
            && !s.ends_with('-')
            && !s.starts_with("xn--")
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }

    let mut parts = host.split('.');
    parts.next().is_some_and(label)
        && parts.next().is_some_and(label)
        && parts.next().is_some_and(|tld| {
            (2..=63).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_lowercase())
        })
        && parts.next().is_none()
}

impl<'a> Binding<'a> {
    pub(crate) fn parse(
        pin: &str,
        agent: &str,
        release: &str,
        activation: &str,
        host: &'a str,
        expiry: &str,
        now: u64,
    ) -> Result<Self> {
        if !valid_host(host)
            || !(1..=19).contains(&expiry.len())
            || expiry.starts_with('0')
            || !expiry.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Denied);
        }
        let request = Self {
            owner: bytes32(pin)?,
            agent: bytes32(agent)?,
            release: bytes32(release)?,
            activation: bytes32(activation)?,
            host,
            expires_ms: expiry.parse().map_err(|_| Denied)?,
        };
        if request.owner == [0; 32]
            || request.agent == [0; 32]
            || request.release == [0; 32]
            || request.activation == [0; 32]
            || request.release == request.activation
        {
            return Err(Denied);
        }
        request.check_time(now)?;
        Ok(request)
    }

    fn check_time(&self, now: u64) -> Result<()> {
        if self.expires_ms > i64::MAX as u64
            || !(1..=900_000).contains(&self.expires_ms.saturating_sub(now))
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn payload(&self) -> Result<Vec<u8>> {
        let mut p = Encoder::new(Vec::new());
        p.map(10)?;
        p.u8(1)?.str("bunker/https-binding")?;
        p.u8(2)?.u8(1)?;
        p.u8(3)?.str("research")?;
        p.u8(4)?.bytes(&self.owner)?;
        p.u8(5)?.bytes(&self.agent)?;
        p.u8(6)?.bytes(&self.release)?;
        p.u8(7)?.bytes(&self.activation)?;
        p.u8(8)?.str(self.host)?;
        p.u8(9)?.u64(self.expires_ms)?;
        p.u8(10)?.array(2)?.str("search")?.str("document")?;
        Ok(p.into_writer())
    }

    pub(crate) fn issue(self, path: &Path, key: SigningKey) -> Result<Vec<u8>> {
        if key.verifying_key().as_bytes() != &self.owner {
            return Err(Denied);
        }
        let signed_at = now_ms()?;
        self.check_time(signed_at)?;
        let signed = sign_payload(&key, &self.payload()?)?;
        drop(key);
        // As with activation, discard the key before journal I/O and withhold
        // the signature until the locked head and final clock check succeed.
        issuance::check_https(
            path,
            self.owner,
            self.agent,
            self.release,
            self.activation,
            signed_at,
            self.expires_ms,
        )?;
        let finished = now_ms()?;
        if finished < signed_at || finished >= self.expires_ms {
            return Err(Denied);
        }
        Ok(signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_dns_name() {
        let longest = "a".repeat(63);
        let too_long = "a".repeat(64);
        assert!(valid_host("paper-1.3x.test"));
        assert!(valid_host(&format!("{longest}.{longest}.{longest}")));
        for bad in [
            "a.test",
            "a..test",
            "x.a.b.test",
            "x.a.test.",
            "-a.b.test",
            "a.b-.test",
            "x.b.t",
            "a.b.123",
            "a.b.te-st",
            "a.b.test:443",
            "*.b.test",
            "X.b.test",
            "x.é.test",
            "xn--a.b.test",
            "x.xn--b.test",
            &format!("{too_long}.a.test"),
            &format!("a.x.{too_long}"),
        ] {
            assert!(!valid_host(bad));
        }
    }

    #[test]
    fn bounded_decimal_expiry_and_exact_pins() {
        let parse = |pin: &str, activation: &str, expiry: &str| {
            Binding::parse(
                pin,
                &"02".repeat(32),
                &"03".repeat(32),
                activation,
                "papers.apps.test",
                expiry,
                100,
            )
        };
        let pin = "01".repeat(32);
        let activation = "04".repeat(32);
        let req = parse(&pin, &activation, "900100").unwrap();
        assert!(req.check_time(99).is_err());
        assert!(req.check_time(900099).is_ok());
        assert!(req.check_time(900100).is_err());
        for bad in ["100", "99", "900101", "+101", "0101", "101 ", ""] {
            assert!(parse(&pin, &activation, bad).is_err());
        }
        for bad in ["00".repeat(32), "AB".repeat(32), "01".repeat(31)] {
            assert!(parse(&bad, &activation, "101").is_err());
        }
        assert!(parse(&pin, &"03".repeat(32), "101").is_err());
    }
}
