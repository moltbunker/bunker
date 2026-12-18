//! Historical offers bind at lease acceptance. Newer probes can only retry
//! an exact schedule already committed to the local issuance journal.
//! A lease receipt alone never counts as a retained copy or a ready worker.

use super::schedule::{Member, Placement, limits};
use super::{Hash, NETWORK, Scope, Wire, bytes32, hash, require, verify};
use crate::Result;

fn offer(m: &Member<'_>, signed: &[u8], nonce: Hash, accepted: u64) -> Result<()> {
    let raw = verify(signed, &m.provider, 1024)?;
    let mut w = Wire::record(&raw, 3, "bunker/provider-offer")?;
    w.key(3)?;
    w.map(13)?;
    require(
        w.text(1)? == NETWORK
            && w.hash(2)? == m.provider
            && w.hash(3)? == m.requester
            && w.hash(4)? == nonce,
    )?;
    let issued = w.uint(5)?;
    let expires = w.uint(6)?;
    require(
        issued > 0
            && issued <= accepted
            && accepted < expires
            && expires <= i64::MAX as u64
            && expires - issued <= 15_000,
    )?;
    w.key(7)?;
    w.map(4)?;
    let jobs = w.uint(1)?;
    let memory = w.uint(2)?;
    require(
        jobs <= 256
            && memory <= 1 << 40
            && (m.storage..=1 << 50).contains(&w.uint(3)?)
            && (m.traffic..=1 << 40).contains(&w.uint(4)?),
    )?;
    w.key(8)?;
    w.map(3)?;
    let parallel = limits(&mut w, 1, true)?;
    require(jobs >= parallel && memory / parallel >= m.worker && w.uint(2)? == m.worker)?;
    let seconds = w.uint(3)?;
    require((1..=86400).contains(&seconds) && m.ends - accepted.min(m.starts) <= seconds * 1000)?;
    require(
        w.text(9)? == "moltbunker:runtime/agent@0.1.0"
            && w.text(10)? == "stateless"
            && w.text(11)? == "public"
            && w.text(12)? == "interruptible"
            && w.uint(13)? == 0,
    )?;
    w.finish()
}

fn lease(m: &Member<'_>, proposal: &[u8], receipt: &[u8], launch: u64) -> Result<u64> {
    require(hash(receipt) == m.receipt)?;
    let raw = verify(receipt, &m.provider, 1024)?;
    let mut ack = Wire::record(&raw, 8, "bunker/lease-acceptance")?;
    require(
        ack.text(3)? == NETWORK
            && ack.hash(4)? == m.provider
            && ack.hash(5)? == m.requester
            && ack.text(6)? == m.id
            && ack.hash(7)? == hash(proposal),
    )?;
    let accepted = ack.uint(8)?;
    require(accepted <= launch)?;
    ack.finish()?;

    let raw = verify(proposal, &m.requester, 4096)?;
    let mut request = Wire::record(&raw, 6, "bunker/lease-request")?;
    request.exact_slot(m.slot)?;
    let digest = request.hash(4)?;
    let signed = request.bytes(5)?;
    let nonce = request.hash(6)?;
    request.finish()?;
    require(hash(signed) == digest)?;
    offer(m, signed, nonce, accepted)?;
    Ok(accepted)
}

enum Claim {
    Ready,
    Retained,
}

struct Probe {
    challenge: Hash,
    issued: u64,
    expires: u64,
}

fn probe(
    m: &Member<'_>,
    raw: &[u8],
    kind: Claim,
    scope: &Scope,
    accepted: u64,
    now: u64,
) -> Result<Probe> {
    let (count, domain) = match kind {
        Claim::Ready => (12, "bunker/paper-readiness"),
        Claim::Retained => (14, "bunker/paper-retention"),
    };
    let body = verify(raw, &m.provider, 1024)?;
    let mut w = Wire::record(&body, count, domain)?;
    require(w.hash(3)? == hash(m.slot) && w.hash(4)? == m.receipt && w.hash(5)? == m.endpoint)?;
    let challenge = w.hash(6)?;
    require(w.hash(7)? == m.requester && w.hash(8)? == m.provider && w.hash(9)? == scope.release)?;
    let issued = w.uint(10)?;
    let expires = w.uint(11)?;
    // now < m.ends <= i64::MAX, so this addition fits in u64.
    require(
        accepted.max(m.starts) <= issued
            && issued <= now
            && now < expires
            && expires == (issued + 15_000).min(m.ends),
    )?;
    match kind {
        Claim::Ready => require(w.bytes(12)? == b"p002\np003")?,
        Claim::Retained => require(
            w.hash(12)? == bytes32(scope.component.digest)?
                && w.uint(13)? == scope.component.size
                && w.uint(14)? == m.ends,
        )?,
    }
    w.finish()?;
    Ok(Probe {
        challenge,
        issued,
        expires,
    })
}

pub(super) struct Evidence {
    pub deadline_ms: u64,
    pub retry_only: bool,
}

pub(super) fn check(
    packet: &mut Wire<'_>,
    scope: &Scope,
    placement: &Placement<'_>,
    now: u64,
) -> Result<Evidence> {
    packet.array(5, placement.members.len() as u64)?;
    let mut seen = Vec::with_capacity(5);
    let mut ready = 0;
    let mut evidence = Evidence {
        deadline_ms: placement.sign_before,
        retry_only: false,
    };
    for (index, m) in placement.members.iter().enumerate() {
        packet.map(4)?;
        let proposal = packet.bytes(1)?;
        let receipt = packet.bytes(2)?;
        let readiness = packet.bytes(3)?;
        let retention = packet.bytes(4)?;
        let accepted = lease(m, proposal, receipt, placement.issued)?;
        if index == 3 {
            // D reserves capacity before launch but has no serving or
            // retention vote. Its receipt still requires full verification.
            require(readiness.is_empty() && retention.is_empty())?;
            continue;
        }
        require(retention.is_empty() == (index == 0))?;
        if !readiness.is_empty() {
            ready += 1;
        }
        for (raw, kind) in [(readiness, Claim::Ready), (retention, Claim::Retained)] {
            if raw.is_empty() {
                continue;
            }
            let claim = probe(m, raw, kind, scope, accepted, now)?;
            require(!seen.contains(&claim.challenge))?;
            seen.push(claim.challenge);
            evidence.deadline_ms = evidence.deadline_ms.min(claim.expires);
            evidence.retry_only |= claim.issued > placement.issued;
        }
    }
    require(ready >= 2)?;
    Ok(evidence)
}
