use super::{Hash, MIN_STORAGE, NETWORK, PLAN, Profile, Scope, Wire, bytes32, require};
use crate::Result;

const LIMITS: [u64; 8] = [262144, 0, 65536, 0, 67108864, 10000000, 1000, 2];
const OFFER_MAX: [u64; 8] = [1 << 20, 0, 1 << 20, 0, 64 << 20, 1_000_000_000, 30_000, 64];

// Slots execute the exact release limits. The provider may advertise
// additional capacity, bounded by the public offer profile. Return key 8
// (parallel events) so an offer must cover its entire advertised workload.
pub(super) fn limits(w: &mut Wire<'_>, key: u8, offer: bool) -> Result<u64> {
    w.key(key)?;
    w.map(8)?;
    let mut values = [0; 8];
    for (i, min) in LIMITS.into_iter().enumerate() {
        let max = if offer { OFFER_MAX[i] } else { min };
        values[i] = w.uint(i as u8 + 1)?;
        require((min..=max).contains(&values[i]))?;
    }
    Ok(values[7])
}

pub(super) struct Member<'a> {
    pub slot: &'a [u8],
    pub provider: Hash,
    pub requester: Hash,
    pub id: &'a str,
    job: &'a str,
    pub starts: u64,
    pub ends: u64,
    pub worker: u64,
    pub storage: u64,
    pub traffic: u64,
    pub receipt: Hash,
    pub endpoint: Hash,
}

pub(super) struct Placement<'a> {
    pub members: Vec<Member<'a>>,
    pub issued: u64,
    pub expires: u64,
    pub sign_before: u64,
}

fn token(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

fn member<'a>(
    w: &mut Wire<'a>,
    raw: &'a [u8],
    scope: &Scope,
    deployment: &str,
    ordinal: usize,
) -> Result<Member<'a>> {
    w.map(3)?;
    w.key(1)?;
    let start = w.position();
    w.map(19)?;
    require(w.text(1)? == NETWORK)?;
    let provider = w.hash(2)?;
    let requester = w.hash(3)?;
    require(provider != scope.owner && (provider == requester) == (ordinal == 1))?;
    require(w.hash(4)? == scope.agent && w.hash(5)? == scope.release)?;
    require(w.text(6)? == deployment)?;
    let job = w.text(7)?;
    let id = w.text(8)?;
    // D replaces A in slot one. Only the original A can be the requester.
    let number = if ordinal == 4 { 1 } else { ordinal as u64 };
    require(token(job) && token(id) && w.uint(9)? == number && w.uint(10)? == scope.generation)?;
    let starts = w.uint(11)?;
    let ends = w.uint(12)?;
    require(scope.starts <= starts && starts < ends && ends <= scope.ends)?;
    limits(w, 13, false)?;
    let worker = w.uint(14)?;
    let storage = w.uint(15)?;
    let traffic = w.uint(16)?;
    require(
        (512 << 20..=1 << 39).contains(&worker)
            && (MIN_STORAGE..=1 << 50).contains(&storage)
            && (262144 + 65536 + 337..=1 << 40).contains(&traffic),
    )?;
    require(
        w.text(17)? == "public" && w.uint(18)? == 0 && w.text(19)? == "provider-release-no-charge",
    )?;
    let slot = &raw[start..w.position()];
    Ok(Member {
        slot,
        provider,
        requester,
        job,
        id,
        starts,
        ends,
        worker,
        storage,
        traffic,
        receipt: w.hash(2)?,
        endpoint: w.hash(3)?,
    })
}

pub(super) fn parse<'a>(
    raw: &'a [u8],
    scope: &Scope,
    profile: Profile,
    now: u64,
) -> Result<Placement<'a>> {
    let (mut w, version) = Wire::versioned(raw, 12, "bunker/paper-activation")?;
    require(version == profile as u64)?;
    require(w.text(3)? == NETWORK && w.hash(4)? == scope.owner && w.hash(5)? == scope.agent)?;
    require(
        w.uint(6)? == scope.generation
            && w.hash(7)? == scope.release
            && w.hash(8)? == bytes32(PLAN)?,
    )?;
    let deployment = w.text(9)?;
    require(
        deployment.len() == 36
            && deployment.starts_with("dep-")
            && deployment
                .bytes()
                .skip(4)
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
    )?;
    let count = profile.members();
    w.array(10, count as u64)?;
    let mut members = Vec::with_capacity(count);
    for index in 1..=count {
        let m = member(&mut w, raw, scope, deployment, index)?;
        require(members.iter().all(|other: &Member<'_>| {
            other.requester == m.requester
                && other.provider != m.provider
                && other.id != m.id
                && other.job != m.job
                && other.receipt != m.receipt
                && other.endpoint != m.endpoint
        }))?;
        members.push(m);
    }
    let issued = w.uint(11)?;
    let expires = w.uint(12)?;
    w.finish()?;
    // B and C retain their slots for the full activation. In v2 they are
    // the only sources authorized for early transfer to D. A and D have
    // disjoint half-open serving windows with one exact boundary.
    let covers = |m: &Member<'_>| m.starts <= issued && expires <= m.ends;
    let sign_before = match profile {
        Profile::Fixed => {
            require(members.iter().all(covers))?;
            expires
        }
        Profile::Standby => {
            let a = &members[0];
            let d = &members[3];
            require(
                a.starts <= issued
                    && issued < a.ends
                    && a.ends == d.starts
                    && d.starts < expires
                    && expires <= d.ends
                    && covers(&members[1])
                    && covers(&members[2]),
            )?;
            a.ends
        }
    };
    require(issued <= now && now < sign_before)?;
    Ok(Placement {
        members,
        issued,
        expires,
        sign_before,
    })
}
