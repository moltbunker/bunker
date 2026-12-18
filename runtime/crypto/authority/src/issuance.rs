//! Release heads and activation windows. Every vault in a
//! private operator directory shares one serialized history. Each vault's
//! separate marker binds it to that history even after a partial restore.
//! The checksum detects damage. Restoring an older valid set of heads from
//! the same journal, copying a vault into a separately initialized location,
//! or a malicious operator still requires independent rollback protection.
mod files;
#[cfg(test)]
mod tests;

use sha2::{Digest, Sha256};
use std::path::Path;

use crate::{Denied, Result};

type Hash = [u8; 32];
const MAGIC_V2: &[u8; 8] = b"BKRSCH02";
const MAGIC_V3: &[u8; 8] = b"BKRSCH03";
const RECORD_V2: usize = 5 * 32 + 4 * 8;
const RECORD_V3: usize = RECORD_V2 + 1;
const MAX_HEADS: usize = 1024;
// Magic, per-directory ID, records and checksum.
const MAX_BYTES: usize = MAGIC_V3.len() + 32 + RECORD_V3 * MAX_HEADS + 32;

#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Eq, PartialEq))]
pub(super) struct Decision {
    pub owner: Hash,
    pub agent: Hash,
    pub generation: u64,
    pub previous: Hash,
    pub release: Hash,
    pub activation: Hash,
    pub starts_ms: u64,
    pub ends_ms: u64,
    // Post-issue evidence may only recover an exact prior decision.
    pub retry_only: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Release {
    owner: Hash,
    agent: Hash,
    generation: u64,
    previous: Hash,
    release: Hash,
}

impl Release {
    fn subject(&self) -> (Hash, Hash) {
        (self.owner, self.agent)
    }

    fn validate(&self) -> Result<()> {
        if self.owner == [0; 32]
            || self.agent == [0; 32]
            || self.release == [0; 32]
            || self.release == self.previous
            || !(1..=i64::MAX as u64).contains(&self.generation)
            || (self.generation == 1) != (self.previous == [0; 32])
        {
            return Err(Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Window {
    generation: u64,
    activation: Hash,
    starts_ms: u64,
    ends_ms: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Head {
    reviewed: Release,
    // A retirement is final for the current review, independent of the
    // serving window of a previous generation.
    retired: bool,
    // Preserve this through any number of unactivated release generations.
    // The all-zero window means this subject has never served.
    last: Window,
}

impl Head {
    fn validate(&self) -> Result<()> {
        self.reviewed.validate()?;
        let w = self.last;
        if self.retired && w.generation == self.reviewed.generation {
            return Err(Denied);
        }
        if w != Window::default()
            && (w.activation == [0; 32]
                || w.activation == self.reviewed.release
                || w.generation == 0
                || w.generation > self.reviewed.generation
                || w.starts_ms == 0
                || w.starts_ms >= w.ends_ms
                || w.ends_ms > i64::MAX as u64)
        {
            return Err(Denied);
        }
        Ok(())
    }
}

fn encode_journal(id: Hash, heads: &[Head], was_v3: bool) -> Vec<u8> {
    // Upgrade only at first retirement. Until then an interrupted v2 update
    // must still be able to resume with a byte-identical pending file.
    // Never return to v2, even after all retired heads have successors.
    let v3 = was_v3 || heads.iter().any(|h| h.retired);
    let mut bytes = Vec::with_capacity(MAGIC_V3.len() + 32 + heads.len() * RECORD_V3 + 32);
    bytes.extend_from_slice(if v3 { MAGIC_V3 } else { MAGIC_V2 });
    bytes.extend_from_slice(&id);
    for h in heads {
        let r = h.reviewed;
        bytes.extend_from_slice(&r.owner);
        bytes.extend_from_slice(&r.agent);
        bytes.extend_from_slice(&r.generation.to_be_bytes());
        bytes.extend_from_slice(&r.previous);
        bytes.extend_from_slice(&r.release);
        bytes.extend_from_slice(&h.last.generation.to_be_bytes());
        bytes.extend_from_slice(&h.last.activation);
        bytes.extend_from_slice(&h.last.starts_ms.to_be_bytes());
        bytes.extend_from_slice(&h.last.ends_ms.to_be_bytes());
        if v3 {
            bytes.push(u8::from(h.retired));
        }
    }
    bytes.extend_from_slice(&Sha256::digest(&bytes));
    bytes
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (field, rest) = input.split_first_chunk::<N>().ok_or(Denied)?;
    *input = rest;
    Ok(*field)
}

fn decode(id: Hash, bytes: &[u8]) -> Result<Vec<Head>> {
    if bytes.len() > MAX_BYTES || id == [0; 32] {
        return Err(Denied);
    }
    let (body, checksum) = bytes.split_last_chunk::<32>().ok_or(Denied)?;
    if &Sha256::digest(body)[..] != checksum {
        return Err(Denied);
    }
    let (version, mut records) = body.split_first_chunk::<8>().ok_or(Denied)?;
    let size = match version {
        MAGIC_V2 => RECORD_V2,
        MAGIC_V3 => RECORD_V3,
        _ => return Err(Denied),
    };
    if take::<32>(&mut records)? != id
        || !records.len().is_multiple_of(size)
        || records.len() / size > MAX_HEADS
    {
        return Err(Denied);
    }
    let mut heads: Vec<Head> = Vec::with_capacity(records.len() / size);
    while !records.is_empty() {
        let h = Head {
            reviewed: Release {
                owner: take(&mut records)?,
                agent: take(&mut records)?,
                generation: u64::from_be_bytes(take(&mut records)?),
                previous: take(&mut records)?,
                release: take(&mut records)?,
            },
            last: Window {
                generation: u64::from_be_bytes(take(&mut records)?),
                activation: take(&mut records)?,
                starts_ms: u64::from_be_bytes(take(&mut records)?),
                ends_ms: u64::from_be_bytes(take(&mut records)?),
            },
            retired: if version == MAGIC_V3 {
                match take::<1>(&mut records)? {
                    [0] => false,
                    [1] => true,
                    _ => return Err(Denied),
                }
            } else {
                false
            },
        };
        h.validate()?;
        if heads
            .last()
            .is_some_and(|last| last.reviewed.subject() >= h.reviewed.subject())
        {
            return Err(Denied);
        }
        heads.push(h);
    }
    Ok(heads)
}

// A release may be reviewed without ever being activated. A second review
// of the exact current release preserves its prior activation, if any.
fn advance(heads: &mut Vec<Head>, next: Release) -> Result<bool> {
    next.validate()?;
    match heads.binary_search_by_key(&next.subject(), |h| h.reviewed.subject()) {
        Ok(index) => {
            let prior = &mut heads[index];
            if prior.reviewed == next {
                return if prior.retired {
                    Err(Denied)
                } else {
                    Ok(false)
                };
            }
            if next.generation != prior.reviewed.generation + 1
                || next.previous != prior.reviewed.release
                || next.release == prior.last.activation
            {
                return Err(Denied);
            }
            prior.reviewed = next;
            prior.retired = false;
        }
        Err(index) => {
            if next.generation != 1 || heads.len() >= MAX_HEADS {
                return Err(Denied);
            }
            heads.insert(
                index,
                Head {
                    reviewed: next,
                    retired: false,
                    last: Window::default(),
                },
            );
        }
    }
    Ok(true)
}

impl Decision {
    fn head(&self) -> Head {
        Head {
            retired: false,
            reviewed: Release {
                owner: self.owner,
                agent: self.agent,
                generation: self.generation,
                previous: self.previous,
                release: self.release,
            },
            last: Window {
                generation: self.generation,
                activation: self.activation,
                starts_ms: self.starts_ms,
                ends_ms: self.ends_ms,
            },
        }
    }
}

fn activate(heads: &mut [Head], next: Head, retry_only: bool) -> Result<bool> {
    next.validate()?;
    let index = heads
        .binary_search_by_key(&next.reviewed.subject(), |h| h.reviewed.subject())
        .map_err(|_| Denied)?;
    let prior = &mut heads[index];
    if prior.retired
        || next.reviewed != prior.reviewed
        || next.last.generation != prior.reviewed.generation
    {
        return Err(Denied);
    }
    if prior.last == next.last {
        return Ok(false);
    }
    if retry_only
        || prior.last.generation == next.last.generation
        || prior.last.activation == next.last.activation
        || next.last.starts_ms < prior.last.ends_ms
    {
        return Err(Denied);
    }
    prior.last = next.last;
    Ok(true)
}

fn update(
    path: &Path,
    install: bool,
    action: impl FnOnce(&mut Vec<Head>) -> Result<bool>,
) -> Result<()> {
    let mut journal = files::Journal::lock(path, install)?;
    let id = journal.id();
    let raw = journal.read()?;
    let mut heads = match raw.as_deref() {
        Some(bytes) => decode(id, bytes)?,
        None if install => Vec::new(),
        None => return Err(Denied),
    };
    let changed = action(&mut heads)?;
    let was_v3 = raw
        .as_ref()
        .is_some_and(|bytes| bytes.starts_with(MAGIC_V3));
    let expected = encode_journal(id, &heads, was_v3);
    if changed || raw.is_none() {
        journal.replace(&expected)?;
    }
    journal.sync(&expected)
}

// Only init may create a journal or attach a marker to an absent vault.
// The caller must complete this barrier before installing that vault.
pub(super) fn initialize(vault_path: &Path) -> Result<()> {
    update(vault_path, true, |_| Ok(false))
}

pub(super) fn review(
    vault_path: &Path,
    owner: Hash,
    agent: Hash,
    generation: u64,
    previous: Hash,
    release: Hash,
) -> Result<()> {
    let next = Release {
        owner,
        agent,
        generation,
        previous,
        release,
    };
    update(vault_path, false, |heads| advance(heads, next))
}

// Only an exact current decision may be retried. Never disclose a signature
// before the full durability barrier has completed, including on retry.
pub(super) fn commit(vault_path: &Path, decision: &Decision) -> Result<()> {
    update(vault_path, false, |heads| {
        activate(heads, decision.head(), decision.retry_only)
    })
}

// A binding can only name the latest reviewed release and its own committed
// activation. A subsequent review can retain a previous generation's window.
pub(super) fn check_https(
    vault_path: &Path,
    owner: Hash,
    agent: Hash,
    release: Hash,
    activation: Hash,
    now_ms: u64,
    expires_ms: u64,
) -> Result<()> {
    update(vault_path, false, |heads| {
        let index = heads
            .binary_search_by_key(&(owner, agent), |h| h.reviewed.subject())
            .map_err(|_| Denied)?;
        let head = &heads[index];
        if head.retired
            || head.reviewed.release != release
            || head.last.generation != head.reviewed.generation
            || head.last.activation != activation
            || now_ms < head.last.starts_ms
            || now_ms >= expires_ms
            || expires_ms > head.last.ends_ms
        {
            return Err(Denied);
        }
        Ok(false)
    })
}

// Only an unactivated, exact current review can be retired. Even an expired
// activation forbids retirement. A retry repeats the full durability barrier.
pub(super) fn retire(
    vault_path: &Path,
    owner: Hash,
    agent: Hash,
    generation: u64,
    release: Hash,
) -> Result<()> {
    update(vault_path, false, |heads| {
        let index = heads
            .binary_search_by_key(&(owner, agent), |h| h.reviewed.subject())
            .map_err(|_| Denied)?;
        let head = &mut heads[index];
        if generation != head.reviewed.generation
            || release != head.reviewed.release
            || head.last.generation == generation
        {
            return Err(Denied);
        }
        let changed = !head.retired;
        head.retired = true;
        Ok(changed)
    })
}
