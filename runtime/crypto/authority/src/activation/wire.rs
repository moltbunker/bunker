//! Decode only the expected sequence of definite-length fields. Mirror each
//! primitive into a minimal encoder and compare the complete input at EOF.
//! Never traverse a caller-controlled tree or allocate from a declared count.

use minicbor::{Decoder, Encoder};

use super::{Hash, require};
use crate::{Denied, Result};

pub(crate) struct Wire<'a> {
    decode: Decoder<'a>,
    encode: Encoder<Vec<u8>>,
}

impl<'a> Wire<'a> {
    pub(crate) fn record(raw: &'a [u8], fields: u64, domain: &str) -> Result<Self> {
        let (w, version) = Self::versioned(raw, fields, domain)?;
        require(version == 1)?;
        Ok(w)
    }

    // The launch packet, schedule and WASM release check the version against
    // the expected layout before interpreting the membership arrays.
    pub(crate) fn versioned(raw: &'a [u8], fields: u64, domain: &str) -> Result<(Self, u64)> {
        let mut w = Self {
            decode: Decoder::new(raw),
            encode: Encoder::new(Vec::new()),
        };
        w.map(fields)?;
        require(w.text(1)? == domain)?;
        let version = w.uint(2)?;
        Ok((w, version))
    }

    pub(super) fn map(&mut self, n: u64) -> Result<()> {
        require(self.decode.map()? == Some(n))?;
        self.encode.map(n)?;
        Ok(())
    }

    pub(super) fn key(&mut self, k: u8) -> Result<()> {
        require(self.decode.u8()? == k)?;
        self.encode.u8(k)?;
        Ok(())
    }

    pub(crate) fn array(&mut self, k: u8, n: u64) -> Result<()> {
        self.key(k)?;
        require(self.decode.array()? == Some(n))?;
        self.encode.array(n)?;
        Ok(())
    }

    pub(crate) fn uint(&mut self, k: u8) -> Result<u64> {
        self.key(k)?;
        let value = self.decode.u64()?;
        self.encode.u64(value)?;
        Ok(value)
    }

    pub(crate) fn text(&mut self, k: u8) -> Result<&'a str> {
        self.key(k)?;
        let value = self.decode.str()?;
        self.encode.str(value)?;
        Ok(value)
    }

    pub(crate) fn bytes(&mut self, k: u8) -> Result<&'a [u8]> {
        self.key(k)?;
        let value = self.decode.bytes()?;
        self.encode.bytes(value)?;
        Ok(value)
    }

    pub(crate) fn hash(&mut self, k: u8) -> Result<Hash> {
        let value = self.bytes(k)?.try_into().map_err(|_| Denied)?;
        require(value != [0; 32])?;
        Ok(value)
    }

    pub(super) fn position(&self) -> usize {
        self.decode.position()
    }

    // Used only inside an already counted, bounded array.
    pub(crate) fn hash_item(&mut self) -> Result<Hash> {
        let value: Hash = self.decode.bytes()?.try_into().map_err(|_| Denied)?;
        require(value != [0; 32])?;
        self.encode.bytes(&value)?;
        Ok(value)
    }

    pub(crate) fn texts<const N: usize>(&mut self, k: u8, min: usize) -> Result<Vec<&'a str>> {
        self.key(k)?;
        let count = self.decode.array()?.ok_or(Denied)?;
        require((min as u64..=N as u64).contains(&count))?;
        self.encode.array(count)?;
        let mut items = Vec::with_capacity(N);
        for _ in 0..count {
            let item = self.decode.str()?;
            require(!item.is_empty() && !items.contains(&item))?;
            self.encode.str(item)?;
            items.push(item);
        }
        Ok(items)
    }

    // Read a nonempty array of [slot, peer key, endpoint] triples. The
    // release parser checks ordering and uniqueness across all placements.
    pub(crate) fn spares(&mut self, k: u8) -> Result<Vec<(u64, Hash, &'a str)>> {
        self.key(k)?;
        let count = self.decode.array()?.ok_or(Denied)?;
        require((1..=3).contains(&count))?;
        self.encode.array(count)?;
        let mut items = Vec::with_capacity(3);
        for _ in 0..count {
            require(self.decode.array()? == Some(3))?;
            let slot = self.decode.u64()?;
            self.encode.array(3)?.u64(slot)?;
            let peer = self.hash_item()?;
            let endpoint = self.decode.str()?;
            self.encode.str(endpoint)?;
            items.push((slot, peer, endpoint));
        }
        Ok(items)
    }

    // Only for the already checked, canonical slot map embedded verbatim
    // in the requester proposal. Do not skip or interpret alternate slots.
    pub(super) fn exact_slot(&mut self, slot: &[u8]) -> Result<()> {
        self.key(3)?;
        let start = self.position();
        require(self.decode.input()[start..].starts_with(slot))?;
        self.decode.set_position(start + slot.len());
        self.encode.writer_mut().extend_from_slice(slot);
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<()> {
        require(
            self.decode.position() == self.decode.input().len()
                && self.decode.input() == self.encode.into_writer(),
        )
    }
}
