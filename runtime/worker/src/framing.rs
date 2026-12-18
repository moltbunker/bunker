//! Bounded framing for the dedicated daemon–worker channel.
//! Wire v1 accepts only the field order and shortest encodings produced by
//! the pinned Go and Rust encoders. These bytes are never signed.

use std::io::{self, ErrorKind, Read, Write};

use prost::{
    Message,
    encoding::{WireType, decode_key, decode_varint},
};

use super::schema::Frame;

pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

fn check_size(size: usize) -> io::Result<()> {
    if (1..=MAX_FRAME_BYTES).contains(&size) {
        Ok(())
    } else {
        Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid worker frame length",
        ))
    }
}

// The only repeated field in v1 is in Result. Do not let a wrong-direction
// message turn a few MiB of empty effects into millions of allocations. Check
// that the entire body is exactly one Hello, Invoke or Prepare before Prost
// decodes it.
fn check_envelope(mut bytes: &[u8]) -> io::Result<()> {
    let bad = |_| super::malformed();
    for tag in [1, 2] {
        if decode_key(&mut bytes).map_err(bad)? != (tag, WireType::Varint) {
            return Err(super::malformed());
        }
        decode_varint(&mut bytes).map_err(bad)?;
    }
    if !matches!(
        decode_key(&mut bytes).map_err(bad)?,
        (3 | 5 | 7, WireType::LengthDelimited)
    ) || decode_varint(&mut bytes).map_err(bad)? != bytes.len() as u64
    {
        return Err(super::malformed());
    }
    Ok(())
}

/// Read exactly one bounded frame. Discard the connection on any error.
pub fn read_frame(source: &mut impl Read, max_bytes: usize) -> io::Result<Frame> {
    let mut prefix = [0; 4];
    source.read_exact(&mut prefix)?;
    let size = u32::from_be_bytes(prefix) as usize;
    check_size(size)?;
    if size > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "worker frame too large for stage",
        ));
    }
    let mut payload = vec![0; size];
    source.read_exact(&mut payload)?;
    check_envelope(&payload)?;
    let message = Frame::decode(payload.as_slice())
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid worker message"))?;
    // Prost discards unknown fields. Comparing the complete nested encoding also
    // rejects silently merged fields and ambiguous duplicate singular values.
    if message.encode_to_vec() != payload {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "noncanonical worker message",
        ));
    }
    Ok(message)
}

/// Reject oversized messages before writing even a partial header.
pub fn write_frame(sink: &mut impl Write, message: &Frame) -> io::Result<()> {
    let size = message.encoded_len();
    check_size(size)?;
    sink.write_all(&(size as u32).to_be_bytes())?;
    sink.write_all(&message.encode_to_vec())?;
    sink.flush()
}
