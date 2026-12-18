//! Test-only stand-in for the worker's compile answer. It completes the real
//! handshake, then replays an answer that the test supplied as the program:
//! a 4-byte length, a Prepared message body and the raw bytes to send after
//! it. This lets a test make the answer wrong in ways the real worker never
//! would. It is built from source by the test and never packaged.
use std::io::{self, Read, Write};
use std::process::ExitCode;

fn varint(bytes: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_frame(input: &mut impl Read) -> Option<Vec<u8>> {
    let mut size = [0; 4];
    input.read_exact(&mut size).ok()?;
    let mut body = vec![0; u32::from_be_bytes(size) as usize];
    input.read_exact(&mut body).ok()?;
    Some(body)
}

// Frame { major = 1, generation, body field `tag` = message }
fn frame(generation: u64, tag: u8, message: &[u8]) -> Vec<u8> {
    let mut body = vec![0x08, 0x01, 0x10];
    put_varint(&mut body, generation);
    body.push(tag);
    put_varint(&mut body, message.len() as u64);
    body.extend_from_slice(message);
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend(body);
    out
}

fn run() -> Option<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let hello = read_frame(&mut input)?;
    let mut rest = hello.as_slice();
    let (mut generation, mut nonce) = (0, Vec::new());
    while !rest.is_empty() {
        match varint(&mut rest)? {
            0x08 => {
                varint(&mut rest)?;
            }
            0x10 => generation = varint(&mut rest)?,
            0x1a => {
                let size = varint(&mut rest)? as usize;
                let inner = rest.get(..size)?;
                rest = &rest[size..];
                nonce = inner.get(2..)?.to_vec();
            }
            _ => return None,
        }
    }
    let mut ready = vec![0x0a, nonce.len() as u8];
    ready.extend(nonce);
    output.write_all(&frame(generation, 0x22, &ready)).ok()?;
    output.flush().ok()?;
    read_frame(&mut input)?;
    let mut script = Vec::new();
    input.read_to_end(&mut script).ok()?;
    let size = u32::from_be_bytes(script.get(..4)?.try_into().ok()?) as usize;
    let answer = script.get(4..4 + size)?;
    output.write_all(&frame(generation, 0x42, answer)).ok()?;
    output.write_all(&script[4 + size..]).ok()?;
    output.flush().ok()
}

fn main() -> ExitCode {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--stdio"] {
        return ExitCode::FAILURE;
    }
    match run() {
        Some(()) => ExitCode::SUCCESS,
        None => ExitCode::FAILURE,
    }
}
