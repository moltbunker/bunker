//! Test-only stand-in for a worker on a machine too busy to keep up. Built
//! with `--cfg late` it answers the handshake after 5.5 seconds. It then
//! takes the whole request and never answers. A request that carries the
//! bytes "use-memory" makes it touch 600 MiB first. It is built from source
//! by the test and never packaged.
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::thread::sleep;
use std::time::Duration;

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
    if cfg!(late) {
        sleep(Duration::from_millis(5500));
    }
    let mut ready = vec![0x0a, nonce.len() as u8];
    ready.extend(nonce);
    output.write_all(&frame(generation, 0x22, &ready)).ok()?;
    output.flush().ok()?;
    let call = read_frame(&mut input)?;
    let mut tail = Vec::new();
    input.read_to_end(&mut tail).ok()?;
    let mut held = Vec::new();
    if call.windows(10).any(|w| w == b"use-memory") {
        held = vec![0u8; 600 << 20];
        for (i, page) in held.chunks_mut(4096).enumerate() {
            page[0] = i as u8 | 1;
        }
    }
    black_box(&held);
    sleep(Duration::from_secs(60));
    black_box(held);
    Some(())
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
