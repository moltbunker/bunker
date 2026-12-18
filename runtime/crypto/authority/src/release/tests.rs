#[path = "../../tests/support/mod.rs"]
mod support;

use super::*;
use crate::{approval::Request, hex};
use ed25519_dalek::{Signature, SigningKey};
use support::fixture;

const NOW: u64 = 1_800_000_000;
const NETWORK: &str = "test-net";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn owner() -> [u8; 32] {
    key().verifying_key().to_bytes()
}

fn sample() -> Vec<u8> {
    fixture(&owner(), NETWORK, 16385, NOW, NOW + 86400)
}

fn parse(data: &[u8], network: &str, now: u64) -> Result<Release> {
    // Re-pin every malformed sample. A rejection must survive a matching hash.
    Release::parse(
        &hex(&owner()),
        network,
        &hex(&Sha256::digest(data)),
        &"ab".repeat(32),
        &hex(data),
        now,
    )
}

// Only walk a known test fixture, then splice a single encoded CBOR value.
fn replace(data: &[u8], key: u8, value: &[u8]) -> Vec<u8> {
    let mut d = Decoder::new(data);
    for _ in 0..d.map().unwrap().unwrap() {
        let k = d.u8().unwrap();
        let start = d.position();
        d.skip().unwrap();
        if k == key {
            return [&data[..start], value, &data[d.position()..]].concat();
        }
    }
    panic!("missing fixture key");
}

#[test]
fn signs_only_the_exact_reviewed_release_and_rechecks_after_unlock() {
    let bytes = sample();
    let request = Request::Release(parse(&bytes, NETWORK, NOW).unwrap());
    assert!(
        request
            .sign(&SigningKey::from_bytes(&[2; 32]), NOW)
            .is_err()
    );
    assert!(request.sign(&key(), NOW - 1).is_err());
    assert!(request.sign(&key(), NOW + 86400).is_err());
    let envelope = request.sign(&key(), NOW + 86399).unwrap();
    let mut d = Decoder::new(&envelope);
    assert_eq!(d.array().unwrap(), Some(4));
    let protected = d.bytes().unwrap();
    assert_eq!(protected, [0xa1, 0x01, 0x32]);
    assert_eq!(d.map().unwrap(), Some(0));
    assert_eq!(d.bytes().unwrap(), bytes);
    let signature = Signature::try_from(d.bytes().unwrap()).unwrap();
    assert_eq!(d.position(), envelope.len());
    let mut input = Encoder::new(Vec::new());
    input
        .array(4)
        .unwrap()
        .str("Signature1")
        .unwrap()
        .bytes(protected)
        .unwrap()
        .bytes(&[])
        .unwrap()
        .bytes(&bytes)
        .unwrap();
    key()
        .verifying_key()
        .verify_strict(&input.into_writer(), &signature)
        .unwrap();
}

#[test]
fn requires_independent_pins_and_lowercase_bounded_hex() {
    let data = sample();
    let valid = [
        hex(&owner()),
        NETWORK.to_string(),
        hex(&Sha256::digest(&data)),
        "ab".repeat(32),
        hex(&data),
    ];
    let check = |args: &[String; 5]| {
        let [pin, network, digest, component, payload] = args;
        Release::parse(pin, network, digest, component, payload, NOW)
    };
    for i in 0..valid.len() {
        let mut args = valid.clone();
        for bad in [
            "".into(),
            "ff".repeat(32),
            valid[i].to_uppercase(),
            "abé".into(),
        ] {
            args[i] = bad;
            assert!(check(&args).is_err());
        }
    }
    let mut args = valid;
    args[4].push('a');
    assert!(check(&args).is_err());
    assert!(parse(&[0; MAX_PAYLOAD + 1], NETWORK, NOW).is_err());
    assert!(parse(&data, "other", NOW).is_err());
    for net in [
        "",
        "3net",
        "-net",
        "X",
        "net.x",
        "a_b",
        "a\n",
        &"x".repeat(64),
    ] {
        let bytes = fixture(&owner(), net, 8, NOW, NOW + 1);
        assert!(parse(&bytes, net, NOW).is_err());
    }
}

#[test]
fn bounds_sizes_chunk_counts_generations_and_time() {
    for size in [8, 16384, 16385, 2_097_152] {
        let net = "a".repeat(63);
        let data = fixture(&owner(), &net, size, NOW, NOW + 1);
        assert!(parse(&data, &net, NOW).is_ok());
    }
    for size in [0, 7, 2_097_153] {
        let data = fixture(&owner(), NETWORK, size, NOW, NOW + 1);
        assert!(parse(&data, NETWORK, NOW).is_err());
    }
    for (issued, expires, now) in [
        (0, 2, 1),
        (NOW + 1, NOW + 2, NOW),
        (NOW, NOW, NOW),
        (NOW, NOW - 1, NOW),
        (NOW, NOW + 1, NOW + 1),
        (NOW, NOW + 86401, NOW),
        (MAX_SIGNED, MAX_SIGNED + 1, MAX_SIGNED),
    ] {
        let data = fixture(&owner(), NETWORK, 8, issued, expires);
        assert!(parse(&data, NETWORK, now).is_err());
    }
    let data = sample();
    let mut previous = vec![0x58, 0x20];
    previous.extend([1; 32]);
    let linked = replace(&data, 7, &previous);
    assert!(parse(&linked, NETWORK, NOW).is_err());
    assert!(parse(&replace(&linked, 6, &[2]), NETWORK, NOW).is_ok());
    let mut overflow = vec![0x1b];
    overflow.extend((MAX_SIGNED + 1).to_be_bytes());
    assert!(parse(&replace(&linked, 6, &overflow), NETWORK, NOW).is_err());
}

#[test]
fn rejects_malformed_noncanonical_or_changed_profiles() {
    let data = sample();
    let reject = |bytes: &[u8]| assert!(parse(bytes, NETWORK, NOW).is_err());
    reject(&data[..data.len() - 1]);
    reject(&[data.as_slice(), &[0]].concat());
    reject(&[&[0xbf][..], &data[1..], &[0xff]].concat());
    reject(&[&[0xb8, 20][..], &data[1..]].concat());
    reject(&[&[0xb4, 2][..], &data[2..]].concat());
    reject(&replace(&data, 2, &[0x18, 1]));
    reject(&replace(&data, 6, &[0]));
    reject(&replace(&data, 6, &[2]));
    reject(&replace(&data, 11, &[8]));
    reject(&replace(
        &data,
        12,
        &[0x9b, 255, 255, 255, 255, 255, 255, 255, 255],
    ));
    let mut zero = vec![0x58, 0x20];
    zero.extend([0; 32]);
    for field in [4, 5, 8, 9, 10, 13, 14] {
        reject(&replace(&data, field, &zero));
    }
    reject(&replace(&data, 12, &[&[0x82][..], &zero, &zero].concat()));
    let mut d = Decoder::new(&data);
    assert_eq!(d.map().unwrap(), Some(20));
    for k in 1..=20 {
        assert_eq!(d.u8().unwrap(), k);
        d.skip().unwrap();
        if matches!(k, 1 | 2 | 13..=18) {
            let mut altered = data.clone();
            altered[d.position() - 1] ^= 1;
            reject(&altered);
        }
    }
}
