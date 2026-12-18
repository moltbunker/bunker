use super::*;
use crate::approval::{sign_build, verify};
use crate::hex;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_800_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sample() -> Review {
    Review {
        owner: key(1).verifying_key().to_bytes(),
        audience: key(2).verifying_key().to_bytes(),
        author: key(3).verifying_key().to_bytes(),
        builder: key(4).verifying_key().to_bytes(),
        plan: [5; 32],
        revision: [6; 32],
        resource: [7; 32],
        input: 262_144,
        generation: 2,
        previous: [8; 32],
        id: [9; 32],
        starts: NOW,
        expires: NOW + 3600,
        checked: NOW,
    }
}

fn parse(raw: &[u8], now: u64) -> Result<Review> {
    Review::parse(
        &hex(key(1).verifying_key().as_bytes()),
        NETWORK,
        &hex(&Sha256::digest(raw)),
        &hex(raw),
        now,
    )
}

#[test]
fn signatures_cover_only_reconstructed_head_and_grant() {
    let raw = sample().canonical().unwrap();
    let r = parse(&raw, NOW).unwrap();
    let approval = sign_build(&r, &key(1), NOW).unwrap();
    let mut d = Decoder::new(&approval);
    assert_eq!(d.array().unwrap(), Some(5));
    assert_eq!(d.str().unwrap(), "bunker/paper-build-approval");
    assert_eq!(d.u8().unwrap(), 1);
    assert_eq!(d.bytes().unwrap(), &Sha256::digest(&raw)[..]);
    let head = verify(d.bytes().unwrap(), &r.owner, 4096).unwrap();
    let grant = verify(d.bytes().unwrap(), &r.owner, 4096).unwrap();
    assert_eq!(d.position(), approval.len());
    // Independent Go policy.Head.Payload and policy.Grant.Payload fixtures.
    assert_eq!(
        hex(&Sha256::digest(&head)),
        "aa0e34e97aea7d8a8619ce5f53759e8968f7453cfc1cbd3b9a9127ff5d32049e"
    );
    assert_eq!(
        hex(&Sha256::digest(&grant)),
        "4787972ee0ff681544e3c23c8168ae8c40aa28c60614bd1d960ce38faa42dc34"
    );
}

#[test]
fn rejects_malformed_even_with_matching_digest() {
    let r = sample();
    let raw = r.canonical().unwrap();
    let version = 3 + DOMAIN.len();
    assert_eq!(raw[version], 1);
    for n in 0..raw.len() {
        assert!(parse(&raw[..n], NOW).is_err());
    }
    for malformed in [
        [&raw[..], &[0]].concat(),
        [&[0x98, 16][..], &raw[1..]].concat(),
        [&[0x9f][..], &raw[1..], &[0xff]].concat(),
        [&[0x8f][..], &raw[1..]].concat(),
        [&[0x90, 0x7b][..], &[0xff; 8]].concat(),
        [&raw[..version], &[0x18, 1], &raw[version + 1..]].concat(),
        [&raw[..version], &[2], &raw[version + 1..]].concat(),
        vec![0; MAX_REVIEW + 1],
    ] {
        assert!(parse(&malformed, NOW).is_err());
    }
    let packet = hex(&raw);
    let digest = hex(&Sha256::digest(&raw));
    let pin = hex(&r.owner);
    for (owner, network, hash, packet) in [
        (&pin, NETWORK, &digest, &packet.to_uppercase()),
        (&pin, NETWORK, &digest, &format!("{packet}0")),
        (&pin, NETWORK, &hex(&r.id), &packet),
        (&pin, "other", &digest, &packet),
        (&hex(&r.audience), NETWORK, &digest, &packet),
    ] {
        assert!(Review::parse(owner, network, hash, packet, NOW).is_err());
    }
}

#[test]
fn rejects_invalid_roles_limits_and_ancestry() {
    let mutations: &[fn(&mut Review)] = &[
        |r| r.author = r.audience,
        |r| r.builder = r.author,
        |r| r.builder = r.owner,
        |r| r.author = r.owner,
        |r| r.audience = r.owner,
        |r| r.builder = r.audience,
        |r| r.author = [0; 32],
        |r| r.builder = [0xff; 32],
        |r| {
            r.audience = [0; 32];
            r.audience[0] = 1;
        },
        |r| r.plan = [0; 32],
        |r| r.revision = [0; 32],
        |r| r.resource = [0; 32],
        |r| r.id = [0; 32],
        |r| r.input = 0,
        |r| r.input += 1,
        |r| r.generation = 0,
        |r| r.generation = 1,
        |r| r.generation = 1 << 63,
        |r| r.previous = [0; 32],
        |r| r.starts = 0,
        |r| r.starts += 1,
        |r| r.expires += 1,
        |r| r.expires = NOW,
        |r| r.expires = NOW - 1,
    ];
    for change in mutations {
        let mut r = sample();
        change(&mut r);
        assert!(parse(&r.canonical().unwrap(), NOW).is_err());
    }
}

#[test]
fn one_second_first_head_and_unlock_time_checks() {
    let mut first = sample();
    first.input = 1;
    first.generation = 1;
    first.previous = [0; 32];
    first.expires = NOW + 1;
    let raw = first.canonical().unwrap();
    let r = parse(&raw, NOW).unwrap();
    assert!(sign_build(&r, &key(1), NOW).is_ok());
    assert!(sign_build(&r, &key(2), NOW).is_err());
    assert!(sign_build(&r, &key(1), NOW + 1).is_err());
    assert!(parse(&raw, NOW - 1).is_err());
    assert!(parse(&raw, NOW + 1).is_err());
    let r = parse(&sample().canonical().unwrap(), NOW + 2).unwrap();
    assert!(sign_build(&r, &key(1), NOW + 1).is_err());
    assert!(sign_build(&r, &key(1), NOW + 3599).is_ok());
    assert!(r.check_time(NOW + 3, NOW + 2).is_err());
    assert!(r.check_time(NOW + 3, NOW + 3600).is_err());
}
