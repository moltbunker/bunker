use super::*;
use crate::approval::{sign_backup, verify};
use crate::hex;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_800_000_000;
const NETWORK: &str = "test-net";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn fixture() -> Review<'static> {
    Review {
        network: NETWORK,
        owner: key(1).verifying_key().to_bytes(),
        requester: key(2).verifying_key().to_bytes(),
        providers: [
            key(3).verifying_key().to_bytes(),
            key(4).verifying_key().to_bytes(),
        ],
        leases: [[8; 32], [9; 32]],
        stream: [10; 32],
        revision: 1,
        checkpoint: [12; 32],
        object: [13; 32],
        size: 46,
        starts: NOW,
        ends: NOW + 28_800,
        checked: NOW,
    }
}

fn parse(raw: &[u8], now: u64) -> Result<Review<'static>> {
    Review::parse(
        &hex(key(1).verifying_key().as_bytes()),
        NETWORK,
        &hex(&Sha256::digest(raw)),
        &hex(raw),
        now,
    )
}

#[test]
fn exact_owner_ordered_leases_and_live_window() {
    let mut f = fixture();
    for (revision, size) in [(1, 46), (MAX_SIGNED, 3_569_514)] {
        f.revision = revision;
        f.size = size;
        let raw = f.canonical().unwrap();
        let r = parse(&raw, NOW).unwrap();
        let signed = sign_backup(&r, &key(1), NOW).unwrap();
        assert_eq!(verify(&signed, &f.owner, 1024).unwrap(), raw);
        assert_eq!(signed, sign_backup(&r, &key(1), f.ends - 1).unwrap());
        assert!(verify(&signed, &f.requester, 1024).is_err());
        assert!(parse(&raw, NOW - 1).is_err());
        assert!(parse(&raw, f.ends).is_err());
        assert!(sign_backup(&r, &key(2), NOW).is_err());
        assert!(sign_backup(&r, &key(1), NOW - 1).is_err());
        assert!(sign_backup(&r, &key(1), f.ends).is_err());
        assert!(r.check_time(NOW - 1, NOW).is_err());
        assert!(r.check_time(NOW + 1, NOW).is_err());
        assert!(r.check_time(NOW, f.ends).is_err());
        r.check_time(NOW, f.ends - 1).unwrap();
    }
    f.starts = MAX_SIGNED - 1;
    f.ends = MAX_SIGNED;
    parse(&f.canonical().unwrap(), f.starts).unwrap();
    f.ends += 1;
    assert!(parse(&f.canonical().unwrap(), f.starts).is_err());
    f.starts = 0;
    f.ends = 2;
    assert!(parse(&f.canonical().unwrap(), 1).is_err());
}

#[test]
fn rejects_aliases_weak_keys_empty_fields_and_invalid_limits() {
    let mutations: &[fn(&mut Review<'_>)] = &[
        |r| r.requester = r.owner,
        |r| r.providers[0] = r.owner,
        |r| r.providers[1] = r.owner,
        |r| r.providers[0] = r.requester,
        |r| r.providers[1] = r.requester,
        |r| r.providers[0] = r.providers[1],
        |r| r.requester = [0; 32],
        |r| r.providers[0] = [0xff; 32],
        |r| {
            r.providers[1] = [0; 32];
            r.providers[1][0] = 1;
        },
        |r| r.leases[0] = r.leases[1],
        |r| r.leases[0] = [0; 32],
        |r| r.leases[1] = [0; 32],
        |r| r.stream = [0; 32],
        |r| r.checkpoint = [0; 32],
        |r| r.object = [0; 32],
        |r| r.revision = 0,
        |r| r.revision = MAX_SIGNED + 1,
        |r| r.size = 45,
        |r| r.size = 3_569_515,
        |r| r.starts = NOW + 1,
        |r| r.ends = NOW,
        |r| r.ends = NOW - 1,
        |r| r.ends += 1,
    ];
    for change in mutations {
        let mut f = fixture();
        change(&mut f);
        assert!(parse(&f.canonical().unwrap(), NOW).is_err());
    }
}

#[test]
fn independent_pins_and_domains_are_mandatory() {
    let mut f = fixture();
    let owner = hex(&f.owner);
    let raw = f.canonical().unwrap();
    let packet = hex(&raw);
    let digest = hex(&Sha256::digest(&raw));
    f.leases.swap(0, 1);
    let reversed = hex(&f.canonical().unwrap());
    for (pin, network, hash, packet) in [
        (&owner, NETWORK, &digest, &reversed),
        (&owner, NETWORK, &digest, &packet.to_uppercase()),
        (&owner, NETWORK, &digest, &format!("{packet}0")),
        (&owner, NETWORK, &digest.to_uppercase(), &packet),
        (&owner, NETWORK, &hex(&f.checkpoint), &packet),
        (&owner, NETWORK, &hex(&f.object), &packet),
        (&owner, "other", &digest, &packet),
        (&hex(&f.requester), NETWORK, &digest, &packet),
        (&owner.to_uppercase(), NETWORK, &digest, &packet),
    ] {
        assert!(Review::parse(pin, network, hash, packet, NOW).is_err());
    }
    assert!(crate::recovery::Review::parse(&owner, NETWORK, &digest, &packet, NOW).is_err());
    f.network = "-invalid";
    let raw = f.canonical().unwrap();
    assert!(
        Review::parse(
            &owner,
            f.network,
            &hex(&Sha256::digest(&raw)),
            &hex(&raw),
            NOW
        )
        .is_err()
    );
}

#[test]
fn malformed_or_extended_placement_is_denied_even_with_matching_digest() {
    let raw = fixture().canonical().unwrap();
    for n in 0..raw.len() {
        assert!(parse(&raw[..n], NOW).is_err());
    }
    let mut d = Decoder::new(&raw);
    assert_eq!(d.map().unwrap(), Some(16));
    assert_eq!(d.u8().unwrap(), 1);
    assert_eq!(d.str().unwrap(), DOMAIN);
    let version = d.position();
    assert_eq!(raw[version..version + 2], [2, 1]);
    for _ in 2..=6 {
        d.u8().unwrap();
        d.skip().unwrap();
    }
    let c = d.position();
    assert_eq!(raw[c..c + 3], [7, 0x58, 32]);
    for malformed in [
        [&raw[..], &[0]].concat(),
        [&[0xb8, 16][..], &raw[1..]].concat(),
        [&[0xbf][..], &raw[1..], &[0xff]].concat(),
        [&[0xb1][..], &raw[1..], &[17, 1]].concat(),
        [&raw[..version], &[2, 2], &raw[version + 2..]].concat(),
        [&raw[..version], &[2, 0x18, 1], &raw[version + 2..]].concat(),
        [&raw[..c], &[6], &raw[c + 1..]].concat(),
        [&raw[..c], &[7, 0x58, 31], &raw[c + 4..]].concat(),
        [&raw[..c], &[7, 0xf6], &raw[c + 35..]].concat(),
        [&[0xaf][..], &raw[1..c], &raw[c + 35..]].concat(),
        vec![0; MAX_PACKET + 1],
    ] {
        assert!(parse(&malformed, NOW).is_err());
    }
    let mut altered = raw;
    altered[version - 1] ^= 1;
    assert!(parse(&altered, NOW).is_err());
}
