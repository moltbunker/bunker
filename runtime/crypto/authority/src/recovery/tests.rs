use super::*;
use crate::approval::{sign_recovery, verify};
use crate::hex;
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_800_000_000;
const NETWORK: &str = "research";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn recipient(seed: u8) -> Hash {
    key(seed).verifying_key().to_montgomery().to_bytes()
}

struct Fixture {
    fields: [Hash; 9],
    generation: u64,
    starts: u64,
    expires: u64,
    recipients: Vec<Hash>,
    historical_event: Option<Hash>,
}

fn fixture() -> Fixture {
    let mut recipients = (4..=7).map(recipient).collect::<Vec<_>>();
    recipients.sort();
    Fixture {
        fields: [
            key(1).verifying_key().to_bytes(),
            key(2).verifying_key().to_bytes(),
            key(3).verifying_key().to_bytes(),
            [7; 32],
            [8; 32],
            [9; 32],
            [10; 32],
            [11; 32],
            [12; 32],
        ],
        generation: 1,
        starts: NOW,
        expires: NOW + 86_400,
        recipients,
        historical_event: None,
    }
}

impl Fixture {
    fn encode(&self, network: &str) -> Vec<u8> {
        let mut e = Encoder::new(Vec::new());
        e.map(if self.historical_event.is_some() {
            17
        } else {
            16
        })
        .unwrap();
        e.u8(1).unwrap().str("bunker/recovery-authority").unwrap();
        e.u8(2).unwrap().u8(1).unwrap();
        e.u8(3).unwrap().str(network).unwrap();
        for (i, field) in (4..).zip(&self.fields) {
            e.u8(i).unwrap().bytes(field).unwrap();
        }
        e.u8(13).unwrap().u64(self.generation).unwrap();
        e.u8(14).unwrap().u64(self.starts).unwrap();
        e.u8(15).unwrap().u64(self.expires).unwrap();
        e.u8(16)
            .unwrap()
            .array(self.recipients.len() as u64)
            .unwrap();
        for x in &self.recipients {
            e.bytes(x).unwrap();
        }
        if let Some(event) = self.historical_event {
            e.u8(17).unwrap().bytes(&event).unwrap();
        }
        e.into_writer()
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
fn signs_only_the_exact_packet_for_the_pinned_vault_and_live_window() {
    let mut f = fixture();
    for count in (1..=4).rev() {
        f.recipients.truncate(count);
        let raw = f.encode(NETWORK);
        let r = parse(&raw, NOW).unwrap();
        assert!(parse(&raw, NOW - 1).is_err());
        assert!(parse(&raw, f.expires).is_err());
        assert!(sign_recovery(&r, &key(2), NOW).is_err());
        assert!(sign_recovery(&r, &key(1), NOW - 1).is_err());
        assert!(sign_recovery(&r, &key(1), f.expires).is_err());
        let signed = sign_recovery(&r, &key(1), NOW).unwrap();
        assert_eq!(verify(&signed, &f.fields[0], 1024).unwrap(), raw);
        assert!(verify(&signed, &f.fields[2], 1024).is_err());
        assert_eq!(signed, sign_recovery(&r, &key(1), f.expires - 1).unwrap());
        assert!(r.check_time(NOW + 1, NOW).is_err());
        assert!(r.check_time(NOW - 1, NOW).is_err());
        assert!(r.check_time(NOW, f.expires).is_err());
        r.check_time(NOW, f.expires - 1).unwrap();
        f.generation = MAX_SIGNED;
    }
}

#[test]
fn history_requires_a_single_canonical_pin_after_rotation() {
    let mut f = fixture();
    f.historical_event = Some([17; 32]);
    assert!(parse(&f.encode(NETWORK), NOW).is_err());
    f.generation = 2;
    let raw = f.encode(NETWORK);
    let signed = sign_recovery(&parse(&raw, NOW).unwrap(), &key(1), NOW).unwrap();
    assert_eq!(verify(&signed, &f.fields[0], 1024).unwrap(), raw);
    let offset = raw.len() - 35;
    assert_eq!(&raw[offset..offset + 3], &[17, 0x58, 32]);
    for n in offset..raw.len() {
        assert!(parse(&raw[..n], NOW).is_err());
    }
    let prefix = &raw[..offset];
    let suffix = &raw[offset + 1..];
    for malformed in [
        [prefix, &[17, 0xf6]].concat(),
        [prefix, &[17, 0x78, 32], &[b'a'; 32]].concat(),
        [prefix, &[17, 0x81], suffix].concat(),
        [prefix, &[17, 0x58, 31], &[17; 31]].concat(),
        [prefix, &[17, 0x58, 33], &[17; 33]].concat(),
        [prefix, &[17, 0x59, 0, 32], &[17; 32]].concat(),
        [prefix, &[16], suffix].concat(),
        [prefix, &[18], suffix].concat(),
        [&[0xb2][..], &raw[1..], &raw[offset..]].concat(),
        [&[0xb0][..], &raw[1..]].concat(),
    ] {
        assert!(parse(&malformed, NOW).is_err());
    }
    f.historical_event = Some([0; 32]);
    assert!(parse(&f.encode(NETWORK), NOW).is_err());
    f.historical_event = None;
    let current_only = f.encode(NETWORK);
    assert_eq!(current_only[0], 0xb0);
    assert_eq!(current_only[1..], prefix[1..]);
    let current = sign_recovery(&parse(&current_only, NOW).unwrap(), &key(1), NOW).unwrap();
    assert_eq!(verify(&current, &f.fields[0], 1024).unwrap(), current_only);
}

#[test]
fn rejects_malformed_even_with_a_matching_pin() {
    let f = fixture();
    let raw = f.encode(NETWORK);
    for n in 0..raw.len() {
        assert!(parse(&raw[..n], NOW).is_err());
    }
    let version = 5 + DOMAIN.len();
    assert_eq!(raw[version], 1);
    let array = raw.len() - 34 * 4 - 1;
    assert_eq!(raw[array], 0x84);
    for malformed in [
        [&raw[..], &[0]].concat(),
        [&[0xb8, 16][..], &raw[1..]].concat(),
        [&[0xbf][..], &raw[1..], &[0xff]].concat(),
        [&[0xaf][..], &raw[1..]].concat(),
        [&[0xb0, 0x01, 0x7b][..], &[0xff; 8]].concat(),
        [&raw[..version - 1], &[1], &raw[version..]].concat(),
        [&raw[..version - 1], &[19], &raw[version..]].concat(),
        [&raw[..version], &[0x18, 1], &raw[version + 1..]].concat(),
        [&raw[..version], &[2], &raw[version + 1..]].concat(),
        [&raw[..array], &[0x9f], &raw[array + 1..], &[0xff]].concat(),
        [&raw[..array], &[0x9b], &[0xff; 8]].concat(),
        [&raw[..array + 1], &[0x58, 0x1f], &raw[array + 4..]].concat(),
        vec![0; MAX_PACKET + 1],
    ] {
        assert!(parse(&malformed, NOW).is_err());
    }
    let mut other = raw.clone();
    other[4] ^= 1;
    assert!(parse(&other, NOW).is_err());
    let packet = hex(&raw);
    let digest = hex(&Sha256::digest(&raw));
    let pin = hex(&f.fields[0]);
    for (owner, network, hash, packet) in [
        (&pin, NETWORK, &digest, &packet.to_uppercase()),
        (&pin, NETWORK, &digest, &format!("{packet}0")),
        (&pin, NETWORK, &digest.to_uppercase(), &packet),
        (&pin, NETWORK, &hex(&f.fields[7]), &packet),
        (&pin, "other", &digest, &packet),
        (&hex(&f.fields[1]), NETWORK, &digest, &packet),
        (&pin.to_uppercase(), NETWORK, &digest, &packet),
    ] {
        assert!(Review::parse(owner, network, hash, packet, NOW).is_err());
    }
    for network in ["", "-bad", "test\n", "a/b", "🚫", &"a".repeat(65)] {
        let raw = f.encode(network);
        assert!(
            Review::parse(&pin, network, &hex(&Sha256::digest(&raw)), &hex(&raw), NOW).is_err()
        );
    }
}

#[test]
fn rejects_empty_fields_weak_roles_invalid_generations_and_time_bounds() {
    for i in 0..9 {
        let mut f = fixture();
        f.fields[i] = [0; 32];
        assert!(parse(&f.encode(NETWORK), NOW).is_err());
    }
    let mutations: &[fn(&mut Fixture)] = &[
        |f| f.fields[1] = f.fields[0],
        |f| f.fields[2] = f.fields[0],
        |f| f.fields[2] = f.fields[1],
        |f| f.fields[1] = [0xff; 32],
        |f| {
            f.fields[2] = [0; 32];
            f.fields[2][0] = 1;
        },
        |f| f.generation = 0,
        |f| f.generation = MAX_SIGNED + 1,
        |f| f.starts = 0,
        |f| f.starts = NOW + 1,
        |f| f.expires = NOW,
        |f| f.expires = NOW - 1,
        |f| f.expires += 1,
        |f| f.recipients.clear(),
        |f| {
            f.recipients.push(recipient(8));
            f.recipients.sort();
        },
        |f| f.recipients.swap(0, 1),
        |f| f.recipients[1] = f.recipients[0],
    ];
    for change in mutations {
        let mut f = fixture();
        change(&mut f);
        assert!(parse(&f.encode(NETWORK), NOW).is_err());
    }
    let mut f = fixture();
    f.starts = MAX_SIGNED - 1;
    f.expires = MAX_SIGNED + 1;
    assert!(parse(&f.encode(NETWORK), f.starts).is_err());
    f.starts = 0;
    f.expires = 42;
    assert!(parse(&f.encode(NETWORK), 1).is_err());
}

#[test]
fn rejects_low_order_noncanonical_and_cross_role_recipients() {
    let mut f = fixture();
    for seed in 1..=3 {
        for reused in [key(seed).verifying_key().to_bytes(), recipient(seed)] {
            f.recipients = vec![reused];
            assert!(parse(&f.encode(NETWORK), NOW).is_err());
        }
    }
    // Generate the exceptional u coordinates independently from the two
    // order-eight Edwards encodings and also cover the small-order twist.
    for compressed in [
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ] {
        let point = VerifyingKey::from_bytes(&bytes32(compressed).unwrap()).unwrap();
        assert!(point.is_weak());
        f.recipients = vec![point.to_montgomery().to_bytes()];
        assert!(parse(&f.encode(NETWORK), NOW).is_err());
    }
    for low in [0, 1, 2, 9] {
        let mut x = [0; 32];
        x[0] = low;
        f.recipients = vec![x];
        assert_eq!(parse(&f.encode(NETWORK), NOW).is_ok(), low >= 2);
        x[31] |= 0x80;
        f.recipients = vec![x];
        assert!(parse(&f.encode(NETWORK), NOW).is_err());
    }
    let mut x = [0xff; 32];
    x[31] = 0x7f;
    for last in 0xeb..=0xff {
        x[0] = last;
        f.recipients = vec![x];
        assert_eq!(parse(&f.encode(NETWORK), NOW).is_ok(), last < 0xec);
    }
}
