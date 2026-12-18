use super::*;
use crate::hex;

const START: u64 = 1_800_000_000;
const END: u64 = START + 900;
const COMPONENT: Hash = [8; 32];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn public(seed: u8) -> Hash {
    *key(seed).verifying_key().as_bytes()
}

fn release() -> Vec<u8> {
    placement(1, None)
}

fn placement(version: u8, spares: Option<&[(u8, u8, &str)]>) -> Vec<u8> {
    run(version, spares, END)
}

// A release that runs from START until `end`.
fn run(version: u8, spares: Option<&[(u8, u8, &str)]>, end: u64) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.map(if spares.is_some() { 19 } else { 18 }).unwrap();
    e.u8(1).unwrap().str("bunker/wasm-release").unwrap();
    e.u8(2).unwrap().u8(version).unwrap();
    e.u8(3).unwrap().str(NETWORK).unwrap();
    e.u8(4).unwrap().bytes(&public(1)).unwrap();
    e.u8(5).unwrap().bytes(&[2; 32]).unwrap();
    e.u8(6).unwrap().u8(1).unwrap();
    e.u8(7).unwrap().bytes(&[0; 32]).unwrap();
    e.u8(8).unwrap().bytes(&COMPONENT).unwrap();
    e.u8(9).unwrap().u64(2000).unwrap();
    e.u8(10)
        .unwrap()
        .array(1)
        .unwrap()
        .bytes(&COMPONENT)
        .unwrap();
    e.u8(11).unwrap().bytes(&[11; 32]).unwrap();
    e.u8(12).unwrap().array(1).unwrap().str("shift").unwrap();
    e.u8(13).unwrap().bytes(b"").unwrap();
    e.u8(14).unwrap().bytes(&[14; 32]).unwrap();
    e.u8(15).unwrap().array(3).unwrap();
    for i in 3..=5 {
        e.bytes(&public(i)).unwrap();
    }
    e.u8(16).unwrap().array(3).unwrap();
    for s in [
        "/ip4/127.0.0.1/tcp/4100",
        "/ip4/127.0.0.1/tcp/4101",
        "/ip4/127.0.0.1/udp/4102/quic-v1",
    ] {
        e.str(s).unwrap();
    }
    e.u8(17).unwrap().u64(START).unwrap();
    e.u8(18).unwrap().u64(end).unwrap();
    if let Some(items) = spares {
        e.u8(19).unwrap().array(items.len() as u64).unwrap();
        for &(slot, id, address) in items {
            e.array(3).unwrap().u8(slot).unwrap();
            e.bytes(&public(id)).unwrap().str(address).unwrap();
        }
    }
    e.into_writer()
}

fn packet(r: &Release, raw: &[u8], keys: [u8; 3]) -> Vec<u8> {
    claims(r, raw, keys, START + 10, END)
}

// The signed release with three readiness records, each observed at that
// second and standing until `until`.
fn claims(r: &Release, raw: &[u8], keys: [u8; 3], observed: u64, until: u64) -> Vec<u8> {
    let mut p = Encoder::new(Vec::new());
    p.array(2)
        .unwrap()
        .bytes(&sign_payload(&key(1), raw).unwrap())
        .unwrap()
        .array(3)
        .unwrap();
    for i in keys {
        let mut e = Encoder::new(Vec::new());
        e.map(9).unwrap();
        e.u8(1).unwrap().str("bunker/wasm-ready").unwrap();
        e.u8(2).unwrap().u8(1).unwrap();
        e.u8(3).unwrap().str(NETWORK).unwrap();
        e.u8(4).unwrap().bytes(&public(i)).unwrap();
        e.u8(5).unwrap().bytes(&r.digest).unwrap();
        e.u8(6).unwrap().bytes(&COMPONENT).unwrap();
        e.u8(7).unwrap().u64(r.size).unwrap();
        e.u8(8).unwrap().u64(observed).unwrap();
        e.u8(9).unwrap().u64(until).unwrap();
        p.bytes(&sign_payload(&key(i), &e.into_writer()).unwrap())
            .unwrap();
    }
    p.into_writer()
}

#[test]
fn endpoints_name_one_ipv4_address() {
    for good in [
        "/ip4/127.0.0.1/tcp/1024",
        "/ip4/203.0.113.7/udp/4001/quic-v1",
        "/ip4/192.168.1.20/tcp/65535",
        "/ip4/10.0.0.7/udp/1024/quic-v1",
        "/ip4/240.0.0.1/tcp/3344",
    ] {
        assert!(endpoint(good), "{good}");
    }
    for bad in [
        "/ip4/0.0.0.0/tcp/3344",
        "/ip4/127.0.0.2/tcp/3344",
        "/ip4/224.0.0.1/udp/3344/quic-v1",
        "/ip4/169.254.10.1/tcp/3344",
        "/ip4/255.255.255.255/tcp/3344",
        "/ip4/010.0.0.7/tcp/3344",
        "/ip4/10.0.7/tcp/3344",
        "/ip4//tcp/3344",
        "/ip6/2001:db8::7/tcp/3344",
        "/dns4/example.com/tcp/3344",
        "/ip4/203.0.113.7/tcp/3344/p2p-circuit",
        "/ip4/203.0.113.7/udp/3344",
        "/ip4/203.0.113.7/tcp/80",
        "/ip4/203.0.113.7/tcp/03344",
        "/ip4/203.0.113.7",
        "203.0.113.7/tcp/3344",
    ] {
        assert!(!endpoint(bad), "{bad}");
    }
    // A whole release that places its first provider on another computer.
    let mut far = release();
    let at = far.windows(9).position(|w| w == b"127.0.0.1").unwrap();
    far[at..at + 9].copy_from_slice(b"10.20.3.4");
    assert!(
        Request::release(
            &hex(&public(1)),
            &hex(&Sha256::digest(&far)),
            &hex(&COMPONENT),
            &hex(&far),
            START,
        )
        .is_ok()
    );
}

#[test]
fn checks_exact_release_even_when_rehashed() {
    let check = |bytes: &[u8]| {
        Request::release(
            &hex(&public(1)),
            &hex(&Sha256::digest(bytes)),
            &hex(&COMPONENT),
            &hex(bytes),
            START,
        )
    };
    let bytes = release();
    assert!(check(&bytes).is_ok());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(check(&trailing).is_err());
    // Replacing a minimal map header with an equivalent longer encoding must fail.
    let mut overlong = vec![0xb8, 18];
    overlong.extend_from_slice(&bytes[1..]);
    assert!(check(&overlong).is_err());
    for (needle, replacement) in [
        (b"127.0.0.1".as_slice(), b"127.0.0.2".as_slice()),
        (b"4100", b"4101"),
        (b"4100", b"0410"),
        (b"shift", b"Shift"),
        (&public(3), &public(5)),
        (&public(4), &public(1)),
        (&public(4), &[0; 32]),
    ] {
        let mut changed = bytes.clone();
        let start = changed
            .windows(needle.len())
            .position(|v| v == needle)
            .unwrap();
        changed[start..start + needle.len()].copy_from_slice(replacement);
        assert!(check(&changed).is_err());
    }
}

#[test]
fn v2_grants_unique_spares_but_requires_primary_proofs() {
    let a = "/ip4/127.0.0.1/tcp/4103";
    let b = "/ip4/127.0.0.1/udp/4104/quic-v1";
    let check = |raw: &[u8]| Release::parse(raw, public(1), Sha256::digest(raw).into(), START);
    assert!(check(&placement(1, Some(&[(1, 6, a)]))).is_err());
    assert!(check(&placement(2, None)).is_err());
    assert!(check(&placement(3, Some(&[(1, 6, a)]))).is_err());
    for bad in [
        &[][..],
        &[(0, 6, a)],
        &[(4, 6, a)],
        &[(1, 1, a)],
        &[(1, 3, a)],
        &[(1, 6, "/ip4/127.0.0.1/tcp/4100")],
        &[(1, 6, "/ip4/127.0.0.2/tcp/4103")],
        &[(1, 6, a), (1, 7, b)],
        &[(3, 6, a), (2, 7, b)],
        &[(1, 6, a), (3, 6, b)],
        &[(1, 6, a), (3, 7, a)],
    ] {
        assert!(check(&placement(2, Some(bad))).is_err());
    }
    let raw = placement(2, Some(&[(1, 6, a), (3, 7, b)]));
    let r = check(&raw).unwrap();
    let activation = hex(&Sha256::digest(r.activation().unwrap()));
    let activate = |ids| {
        Request::activate(
            &hex(&public(1)),
            &hex(&r.digest),
            &activation,
            &hex(&packet(&r, &raw, ids)),
            START + 10,
        )
    };
    assert!(activate([3, 4, 5]).is_ok());
    assert!(activate([6, 4, 5]).is_err());
}

#[test]
fn three_distinct_fresh_claims_in_slot_order() {
    let raw = release();
    let digest = Sha256::digest(&raw);
    let r = Release::parse(&raw, public(1), digest.into(), START).unwrap();
    let activation = hex(&Sha256::digest(r.activation().unwrap()));
    let check = |bytes: &[u8], t| {
        Request::activate(&hex(&public(1)), &hex(&digest), &activation, &hex(bytes), t)
    };
    let mut good = packet(&r, &raw, [3, 4, 5]);
    assert_eq!(check(&good, START + 130).unwrap().deadline, START + 131);
    assert!(check(&good, START + 131).is_err());
    assert!(check(&good, START + 9).is_err());
    assert!(check(&good, END).is_err());
    assert!(check(&packet(&r, &raw, [3, 4, 4]), START + 11).is_err());
    assert!(check(&packet(&r, &raw, [4, 3, 5]), START + 11).is_err());
    *good.last_mut().unwrap() ^= 1;
    assert!(check(&good, START + 11).is_err());
}

// One signature covers a run of up to 366 days. A provider's readiness
// stands for an hour inside it, or until its end, and for nothing else.
#[test]
fn a_long_run_stands_on_one_hour_leases() {
    const WEEK: u64 = 7 * 86_400;
    let parse = |end, at| {
        let raw = run(1, None, end);
        let digest = Sha256::digest(&raw);
        Release::parse(&raw, public(1), digest.into(), at).map(|r| (raw, r))
    };
    assert!(parse(START + MAX_RUN, START).is_ok());
    assert!(parse(START + MAX_RUN + 1, START).is_err());
    assert!(parse(START + WEEK, START + WEEK - 1).is_ok());
    assert!(parse(START + WEEK, START + WEEK).is_err());

    let (raw, r) = parse(START + WEEK, START).unwrap();
    let digest = hex(&Sha256::digest(&raw));
    let activation = hex(&Sha256::digest(r.activation().unwrap()));
    let check = |observed, until, at| {
        let bytes = claims(&r, &raw, [3, 4, 5], observed, until);
        Request::activate(&hex(&public(1)), &digest, &activation, &hex(&bytes), at)
    };
    // The lease ends one hour after the observation. The signature is
    // still bound to the freshness of the observation, not to the lease.
    let seen = START + 10;
    assert_eq!(
        check(seen, seen + LEASE, seen + 5).unwrap().deadline,
        seen + 121
    );
    // Any other end is refused: the whole run, a second more or less, and
    // above all one past the end of the run.
    for until in [
        START + WEEK,
        seen + LEASE + 1,
        seen + LEASE - 1,
        START + WEEK + 1,
    ] {
        assert!(check(seen, until, seen + 5).is_err(), "{until}");
    }
    // In the last hour the lease ends with the run.
    let late = START + WEEK - 600;
    assert_eq!(
        check(late, START + WEEK, late + 5).unwrap().deadline,
        late + 121
    );
    assert!(check(late, late + LEASE, late + 5).is_err());
    // The journal takes the whole run as one window.
    let request = check(seen, seen + LEASE, seen + 5).unwrap();
    assert_eq!(
        (request.release.issued, request.release.expires),
        (START, START + WEEK)
    );
}

const MIB: u64 = 1024 * 1024;

// A release of any version, for a program of `size` bytes committed by
// `hashes` piece hashes. Versions 2 and later carry two spares. Field 20,
// the memory, is written whenever it is given.
fn program(version: u8, size: u64, hashes: u64, memory: Option<u64>) -> Vec<u8> {
    let spares = version >= 2;
    let fields = 18 + u64::from(spares) + u64::from(memory.is_some());
    let mut e = Encoder::new(Vec::new());
    e.map(fields).unwrap();
    e.u8(1).unwrap().str("bunker/wasm-release").unwrap();
    e.u8(2).unwrap().u8(version).unwrap();
    e.u8(3).unwrap().str(NETWORK).unwrap();
    e.u8(4).unwrap().bytes(&public(1)).unwrap();
    e.u8(5).unwrap().bytes(&[2; 32]).unwrap();
    e.u8(6).unwrap().u8(1).unwrap();
    e.u8(7).unwrap().bytes(&[0; 32]).unwrap();
    e.u8(8).unwrap().bytes(&COMPONENT).unwrap();
    e.u8(9).unwrap().u64(size).unwrap();
    e.u8(10).unwrap().array(hashes).unwrap();
    for _ in 0..hashes {
        e.bytes(if hashes == 1 { &COMPONENT } else { &[0xab; 32] })
            .unwrap();
    }
    e.u8(11).unwrap().bytes(&[11; 32]).unwrap();
    e.u8(12).unwrap().array(1).unwrap().str("shift").unwrap();
    e.u8(13).unwrap().bytes(b"").unwrap();
    e.u8(14).unwrap().bytes(&[14; 32]).unwrap();
    e.u8(15).unwrap().array(3).unwrap();
    for i in 3..=5 {
        e.bytes(&public(i)).unwrap();
    }
    e.u8(16).unwrap().array(3).unwrap();
    for s in [
        "/ip4/127.0.0.1/tcp/4100",
        "/ip4/127.0.0.1/tcp/4101",
        "/ip4/127.0.0.1/udp/4102/quic-v1",
    ] {
        e.str(s).unwrap();
    }
    e.u8(17).unwrap().u64(START).unwrap();
    e.u8(18).unwrap().u64(END).unwrap();
    if spares {
        e.u8(19).unwrap().array(2).unwrap();
        for (slot, id, address) in [
            (1, 6, "/ip4/127.0.0.1/tcp/4103"),
            (3, 7, "/ip4/127.0.0.1/udp/4104/quic-v1"),
        ] {
            e.array(3).unwrap().u8(slot).unwrap();
            e.bytes(&public(id)).unwrap().str(address).unwrap();
        }
    }
    if let Some(memory) = memory {
        e.u8(20).unwrap().u64(memory).unwrap();
    }
    e.into_writer()
}

fn parses(raw: &[u8]) -> Result<Release> {
    Release::parse(raw, public(1), Sha256::digest(raw).into(), START)
}

#[test]
fn pieces_match_transfers_up_to_2_mib() {
    for size in [1, 16_383, 16_384, 16_385, 2 * MIB - 1, 2 * MIB] {
        assert_eq!(pieces(size), size.div_ceil(16_384), "size={size}");
    }
    for (size, count) in [
        (2 * MIB + 1, 65),
        (4 * MIB, 128),
        (4 * MIB + 1, 65),
        (64 * MIB - 1, 128),
        (64 * MIB, 128),
    ] {
        assert_eq!(pieces(size), count, "size={size}");
    }
}

#[test]
fn v3_names_memory_and_carries_up_to_64_mib() {
    for (size, hashes, memory) in [
        (3 * MIB + 5, 97, 512 * MIB),
        (2 * MIB + 1, 65, MIB),
        (2 * MIB, 128, 512 * MIB),
        (2000, 1, 65_536),
        (64 * MIB, 128, 4096 * MIB),
    ] {
        let r = parses(&program(3, size, hashes, Some(memory)));
        assert!(
            r.is_ok_and(|r| r.size == size),
            "size={size} memory={memory}"
        );
    }
    for (version, size, hashes, memory) in [
        // The memory field belongs to version 3 alone.
        (3, 3 * MIB + 5, 97, None),
        (2, 2000, 1, Some(512 * MIB)),
        (1, 2000, 1, Some(512 * MIB)),
        (4, 2000, 1, Some(512 * MIB)),
        // A whole number of 64 KiB pages, from one page to 4 GiB.
        (3, 2000, 1, Some(0)),
        (3, 2000, 1, Some(65_535)),
        (3, 2000, 1, Some(512 * MIB + 1)),
        (3, 2000, 1, Some(4096 * MIB + 65_536)),
        (3, 2000, 1, Some(u64::MAX)),
        // Only version 3 may exceed 2 MiB, and never 64 MiB.
        (2, 2 * MIB + 1, 65, None),
        (2, 2 * MIB + 1, 129, None),
        (1, 2 * MIB + 1, 129, None),
        (3, 64 * MIB + 1, 65, Some(512 * MIB)),
        // One hash per piece, not per transfer.
        (3, 3 * MIB + 5, 96, Some(512 * MIB)),
        (3, 3 * MIB + 5, 98, Some(512 * MIB)),
        (3, 3 * MIB + 5, 193, Some(512 * MIB)),
    ] {
        let raw = program(version, size, hashes, memory);
        assert!(
            parses(&raw).is_err(),
            "accepted v{version} size={size} hashes={hashes} memory={memory:?}"
        );
    }
}

#[test]
fn v1_and_v2_keep_their_layout() {
    for version in [1, 2] {
        assert!(parses(&program(version, 2 * MIB, 128, None)).is_ok());
        assert!(parses(&program(version, 2 * MIB, 127, None)).is_err());
        assert!(parses(&program(version, 16_385, 2, None)).is_ok());
    }
    assert_eq!(program(1, 2000, 1, None), release());
}

// Written by the Go test TestReleaseV3Vector in node/internal/wasmapp from
// wasmapp.Release.Payload: a 3 MiB + 5 byte program in 97 pieces of 32 KiB.
#[test]
fn go_release_v3_vector() {
    let text = include_str!("../../../../../../tests/fixtures/wasm-release-v3.hex").trim();
    let mut raw = vec![0; text.len() / 2];
    decode_hex(text, &mut raw).unwrap();
    let r = parses(&raw).unwrap();
    assert_eq!((r.size, pieces(r.size)), (3 * MIB + 5, 97));
    assert_eq!(r.peers, [public(3), public(4), public(5)]);
    assert!(
        Request::release(
            &hex(&public(1)),
            &hex(&r.digest),
            &hex(&r.component),
            text,
            START
        )
        .is_ok()
    );
    // Version 3 sits right after the domain. Memory, 512 MiB, is last.
    assert_eq!(raw[22..24], [2, 3]);
    let n = raw.len();
    assert_eq!(raw[n - 6..], [0x14, 0x1a, 0x20, 0, 0, 0]);
    let size = [0x09, 0x1a, 0x00, 0x30, 0x00, 0x05];
    let at = raw.windows(6).position(|w| w == size).unwrap();
    let mut changes: Vec<Vec<u8>> = Vec::new();
    let mut v = raw.clone();
    v[23] = 2;
    changes.push(v);
    let mut v = raw.clone();
    v[n - 1] = 1;
    changes.push(v);
    let mut v = raw[..n - 6].to_vec();
    v[0] = 0xb3;
    changes.push(v);
    let mut v = raw.clone();
    v[at + 3] = 0x20;
    v[at + 5] = 0;
    changes.push(v);
    for changed in changes {
        assert!(parses(&changed).is_err());
    }
}
