//! Synthetic in-memory signatures only. Mutations of nested fields happen
//! before their envelopes, dependent digests and trusted pins are regenerated.

mod standby;

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use minicbor::Encoder;

const START: u64 = 1_800_000_000_000;
const END: u64 = START + 60_000;
const ACCEPT: u64 = START + 2_000;
const PROBE: u64 = START + 21_000;
const LAUNCH: u64 = PROBE + 1_000;
const HANDOVER: u64 = LAUNCH + 8_000;

type Bytes = Vec<u8>;

fn bytes(v: impl AsRef<[u8]>) -> Bytes {
    let mut e = Encoder::new(Vec::new());
    e.bytes(v.as_ref()).unwrap();
    e.into_writer()
}

fn text(v: &str) -> Bytes {
    let mut e = Encoder::new(Vec::new());
    e.str(v).unwrap();
    e.into_writer()
}

fn n(v: u64) -> Bytes {
    let mut e = Encoder::new(Vec::new());
    e.u64(v).unwrap();
    e.into_writer()
}

fn array(fields: Vec<Bytes>) -> Bytes {
    let mut e = Encoder::new(Vec::new());
    e.array(fields.len() as u64).unwrap();
    e.writer_mut().extend(fields.concat());
    e.into_writer()
}

fn map(fields: Vec<Bytes>) -> Bytes {
    let mut e = Encoder::new(Vec::new());
    e.map(fields.len() as u64).unwrap();
    for (key, value) in (1u8..).zip(fields) {
        e.u8(key).unwrap().writer_mut().extend(value);
    }
    e.into_writer()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> Hash {
    key(seed).verifying_key().to_bytes()
}

fn signed(seed: u8, payload: &[u8]) -> Bytes {
    let protected = bytes([0xa1, 0x01, 0x32]);
    let input = array(vec![
        text("Signature1"),
        protected.clone(),
        bytes([]),
        bytes(payload),
    ]);
    let sig = key(seed).try_sign(&input).unwrap();
    array(vec![
        protected,
        map(vec![]),
        bytes(payload),
        bytes(sig.to_bytes()),
    ])
}

struct Fixture {
    packet: Bytes,
    schedule: Bytes,
    release: Hash,
    version: u64,
}

impl Fixture {
    fn parse(&self, now: u64) -> Result<Activation> {
        Activation::parse(
            &hex(&public(1)),
            NETWORK,
            &hex(&self.release),
            &hex(&hash(&self.schedule)),
            &hex(&self.packet),
            now,
        )
    }

    fn assert_approval(&self, request: &Activation, now: u64) {
        let signed = crate::approval::sign_activation(request, &key(1), now).unwrap();
        let expected = map(vec![
            text("bunker/paper-launch-approval"),
            n(self.version),
            self.schedule.clone(),
            bytes(hash(&self.schedule)),
            bytes(hash(&self.packet)),
        ]);
        assert_eq!(verify(&signed, &public(1), 4096).unwrap(), expected);
    }
}

fn fixture(edit: impl FnMut(&str, u8, &mut Vec<Bytes>)) -> Fixture {
    generate("", edit)
}

fn generate(wrong_signer: &str, edit: impl FnMut(&str, u8, &mut Vec<Bytes>)) -> Fixture {
    generate_version(1, wrong_signer, edit)
}

fn generate_version(
    version: u64,
    wrong_signer: &str,
    edit: impl FnMut(&str, u8, &mut Vec<Bytes>),
) -> Fixture {
    generate_build(version, wrong_signer, REFERENCE, edit)
}

fn generate_build(
    version: u64,
    wrong_signer: &str,
    build: Component,
    mut edit: impl FnMut(&str, u8, &mut Vec<Bytes>),
) -> Fixture {
    let sign =
        |stage: &str, seed, raw: &[u8]| signed(if wrong_signer == stage { 42 } else { seed }, raw);
    let mut record = |name, index, mut fields: Vec<Bytes>| {
        edit(name, index, &mut fields);
        map(fields)
    };
    let limits = map([262144, 0, 65536, 0, 67108864, 10000000, 1000, 2]
        .into_iter()
        .map(n)
        .collect());
    let owner = bytes(public(1));
    let agent = bytes([42; 32]);
    let plan = bytes(bytes32(PLAN).unwrap());
    let network = text("research");
    let deployment = text("dep-0123456789abcdef0123456789abcdef");
    let component = bytes(bytes32(build.digest).unwrap());
    let body = record(
        "release",
        0,
        vec![
            text("bunker/public-release"),
            n(1),
            network.clone(),
            owner.clone(),
            agent.clone(),
            n(1),
            bytes([0; 32]),
            plan.clone(),
            bytes([21; 32]),
            component.clone(),
            n(build.size),
            array(
                build
                    .chunks
                    .iter()
                    .map(|s| bytes(bytes32(s).unwrap()))
                    .collect(),
            ),
            bytes(hash(include_bytes!("../../../../../agent.wit"))),
            bytes(hash(include_bytes!(
                "../../../../../tests/fixtures/papers.tsv"
            ))),
            text("paper-index"),
            text("/research/paper-index/1"),
            array(vec![text("search"), text("document")]),
            limits.clone(),
            n(START / 1000),
            n(END / 1000),
        ],
    );
    let release = hash(&body);
    let mut members = vec![];
    let mut evidence = vec![];
    let count = if version == 2 { 4u8 } else { 3u8 };
    for i in 1..=count {
        let starts = if i == 4 { HANDOVER } else { START };
        let ends = if version == 2 && i == 1 {
            HANDOVER
        } else {
            END
        };
        let provider = bytes(public(i + 1));
        let requester = bytes(public(2));
        let nonce = bytes([i + 30; 32]);
        let id = text(&format!("lease-{i}"));
        let endpoint = bytes([i + 50; 32]);
        let slot = record(
            "slot",
            i,
            vec![
                network.clone(),
                provider.clone(),
                requester.clone(),
                agent.clone(),
                bytes(release),
                deployment.clone(),
                text(&format!("job-{i}")),
                id.clone(),
                n(if i == 4 { 1 } else { i.into() }),
                n(1),
                n(starts),
                n(ends),
                limits.clone(),
                n(512 << 20),
                n(MIN_STORAGE),
                n(1 << 20),
                text("public"),
                n(0),
                text("provider-release-no-charge"),
            ],
        );
        let capacity = record(
            "capacity",
            i,
            vec![n(2), n(1 << 30), n(MIN_STORAGE), n(1 << 20)],
        );
        let terms = record("terms", i, vec![limits.clone(), n(512 << 20), n(60)]);
        let offer = record(
            "offer",
            i,
            vec![
                network.clone(),
                provider.clone(),
                requester.clone(),
                nonce.clone(),
                n(START),
                n(START + 15_000),
                capacity,
                terms,
                text("moltbunker:runtime/agent@0.1.0"),
                text("stateless"),
                text("public"),
                text("interruptible"),
                n(0),
            ],
        );
        let offer = sign(
            "offer",
            i + 1,
            &map(vec![text("bunker/provider-offer"), n(1), offer]),
        );
        let proposal = sign(
            "proposal",
            2,
            &record(
                "proposal",
                i,
                vec![
                    text("bunker/lease-request"),
                    n(1),
                    slot.clone(),
                    bytes(hash(&offer)),
                    bytes(offer),
                    nonce,
                ],
            ),
        );
        let receipt = sign(
            "receipt",
            i + 1,
            &record(
                "receipt",
                i,
                vec![
                    text("bunker/lease-acceptance"),
                    n(1),
                    network.clone(),
                    provider.clone(),
                    requester.clone(),
                    id,
                    bytes(hash(&proposal)),
                    n(ACCEPT),
                ],
            ),
        );
        members.push(record(
            "member",
            i,
            vec![slot.clone(), bytes(hash(&receipt)), endpoint.clone()],
        ));
        let mut proof = |retained: bool| {
            let domain = if retained {
                "bunker/paper-retention"
            } else {
                "bunker/paper-readiness"
            };
            let challenge = [i + if retained { 10 } else { 0 }; 32];
            let mut fields = vec![
                text(domain),
                n(1),
                bytes(hash(&slot)),
                bytes(hash(&receipt)),
                endpoint.clone(),
                bytes(challenge),
                requester.clone(),
                provider.clone(),
                bytes(release),
                n(PROBE),
                n((PROBE + 15_000).min(ends)),
            ];
            if retained {
                fields.extend([component.clone(), n(build.size), n(END)]);
            } else {
                fields.push(bytes(b"p002\np003"));
            }
            let stage = if retained { "retention" } else { "ready" };
            sign(stage, i + 1, &record(stage, i, fields))
        };
        let ready = if i == 4 { vec![] } else { proof(false) };
        let retention = if i == 1 || i == 4 {
            vec![]
        } else {
            proof(true)
        };
        evidence.push(record(
            "evidence",
            i,
            vec![
                bytes(proposal),
                bytes(receipt),
                bytes(ready),
                bytes(retention),
            ],
        ));
    }
    let schedule = record(
        "schedule",
        0,
        vec![
            text("bunker/paper-activation"),
            n(version),
            network,
            owner,
            agent,
            n(1),
            bytes(release),
            plan,
            deployment,
            array(members),
            n(LAUNCH),
            n(END),
        ],
    );
    let packet = record(
        "packet",
        0,
        vec![
            text("bunker/paper-launch"),
            n(version),
            bytes(sign("release", 1, &body)),
            bytes(&schedule),
            array(evidence),
        ],
    );
    Fixture {
        packet,
        schedule,
        release,
        version,
    }
}

#[test]
fn compact_build_uses_exact_release_and_retention_but_full_reservation() {
    for version in [1, 2] {
        let f = generate_build(version, "", COMPACT, |_, _, _| {});
        let a = f.parse(LAUNCH).unwrap();
        assert_eq!(a.release_id(), f.release);
        f.assert_approval(&a, LAUNCH);
    }

    for (build, other) in [(COMPACT, REFERENCE), (REFERENCE, COMPACT)] {
        for field in [10, 11, 12] {
            let f = generate_build(1, "", build, |stage, _, fields| {
                if stage == "release" {
                    fields[field - 1] = match field {
                        10 => bytes(bytes32(other.digest).unwrap()),
                        11 => n(other.size),
                        _ => array(vec![
                            bytes(bytes32(build.chunks[0]).unwrap()),
                            bytes(bytes32(other.chunks[1]).unwrap()),
                        ]),
                    };
                }
            });
            assert!(f.parse(LAUNCH).is_err(), "mixed release field {field}");
        }
        for member in [2, 3] {
            let f = generate_build(2, "", build, |stage, i, fields| {
                if stage == "retention" && i == member {
                    fields[11] = bytes(bytes32(other.digest).unwrap());
                    fields[12] = n(other.size);
                }
            });
            assert!(f.parse(LAUNCH).is_err(), "cross-build claim by {member}");
        }
    }

    for member in 1..=4 {
        let f = generate_build(2, "", COMPACT, |stage, i, fields| {
            if stage == "slot" && i == member {
                fields[14] = n(29_082);
            }
        });
        assert!(f.parse(LAUNCH).is_err(), "undersized slot {member}");
    }
}

#[test]
fn threshold_and_independent_owner_recheck() {
    // At launch the historical offer has expired. Acceptance was in-window.
    for missing in 0..=3 {
        let f = fixture(|stage, i, fields| {
            if stage == "evidence" && i == missing {
                fields[2] = bytes([]);
            }
        });
        let a = f.parse(LAUNCH).unwrap();
        assert!(!a.retry_only());
        assert_eq!(a.agent(), [42; 32]);
        assert_eq!(a.generation(), 1);
        assert_eq!(a.previous(), [0; 32]);
        assert_eq!(a.release_id(), f.release);
        assert_eq!(a.digest(), hash(&f.schedule));
        assert_eq!(a.evidence(), hash(&f.packet));
        assert_eq!(a.payload(&public(1), PROBE + 14_999).unwrap(), f.schedule);
        assert!(a.payload(&public(1), PROBE + 15_000).is_err());
        assert!(a.payload(&public(1), LAUNCH - 1).is_err());
        assert!(a.payload(&public(2), LAUNCH).is_err());
        f.assert_approval(&a, LAUNCH);
    }
    let f = fixture(|stage, i, fields| {
        if stage == "evidence" && i != 3 {
            fields[2] = bytes([]);
        }
    });
    assert!(f.parse(LAUNCH).is_err());
}

#[test]
fn fresh_proofs_only_retry_the_original_schedule() {
    let original = fixture(|_, _, _| {});
    let retry_at = LAUNCH + 20_000;
    assert!(original.parse(retry_at).is_err());
    let renewed = fixture(|stage, i, fields| {
        if matches!(stage, "ready" | "retention") {
            fields[5] = bytes([if stage == "ready" { 70 + i } else { 80 + i }; 32]);
            fields[9] = n(retry_at);
            fields[10] = n(retry_at + 15_000);
        }
    });
    assert_eq!(renewed.schedule, original.schedule);
    assert_ne!(renewed.packet, original.packet);
    assert!(renewed.parse(retry_at - 1).is_err());
    let a = renewed.parse(retry_at).unwrap();
    assert!(a.retry_only());
    assert_eq!(a.evidence(), hash(&renewed.packet));
    assert_ne!(a.evidence(), original.parse(LAUNCH).unwrap().evidence());
    renewed.assert_approval(&a, retry_at);
    assert_eq!(a.starts_ms(), LAUNCH);
    assert_eq!(a.ends_ms(), END);
    assert_eq!(a.digest(), hash(&original.schedule));
    assert_eq!(
        a.payload(&public(1), retry_at + 14_999).unwrap(),
        original.schedule
    );
    assert!(a.payload(&public(1), retry_at - 1).is_err());
    assert!(a.payload(&public(1), retry_at + 15_000).is_err());
    assert!(renewed.parse(retry_at + 15_000).is_err());
}

#[test]
fn any_later_proof_forces_retry_and_all_proofs_must_be_fresh() {
    for role in ["ready", "retention"] {
        for issued in [LAUNCH, LAUNCH + 1] {
            let f = fixture(|stage, i, fields| {
                if stage == role && i == 2 {
                    fields[9] = n(issued);
                    fields[10] = n(issued + 15_000);
                }
            });
            let a = f.parse(LAUNCH + 1).unwrap();
            assert_eq!(a.retry_only(), issued > LAUNCH);
            if issued > LAUNCH {
                assert!(f.parse(LAUNCH).is_err());
            }
        }
        // Even a third, optional readiness claim cannot be stale if supplied.
        let retry_at = LAUNCH + 20_000;
        let mixed = fixture(|stage, i, fields| {
            if matches!(stage, "ready" | "retention") && !(stage == role && i == 3) {
                fields[9] = n(retry_at);
                fields[10] = n(retry_at + 15_000);
            }
        });
        assert!(mixed.parse(retry_at).is_err());
    }
}

#[test]
fn each_probe_requires_both_acceptance_and_slot_start() {
    for (starts, accepted, valid) in [
        (PROBE, PROBE, true),
        (PROBE + 1, PROBE, false),
        (PROBE, PROBE + 1, false),
    ] {
        let f = fixture(|stage, i, fields| match (stage, i) {
            ("offer", 2) => {
                fields[4] = n(PROBE);
                fields[5] = n(PROBE + 15_000);
            }
            ("slot", 2) => fields[10] = n(starts),
            ("receipt", 2) => fields[7] = n(accepted),
            _ => {}
        });
        assert_eq!(f.parse(LAUNCH).is_ok(), valid);
    }
}

#[test]
fn offer_capacity_must_cover_all_advertised_parallel_events() {
    let required = 64 * (512 << 20);
    for (jobs, memory, valid) in [
        (64, required, true),
        (256, required, true),
        (63, required, false),
        (64, required - 1, false),
        (2, 1 << 30, false),
    ] {
        let f = fixture(|stage, i, fields| match (stage, i) {
            ("capacity", 2) => {
                fields[0] = n(jobs);
                fields[1] = n(memory);
            }
            ("terms", 2) => {
                fields[0] = map([262144, 0, 65536, 0, 67108864, 10000000, 1000, 64]
                    .into_iter()
                    .map(n)
                    .collect());
            }
            _ => {}
        });
        assert_eq!(
            f.parse(LAUNCH).is_ok(),
            valid,
            "jobs={jobs} memory={memory}"
        );
    }
}

#[test]
fn successor_and_earlier_schedule_deadline() {
    let plan = include_str!("../../../../../tests/fixtures/plan.cbor.hex").trim();
    let mut raw = vec![0; plan.len() / 2];
    decode_hex(plan, &mut raw).unwrap();
    assert_eq!(hex(&hash(&raw)), PLAN);
    let f = fixture(|stage, _, fields| match stage {
        "release" => {
            fields[5] = n(2);
            fields[6] = bytes([9; 32]);
            fields[19] = n(START / 1000 + 28_800);
        }
        "schedule" => {
            fields[5] = n(2);
            fields[11] = n(LAUNCH + 100);
        }
        "slot" => fields[9] = n(2),
        _ => {}
    });
    let a = f.parse(LAUNCH).unwrap();
    assert_eq!(a.generation(), 2);
    assert_eq!(a.previous(), [9; 32]);
    assert_eq!(a.starts_ms(), LAUNCH);
    assert_eq!(a.ends_ms(), LAUNCH + 100);
    assert!(a.payload(&public(1), LAUNCH + 99).is_ok());
    assert!(a.payload(&public(1), LAUNCH + 100).is_err());
}

#[test]
fn earliest_claim_and_lease_end_bound_unlock() {
    for earlier in ["ready", "retention"] {
        let f = fixture(|stage, i, fields| {
            if stage == earlier && i == 2 {
                fields[9] = n(PROBE - 100);
                fields[10] = n(PROBE + 14_900);
            }
        });
        let a = f.parse(LAUNCH).unwrap();
        assert!(a.payload(&public(1), PROBE + 14_900).is_err());
        assert!(f.parse(PROBE + 14_900).is_err());
    }
    let f = fixture(|stage, _, fields| match stage {
        "ready" | "retention" => {
            fields[9] = n(END - 400);
            fields[10] = n(END);
        }
        "schedule" => fields[10] = n(END - 300),
        _ => {}
    });
    let a = f.parse(END - 300).unwrap();
    assert!(a.payload(&public(1), END - 1).is_ok());
    assert!(a.payload(&public(1), END).is_err());
    assert!(f.parse(END).is_err());
    assert!(f.parse(END - 301).is_err());
}

#[test]
fn rejects_fully_resigned_conflicts_and_invalid_evidence() {
    let wrong = bytes([0x99; 32]);
    for (stage, index, field, value) in [
        ("release", 0, 8, wrong.clone()),
        ("release", 0, 10, wrong.clone()),
        ("release", 0, 11, n(REFERENCE.size - 1)),
        ("release", 0, 12, array(vec![wrong.clone(), wrong.clone()])),
        ("release", 0, 20, n(START / 1000 + 28_801)),
        ("release", 0, 20, n(i64::MAX as u64)),
        ("schedule", 0, 1, text("bunker/public-release")),
        ("schedule", 0, 3, text("other")),
        ("schedule", 0, 5, wrong.clone()),
        ("schedule", 0, 6, n(2)),
        ("schedule", 0, 7, wrong.clone()),
        ("schedule", 0, 8, wrong.clone()),
        ("schedule", 0, 11, n(START - 1)),
        ("schedule", 0, 12, n(END + 1)),
        ("slot", 1, 2, bytes(public(7))),
        ("slot", 2, 2, bytes(public(1))),
        ("slot", 3, 2, bytes(public(3))),
        ("slot", 2, 3, bytes(public(3))),
        ("slot", 2, 6, text("other")),
        ("slot", 2, 7, text("job-1")),
        ("slot", 2, 8, text("lease-1")),
        ("slot", 2, 9, n(3)),
        ("slot", 2, 10, n(2)),
        ("slot", 2, 11, n(LAUNCH + 1)),
        ("slot", 2, 12, n(END + 1)),
        ("slot", 2, 13, map(vec![])),
        ("slot", 2, 14, n((512 << 20) - 1)),
        ("slot", 2, 15, n(MIN_STORAGE - 1)),
        ("slot", 2, 16, n(328016)),
        ("slot", 2, 17, text("private")),
        ("slot", 2, 18, n(1)),
        ("member", 2, 2, wrong.clone()),
        ("member", 2, 3, bytes([51; 32])),
        ("capacity", 2, 1, n(1)),
        ("capacity", 2, 2, n((1 << 30) - 1)),
        ("capacity", 2, 3, n(MIN_STORAGE - 1)),
        ("terms", 2, 2, n(513 << 20)),
        ("terms", 2, 3, n(59)),
        ("offer", 2, 4, wrong.clone()),
        ("offer", 2, 5, n(ACCEPT + 1)),
        ("offer", 2, 6, n(ACCEPT)),
        ("offer", 2, 6, n(START + 15_001)),
        ("offer", 2, 13, n(1)),
        ("proposal", 2, 3, map(vec![])),
        ("proposal", 2, 4, wrong.clone()),
        ("proposal", 2, 6, wrong.clone()),
        ("receipt", 2, 6, text("other")),
        ("receipt", 2, 7, wrong.clone()),
        ("receipt", 2, 8, n(LAUNCH + 1)),
        ("ready", 2, 3, wrong.clone()),
        ("ready", 2, 4, wrong.clone()),
        ("ready", 2, 5, wrong.clone()),
        ("ready", 2, 6, bytes([0; 32])),
        ("ready", 2, 6, bytes([1; 32])),
        ("ready", 2, 10, n(u64::MAX)),
        ("ready", 2, 11, n(PROBE + 15_001)),
        ("ready", 2, 12, bytes(b"wrong")),
        ("retention", 2, 6, bytes([2; 32])),
        ("retention", 2, 9, wrong.clone()),
        ("retention", 2, 10, n(ACCEPT - 1)),
        ("retention", 2, 12, wrong),
        ("retention", 2, 13, n(REFERENCE.size + 1)),
        ("retention", 2, 14, n(END + 1)),
        ("evidence", 1, 4, bytes([1])),
        ("evidence", 2, 4, bytes([])),
        ("evidence", 3, 4, bytes([])),
        ("packet", 0, 2, vec![0x18, 1]),
        ("schedule", 0, 2, vec![0x18, 1]),
        ("ready", 2, 2, vec![0x18, 1]),
        ("slot", 2, 18, vec![0x18, 0]),
        ("offer", 2, 13, vec![0x18, 0]),
    ] {
        let f = fixture(|name, i, fields| {
            if name == stage && i == index {
                fields[field - 1] = value.clone();
            }
        });
        assert!(f.parse(LAUNCH).is_err(), "{stage} {index} field {field}");
    }
}

#[test]
fn invalid_signatures_even_with_recomputed_hashes() {
    for role in [
        "release",
        "offer",
        "proposal",
        "receipt",
        "ready",
        "retention",
    ] {
        let f = generate(role, |_, _, _| {});
        assert!(f.parse(LAUNCH).is_err(), "{role}");
    }
    for (stage, index, k) in [
        ("packet", 0, 3),
        ("proposal", 2, 5),
        ("evidence", 1, 1),
        ("evidence", 2, 2),
        ("evidence", 2, 3),
        ("evidence", 3, 4),
    ] {
        let f = fixture(|name, i, fields| {
            if name == stage && i == index {
                *fields[k - 1].last_mut().unwrap() ^= 1;
            }
        });
        assert!(f.parse(LAUNCH).is_err());
    }
}

#[test]
fn requires_independent_pins_and_exact_packet() {
    let f = fixture(|_, _, _| {});
    let valid = [
        hex(&public(1)),
        NETWORK.into(),
        hex(&f.release),
        hex(&hash(&f.schedule)),
        hex(&f.packet),
    ];
    let parse = |v: &[String; 5]| Activation::parse(&v[0], &v[1], &v[2], &v[3], &v[4], LAUNCH);
    for i in 0..5 {
        let mut args = valid.clone();
        for wrong in [
            String::new(),
            "ab".repeat(32),
            valid[i].to_uppercase(),
            "abé".into(),
        ] {
            args[i] = wrong;
            assert!(parse(&args).is_err());
        }
    }
    let mut args = valid;
    for malformed in [
        format!("{}00", args[4]),
        args[4][..args[4].len() - 2].into(),
        "ff".repeat(MAX_PACKET + 1),
        "a501781362756e6b65722f70617065722d6c61756e63680201035bffffffffffffffff".into(),
        "9f".repeat(MAX_PACKET),
    ] {
        args[4] = malformed;
        assert!(parse(&args).is_err());
    }
}
