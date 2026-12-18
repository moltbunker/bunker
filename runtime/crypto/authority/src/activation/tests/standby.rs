use super::*;
use crate::issuance;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

fn standby(edit: impl FnMut(&str, u8, &mut Vec<Bytes>)) -> Fixture {
    generate_version(2, "", edit)
}

#[test]
fn two_live_workers_can_launch_but_standby_never_votes() {
    for missing in 0..=3 {
        let f = standby(|stage, i, fields| {
            if stage == "evidence" && i == missing {
                fields[2] = bytes([]);
            }
        });
        let a = f.parse(LAUNCH).unwrap();
        assert_eq!(a.version(), 2);
        assert_eq!(a.starts_ms(), LAUNCH);
        assert_eq!(a.ends_ms(), END);
        assert_eq!(a.digest(), hash(&f.schedule));
        assert_eq!(a.evidence(), hash(&f.packet));
        assert!(!a.retry_only());
        f.assert_approval(&a, HANDOVER - 1);
        // The handover deadline must still bind when only B and C vote
        // and none of their evidence expires until after handover.
        assert!(f.parse(HANDOVER).is_err());
        assert!(crate::approval::sign_activation(&a, &key(1), HANDOVER).is_err());
        assert!(a.payload(&public(1), HANDOVER + 1).is_err());
    }
    let one = standby(|stage, i, fields| {
        if stage == "evidence" && (i == 1 || i == 2) {
            fields[2] = bytes([]);
        }
    });
    assert!(one.parse(LAUNCH).is_err());
    for remote in [2, 3] {
        let missing_copy = standby(|stage, i, fields| {
            if stage == "evidence" && i == remote {
                fields[3] = bytes([]);
            }
        });
        assert!(missing_copy.parse(LAUNCH).is_err());
    }
}

#[test]
fn packet_schedule_and_evidence_versions_are_closed() {
    for stage in ["packet", "schedule"] {
        for version in [0, 1, 3, 258, u64::MAX] {
            let f = standby(|name, _, fields| {
                if name == stage {
                    fields[1] = n(version);
                }
            });
            assert!(f.parse(LAUNCH).is_err());
        }
        let f = standby(|name, _, fields| {
            if name == stage {
                fields[1] = vec![0x18, 2];
            }
        });
        assert!(f.parse(LAUNCH).is_err());
        // Declared counts fail before any allocation or member traversal.
        for count in [0x83, 0x85, 0x9f] {
            let f = standby(|name, _, fields| {
                if name == stage {
                    fields[if name == "packet" { 4 } else { 9 }][0] = count;
                }
            });
            assert!(f.parse(LAUNCH).is_err());
        }
    }
    for (from, to) in [(1, 2), (2, 1)] {
        let f = generate_version(from, "", |name, _, fields| {
            if matches!(name, "packet" | "schedule") {
                fields[1] = n(to);
            }
        });
        assert!(f.parse(LAUNCH).is_err());
    }
    for stage in ["release", "proposal", "receipt", "ready", "retention"] {
        let f = standby(|name, _, fields| {
            if name == stage {
                fields[1] = n(2);
            }
        });
        assert!(f.parse(LAUNCH).is_err());
    }
}

#[test]
fn standby_lease_and_handover_are_mandatory_and_exact() {
    let bad = bytes([0x99; 32]);
    for (stage, index, field, value) in [
        ("slot", 1, 11, n(LAUNCH + 1)),
        ("slot", 1, 12, n(HANDOVER - 1)),
        ("slot", 1, 12, n(HANDOVER + 1)),
        ("slot", 2, 11, n(LAUNCH + 1)),
        ("slot", 2, 12, n(END - 1)),
        ("slot", 3, 11, n(LAUNCH + 1)),
        ("slot", 3, 12, n(END - 1)),
        ("slot", 4, 2, bytes(public(1))),
        ("slot", 4, 2, bytes(public(2))),
        ("slot", 4, 2, bytes(public(3))),
        ("slot", 4, 3, bytes(public(8))),
        ("slot", 4, 4, bad.clone()),
        ("slot", 4, 5, bad.clone()),
        ("slot", 4, 6, text("other")),
        ("slot", 4, 7, text("job-1")),
        ("slot", 4, 8, text("lease-2")),
        ("slot", 4, 9, n(4)),
        ("slot", 4, 10, n(2)),
        ("slot", 4, 11, n(HANDOVER - 1)),
        ("slot", 4, 11, n(HANDOVER + 1)),
        ("slot", 4, 12, n(END - 1)),
        ("slot", 4, 12, n(END + 1)),
        ("slot", 4, 15, n(MIN_STORAGE - 1)),
        ("member", 4, 2, bad.clone()),
        ("member", 4, 3, bytes([51; 32])),
        ("schedule", 0, 12, n(HANDOVER)),
        ("schedule", 0, 12, n(HANDOVER - 1)),
        ("schedule", 0, 12, n(u64::MAX)),
        ("capacity", 4, 1, n(1)),
        ("terms", 4, 3, n(57)),
        ("offer", 4, 6, n(ACCEPT)),
        ("proposal", 4, 3, map(vec![])),
        ("proposal", 4, 6, bad.clone()),
        ("receipt", 4, 7, bad.clone()),
        ("receipt", 4, 8, n(0)),
        ("evidence", 4, 1, bytes([])),
        ("evidence", 4, 2, bytes([])),
        ("evidence", 4, 3, bad.clone()),
        ("evidence", 4, 4, bad),
        ("evidence", 4, 4, vec![0xf6]),
    ] {
        let f = standby(|name, i, fields| {
            if name == stage && i == index {
                fields[field - 1] = value.clone();
            }
        });
        assert!(f.parse(LAUNCH).is_err(), "{stage} {index} field {field}");
    }
    for pos in [0, 1] {
        let f = standby(|stage, i, fields| {
            if stage == "evidence" && i == 4 {
                *fields[pos].last_mut().unwrap() ^= 1;
            }
        });
        assert!(f.parse(LAUNCH).is_err());
    }
    for accepted in [LAUNCH, LAUNCH + 1] {
        let f = standby(|stage, i, fields| match (stage, i) {
            ("offer", 4) => {
                fields[4] = n(LAUNCH);
                fields[5] = n(LAUNCH + 15_000);
            }
            ("receipt", 4) => fields[7] = n(accepted),
            _ => {}
        });
        assert_eq!(f.parse(LAUNCH + 1).is_ok(), accepted == LAUNCH);
    }
}

#[test]
fn handover_can_be_one_millisecond_after_launch() {
    for handover in [LAUNCH - 1, LAUNCH, LAUNCH + 1] {
        let f = standby(|stage, i, fields| match (stage, i) {
            ("slot", 1) => fields[11] = n(handover),
            ("slot", 4) => fields[10] = n(handover),
            ("evidence", 1) => fields[2] = bytes([]),
            _ => {}
        });
        assert_eq!(f.parse(LAUNCH).is_ok(), handover > LAUNCH);
    }
}

#[test]
fn both_versions_share_one_activation_and_final_expiry_fence() {
    let fixed = fixture(|_, _, _| {}).parse(LAUNCH).unwrap().decision();
    let v2 = standby(|_, _, _| {}).parse(LAUNCH).unwrap().decision();
    assert_eq!(fixed.release, v2.release);
    assert_ne!(fixed.activation, v2.activation);
    let at = HANDOVER - 1;
    let renewed = standby(|stage, i, fields| match stage {
        "ready" | "retention" => {
            fields[5] = bytes([if stage == "ready" { 70 + i } else { 80 + i }; 32]);
            fields[9] = n(at);
            fields[10] = n(if i == 1 { HANDOVER } else { at + 15_000 });
        }
        _ => {}
    });
    let updated = renewed.parse(at).unwrap();
    assert!(updated.retry_only());
    assert_eq!(updated.digest(), v2.activation);
    assert!(updated.payload(&public(1), HANDOVER).is_err());
    assert!(renewed.parse(HANDOVER).is_err());
    for (chosen, rejected) in [(fixed, v2), (v2, fixed)] {
        // Only journal metadata is relevant. No usable key is stored.
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("vault");
        issuance::initialize(&path).unwrap();
        fs::write(&path, [0; crate::vault::SIZES[0]]).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        let review = |d: issuance::Decision| {
            issuance::review(&path, d.owner, d.agent, d.generation, d.previous, d.release)
        };
        review(chosen).unwrap();
        assert!(issuance::commit(&path, &updated.decision()).is_err());
        issuance::commit(&path, &chosen).unwrap();
        assert!(issuance::commit(&path, &rejected).is_err());
        assert_eq!(
            issuance::commit(&path, &updated.decision()).is_ok(),
            chosen == v2
        );
        let mut next = issuance::Decision {
            generation: 2,
            release: [21; 32],
            previous: chosen.release,
            activation: [22; 32],
            starts_ms: HANDOVER,
            ends_ms: END + 1_000,
            ..chosen
        };
        review(next).unwrap();
        assert!(issuance::commit(&path, &next).is_err());
        next.starts_ms = END;
        issuance::commit(&path, &next).unwrap();
    }
}
