use super::*;

fn retire_exact(vault: &Path, d: Decision) -> Result<()> {
    retire(vault, d.owner, d.agent, d.generation, d.release)
}

#[test]
fn only_current_unactivated_review_can_retire() {
    let (dir, vault) = fixture();
    let path = dir.path().join(JOURNAL).join("heads");
    let d = first();
    assert!(retire_exact(&vault, d).is_err());
    enroll(&vault, d).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(before.starts_with(b"BKRSCH02"));
    for wrong in [
        Decision {
            owner: [9; 32],
            ..d
        },
        Decision {
            agent: [9; 32],
            ..d
        },
        Decision {
            release: [9; 32],
            ..d
        },
        Decision { generation: 2, ..d },
        next(),
    ] {
        assert!(retire_exact(&vault, wrong).is_err());
    }
    assert_eq!(fs::read(&path).unwrap(), before);
    retire_exact(&vault, d).unwrap();
    let retired = fs::read(&path).unwrap();
    assert!(retired.starts_with(b"BKRSCH03"));
    assert_eq!(retired.len(), before.len() + 1);
    let meta = fs::metadata(&path).unwrap();
    retire_exact(&vault, d).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().ino(), meta.ino());
    assert!(enroll(&vault, d).is_err());
    assert!(commit(&vault, &d).is_err());
    assert!(
        commit(
            &vault,
            &Decision {
                retry_only: true,
                ..d
            }
        )
        .is_err()
    );
    assert!(
        enroll(
            &vault,
            Decision {
                previous: [9; 32],
                ..next()
            }
        )
        .is_err()
    );
    assert!(
        enroll(
            &vault,
            Decision {
                generation: 3,
                ..next()
            }
        )
        .is_err()
    );
    assert_eq!(fs::read(&path).unwrap(), retired);
    enroll(&vault, next()).unwrap();
    assert!(retire_exact(&vault, d).is_err());
    assert!(commit(&vault, &d).is_err());
    commit(&vault, &next()).unwrap();
    // Even an expired activation is final.
    assert!(retire_exact(&vault, next()).is_err());
    assert!(fs::read(&path).unwrap().starts_with(b"BKRSCH03"));
}

#[test]
fn upgrading_preserves_earlier_windows_and_other_subjects() {
    let (dir, vault) = issued();
    let path = dir.path().join(JOURNAL).join("heads");
    let other = Decision {
        agent: [8; 32],
        ..first()
    };
    enroll(&vault, other).unwrap();
    enroll(&vault, next()).unwrap();
    retire_exact(&vault, next()).unwrap();
    commit(&vault, &other).unwrap();
    assert!(retire_exact(&vault, other).is_err());
    retire_exact(&vault, next()).unwrap();
    let third = Decision {
        generation: 3,
        previous: next().release,
        release: [7; 32],
        ..next()
    };
    enroll(&vault, third).unwrap();
    assert!(
        commit(
            &vault,
            &Decision {
                starts_ms: 199,
                ..third
            }
        )
        .is_err()
    );
    commit(&vault, &third).unwrap();
    commit(&vault, &other).unwrap();
    let saved = fs::read(&path).unwrap();
    assert!(saved.starts_with(b"BKRSCH03"));
    assert!(decode(id(&vault), &saved).unwrap() == [third.head(), other.head()]);
}

#[test]
fn concurrent_activation_or_retirement_but_never_both() {
    let (_dir, vault) = fixture();
    let d = first();
    enroll(&vault, d).unwrap();
    let ready = Barrier::new(12);
    let retire = || retire_exact(&vault, d);
    let activate = || commit(&vault, &d);
    let winners = thread::scope(|scope| {
        let contenders: Vec<_> = (0..12)
            .map(|i| {
                let ready = &ready;
                scope.spawn(move || {
                    ready.wait();
                    let retiring = i % 2 == 0;
                    let result = if retiring { retire() } else { activate() };
                    result.ok().map(|()| retiring)
                })
            })
            .collect();
        contenders
            .into_iter()
            .filter_map(|c| c.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(winners.len(), 6);
    assert!(winners.iter().all(|w| *w == winners[0]));
    assert_eq!(retire().is_ok(), winners[0]);
    assert_ne!(activate().is_ok(), winners[0]);
    assert_eq!(enroll(&vault, d).is_err(), winners[0]);
}

#[test]
fn interrupted_upgrade_can_resume_only_the_identical_decision() {
    let (dir, vault) = fixture();
    let journal = dir.path().join(JOURNAL);
    let path = journal.join("heads");
    let pending = journal.join("pending");
    enroll(&vault, first()).unwrap();
    let before = fs::read(&path).unwrap();
    let expected = encode(
        id(&vault),
        &[Head {
            reviewed: first().head().reviewed,
            retired: true,
            last: Window::default(),
        }],
    );
    write(&pending, &expected[..expected.len() - 1]);
    assert!(retire_exact(&vault, first()).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    write(&pending, &expected);
    assert!(commit(&vault, &first()).is_err());
    assert!(enroll(&vault, next()).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    retire_exact(&vault, first()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), expected);
    assert!(!pending.exists());
    fs::remove_file(marker(&vault)).unwrap();
    assert!(retire_exact(&vault, first()).is_err());
    assert_eq!(fs::read(&path).unwrap(), expected);
}

#[test]
fn unknown_flags_contradictions_and_truncated_upgrades_are_denied() {
    let id = [1; 32];
    let mut invalid = first().head();
    invalid.retired = true;
    assert!(decode(id, &encode(id, &[invalid])).is_err());
    let bytes = encode_journal(id, &[first().head()], true);
    for i in 0..bytes.len() {
        assert!(decode(id, &bytes[..i]).is_err());
    }
    let body = &bytes[..bytes.len() - 32];
    let rehash = |mut b: Vec<u8>| {
        b.extend_from_slice(&Sha256::digest(&b));
        b
    };
    for flag in [2, 255] {
        let mut bad = body.to_vec();
        *bad.last_mut().unwrap() = flag;
        assert!(decode(id, &rehash(bad)).is_err());
    }
    assert!(decode(id, &rehash(body[..body.len() - 1].to_vec())).is_err());
    for version in [b"BKRSCH02", b"BKRSCH04"] {
        let mut bad = body.to_vec();
        bad[..8].copy_from_slice(version);
        assert!(decode(id, &rehash(bad)).is_err());
    }
}
