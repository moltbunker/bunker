mod retirement;

use super::*;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Barrier;
use std::thread;

const JOURNAL: &str = ".bunker-research-issuance-v1";

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    chmod(path, 0o600);
}

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o700);
    // Only the file metadata is relevant. This is not a usable vault.
    let vault = dir.path().join("vault");
    initialize(&vault).unwrap();
    write(&vault, &[0; crate::vault::SIZES[0]]);
    (dir, vault)
}

fn first() -> Decision {
    Decision {
        owner: [1; 32],
        agent: [2; 32],
        generation: 1,
        previous: [0; 32],
        release: [3; 32],
        activation: [4; 32],
        starts_ms: 100,
        ends_ms: 200,
        retry_only: false,
    }
}

fn next() -> Decision {
    Decision {
        generation: 2,
        previous: first().release,
        release: [5; 32],
        activation: [6; 32],
        starts_ms: 200,
        ends_ms: 300,
        ..first()
    }
}

fn enroll(vault: &Path, d: Decision) -> Result<()> {
    review(vault, d.owner, d.agent, d.generation, d.previous, d.release)
}

fn marker(vault: &Path) -> PathBuf {
    vault.with_file_name(files::marker_name(vault).unwrap())
}

fn id(vault: &Path) -> Hash {
    fs::read(marker(vault)).unwrap().try_into().unwrap()
}

fn encode(id: Hash, heads: &[Head]) -> Vec<u8> {
    encode_journal(id, heads, false)
}

fn encoded(vault: &Path, activated: &[Decision]) -> Vec<u8> {
    let heads: Vec<_> = activated.iter().map(Decision::head).collect();
    encode(id(vault), &heads)
}

fn issued() -> (tempfile::TempDir, PathBuf) {
    let (dir, vault) = fixture();
    enroll(&vault, first()).unwrap();
    commit(&vault, &first()).unwrap();
    (dir, vault)
}

#[test]
fn https_only_for_current_activated_window() {
    let (_dir, vault) = fixture();
    let check = |d: Decision, now, expiry| {
        check_https(
            &vault,
            d.owner,
            d.agent,
            d.release,
            d.activation,
            now,
            expiry,
        )
    };
    let d = first();
    assert!(check(d, 100, 200).is_err());
    enroll(&vault, d).unwrap();
    assert!(check(d, 100, 200).is_err());
    commit(&vault, &d).unwrap();
    check(d, 100, 200).unwrap();
    for (now, expiry) in [(99, 200), (150, 150), (150, 201), (200, 201)] {
        assert!(check(d, now, expiry).is_err());
    }
    for other in [
        Decision {
            owner: [7; 32],
            ..d
        },
        Decision {
            agent: [7; 32],
            ..d
        },
        Decision {
            release: [7; 32],
            ..d
        },
        Decision {
            activation: [7; 32],
            ..d
        },
    ] {
        assert!(check(other, 100, 200).is_err());
    }
    let n = next();
    enroll(&vault, n).unwrap();
    assert!(check(d, 100, 200).is_err());
    assert!(
        check(
            Decision {
                activation: d.activation,
                ..n
            },
            100,
            200
        )
        .is_err()
    );
    retire(&vault, n.owner, n.agent, n.generation, n.release).unwrap();
    assert!(check(n, 200, 300).is_err());
}

#[test]
fn retries_exact_current_only_and_chains_across_reopens() {
    let (dir, vault) = fixture();
    let journal = dir.path().join(JOURNAL);
    let path = journal.join("heads");
    assert_eq!(fs::read(&path).unwrap(), encoded(&vault, &[]));
    assert!(enroll(&vault, next()).is_err());
    assert!(commit(&vault, &first()).is_err());
    enroll(&vault, first()).unwrap();
    assert!(
        commit(
            &vault,
            &Decision {
                retry_only: true,
                ..first()
            }
        )
        .is_err()
    );
    commit(&vault, &first()).unwrap();
    let original = fs::metadata(&path).unwrap();
    assert_eq!(fs::metadata(&journal).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(original.mode() & 0o7777, 0o600);
    assert_eq!(original.nlink(), 1);
    enroll(&vault, first()).unwrap();
    commit(&vault, &first()).unwrap();
    commit(
        &vault,
        &Decision {
            retry_only: true,
            ..first()
        },
    )
    .unwrap();
    assert_eq!(fs::metadata(&path).unwrap().ino(), original.ino());
    for bad in [
        Decision {
            activation: [7; 32],
            ..first()
        },
        Decision {
            starts_ms: 99,
            ..first()
        },
        Decision {
            ends_ms: 201,
            ..first()
        },
        next(),
    ] {
        for retry_only in [true, false] {
            assert!(commit(&vault, &Decision { retry_only, ..bad }).is_err());
        }
    }
    for bad in [
        Decision {
            release: [7; 32],
            ..first()
        },
        Decision {
            previous: [7; 32],
            ..next()
        },
        Decision {
            generation: 3,
            ..next()
        },
        Decision {
            owner: [7; 32],
            ..next()
        },
        Decision {
            agent: [7; 32],
            ..next()
        },
    ] {
        assert!(enroll(&vault, bad).is_err());
        assert!(commit(&vault, &bad).is_err());
        assert_eq!(fs::read(&path).unwrap(), encoded(&vault, &[first()]));
    }
    enroll(&vault, next()).unwrap();
    assert!(enroll(&vault, first()).is_err());
    assert!(commit(&vault, &first()).is_err());
    assert!(
        commit(
            &vault,
            &Decision {
                retry_only: true,
                ..next()
            }
        )
        .is_err()
    );
    assert!(
        commit(
            &vault,
            &Decision {
                activation: first().activation,
                ..next()
            }
        )
        .is_err()
    );
    commit(&vault, &next()).unwrap();
    commit(&vault, &next()).unwrap();
    assert!(commit(&vault, &first()).is_err());
    let other = dir.path().join("replacement-vault");
    initialize(&other).unwrap();
    assert_eq!(id(&other), id(&vault));
    write(&other, &[0; crate::vault::SIZES[0]]);
    assert!(commit(&other, &first()).is_err());
    commit(&other, &next()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), encoded(&vault, &[next()]));
    assert!(!journal.join("pending").exists());
}

#[test]
fn unactivated_genesis_can_be_superseded() {
    let (_dir, vault) = fixture();
    enroll(&vault, first()).unwrap();
    enroll(&vault, next()).unwrap();
    assert!(commit(&vault, &first()).is_err());
    commit(
        &vault,
        &Decision {
            starts_ms: 100,
            ..next()
        },
    )
    .unwrap();
}

#[test]
fn serving_window_survives_skipped_generations() {
    let (_dir, vault) = issued();
    let mut d = next();
    for generation in 2..=6 {
        d.generation = generation;
        d.release = [generation as u8 + 4; 32];
        enroll(&vault, d).unwrap();
        enroll(&vault, d).unwrap();
        for (start, end) in [(1, 50), (100, 200), (199, 300)] {
            let bad = Decision {
                activation: [80; 32],
                starts_ms: start,
                ends_ms: end,
                ..d
            };
            assert!(commit(&vault, &bad).is_err());
        }
        if generation == 6 {
            commit(
                &vault,
                &Decision {
                    activation: [80; 32],
                    starts_ms: 200,
                    ..d
                },
            )
            .unwrap();
        }
        d.previous = d.release;
    }
}

fn race(vault: &Path, proposals: &[Decision]) -> Vec<Decision> {
    let ready = Barrier::new(proposals.len());
    thread::scope(|scope| {
        let handles: Vec<_> = proposals
            .iter()
            .map(|d| {
                scope.spawn(|| {
                    ready.wait();
                    commit(vault, d).ok().map(|()| *d)
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect()
    })
}

#[test]
fn simultaneous_forks_choose_one_winner_and_retries_agree() {
    let (_dir, vault) = fixture();
    for d in [first(), next()] {
        enroll(&vault, d).unwrap();
        let proposals: Vec<_> = (20..32)
            .map(|id| Decision {
                activation: [id; 32],
                ..d
            })
            .collect();
        let winners = race(&vault, &proposals);
        assert_eq!(winners.len(), 1);
        assert_eq!(race(&vault, &[winners[0]; 8]).len(), 8);
        for proposal in &proposals {
            assert_eq!(commit(&vault, proposal).is_ok(), *proposal == winners[0]);
        }
    }
}

#[test]
fn simultaneous_independent_subjects_do_not_overwrite_each_other() {
    let (dir, vault) = fixture();
    let mut subjects: Vec<_> = (1..=4)
        .flat_map(|owner| {
            (1..=3).map(move |agent| Decision {
                owner: [owner; 32],
                agent: [agent; 32],
                ..first()
            })
        })
        .collect();
    subjects.reverse();
    for d in &subjects {
        enroll(&vault, *d).unwrap();
    }
    assert_eq!(race(&vault, &subjects).len(), subjects.len());
    subjects.reverse();
    let path = dir.path().join(JOURNAL).join("heads");
    assert_eq!(fs::read(&path).unwrap(), encoded(&vault, &subjects));
    enroll(&vault, next()).unwrap();
    commit(&vault, &next()).unwrap();
    subjects[1] = next();
    assert_eq!(fs::read(&path).unwrap(), encoded(&vault, &subjects));
}

#[test]
fn serialization_spans_replacement_and_final_barrier() {
    use rustix::fs::{FlockOperation, flock};
    use rustix::io::Errno;

    let (dir, vault) = issued();
    let mut journal = files::Journal::lock(&vault, false).unwrap();
    let other = File::open(dir.path()).unwrap();
    let attempt = || flock(&other, FlockOperation::NonBlockingLockExclusive);
    assert_eq!(attempt(), Err(Errno::AGAIN));
    let bytes = encoded(&vault, &[next()]);
    journal.replace(&bytes).unwrap();
    assert_eq!(attempt(), Err(Errno::AGAIN));
    journal.sync(&bytes).unwrap();
    assert_eq!(attempt(), Err(Errno::AGAIN));
    drop(journal);
    attempt().unwrap();
}

#[test]
fn path_replacement_while_locked_prevents_commit() {
    let (dir, vault) = issued();
    let mut journal = files::Journal::lock(&vault, false).unwrap();
    let head = dir.path().join(JOURNAL).join("heads");
    let original = dir.path().join("original");
    fs::rename(&head, &original).unwrap();
    write(&head, &encoded(&vault, &[first()]));
    assert!(journal.sync(&encoded(&vault, &[first()])).is_err());
    fs::rename(&original, &head).unwrap();
    let m = marker(&vault);
    let id = id(&vault);
    fs::rename(&m, &original).unwrap();
    write(&m, &id);
    assert!(journal.sync(&encoded(&vault, &[first()])).is_err());
    fs::rename(&original, &m).unwrap();
    fs::rename(&vault, &original).unwrap();
    write(&vault, &[0; crate::vault::SIZES[0]]);
    assert!(journal.replace(&encoded(&vault, &[next()])).is_err());
    assert!(!dir.path().join(JOURNAL).join("pending").exists());
    assert_eq!(fs::read(&head).unwrap(), encoded(&vault, &[first()]));
}

#[test]
fn interrupted_writes_fail_closed_and_only_identical_complete_staging_resumes() {
    let (dir, vault) = issued();
    let journal = dir.path().join(JOURNAL);
    let head = journal.join("heads");
    let pending = journal.join("pending");
    enroll(&vault, next()).unwrap();
    let before = fs::read(&head).unwrap();
    let intended = encoded(&vault, &[next()]);
    write(&pending, &intended[..intended.len() - 1]);
    assert!(commit(&vault, &next()).is_err());
    assert_eq!(fs::read(&head).unwrap(), before);
    assert_eq!(fs::read(&pending).unwrap(), intended[..intended.len() - 1]);
    write(&pending, &intended);
    // A staged file is not a committed decision. Fresh proofs alone cannot
    // promote it to a first activation.
    assert!(
        commit(
            &vault,
            &Decision {
                retry_only: true,
                ..next()
            }
        )
        .is_err()
    );
    assert!(
        commit(
            &vault,
            &Decision {
                activation: [7; 32],
                ..next()
            }
        )
        .is_err()
    );
    assert_eq!(fs::read(&head).unwrap(), before);
    assert_eq!(fs::read(&pending).unwrap(), intended);
    commit(&vault, &next()).unwrap();
    assert!(!pending.exists());
    assert_eq!(fs::read(&head).unwrap(), intended);
    fs::remove_file(&head).unwrap();
    assert!(commit(&vault, &first()).is_err());
    assert!(commit(&vault, &next()).is_err());
    assert!(!head.exists());
}

#[test]
fn parent_and_vault_must_be_private_and_canonical() {
    let (dir, vault) = issued();
    let alias = dir.path().join("alias");
    for invalid in [
        PathBuf::from("vault"),
        dir.path().join("../vault"),
        dir.path().join("./vault"),
        dir.path().join("vault/"),
        dir.path().join("missing"),
    ] {
        assert!(commit(&invalid, &first()).is_err());
    }
    chmod(dir.path(), 0o750);
    assert!(commit(&vault, &first()).is_err());
    chmod(dir.path(), 0o700);
    chmod(&vault, 0o640);
    assert!(commit(&vault, &first()).is_err());
    chmod(&vault, 0o600);
    fs::hard_link(&vault, &alias).unwrap();
    assert!(commit(&vault, &first()).is_err());
    fs::remove_file(&alias).unwrap();
    symlink(&vault, &alias).unwrap();
    assert!(commit(&alias, &first()).is_err());
    fs::remove_file(&alias).unwrap();
    symlink(dir.path(), &alias).unwrap();
    assert!(commit(&alias.join("vault"), &first()).is_err());
    enroll(&vault, first()).unwrap();
    commit(&vault, &first()).unwrap();
}

#[test]
fn refuses_substituted_journal_directory() {
    let (dir, vault) = issued();
    let journal = dir.path().join(JOURNAL);
    chmod(&journal, 0o750);
    assert!(commit(&vault, &first()).is_err());
    chmod(&journal, 0o700);
    let moved = dir.path().join("other");
    fs::rename(&journal, &moved).unwrap();
    symlink(&moved, &journal).unwrap();
    assert!(commit(&vault, &first()).is_err());
    assert!(commit(&vault, &next()).is_err());
    assert_eq!(
        fs::read(moved.join("heads")).unwrap(),
        encoded(&vault, &[first()])
    );
}

#[test]
fn refuses_linked_or_insecure_head_and_stage() {
    for name in ["heads", "pending"] {
        let (dir, vault) = issued();
        enroll(&vault, next()).unwrap();
        let path = dir.path().join(JOURNAL).join(name);
        let other = dir.path().join("other");
        if name == "pending" {
            write(&path, &encoded(&vault, &[next()]));
        }
        let original = fs::read(&path).unwrap();
        chmod(&path, 0o640);
        assert!(commit(&vault, &next()).is_err());
        chmod(&path, 0o600);
        fs::hard_link(&path, &other).unwrap();
        assert!(commit(&vault, &next()).is_err());
        fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        assert!(commit(&vault, &next()).is_err());
        assert_eq!(fs::read(&other).unwrap(), original);
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    }
}

#[test]
fn damaged_or_oversized_head_is_never_reinitialized() {
    let (dir, vault) = issued();
    let path = dir.path().join(JOURNAL).join("heads");
    let mut changed = encoded(&vault, &[first()]);
    changed[MAGIC_V2.len()] ^= 1;
    for damaged in [changed, vec![], encoded(&vault, &[first(), first()])] {
        write(&path, &damaged);
        assert!(commit(&vault, &first()).is_err());
        assert!(commit(&vault, &next()).is_err());
        assert_eq!(fs::read(&path).unwrap(), damaged);
    }
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(MAX_BYTES as u64 + 1)
        .unwrap();
    assert!(commit(&vault, &first()).is_err());
    assert_eq!(fs::metadata(&path).unwrap().len(), MAX_BYTES as u64 + 1);
}

#[test]
fn only_canonical_complete_histories_are_read() {
    let d = first();
    for bad in [
        Decision {
            owner: [0; 32],
            ..d
        },
        Decision {
            agent: [0; 32],
            ..d
        },
        Decision { generation: 0, ..d },
        Decision { starts_ms: 0, ..d },
        Decision {
            ends_ms: d.starts_ms,
            ..d
        },
        Decision {
            ends_ms: u64::MAX,
            ..d
        },
        Decision {
            generation: i64::MAX as u64 + 1,
            ..next()
        },
        Decision {
            previous: [1; 32],
            ..d
        },
        Decision {
            previous: [0; 32],
            ..next()
        },
        Decision {
            release: [0; 32],
            ..d
        },
        Decision {
            release: d.release,
            ..next()
        },
        Decision {
            activation: [0; 32],
            ..d
        },
        Decision {
            activation: d.release,
            ..d
        },
    ] {
        assert!(bad.head().validate().is_err());
        assert!(decode([1; 32], &encode([1; 32], &[bad.head()])).is_err());
    }
    let id = [1; 32];
    let bytes = encode(id, &[d.head()]);
    for i in 0..bytes.len() {
        assert!(decode(id, &bytes[..i]).is_err());
        let mut changed = bytes.clone();
        changed[i] ^= 1;
        assert!(decode(id, &changed).is_err());
    }
    assert!(decode([0; 32], &encode([0; 32], &[])).is_err());
    assert!(decode([2; 32], &bytes).is_err());
    assert!(decode(id, &encode(id, &[])).unwrap().is_empty());
    assert!(decode(id, &encode(id, &[d.head(), next().head()])).is_err());
    let out_of_order = Decision {
        owner: [9; 32],
        ..d
    };
    assert!(decode(id, &encode(id, &[out_of_order.head(), d.head()])).is_err());
    for bad in [
        Window {
            generation: 2,
            ..d.head().last
        },
        Window {
            generation: 0,
            ..d.head().last
        },
        Window {
            ends_ms: 100,
            ..Window::default()
        },
    ] {
        assert!(
            decode(
                id,
                &encode(
                    id,
                    &[Head {
                        last: bad,
                        ..d.head()
                    }]
                )
            )
            .is_err()
        );
    }
}

#[test]
fn subject_cap_preserves_existing_heads() {
    let subjects: Vec<_> = (1..=MAX_HEADS)
        .map(|index| {
            let mut d = first();
            d.agent[..8].copy_from_slice(&(index as u64).to_be_bytes());
            d.head()
        })
        .collect();
    let id = [5; 32];
    let encoded = encode(id, &subjects);
    assert_eq!(encoded.len(), MAX_BYTES - MAX_HEADS);
    let mut full = decode(id, &encoded).unwrap();
    assert!(advance(&mut full, first().head().reviewed).is_err());
    assert!(full == subjects);
    assert!(!advance(&mut full, subjects[42].reviewed).unwrap());
    assert!(
        advance(
            &mut full,
            Release {
                agent: subjects[42].reviewed.agent,
                ..next().head().reviewed
            }
        )
        .unwrap()
    );
    assert_eq!(encode(id, &full).len(), MAX_BYTES - MAX_HEADS);
    let upgraded = encode_journal(id, &full, true);
    assert_eq!(upgraded.len(), MAX_BYTES);
    assert!(decode(id, &upgraded).unwrap() == full);
    // An extra v2 record fits in the v3 byte limit but exceeds the subject cap.
    full.push(first().head());
    assert!(decode(id, &encode(id, &full)).is_err());
}

#[test]
fn journal_loss_blocks_reenrollment_and_genesis_even_for_a_new_vault() {
    let (dir, vault) = issued();
    let base = dir.path();
    let journal = base.join(JOURNAL);
    let restored = base.join("restored");
    let other = base.join("new-vault");
    fs::rename(&journal, &restored).unwrap();
    assert!(commit(&vault, &first()).is_err());
    assert!(enroll(&vault, first()).is_err());
    assert!(initialize(&other).is_err());
    assert!(!journal.exists());
    assert!(!marker(&other).exists());
    fs::rename(&restored, &journal).unwrap();
    commit(&vault, &first()).unwrap();
    fs::rename(journal.join("heads"), &restored).unwrap();
    assert!(enroll(&vault, first()).is_err());
    assert!(initialize(&other).is_err());
    assert!(!journal.join("heads").exists());
    assert!(!marker(&other).exists());
}

#[test]
fn absent_legacy_marker_never_creates_a_history_at_signing() {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o700);
    let vault = dir.path().join("preexisting");
    write(&vault, &[0; crate::vault::SIZES[0]]);
    assert!(initialize(&vault).is_err());
    assert!(enroll(&vault, first()).is_err());
    assert!(commit(&vault, &first()).is_err());
    assert!(!marker(&vault).exists());
    assert!(!dir.path().join(JOURNAL).exists());
    let other = dir.path().join("additional");
    initialize(&other).unwrap();
    assert!(enroll(&vault, first()).is_err());
    assert!(commit(&vault, &first()).is_err());
    assert!(!marker(&vault).exists());
}

#[test]
fn missing_wrong_or_substituted_marker_fails_closed() {
    let (dir, vault) = issued();
    let m = marker(&vault);
    let other = dir.path().join("other");
    let original = id(&vault);
    assert_eq!(fs::metadata(&m).unwrap().mode() & 0o7777, 0o600);
    assert_ne!(original, [0; 32]);
    fs::rename(&m, &other).unwrap();
    assert!(enroll(&vault, next()).is_err());
    assert!(commit(&vault, &first()).is_err());
    assert!(initialize(&dir.path().join("third")).is_err());
    assert!(!m.exists());
    fs::hard_link(&other, &m).unwrap();
    assert!(commit(&vault, &first()).is_err());
    fs::remove_file(&m).unwrap();
    symlink(&other, &m).unwrap();
    assert!(commit(&vault, &first()).is_err());
    fs::remove_file(&m).unwrap();
    for invalid in [vec![], vec![0; 32], vec![7; 32], vec![1; 33]] {
        write(&m, &invalid);
        assert!(enroll(&vault, first()).is_err());
        assert!(commit(&vault, &first()).is_err());
    }
    write(&m, &original);
    chmod(&m, 0o640);
    assert!(commit(&vault, &first()).is_err());
    chmod(&m, 0o600);
    commit(&vault, &first()).unwrap();
}

#[test]
fn valid_but_unrelated_journal_cannot_replace_the_original() {
    let (dir, vault) = issued();
    let (other, _) = fixture();
    let journal = dir.path().join(JOURNAL);
    fs::rename(&journal, dir.path().join("original")).unwrap();
    fs::rename(other.path().join(JOURNAL), &journal).unwrap();
    assert!(enroll(&vault, first()).is_err());
    assert!(commit(&vault, &first()).is_err());
    assert!(initialize(&dir.path().join("another")).is_err());
}

#[test]
fn independent_initializers_share_one_history_and_leave_unrelated_files_alone() {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o700);
    let note = dir.path().join("note");
    write(&note, b"unrelated");
    let vaults: Vec<_> = (0..6)
        .map(|i| dir.path().join(format!("owner-{i}")))
        .collect();
    let ready = Barrier::new(vaults.len());
    thread::scope(|scope| {
        for v in &vaults {
            scope.spawn(|| {
                ready.wait();
                initialize(v).unwrap();
                // Simulate process loss after marker fsync and before vault install.
                initialize(v).unwrap();
                write(v, &[0; crate::vault::SIZES[0]]);
            });
        }
    });
    let shared = id(&vaults[0]);
    enroll(&vaults[0], first()).unwrap();
    for v in &vaults {
        assert_eq!(id(v), shared);
        commit(v, &first()).unwrap();
        assert!(
            commit(
                v,
                &Decision {
                    activation: [23; 32],
                    ..first()
                }
            )
            .is_err()
        );
    }
    assert_eq!(fs::read(note).unwrap(), b"unrelated");
}

#[test]
fn conflicting_release_reviews_serialize_before_activation() {
    let (_dir, vault) = fixture();
    let mut previous = [0; 32];
    for mut d in [first(), next()] {
        d.previous = previous;
        let ready = Barrier::new(8);
        let winners: Vec<_> = thread::scope(|scope| {
            let ready = &ready;
            let vault = &vault;
            let handles: Vec<_> = (1..=8u8)
                .map(|i| {
                    scope.spawn(move || {
                        ready.wait();
                        let proposal = Decision {
                            release: [i + 10 * d.generation as u8; 32],
                            ..d
                        };
                        enroll(vault, proposal).ok().map(|()| proposal)
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().unwrap())
                .collect()
        });
        assert_eq!(winners.len(), 1);
        let winner = winners[0];
        commit(&vault, &winner).unwrap();
        assert!(enroll(&vault, d).is_err());
        previous = winner.release;
    }
}
