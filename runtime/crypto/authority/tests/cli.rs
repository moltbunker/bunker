mod support;

use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const INPUT: &[u8] = b"synthetic-only test phrase\n";

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    dir
}

fn command(dir: &Path, action: &str, file: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bunker-authority"));
    cmd.env_clear()
        .current_dir(dir)
        .args([action])
        .arg(file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn start(cmd: &mut Command, input: &[u8]) -> Child {
    let mut child = cmd.stdin(Stdio::piped()).spawn().unwrap();
    // A denied operation may already have closed the pipe.
    let _ = child.stdin.take().unwrap().write_all(input);
    child
}

fn finish(mut child: Child) -> Output {
    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("authority did not finish in time");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

fn denied(out: Output) {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(out.stderr == b"authority request denied\n");
}

fn accepted(out: Output) -> String {
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let text = std::str::from_utf8(&out.stdout)
        .unwrap()
        .strip_suffix('\n')
        .unwrap();
    assert!(
        text.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    text.to_owned()
}

fn decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn approval(dir: &Path, path: &Path, owner: &str) -> Command {
    let expire = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let mut cmd = command(dir, "approve-plan", path);
    cmd.args([owner, "test-net", &"ab".repeat(32), &expire.to_string()]);
    cmd
}

#[test]
fn create_once_pin_and_sign_in_distinct_processes() {
    let temp = directory();
    let dir = temp.path();
    let path = dir.join("owner.vault");
    let a = start(&mut command(dir, "init", &path), INPUT);
    let b = start(&mut command(dir, "init", &path), INPUT);
    let (a, b) = (finish(a), finish(b));
    let (winner, loser) = if a.status.success() { (a, b) } else { (b, a) };
    denied(loser);
    let owner = accepted(winner);
    assert_eq!(owner.len(), 64);
    assert_eq!(fs::read_dir(dir).unwrap().count(), 3);
    let info = fs::metadata(&path).unwrap();
    assert_eq!(info.permissions().mode() & 0o7777, 0o600);
    let original = fs::read(&path).unwrap();
    assert_eq!(original.len(), 80);
    let mut approve = approval(dir, &path, &owner);
    let receipt = accepted(finish(start(&mut approve, INPUT)));
    assert!(receipt.starts_with("8443a10132a058"));
    assert!(receipt.contains(&owner));
    assert!(receipt.contains(&"ab".repeat(32)));
    denied(finish(start(&mut approve, b"wrong synthetic phrase\n")));
    denied(finish(start(
        &mut approval(dir, &path, &"00".repeat(32)),
        INPUT,
    )));
    denied(finish(start(&mut command(dir, "init", &path), INPUT)));
    denied(finish(start(&mut command(dir, "sign", &path), INPUT)));
    assert!(fs::read(&path).unwrap() == original);
}

#[test]
fn release_approval_requires_all_pins_pipe_and_exact_arguments() {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let temp = directory();
    let dir = temp.path();
    let path = dir.join("owner.vault");
    let owner = accepted(finish(start(&mut command(dir, "init", &path), INPUT)));
    let public = decode(&owner);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let data = support::fixture(&public, "test-net", 16385, now, now + 600);
    let digest = format!("{:x}", Sha256::digest(&data));
    let mut payload = String::new();
    for byte in data {
        write!(&mut payload, "{byte:02x}").unwrap();
    }
    let mut approve = command(dir, "approve-release", &path);
    approve.args([&owner, "test-net", &digest, &"ab".repeat(32)]);
    denied(finish(start(&mut approve, INPUT)));
    approve.arg(&payload);
    denied(finish(start(&mut approve, b"wrong synthetic phrase\n")));
    let receipt = accepted(finish(start(&mut approve, INPUT)));
    assert!(receipt.starts_with("8443a10132a059"));
    assert!(receipt.contains(&payload));
    denied(finish(start(approve.arg("extra"), INPUT)));
    assert_eq!(fs::read_dir(dir).unwrap().count(), 3);
}

#[test]
fn research_retirement_signs_only_after_durable_exclusion() {
    use ed25519_dalek::{Signature, VerifyingKey};
    use minicbor::{Decoder, Encoder};
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let temp = directory();
    let dir = temp.path();
    let path = dir.join("owner.vault");
    let pin = accepted(finish(start(&mut command(dir, "init", &path), INPUT)));
    let owner = VerifyingKey::from_bytes(&decode(&pin).try_into().unwrap()).unwrap();
    let journal = dir.join(".bunker-research-issuance-v1");
    let heads = journal.join("heads");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let data = support::fixture(owner.as_bytes(), "research", 16385, now, now + 600);
    let digest = format!("{:x}", Sha256::digest(&data));
    let mut payload = String::new();
    for b in data {
        write!(&mut payload, "{b:02x}").unwrap();
    }
    let mut approve = command(dir, "approve-release", &path);
    approve.args([&pin, "research", &digest, &"ab".repeat(32), &payload]);
    let agent = "05".repeat(32);
    let args = [pin.as_str(), "research", &agent, "1", &digest];
    let request = |args: &[&str]| {
        let mut cmd = command(dir, "retire-release", &path);
        cmd.args(args);
        cmd
    };
    denied(finish(start(&mut request(&args), INPUT)));
    accepted(finish(start(&mut approve, INPUT)));
    let before = fs::read(&heads).unwrap();
    assert!(before.starts_with(b"BKRSCH02"));
    // A second vault shares this journal and sees the original head.
    // Its valid passphrase never authorizes retirement for the other owner.
    let second = dir.join("other.vault");
    let other_pin = accepted(finish(start(&mut command(dir, "init", &second), INPUT)));
    assert_ne!(other_pin, pin);
    denied(finish(start(
        command(dir, "retire-release", &second).args(args),
        INPUT,
    )));
    denied(finish(start(&mut request(&args[..4]), INPUT)));
    denied(finish(start(request(&args).arg("extra"), INPUT)));
    denied(finish(start(
        &mut request(&args),
        b"wrong synthetic phrase\n",
    )));
    let other = "41".repeat(32);
    for (i, value) in [
        (0, other.as_str()),
        (1, "test-net"),
        (2, &other),
        (3, "2"),
        (4, &other),
    ] {
        let mut changed = args;
        changed[i] = value;
        denied(finish(start(&mut request(&changed), INPUT)));
    }
    // A prepared signature must stay private if the journal cannot commit.
    let pending = journal.join("pending");
    fs::write(&pending, b"interrupted").unwrap();
    fs::set_permissions(&pending, Permissions::from_mode(0o600)).unwrap();
    denied(finish(start(&mut request(&args), INPUT)));
    assert_eq!(fs::read(&heads).unwrap(), before);
    fs::remove_file(pending).unwrap();
    let lost = finish(start(request(&args).stdout(Stdio::null()), INPUT));
    assert!(lost.status.success() && lost.stdout.is_empty() && lost.stderr.is_empty());
    let after = fs::read(&heads).unwrap();
    assert!(after.starts_with(b"BKRSCH03"));
    denied(finish(start(&mut approve, INPUT)));
    let reply = accepted(finish(start(&mut request(&args), INPUT)));
    assert_eq!(accepted(finish(start(&mut request(&args), INPUT))), reply);
    assert_eq!(fs::read(&heads).unwrap(), after);

    let raw = decode(&reply);
    let mut envelope = Decoder::new(&raw);
    assert_eq!(envelope.array().unwrap(), Some(4));
    let protected = envelope.bytes().unwrap();
    assert_eq!(protected, [0xa1, 0x01, 0x32]);
    assert_eq!(envelope.map().unwrap(), Some(0));
    let body = envelope.bytes().unwrap();
    let signature = Signature::from_bytes(envelope.bytes().unwrap().try_into().unwrap());
    assert_eq!(envelope.position(), raw.len());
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
        .bytes(body)
        .unwrap();
    owner
        .verify_strict(&input.into_writer(), &signature)
        .unwrap();
    let mut expected = Encoder::new(Vec::new());
    expected.map(7).unwrap();
    expected
        .u8(1)
        .unwrap()
        .str("bunker/retire-release")
        .unwrap();
    expected.u8(2).unwrap().u8(1).unwrap();
    expected.u8(3).unwrap().str("research").unwrap();
    expected.u8(4).unwrap().bytes(owner.as_bytes()).unwrap();
    expected.u8(5).unwrap().bytes(&[5; 32]).unwrap();
    expected.u8(6).unwrap().u8(1).unwrap();
    expected.u8(7).unwrap().bytes(&decode(&digest)).unwrap();
    assert_eq!(expected.into_writer(), body);
}

#[test]
fn build_approval_returns_two_owner_signatures_without_issuing_a_release() {
    use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
    use minicbor::{Decoder, Encoder};
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let temp = directory();
    let dir = temp.path();
    let path = dir.join("owner.vault");
    let pin = accepted(finish(start(&mut command(dir, "init", &path), INPUT)));
    let owner = VerifyingKey::from_bytes(&decode(&pin).try_into().unwrap()).unwrap();
    let journal = dir.join(".bunker-research-issuance-v1/heads");
    let before = fs::read(&journal).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut review = Encoder::new(Vec::new());
    review.array(16).unwrap();
    review.str("bunker/paper-build-review").unwrap();
    review.u8(1).unwrap();
    review.str("research").unwrap();
    review.bytes(owner.as_bytes()).unwrap();
    for seed in 2..=4 {
        let key = SigningKey::from_bytes(&[seed; 32]);
        review.bytes(key.verifying_key().as_bytes()).unwrap();
    }
    for field in 5..=7 {
        review.bytes(&[field; 32]).unwrap();
    }
    review.u32(256).unwrap();
    review.u8(1).unwrap();
    review.bytes(&[0; 32]).unwrap();
    review.bytes(&[9; 32]).unwrap();
    review.u64(now).unwrap();
    review.u64(now + 600).unwrap();
    let raw = review.into_writer();
    let hash = Sha256::digest(&raw);
    let digest = format!("{hash:x}");
    let mut packet = String::new();
    for byte in raw {
        write!(&mut packet, "{byte:02x}").unwrap();
    }
    let mut approve = command(dir, "approve-build", &path);
    approve.args([&pin, "research", &digest]);
    denied(finish(start(&mut approve, INPUT)));
    approve.arg(&packet);
    denied(finish(start(&mut approve, b"wrong synthetic phrase\n")));
    let receipt = accepted(finish(start(&mut approve, INPUT)));
    assert_eq!(accepted(finish(start(&mut approve, INPUT))), receipt);
    denied(finish(start(approve.arg("extra"), INPUT)));
    let mut altered = command(dir, "approve-build", &path);
    altered.args([&pin, "research", &"ab".repeat(32), &packet]);
    denied(finish(start(&mut altered, INPUT)));
    assert_eq!(fs::read(&journal).unwrap(), before);

    let bytes = decode(&receipt);
    let mut reply = Decoder::new(&bytes);
    assert_eq!(reply.array().unwrap(), Some(5));
    assert_eq!(reply.str().unwrap(), "bunker/paper-build-approval");
    assert_eq!(reply.u8().unwrap(), 1);
    assert_eq!(reply.bytes().unwrap(), &hash[..]);
    for domain in ["bunker/policy-head", "bunker/capability-grant"] {
        let envelope = reply.bytes().unwrap();
        let mut d = Decoder::new(envelope);
        assert_eq!(d.array().unwrap(), Some(4));
        let protected = d.bytes().unwrap();
        assert_eq!(protected, [0xa1, 0x01, 0x32]);
        assert_eq!(d.map().unwrap(), Some(0));
        let payload = d.bytes().unwrap();
        let sig = Signature::from_bytes(d.bytes().unwrap().try_into().unwrap());
        assert_eq!(d.position(), envelope.len());
        let mut input = Encoder::new(Vec::new());
        input.array(4).unwrap();
        input.str("Signature1").unwrap();
        input.bytes(protected).unwrap();
        input.bytes(&[]).unwrap();
        input.bytes(payload).unwrap();
        owner.verify_strict(&input.into_writer(), &sig).unwrap();
        let mut record = Decoder::new(payload);
        assert_eq!(record.map().unwrap(), Some(3));
        assert_eq!(record.u8().unwrap(), 1);
        assert_eq!(record.str().unwrap(), domain);
    }
    assert_eq!(reply.position(), bytes.len());
}

fn encode(raw: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut packet = String::new();
    for byte in raw {
        write!(&mut packet, "{byte:02x}").unwrap();
    }
    packet
}

fn verify_owner_record(owner: &ed25519_dalek::VerifyingKey, signed: &str, expected: &[u8]) {
    use ed25519_dalek::Signature;
    use minicbor::{Decoder, Encoder};

    let envelope = decode(signed);
    let mut d = Decoder::new(&envelope);
    assert_eq!(d.array().unwrap(), Some(4));
    assert_eq!(d.bytes().unwrap(), [0xa1, 0x01, 0x32]);
    assert_eq!(d.map().unwrap(), Some(0));
    assert_eq!(d.bytes().unwrap(), expected);
    let sig = Signature::from_bytes(d.bytes().unwrap().try_into().unwrap());
    assert_eq!(d.position(), envelope.len());
    let mut input = Encoder::new(Vec::new());
    input.array(4).unwrap();
    input.str("Signature1").unwrap();
    input.bytes(&[0xa1, 0x01, 0x32]).unwrap();
    input.bytes(&[]).unwrap();
    input.bytes(expected).unwrap();
    owner.verify_strict(&input.into_writer(), &sig).unwrap();
}

#[test]
fn recovery_signs_the_exact_review_without_altering_release_history() {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use minicbor::Encoder;
    use sha2::{Digest, Sha256};

    let temp = directory();
    let dir = temp.path();
    let path = dir.join("owner.vault");
    let pin = accepted(finish(start(&mut command(dir, "init", &path), INPUT)));
    let owner = VerifyingKey::from_bytes(&decode(&pin).try_into().unwrap()).unwrap();
    let journal = dir.join(".bunker-research-issuance-v1/heads");
    let before = fs::read(&journal).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut e = Encoder::new(Vec::new());
    e.map(16).unwrap();
    e.u8(1).unwrap().str("bunker/recovery-authority").unwrap();
    e.u8(2).unwrap().u8(1).unwrap();
    e.u8(3).unwrap().str("test-net").unwrap();
    e.u8(4).unwrap().bytes(owner.as_bytes()).unwrap();
    for i in 5..=6 {
        let public = SigningKey::from_bytes(&[i; 32]).verifying_key();
        e.u8(i).unwrap().bytes(public.as_bytes()).unwrap();
    }
    for i in 7..=12 {
        e.u8(i).unwrap().bytes(&[i; 32]).unwrap();
    }
    e.u8(13).unwrap();
    let generation_at = e.writer_mut().len();
    e.u8(1).unwrap();
    e.u8(14).unwrap().u64(now).unwrap();
    e.u8(15).unwrap().u64(now + 600).unwrap();
    let recipient = SigningKey::from_bytes(&[16; 32])
        .verifying_key()
        .to_montgomery();
    e.u8(16)
        .unwrap()
        .array(1)
        .unwrap()
        .bytes(recipient.as_bytes())
        .unwrap();
    let raw = e.into_writer();
    let digest = format!("{:x}", Sha256::digest(&raw));
    let packet = encode(&raw);
    let mut altered = command(dir, "approve-recovery", &path);
    altered.args([&pin, "test-net", &"ab".repeat(32), &packet]);
    denied(finish(start(&mut altered, INPUT)));
    let mut approve = command(dir, "approve-recovery", &path);
    approve.args([&pin, "test-net", &digest]);
    denied(finish(start(&mut approve, INPUT)));
    approve.arg(&packet);
    denied(finish(start(&mut approve, b"wrong synthetic phrase\n")));
    let signed = accepted(finish(start(&mut approve, INPUT)));
    assert_eq!(accepted(finish(start(&mut approve, INPUT))), signed);
    denied(finish(start(approve.arg("extra"), INPUT)));
    verify_owner_record(&owner, &signed, &raw);

    // Recompute the review digest even for invalid historical-event cases.
    let review = |packet: &[u8]| {
        let mut cmd = command(dir, "approve-recovery", &path);
        let digest = format!("{:x}", Sha256::digest(packet));
        cmd.args([&pin, "test-net", &digest, &encode(packet)]);
        finish(start(&mut cmd, INPUT))
    };
    let mut historical = raw.clone();
    historical[0] = 0xb1;
    historical.extend_from_slice(&[17, 0x58, 32]);
    historical.extend_from_slice(&[17; 32]);
    denied(review(&historical));
    historical[generation_at] = 2;
    verify_owner_record(&owner, &accepted(review(&historical)), &historical);
    denied(review(&historical[..historical.len() - 1]));
    historical[raw.len() + 1] = 0x78;
    denied(review(&historical));
    historical[raw.len() + 1] = 0x58;
    historical[raw.len() + 3..].fill(0);
    denied(review(&historical));
    assert_eq!(fs::read(&journal).unwrap(), before);
}

#[test]
fn backup_placement_signs_only_the_two_pinned_storage_leases() {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use minicbor::Encoder;
    use sha2::{Digest, Sha256};

    let temp = directory();
    let dir = temp.path();
    let path = dir.join("owner.vault");
    let pin = accepted(finish(start(&mut command(dir, "init", &path), INPUT)));
    let owner = VerifyingKey::from_bytes(&decode(&pin).try_into().unwrap()).unwrap();
    let journal = dir.join(".bunker-research-issuance-v1/heads");
    let before = fs::read(&journal).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let packet = |second_lease: u8| {
        let mut e = Encoder::new(Vec::new());
        e.map(16).unwrap();
        e.u8(1).unwrap().str("bunker/backup-placement").unwrap();
        e.u8(2).unwrap().u8(1).unwrap();
        e.u8(3).unwrap().str("test-net").unwrap();
        e.u8(4).unwrap().bytes(owner.as_bytes()).unwrap();
        for i in 5..=7 {
            let public = SigningKey::from_bytes(&[i; 32]).verifying_key();
            e.u8(i).unwrap().bytes(public.as_bytes()).unwrap();
        }
        e.u8(8).unwrap().bytes(&[8; 32]).unwrap();
        e.u8(9).unwrap().bytes(&[second_lease; 32]).unwrap();
        e.u8(10).unwrap().bytes(&[10; 32]).unwrap();
        e.u8(11).unwrap().u64((1 << 53) + 1).unwrap();
        e.u8(12).unwrap().bytes(&[12; 32]).unwrap();
        e.u8(13).unwrap().bytes(&[13; 32]).unwrap();
        e.u8(14).unwrap().u32(3_569_514).unwrap();
        e.u8(15).unwrap().u64(now).unwrap();
        e.u8(16).unwrap().u64(now + 600).unwrap();
        e.into_writer()
    };
    let raw = packet(9);
    let digest = format!("{:x}", Sha256::digest(&raw));
    let mut approve = command(dir, "approve-backup", &path);
    approve.args([&pin, "test-net", &digest]);
    denied(finish(start(&mut approve, INPUT)));
    approve.arg(encode(&raw));
    denied(finish(start(&mut approve, b"wrong synthetic phrase\n")));
    let signed = accepted(finish(start(&mut approve, INPUT)));
    verify_owner_record(&owner, &signed, &raw);
    assert_eq!(accepted(finish(start(&mut approve, INPUT))), signed);
    denied(finish(start(approve.arg("extra"), INPUT)));
    let duplicate = packet(8);
    for (action, hash, input) in [
        ("approve-recovery", digest.clone(), raw),
        ("approve-backup", digest, packet(10)),
        (
            "approve-backup",
            format!("{:x}", Sha256::digest(&duplicate)),
            duplicate,
        ),
    ] {
        let mut cmd = command(dir, action, &path);
        cmd.args([&pin, "test-net", &hash, &encode(&input)]);
        denied(finish(start(&mut cmd, INPUT)));
    }
    assert_eq!(fs::read(&journal).unwrap(), before);
}

#[test]
fn owner_can_recover_the_public_key_after_lost_init_output() {
    let temp = directory();
    let dir = temp.path();
    let path = dir.join("owner.vault");
    let child = start(command(dir, "init", &path).stdout(Stdio::null()), INPUT);
    let lost = finish(child);
    assert!(lost.status.success() && lost.stdout.is_empty() && lost.stderr.is_empty());
    let mut recover = command(dir, "public-key", &path);
    denied(finish(start(&mut recover, b"wrong synthetic input\n")));
    let pin = accepted(finish(start(&mut recover, INPUT)));
    assert_eq!(pin.len(), 64);
    assert_eq!(pin, accepted(finish(start(&mut recover, INPUT))));
    let approval = accepted(finish(start(&mut approval(dir, &path, &pin), INPUT)));
    assert!(approval.contains(&pin));
}

#[test]
fn refuse_even_unlinked_filesystem_fifo() {
    use rustix::fs::{Mode, OFlags, open};
    let temp = directory();
    let dir = temp.path();
    let path = dir.join("unused");
    let fifo = dir.join("fifo");
    #[cfg(target_os = "linux")]
    rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, Mode::from_raw_mode(0o600)).unwrap();
    // Darwin has no mkfifoat wrapper in rustix.
    #[cfg(target_os = "macos")]
    assert!(
        Command::new("/usr/bin/mkfifo")
            .env_clear()
            .current_dir(dir)
            .args(["-m", "600", "fifo"])
            .status()
            .unwrap()
            .success()
    );
    let input = open(
        &fifo,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let mut output = File::options().write(true).open(&fifo).unwrap();
    fs::remove_file(fifo).unwrap();
    output.write_all(INPUT).unwrap();
    drop(output);
    let child = command(dir, "init", &path)
        .stdin(File::from(input))
        .spawn()
        .unwrap();
    denied(finish(child));
    assert!(!path.exists());
}

#[test]
fn refuse_malformed_input_and_regular_files() {
    let temp = directory();
    let dir = temp.path();
    let path = dir.join("unused");
    for data in [
        b"".as_slice(),
        b"short\n",
        b"                \n",
        b"missing ending line break",
        b"synthetic test phrase\r\n",
        b"two phrases\nsecond\n",
        b"synthetic test\0phrase\n",
        &[b'x'; 1026],
    ] {
        denied(finish(start(&mut command(dir, "init", &path), data)));
    }
    let dummy = dir.join("synthetic-input");
    fs::write(&dummy, INPUT).unwrap();
    let wrong = command(dir, "init", &path)
        .stdin(File::open(dummy).unwrap())
        .spawn()
        .unwrap();
    denied(finish(wrong));
    let extra = command(dir, "init", &path)
        .arg("extra")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    denied(finish(extra));
    assert!(!path.exists());
}

#[test]
fn refuse_unsafe_vault_paths_and_permissions() {
    let temp = directory();
    let dir = temp.path();
    let absent = dir.join("absent");
    let pin = "00".repeat(32);
    denied(finish(start(&mut approval(dir, &absent, &pin), INPUT)));
    let vault = dir.join("owner");
    let pin = accepted(finish(start(&mut command(dir, "init", &vault), INPUT)));
    let alias = dir.join("alias");
    symlink(&vault, &alias).unwrap();
    let parent_link = dir.join("linked-parent");
    symlink(dir, &parent_link).unwrap();
    for file in [
        alias,
        parent_link.join("owner"),
        dir.join("../owner"),
        "owner".into(),
    ] {
        denied(finish(start(&mut approval(dir, &file, &pin), INPUT)));
    }
    let mut approve = approval(dir, &vault, &pin);
    fs::set_permissions(dir, Permissions::from_mode(0o750)).unwrap();
    denied(finish(start(&mut approve, INPUT)));
    denied(finish(start(&mut command(dir, "init", &absent), INPUT)));
    fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&vault, Permissions::from_mode(0o640)).unwrap();
    denied(finish(start(&mut approve, INPUT)));
    fs::set_permissions(&vault, Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&vault, dir.join("other-link")).unwrap();
    denied(finish(start(&mut approve, INPUT)));
    assert!(!absent.exists());
}
