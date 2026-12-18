//! The passphrase typed at a terminal. Each test gives the signer a new
//! pseudo-terminal and plays the person at its other end.

mod pty;

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pty::{Terminal, directory};

const PHRASE: &str = "synthetic-only test phrase";
const NEW: &str = "New owner passphrase, 16 characters or more: ";
const AGAIN: &str = "Type it again: ";
const ASK: &str = "Owner passphrase: ";

fn finish(child: Child) -> (bool, String, String) {
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn piped(dir: &Path, args: &[&str], phrase: &str) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bunker-authority"))
        .env_clear()
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = writeln!(child.stdin.take().unwrap(), "{phrase}");
    finish(child)
}

#[test]
fn a_typed_passphrase_makes_a_vault_and_signs_without_being_shown() {
    let temp = directory();
    let dir = temp.path();
    let vault = dir.join("owner.vault");
    let path = vault.to_str().unwrap();

    let mut t = Terminal::open();
    assert!(t.restored());
    let child = t.run(dir, &["init", path]);
    t.shows(NEW);
    assert!(!t.restored(), "the passphrase would be echoed");
    t.types(format!("{PHRASE}\n").as_bytes());
    t.shows(AGAIN);
    t.types(format!("{PHRASE}\n").as_bytes());
    let (ok, owner, errors) = finish(child);
    assert!(ok && errors.is_empty() && owner.trim_end().len() == 64);
    assert!(t.restored(), "the terminal was left without echo");

    // The same key opens from a pipe with the same passphrase, so exactly
    // what was typed protects the vault.
    assert_eq!(
        piped(dir, &["public-key", path], PHRASE),
        (true, owner.clone(), String::new())
    );

    // Signing asks once. A mistake is taken back with backspace, and Ctrl-U
    // starts over.
    let expire = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let (pin, digest, expire) = (owner.trim_end(), "ab".repeat(32), expire.to_string());
    let approve = ["approve-plan", path, pin, "test-net", &digest, &expire];
    let child = t.run(dir, &approve);
    t.shows(ASK);
    t.types(b"something else entirely\x15");
    t.types(format!("{PHRASE}xy\x7f\x08\n").as_bytes());
    let (ok, receipt, errors) = finish(child);
    assert!(ok && errors.is_empty() && receipt.contains(pin) && receipt.contains(&digest));
    assert!(t.restored());

    let child = t.run(dir, &approve);
    t.shows(ASK);
    t.types(b"wrong synthetic phrase\n");
    assert_eq!(
        finish(child),
        (false, String::new(), "authority request denied\n".into())
    );
    assert!(t.restored());

    // Nothing that was typed reached the screen or the answers.
    t.shows("\n");
    let screen = String::from_utf8_lossy(&t.seen);
    for typed in [PHRASE, "something else", "wrong synthetic"] {
        assert!(!screen.contains(typed) && !owner.contains(typed) && !receipt.contains(typed));
    }
    assert_eq!(screen.matches(ASK).count(), 2);
}

#[test]
fn a_new_passphrase_is_typed_twice_and_can_be_cancelled() {
    let temp = directory();
    let dir = temp.path();
    let vault = dir.join("owner.vault");
    let path = vault.to_str().unwrap();
    let denied = (false, String::new(), "authority request denied\n".into());

    let mut t = Terminal::open();
    let child = t.run(dir, &["init", path]);
    t.shows(NEW);
    t.types(format!("{PHRASE}\n").as_bytes());
    t.shows(AGAIN);
    t.types(b"synthetic-only test phrasf\n");
    assert_eq!(finish(child), denied);
    t.shows("The two differ. No vault was made.");
    assert!(t.restored() && !vault.exists());

    // Too short is said at once, and nothing after Ctrl-C, Ctrl-D or Escape.
    let child = t.run(dir, &["init", path]);
    t.shows(NEW);
    t.types(b"fifteen letters\n");
    assert_eq!(finish(child), denied);
    t.shows("That is shorter than 16 characters. No vault was made.");
    assert!(t.restored() && !vault.exists());
    for cancel in [b"\x03", b"\x04", b"\x1b"] {
        let child = t.run(dir, &["init", path]);
        t.shows(NEW);
        t.types(b"synthetic-only");
        t.types(cancel);
        assert_eq!(finish(child), denied);
        assert!(
            t.restored(),
            "a cancelled prompt left the terminal without echo"
        );
    }
    assert!(!vault.exists());

    // What was typed before the prompt is dropped, not taken as the passphrase.
    t.types(format!("{PHRASE}\n{PHRASE}\n").as_bytes());
    std::thread::sleep(Duration::from_millis(200));
    let child = t.run(dir, &["init", path]);
    t.shows(NEW);
    t.types(b"\x03");
    assert_eq!(finish(child), denied);
    assert!(!vault.exists());
}
