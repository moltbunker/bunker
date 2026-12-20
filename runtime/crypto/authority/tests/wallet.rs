//! Exercise the real CLI using only a public BIP39 vector in disposable vaults.
mod pty;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use pty::{Terminal, directory};

const ADDRESS: &str = "0x9858effd232b4033e47d90003d41ec34ecaeda94";
const PHRASE: &[u8] = b"synthetic wallet test phrase\n";

fn words() -> String {
    format!("{}about\n", "abandon ".repeat(11))
}

fn wallet(t: &mut Terminal, dir: &std::path::Path) -> String {
    let path = dir.join("owner.vault").to_str().unwrap().to_owned();
    let child = t.run(dir, &["kit-restore", &path]);
    t.shows("Word 1: ");
    t.types(words().as_bytes());
    t.shows("New owner passphrase, 16 characters or more: ");
    t.types(PHRASE);
    t.shows("Type it again: ");
    t.types(PHRASE);
    assert_eq!(t.finish(child).0, Some(0));
    path
}

fn decisions() -> (String, String) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let head = format!(
        "31337:{ADDRESS}:0x{}:0x{}:0x{}:0x{}",
        "1".repeat(64),
        "2".repeat(40),
        "3".repeat(40),
        "4".repeat(40)
    );
    let order = format!("0x{}:0x{}", "5".repeat(64), "6".repeat(64));
    let providers = format!(
        "0x{}:0x{}:0x{}",
        "7".repeat(40),
        "8".repeat(40),
        "9".repeat(40)
    );
    let pair = format!("Bunker-local-pair-v1:{head}:{order}:{}", now + 180);
    let purchase = format!(
        "Bunker-local-pay-v1:{head}:reserve:{order}:{providers}:100000000000000000000:2:7:3:{}:{}",
        now + 600,
        now + 180
    );
    (pair, purchase)
}

#[test]
fn restored_wallet_requires_matching_account_and_rejects_legacy_vaults() {
    let mut t = Terminal::open();
    let first = directory();
    let second = directory();
    for dir in [first.path(), second.path()] {
        let path = wallet(&mut t, dir);
        let child = t.run(dir, &["wallet-address", &path, ADDRESS]);
        t.shows("Owner passphrase: ");
        t.types(PHRASE);
        assert_eq!(
            t.finish(child),
            (Some(0), format!("{ADDRESS}\n"), String::new())
        );
        let wrong = format!("0x{}", "1".repeat(40));
        let child = t.run(dir, &["wallet-address", &path, &wrong]);
        t.shows("Owner passphrase: ");
        t.types(PHRASE);
        let (status, out, _) = t.finish(child);
        assert_eq!(status, Some(1));
        assert!(out.is_empty());
    }
    let old = first.path().join("legacy.vault");
    let mut bytes = [0u8; 96];
    bytes[..8].copy_from_slice(b"BKAUTH01");
    fs::write(&old, bytes).unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).unwrap();
    let child = t.run(first.path(), &["wallet-address", old.to_str().unwrap()]);
    let (status, out, _) = t.finish(child);
    assert_eq!(status, Some(1));
    assert!(out.is_empty());
}

#[test]
fn signer_shows_charge_and_requires_confirmation_then_matching_kit() {
    let mut t = Terminal::open();
    let dir = directory();
    let path = wallet(&mut t, dir.path());
    let (pair, purchase) = decisions();
    let child = t.run(dir.path(), &["wallet-sign", &path, &purchase]);
    let shown = t.shows("Type approve to sign: ");
    assert!(
        shown.contains(ADDRESS)
            && shown.contains("Gas sponsor")
            && shown.contains("Chain deadline")
    );
    assert!(shown.contains("Charge 600 BUNKER (600000000000000000000 wei)"));
    t.types(b"decline\n");
    let (status, out, _) = t.finish(child);
    assert_eq!(status, Some(1));
    assert!(out.is_empty() && t.restored());

    let child = t.run(dir.path(), &["wallet-sign", &path, &pair]);
    t.shows("Type approve to sign: ");
    t.types(b"approve\n");
    t.shows("Owner passphrase: ");
    t.types(PHRASE);
    let (status, out, err) = t.finish(child);
    assert_eq!(status, Some(0));
    assert!(out.len() == 131 && out.ends_with('\n') && err.is_empty());

    for correct in [false, true] {
        let child = t.run(dir.path(), &["wallet-sign", &path, &purchase]);
        t.shows("Type approve to sign: ");
        t.types(b"approve\n");
        t.shows("Owner passphrase: ");
        t.types(PHRASE);
        t.shows("Word 1: ");
        if correct {
            t.types(words().as_bytes());
        } else {
            t.types(
                b"legal winner thank year wave sausage worth useful legal winner thank yellow\n",
            );
        }
        let (status, out, err) = t.finish(child);
        if correct {
            assert_eq!(status, Some(0));
            assert!(err.is_empty() && out.len() == 261 && out.ends_with('\n'));
            assert!(
                out[..260]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
        } else {
            assert_eq!(status, Some(1));
            assert!(out.is_empty());
        }
        assert!(t.restored());
    }
    let result = Command::new(env!("CARGO_BIN_EXE_bunker-authority"))
        .env_clear()
        .current_dir(dir.path())
        .args(["wallet-sign", &path, &purchase])
        .stdin(Stdio::piped())
        .output()
        .unwrap();
    assert!(!result.status.success() && result.stdout.is_empty());
}
