//! A valid passphrase by itself cannot authorize key export. Even a PTY
//! unrelated to the signer's foreground process group is refused.

mod pty;

use pty::{Terminal, directory};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const PHRASE: &str = "synthetic-only test phrase";
const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const OWNER: &str = "edb481daecbf889259fc80b23079ecb5d1f0db78dccf2ca573c21cbf49c18bde";
const AGENT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const HOLDER: &str = "016fe972ee15bffc83ff35d19d3e149a4a515dc1515bf05c6b182928ae3cb914";

fn restore(dir: &Path, path: &str) {
    let mut t = Terminal::open();
    let child = t.run(dir, &["kit-restore", path]);
    for (prompt, answer) in [
        ("Word 1: ", WORDS),
        ("16 characters or more: ", PHRASE),
        ("Type it again: ", PHRASE),
    ] {
        t.shows(prompt);
        t.types(format!("{answer}\n").as_bytes());
    }
    assert_eq!(
        t.finish(child),
        (Some(0), format!("{OWNER}\n"), String::new())
    );
}

#[test]
fn no_storage_keys_to_a_pipe_or_unrelated_terminal() {
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    restore(dir.path(), path);
    let args = ["storage-access", path, OWNER, AGENT];
    let mut child = Command::new(env!("CARGO_BIN_EXE_bunker-authority"))
        .env_clear()
        .current_dir(dir.path())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = writeln!(child.stdin.take().unwrap(), "{PHRASE}");
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"authority request denied\n");

    let mut terminal = Terminal::open();
    let child = terminal.run(dir.path(), &args);
    let (code, reply, err) = terminal.finish(child);
    assert!(code == Some(1) && reply.is_empty() && err == "authority request denied\n");
    assert!(terminal.seen.is_empty());
}

#[test]
fn both_data_decisions_show_the_scope_before_unlocking() {
    let dir = directory();
    let vault = dir.path().join("owner.vault");
    let path = vault.to_str().unwrap();
    restore(dir.path(), path);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    for (holders, title) in [
        (HOLDER, "Share this agent's data key"),
        ("-", "Stop sharing this agent's data key"),
    ] {
        let mut terminal = Terminal::open();
        let child = terminal.run(
            dir.path(),
            &[
                "approve-data",
                path,
                OWNER,
                "wasm",
                AGENT,
                "3",
                &now,
                holders,
            ],
        );
        let review = terminal.shows("Owner passphrase: ");
        for check in [title, OWNER, AGENT, "Network  wasm", "Epoch  3", "Ctrl-C"] {
            assert!(review.contains(check));
        }
        assert_eq!(review.contains(HOLDER), holders == HOLDER);
        terminal.types(&[3]);
        let (code, reply, err) = terminal.finish(child);
        assert!(code == Some(1) && reply.is_empty() && err == "authority request denied\n");
        assert!(terminal.restored());
    }
}
