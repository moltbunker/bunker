use std::process::{Command, Stdio};

#[test]
fn validator_exposes_only_the_single_request_stdio_mode() {
    for args in [
        &[][..],
        &["--version"],
        &["--help"],
        &["--stdio", "untrusted-path"],
        &["--stdio", "--stdio"],
        // Even valid arguments must fail silently on empty stdin.
        &["--stdio"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_bunker-validator"))
            .env_clear()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
    }
}
