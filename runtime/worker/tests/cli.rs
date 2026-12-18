use std::process::Command;

#[test]
fn version_is_the_locked_package_version() {
    let out = Command::new(env!("CARGO_BIN_EXE_bunker-worker"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        out.stdout,
        concat!("bunker-worker ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn unknown_arguments_are_rejected_without_echoing_them() {
    let out = Command::new(env!("CARGO_BIN_EXE_bunker-worker"))
        .args(["--version", "synthetic-secret"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("synthetic-secret"));
}
