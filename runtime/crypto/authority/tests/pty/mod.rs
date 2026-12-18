//! A pseudo-terminal for the signer, with the test as the person at its other
//! end. It is not the signer's controlling terminal, so a key such as Ctrl-C
//! reaches the signer as a byte and never as a signal.

// Each test file uses its own part of this.
#![allow(dead_code)]

use std::fs::{self, File, OpenOptions, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};

pub struct Terminal {
    person: OwnedFd,
    line: File,
    /// Everything the terminal has shown so far.
    pub seen: Vec<u8>,
    // Where the text that `shows` last waited for ended.
    at: usize,
}

impl Terminal {
    pub fn open() -> Self {
        let person = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        // Tests run side by side. A signer must not inherit another test's
        // end of a terminal, or that terminal never closes for its own signer.
        fcntl_setfd(&person, FdFlags::CLOEXEC).unwrap();
        grantpt(&person).unwrap();
        unlockpt(&person).unwrap();
        let name = ptsname(&person, Vec::new()).unwrap();
        let line = OpenOptions::new()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        Self {
            person,
            line,
            seen: Vec::new(),
            at: 0,
        }
    }

    /// Starts the signer with this terminal as its input. Its reply and its
    /// errors go to pipes of their own.
    pub fn run(&self, dir: &Path, args: &[&str]) -> Child {
        Command::new(env!("CARGO_BIN_EXE_bunker-authority"))
            .env_clear()
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::from(self.line.try_clone().unwrap()))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Waits until the terminal has shown `text` after what was last waited
    /// for, and returns everything it showed up to the end of `text`.
    pub fn shows(&mut self, text: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(found) = find(&self.seen[self.at..], text.as_bytes()) {
                let end = self.at + found + text.len();
                let shown = String::from_utf8_lossy(&self.seen[self.at..end]).into_owned();
                self.at = end;
                return shown;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "the terminal never showed {text:?}");
            self.read(left);
        }
    }

    // Takes what the terminal shows within `wait`. False when it showed nothing.
    fn read(&mut self, wait: Duration) -> bool {
        let timeout = Timespec::try_from(wait).unwrap();
        let ready = poll(
            &mut [PollFd::new(&self.person, PollFlags::IN)],
            Some(&timeout),
        )
        .unwrap();
        if ready != 1 {
            return false;
        }
        let mut buf = [0u8; 1024];
        let n = rustix::io::read(&self.person, &mut buf).unwrap_or(0);
        self.seen.extend_from_slice(&buf[..n]);
        n > 0
    }

    pub fn types(&self, keys: &[u8]) {
        assert_eq!(rustix::io::write(&self.person, keys).unwrap(), keys.len());
    }

    pub fn modes(&self) -> LocalModes {
        tcgetattr(&self.line).unwrap().local_modes
    }

    /// Echo, line editing and signal keys are on again.
    pub fn restored(&self) -> bool {
        self.modes()
            .contains(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG)
    }

    /// Waits for the signer to end while taking what it shows, so that it
    /// never waits on a full terminal. Returns its exit code, reply and errors.
    pub fn finish(&mut self, mut child: Child) -> (Option<i32>, String, String) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the signer did not finish");
            }
            self.read(Duration::from_millis(10));
        }
        while self.read(Duration::from_millis(50)) {}
        let out = child.wait_with_output().unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }
}

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    find(hay, needle).is_some()
}

/// A new private directory of the kind a vault must be in.
pub fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    dir
}
