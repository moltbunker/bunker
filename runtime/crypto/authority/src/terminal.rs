//! The owner's passphrase, typed at the owner's own terminal. Nothing typed is
//! echoed. Keys that would send a signal arrive as plain bytes here and cancel
//! the request, so that Ctrl-C can't leave the terminal without echo. The
//! terminal is put back as it was on every way out that this process controls.

use std::cell::Cell;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::BorrowedFd;
use rustix::io::Errno;
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, isatty, tcgetattr, tcsetattr,
};
use zeroize::Zeroizing;

use crate::{Denied, MAX_PHRASE, Result};

// For both lines together. Approvals expire, so nobody is waited for longer.
const TYPING_TIMEOUT: Duration = Duration::from_secs(120);
// For one showing of a kit screen: long enough to write twelve words down by
// hand.
const KIT_TIMEOUT: Duration = Duration::from_secs(600);
// The rest of an arrow or paste code follows its Escape at once.
const CODE_TIMEOUT: Duration = Duration::from_millis(100);

struct Restore<'a> {
    fd: BorrowedFd<'a>,
    saved: Termios,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.fd, OptionalActions::Now, &self.saved);
    }
}

// Keys arrive one at a time and nothing is echoed until this is dropped.
fn quiet(fd: BorrowedFd<'_>) -> Result<Restore<'_>> {
    if !isatty(fd) {
        return Err(Denied);
    }
    let saved = tcgetattr(fd)?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(
        LocalModes::ECHO
            | LocalModes::ECHONL
            | LocalModes::ICANON
            | LocalModes::ISIG
            | LocalModes::IEXTEN,
    );
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    let restore = Restore { fd, saved };
    // Flushing drops whatever was typed before the prompt, while echo was on.
    tcsetattr(fd, OptionalActions::Flush, &quiet)?;
    Ok(restore)
}

/// One line for the person at the terminal, outside any prompt.
pub fn tell(fd: BorrowedFd<'_>, text: &str) -> Result<()> {
    if !isatty(fd) {
        return Err(Denied);
    }
    say(fd, text)
}

/// A screen of its own for the recovery kit. Leaving it takes the words off
/// the terminal, so they are not in what can be scrolled back to.
pub struct Screen<'a> {
    fd: BorrowedFd<'a>,
    deadline: Cell<Instant>,
    _restore: Restore<'a>,
}

impl Drop for Screen<'_> {
    fn drop(&mut self) {
        let _ = say(self.fd, "\x1b[2J\x1b[H\x1b[?1049l");
    }
}

impl<'a> Screen<'a> {
    pub fn open(fd: BorrowedFd<'a>) -> Result<Self> {
        let screen = Self {
            fd,
            deadline: Cell::new(Instant::now() + KIT_TIMEOUT),
            _restore: quiet(fd)?,
        };
        say(fd, "\x1b[?1049h")?;
        screen.clear()?;
        Ok(screen)
    }

    pub fn clear(&self) -> Result<()> {
        say(self.fd, "\x1b[2J\x1b[H")
    }

    /// Clears the screen for another showing, with its full time.
    pub fn again(&self) -> Result<()> {
        self.deadline.set(Instant::now() + KIT_TIMEOUT);
        self.clear()
    }

    // One key the person meant. Arrow keys and the marks around pasted text
    // arrive as Escape and more: those are dropped. Escape alone cancels,
    // like Ctrl-C, Ctrl-D, Ctrl-Z and Ctrl-\, and so does any of them
    // right after an Escape or inside such a code.
    fn key(&self) -> Result<u8> {
        let cancels = |byte: u8| matches!(byte, 0x03 | 0x04 | 0x1a | 0x1b | 0x1c);
        loop {
            let byte = key(self.fd, self.deadline.get())?;
            if byte != 0x1b {
                if cancels(byte) {
                    return Err(Denied);
                }
                return Ok(byte);
            }
            match key(self.fd, Instant::now() + CODE_TIMEOUT)? {
                // Parameter bytes, then one final byte.
                b'[' => loop {
                    let next = key(self.fd, self.deadline.get())?;
                    if cancels(next) {
                        return Err(Denied);
                    }
                    if !(0x20..=0x3f).contains(&next) {
                        break;
                    }
                },
                b'O' => {
                    if cancels(key(self.fd, self.deadline.get())?) {
                        return Err(Denied);
                    }
                }
                next if next < 0x20 => return Err(Denied),
                _ => {}
            }
        }
    }

    pub fn say(&self, text: &str) -> Result<()> {
        say(self.fd, text)
    }

    /// Waits for Enter.
    pub fn enter(&self) -> Result<()> {
        loop {
            if matches!(self.key()?, b'\n' | b'\r') {
                return say(self.fd, "\n");
            }
        }
    }

    /// Reads one line of lowercase words, shown as they are typed. A tab
    /// counts as a space. Anything else that is not a letter is left out.
    pub fn words(&self, prompt: &str, data: &mut [u8]) -> Result<usize> {
        say(self.fd, prompt)?;
        let mut length = 0;
        loop {
            match self.key()? {
                b'\n' | b'\r' => break,
                0x7f | 0x08 if length > 0 => {
                    length -= 1;
                    data[length] = 0;
                    say(self.fd, "\x08 \x08")?;
                }
                byte @ (b'a'..=b'z' | b'A'..=b'Z' | b' ' | b'\t') if length < data.len() => {
                    data[length] = if byte == b'\t' {
                        b' '
                    } else {
                        byte.to_ascii_lowercase()
                    };
                    length += 1;
                    say(
                        self.fd,
                        std::str::from_utf8(&data[length - 1..length]).map_err(|_| Denied)?,
                    )?;
                }
                _ => {}
            }
        }
        say(self.fd, "\n")?;
        Ok(length)
    }
}

/// Reads one passphrase into `data` and returns its length with a final LF,
/// the form a pipe delivers. A new passphrase is asked for twice.
pub fn read(fd: BorrowedFd<'_>, data: &mut [u8], new: bool) -> Result<usize> {
    let _restore = quiet(fd)?;
    let deadline = Instant::now() + TYPING_TIMEOUT;
    if !new {
        return line(fd, "Owner passphrase: ", data, deadline);
    }
    let length = line(
        fd,
        "New owner passphrase, 16 characters or more: ",
        data,
        deadline,
    )?;
    if length <= 16 {
        say(
            fd,
            "That is shorter than 16 characters. No vault was made.\n",
        )?;
        return Err(Denied);
    }
    let mut again = Zeroizing::new([0u8; MAX_PHRASE + 2]);
    let second = line(fd, "Type it again: ", &mut again[..], deadline)?;
    if again[..second] != data[..length] {
        say(fd, "The two differ. No vault was made.\n")?;
        return Err(Denied);
    }
    Ok(length)
}

fn line(fd: BorrowedFd<'_>, prompt: &str, data: &mut [u8], deadline: Instant) -> Result<usize> {
    say(fd, prompt)?;
    let typed = keys(fd, data, deadline);
    // Enter was not echoed either.
    say(fd, "\n")?;
    typed
}

fn key(fd: BorrowedFd<'_>, deadline: Instant) -> Result<u8> {
    let mut key = Zeroizing::new([0u8; 1]);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let timeout = Timespec::try_from(left).map_err(|_| Denied)?;
        match poll(&mut [PollFd::new(&fd, PollFlags::IN)], Some(&timeout)) {
            Ok(1) => {}
            Err(Errno::INTR) => continue,
            _ => return Err(Denied),
        }
        match rustix::io::read(fd, &mut key[..]) {
            Ok(1) => return Ok(key[0]),
            Err(Errno::INTR) => {}
            _ => return Err(Denied),
        }
    }
}

fn keys(fd: BorrowedFd<'_>, data: &mut [u8], deadline: Instant) -> Result<usize> {
    let (mut length, mut long) = (0, false);
    loop {
        match key(fd, deadline)? {
            b'\n' | b'\r' => break,
            // Backspace takes one character, which may be several bytes.
            0x7f | 0x08 => {
                while length > 0 {
                    length -= 1;
                    let gone = std::mem::take(&mut data[length]);
                    if gone & 0xc0 != 0x80 {
                        break;
                    }
                }
            }
            // Ctrl-U starts over.
            0x15 => {
                data[..length].fill(0);
                (length, long) = (0, false);
            }
            // Ctrl-C, Ctrl-D, Ctrl-Z, Ctrl-\ and Escape cancel.
            0x03 | 0x04 | 0x1a | 0x1b | 0x1c => return Err(Denied),
            0x00..=0x1f => {}
            byte if length < MAX_PHRASE => {
                data[length] = byte;
                length += 1;
            }
            _ => long = true,
        }
    }
    if long {
        return Err(Denied);
    }
    data[length] = b'\n';
    Ok(length + 1)
}

fn say(fd: BorrowedFd<'_>, text: &str) -> Result<()> {
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        match rustix::io::write(fd, rest) {
            Ok(0) => return Err(Denied),
            Ok(n) => rest = &rest[n..],
            Err(Errno::INTR) => {}
            Err(_) => return Err(Denied),
        }
    }
    Ok(())
}
