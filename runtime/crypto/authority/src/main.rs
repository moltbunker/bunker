//! Owner-invoked authority. The owner signing seed and recovery kit never leave
//! the signer for another process. Storage access returns only agent-scoped
//! credentials. Neither a plan nor a release approval authorizes execution.

mod activation;
mod approval;
mod backup;
mod build_grant;
mod data;
mod hpke;
mod issuance;
mod kit;
mod private_file;
mod recovery;
mod release;
mod storage;
mod terminal;
mod vault;
mod wallet;

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::BorrowedFd;
use rustix::fs::{FileType, OFlags, fcntl_getfl, fcntl_setfl, fstat};
use rustix::io::Errno;
use rustix::process::{Resource, Rlimit, geteuid, setrlimit};
use zeroize::Zeroizing;

// Keep diagnostics independent of the path, the key, the request and all
// underlying error strings, even for malformed arguments and wrong passphrases.
#[derive(Debug)]
struct Denied;
type Result<T> = std::result::Result<T, Denied>;

impl From<io::Error> for Denied {
    fn from(_: io::Error) -> Self {
        Denied
    }
}
impl From<rustix::io::Errno> for Denied {
    fn from(_: rustix::io::Errno) -> Self {
        Denied
    }
}

fn main() -> ExitCode {
    if execute().is_err() {
        let _ = writeln!(io::stderr().lock(), "authority request denied");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn execute() -> Result<()> {
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    let args = std::env::args_os().skip(1);
    if args.len() > 8 {
        return Err(Denied);
    }
    let args = args
        .map(|s| s.into_string().map_err(|_| Denied))
        .collect::<Result<Vec<_>>>()?;
    let answer = match args.as_slice() {
        [cmd, path] if cmd == "init" => {
            let file = private_file::VaultFile::open(Path::new(path))?;
            file.check_absent()?;
            let (sealed, pin) = with_passphrase(true, vault::create)?;
            issuance::initialize(Path::new(path))?;
            file.install(&sealed)?;
            hex(&pin)
        }
        [cmd, path] if cmd == "kit-make" => kit_make(path)?,
        [cmd, path] if cmd == "kit-check" => kit_check(path)?,
        [cmd, path] if cmd == "kit-restore" => kit_restore(path)?,
        [cmd, path] if cmd == "wallet-address" => wallet::address(path, None)?,
        [cmd, path, expected] if cmd == "wallet-address" => wallet::address(path, Some(expected))?,
        [cmd, path, terms] if cmd == "wallet-sign" => wallet::sign(path, terms)?,
        // Recovery after a lost init response. The result must still be
        // verified by the owner before it is pinned on another machine.
        [cmd, path] if cmd == "public-key" => hex(unlock(path)?.verifying_key().as_bytes()),
        [cmd, path, pin, network, digest, expiry] if cmd == "approve-plan" => {
            let request = approval::Request::Plan(approval::Plan::parse(
                pin,
                network,
                digest,
                expiry,
                now()?,
            )?);
            let key = unlock(path)?;
            // Recheck the clock after the pipe read and the expensive KDF.
            hex(&request.sign(&key, now()?)?)
        }
        [cmd, path, pin, network, digest, packet] if cmd == "approve-build" => {
            let request = build_grant::Review::parse(pin, network, digest, packet, now()?)?;
            let key = unlock(path)?;
            let signed_at = now()?;
            let signed = approval::sign_build(&request, &key, signed_at)?;
            drop(key);
            // Policy continuity belongs to the operator's pinned head, separate
            // from the release and activation journal.
            request.check_time(signed_at, now()?)?;
            hex(&signed)
        }
        [cmd, path, pin, network, digest, packet] if cmd == "approve-recovery" => {
            let request = recovery::Review::parse(pin, network, digest, packet, now()?)?;
            let key = unlock(path)?;
            let signed_at = now()?;
            let signed = approval::sign_recovery(&request, &key, signed_at)?;
            drop(key);
            request.check_time(signed_at, now()?)?;
            hex(&signed)
        }
        [cmd, path, pin, network, digest, packet] if cmd == "approve-backup" => {
            let request = backup::Review::parse(pin, network, digest, packet, now()?)?;
            let key = unlock(path)?;
            let signed_at = now()?;
            let signed = approval::sign_backup(&request, &key, signed_at)?;
            drop(key);
            request.check_time(signed_at, now()?)?;
            hex(&signed)
        }
        [cmd, path, pin, digest, component, payload] if cmd == "approve-wasm" => {
            let request =
                approval::wasm::Request::release(pin, digest, component, payload, now()?)?;
            hex(&request.issue(Path::new(path), unlock(path)?)?)
        }
        [cmd, path, pin, release, activation, packet] if cmd == "activate-wasm" => {
            let request =
                approval::wasm::Request::activate(pin, release, activation, packet, now()?)?;
            hex(&request.issue(Path::new(path), unlock(path)?)?)
        }
        [cmd, path, pin, network, digest, component, payload] if cmd == "approve-release" => {
            let request = approval::Request::Release(release::Release::parse(
                pin,
                network,
                digest,
                component,
                payload,
                now()?,
            )?);
            let key = unlock(path)?;
            let owner = *key.verifying_key().as_bytes();
            let signed = request.sign(&key, now()?)?;
            drop(key);
            if network == "research" {
                let approval::Request::Release(review) = request else {
                    return Err(Denied);
                };
                issuance::review(
                    Path::new(path),
                    owner,
                    review.agent,
                    review.generation,
                    review.previous,
                    approval::bytes32(digest)?,
                )?;
                review.payload(&owner, now()?)?;
            }
            hex(&signed)
        }
        [cmd, path, pin, network, agent, generation, digest] if cmd == "retire-release" => {
            let request = approval::Retirement::parse(pin, network, agent, generation, digest)?;
            hex(&request.issue(Path::new(path), unlock(path)?)?)
        }
        [cmd, path, pin, network, release, schedule, packet] if cmd == "approve-activation" => {
            let request =
                activation::Activation::parse(pin, network, release, schedule, packet, now_ms()?)?;
            let key = unlock(path)?;
            let owner = *key.verifying_key().as_bytes();
            let signed = approval::sign_activation(&request, &key, now_ms()?)?;
            drop(key);
            // Never disclose a signature before committing the exact decision.
            // A lost response can be retried with fresh evidence for that decision.
            issuance::commit(Path::new(path), &request.decision())?;
            request.payload(&owner, now_ms()?)?;
            hex(&signed)
        }
        [cmd, path, pin, agent, release, activation, host, expiry] if cmd == "approve-https" => {
            let request = approval::https::Binding::parse(
                pin,
                agent,
                release,
                activation,
                host,
                expiry,
                now_ms()?,
            )?;
            hex(&request.issue(Path::new(path), unlock(path)?)?)
        }
        [cmd, path, pin, agent] if cmd == "storage-access" => {
            return storage::access(path, pin, agent);
        }
        [cmd, path, pin, network, agent, epoch, issued, holders] if cmd == "approve-data" => {
            let request = data::Grant::parse(pin, network, agent, epoch, issued, holders, now()?)?;
            if rustix::termios::isatty(rustix::stdio::stdin()) {
                request.review(person()?)?;
            }
            hex(&request.issue(&unlock_kit(path)?, now)?)
        }
        // The owner's own way in to what was sealed to one of their agents.
        [cmd, path, pin, agent, epoch, info, wrap] if cmd == "data-open" => {
            let request = data::Opening::parse(pin, agent, epoch, info, wrap)?;
            hex(&request.open(&unlock_kit(path)?)?[..])
        }
        _ => return Err(Denied),
    };
    // One answer is a data key. No copy of it stays behind in this process.
    let answer = Zeroizing::new(answer);
    writeln!(io::stdout().lock(), "{}", answer.as_str())?;
    Ok(())
}

// Data keys come from the kit. A vault from before the kit has none.
fn unlock_kit(path: &str) -> Result<kit::Entropy> {
    let sealed = private_file::VaultFile::open(Path::new(path))?.read()?;
    if !vault::has_kit(&sealed) {
        return Err(Denied);
    }
    with_passphrase(false, |phrase| vault::kit(&sealed, phrase))
}

fn unlock(path: &str) -> Result<ed25519_dalek::SigningKey> {
    let sealed = private_file::VaultFile::open(Path::new(path))?.read()?;
    with_passphrase(false, |phrase| vault::unlock(&sealed, phrase))
}

// The kit is only ever shown to, and typed by, a person at a terminal of the
// same account. Nothing is read or opened for anyone else. The reply is the
// public owner key, as for init.
fn person() -> Result<BorrowedFd<'static>> {
    let fd = rustix::stdio::stdin();
    if !rustix::termios::isatty(fd) || fstat(fd)?.st_uid != geteuid().as_raw() {
        return Err(Denied);
    }
    Ok(fd)
}

fn kit_of(fd: BorrowedFd<'_>, path: &str) -> Result<kit::Entropy> {
    let sealed = private_file::VaultFile::open(Path::new(path))?.read()?;
    if vault::older(&sealed) {
        terminal::tell(
            fd,
            "This owner key was made before recovery kits. It has none.\n",
        )?;
        return Err(Denied);
    }
    // Said only for a passphrase that was given and did not open the vault,
    // not for a prompt that was cancelled.
    let mut tried = false;
    let opened = with_passphrase(false, |phrase| {
        tried = true;
        vault::kit(&sealed, phrase)
    });
    if opened.is_err() && tried {
        terminal::tell(fd, "The owner key did not open. Check the passphrase.\n")?;
    }
    opened
}

fn three() -> Result<[usize; 3]> {
    let (mut picked, mut count, mut byte) = ([usize::MAX; 3], 0, [0u8; 1]);
    while count < picked.len() {
        getrandom::fill(&mut byte).map_err(|_| Denied)?;
        let at = usize::from(byte[0] % 12);
        if byte[0] < 252 && !picked.contains(&at) {
            picked[count] = at;
            count += 1;
        }
    }
    picked.sort_unstable();
    Ok(picked)
}

fn kit_make(path: &str) -> Result<String> {
    use std::fmt::Write;
    let fd = person()?;
    let entropy = kit_of(fd, path)?;
    let pin = vault::pin(&entropy)?;
    let indexes = kit::indexes(&entropy);
    let screen = terminal::Screen::open(fd)?;
    let mut page = Zeroizing::new(String::with_capacity(512));
    for row in 0..4 {
        for at in [row, row + 4, row + 8] {
            write!(&mut *page, "{:>5}  {:<10}", at + 1, kit::word(indexes[at]))
                .map_err(|_| Denied)?;
        }
        page.push('\n');
    }
    let mut line = Zeroizing::new([0u8; 64]);
    for round in 0..3 {
        screen.again()?;
        screen.say("Your recovery kit\n\n")?;
        screen.say(&page)?;
        screen.say(
            "\nWrite these twelve words down in order, and keep them away from this computer.\n\
             They bring your owner key back on another computer. Anyone who has them can sign as you.\n\
             Nobody can reset them for you.\n\nPress Enter when they are written down. ",
        )?;
        screen.enter()?;
        screen.clear()?;
        screen.say("Let's check it. Type three of the words.\n\n")?;
        let mut right = true;
        for at in three()? {
            let length = screen.words(&format!("Word {}: ", at + 1), &mut line[..])?;
            right &= line[..length].trim_ascii() == kit::word(indexes[at]).as_bytes();
            line.fill(0);
        }
        if right {
            drop(screen);
            terminal::tell(fd, "Your kit is right.\n")?;
            return Ok(hex(&pin));
        }
        if round < 2 {
            screen.say("\nThat doesn't match. Press Enter to see the words again. ")?;
            screen.enter()?;
        }
    }
    drop(screen);
    terminal::tell(fd, "The kit was not checked.\n")?;
    Err(Denied)
}

// One prompt for each word. Several words may be typed or pasted at one.
// Anything after the twelfth word is one word too many.
fn typed_kit(screen: &terminal::Screen<'_>) -> Result<Option<kit::Entropy>> {
    screen.say("Type the twelve words of your kit, in order.\n\n")?;
    let mut found = Zeroizing::new([0u16; kit::WORDS]);
    let mut line = Zeroizing::new([0u8; 160]);
    let mut count = 0;
    while count < kit::WORDS {
        let length = screen.words(&format!("Word {}: ", count + 1), &mut line[..])?;
        for word in line[..length]
            .split(|b| *b == b' ')
            .filter(|w| !w.is_empty())
        {
            if count == kit::WORDS {
                return Ok(None);
            }
            let Some(index) = kit::index(word) else {
                screen.say("That is not a kit word. Go on from here.\n")?;
                break;
            };
            found[count] = index;
            count += 1;
        }
        line.fill(0);
    }
    Ok(kit::entropy(&found).ok())
}

fn kit_check(path: &str) -> Result<String> {
    let fd = person()?;
    let entropy = kit_of(fd, path)?;
    let screen = terminal::Screen::open(fd)?;
    let typed = typed_kit(&screen)?;
    drop(screen);
    if typed.is_some_and(|typed| typed[..] == entropy[..]) {
        terminal::tell(fd, "These words are the kit for this owner key.\n")?;
        return Ok(hex(&vault::pin(&entropy)?));
    }
    terminal::tell(fd, "These words are not the kit for this owner key.\n")?;
    Err(Denied)
}

fn kit_restore(path: &str) -> Result<String> {
    let fd = person()?;
    let file = private_file::VaultFile::open(Path::new(path))?;
    file.check_absent()?;
    let screen = terminal::Screen::open(fd)?;
    let mut typed = None;
    for round in 0..3 {
        screen.again()?;
        if round > 0 {
            screen.say(
                "Those twelve words don't belong together. One is wrong or out of place.\n\n",
            )?;
        }
        typed = typed_kit(&screen)?;
        if typed.is_some() {
            break;
        }
    }
    drop(screen);
    let Some(entropy) = typed else {
        terminal::tell(fd, "That is not a kit. Nothing was made.\n")?;
        return Err(Denied);
    };
    terminal::tell(fd, "The words are a kit.\n")?;
    let (sealed, pin) = with_passphrase(true, |phrase| vault::restore(phrase, &entropy))?;
    if issuance::initialize(Path::new(path)).is_err() || file.install(&sealed).is_err() {
        terminal::tell(
            fd,
            "The owner folder could not take the key. It may hold the remains of another one. No vault was made.\n",
        )?;
        return Err(Denied);
    }
    Ok(hex(&pin))
}

fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Denied)?
        .as_millis()
        .try_into()
        .map_err(|_| Denied)
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Denied)?
        .as_secs())
}

fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        write!(&mut out, "{byte:02x}").expect("writing to a String");
    }
    out
}

const MAX_PHRASE: usize = 1024;
const PIPE_TIMEOUT: Duration = Duration::from_secs(10);

// The passphrase comes from the owner's own terminal, typed without echo, or
// from a private pipe. `new` asks a person twice, since a mistyped new
// passphrase would lock the vault for good.
fn with_passphrase<T>(new: bool, f: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
    let fd = rustix::stdio::stdin();
    let stat = fstat(fd)?;
    if stat.st_uid != geteuid().as_raw() {
        return Err(Denied);
    }
    let mut data = Zeroizing::new([0u8; MAX_PHRASE + 2]);
    let length = match FileType::from_raw_mode(stat.st_mode) {
        FileType::CharacterDevice => terminal::read(fd, &mut data[..], new)?,
        FileType::Fifo => {
            private_pipe(fd, &stat)?;
            // Read directly into one fixed zeroizing buffer, bypassing stdin's
            // shared buffer. Require exactly one LF-delimited phrase followed
            // by EOF.
            read_pipe(fd, &mut data[..], PIPE_TIMEOUT)?
        }
        _ => return Err(Denied),
    };
    let phrase = data[..length].strip_suffix(b"\n").ok_or(Denied)?;
    if !(16..=MAX_PHRASE).contains(&phrase.len())
        || phrase.iter().any(|b| matches!(b, b'\n' | b'\r' | 0))
        || phrase.iter().all(u8::is_ascii_whitespace)
    {
        return Err(Denied);
    }
    f(phrase)
}

fn private_pipe(fd: BorrowedFd<'_>, stat: &rustix::fs::Stat) -> Result<()> {
    // On Darwin unlinking a filesystem FIFO removes its last link but
    // leaves a nonzero filesystem device. Anonymous pipes have neither.
    // Linux identifies the kernel's anonymous-pipe filesystem by PIPEFS_MAGIC.
    #[cfg(target_os = "macos")]
    if stat.st_nlink != 0 || stat.st_dev != 0 {
        return Err(Denied);
    }
    #[cfg(target_os = "linux")]
    if rustix::fs::fstatfs(fd)?.f_type != 0x5049_5045 {
        return Err(Denied);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = fd;
    #[cfg(not(target_os = "macos"))]
    let _ = stat;
    Ok(())
}

fn read_pipe(fd: BorrowedFd<'_>, data: &mut [u8], limit: Duration) -> Result<usize> {
    // Another reader could consume the bytes between poll and read. Restore
    // the shared open-file-description flags before returning to the caller.
    let original = fcntl_getfl(fd)?;
    fcntl_setfl(fd, original | OFlags::NONBLOCK)?;
    let result = read_nonblocking(fd, data, Instant::now() + limit);
    fcntl_setfl(fd, original)?;
    result
}

fn read_nonblocking(fd: BorrowedFd<'_>, data: &mut [u8], deadline: Instant) -> Result<usize> {
    let mut length = 0;
    while length < data.len() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Denied)?;
        let timeout = Timespec::try_from(left).map_err(|_| Denied)?;
        if poll(&mut [PollFd::new(&fd, PollFlags::IN)], Some(&timeout))? != 1 {
            return Err(Denied);
        }
        match rustix::io::read(fd, &mut data[length..]) {
            Ok(0) => return Ok(length),
            Ok(n) => length += n,
            Err(Errno::AGAIN | Errno::INTR) => continue,
            Err(_) => return Err(Denied),
        }
    }
    Err(Denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fd::AsFd;
    use std::io::Read;

    #[test]
    fn another_reader_cannot_extend_the_pipe_deadline() {
        let (reader, mut writer) = io::pipe().unwrap();
        let mut other = reader.try_clone().unwrap();
        writer.write_all(b"input").unwrap();
        other.read_exact(&mut [0u8; 5]).unwrap();
        let flags = fcntl_getfl(&reader).unwrap();
        let started = Instant::now();
        assert!(read_pipe(reader.as_fd(), &mut [0u8; 64], Duration::from_millis(50)).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(fcntl_getfl(&other).unwrap(), flags);
        drop(writer);
    }
}
