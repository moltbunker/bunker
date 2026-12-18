use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Component, Path};
use std::time::{Duration, Instant};

use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, Stat, flock, fstat, fsync,
    mkdirat, open, openat, renameat, renameat_with, statat,
};
use rustix::io::Errno;
use rustix::process::geteuid;
use sha2::{Digest, Sha256};

use super::{Hash, MAX_BYTES};
use crate::{Denied, Result, vault};

const DIRECTORY: &str = ".bunker-research-issuance-v1";
const HEADS: &str = "heads";
const STAGE: &str = "pending";

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK
}

fn sized(s: &Stat) -> bool {
    usize::try_from(s.st_size).is_ok_and(|size| vault::SIZES.contains(&size))
}

fn private_dir(s: &Stat) -> bool {
    s.st_uid == geteuid().as_raw()
        && s.st_mode & 0o7777 == 0o700
        && s.st_nlink != 0
        && FileType::from_raw_mode(s.st_mode) == FileType::Directory
}

fn private_file(s: &Stat) -> bool {
    s.st_uid == geteuid().as_raw()
        && s.st_mode & 0o7777 == 0o600
        && s.st_nlink == 1
        && FileType::from_raw_mode(s.st_mode) == FileType::RegularFile
        && (0..=MAX_BYTES as i64).contains(&s.st_size)
}

fn same(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

// Repeat the vault's descriptor-relative walk without loading key material.
// The owner protects this directory, including against renames or restoration
// from backups while the authority is running.
fn parent(path: &Path, install: bool) -> Result<(OwnedFd, Option<Stat>)> {
    if !path.is_absolute()
        || path.as_os_str().as_encoded_bytes()[1..]
            .split(|c| *c == b'/')
            .any(|c| matches!(c, b"" | b"." | b".."))
    {
        return Err(Denied);
    }
    let base = path.parent().ok_or(Denied)?;
    let root =
        if cfg!(target_os = "macos") && (base.starts_with("/tmp") || base.starts_with("/var")) {
            "/private"
        } else {
            "/"
        };
    let mut dir = open(root, directory_flags(), Mode::empty())?;
    for component in base.components().skip(1) {
        let Component::Normal(name) = component else {
            return Err(Denied);
        };
        if name
            .as_encoded_bytes()
            .eq_ignore_ascii_case(DIRECTORY.as_bytes())
        {
            return Err(Denied);
        }
        dir = openat(&dir, name, directory_flags(), Mode::empty())?;
        let s = fstat(&dir)?;
        if (s.st_uid != 0 && s.st_uid != geteuid().as_raw())
            || (s.st_mode & 0o022 != 0 && s.st_mode & 0o1000 == 0)
        {
            return Err(Denied);
        }
    }
    let name = path.file_name().ok_or(Denied)?;
    if !private_dir(&fstat(&dir)?)
        || name
            .as_encoded_bytes()
            .get(..DIRECTORY.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(DIRECTORY.as_bytes()))
    {
        return Err(Denied);
    }
    let vault = match statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) if install => None,
        Ok(v) if !install && private_file(&v) && sized(&v) => Some(v),
        _ => return Err(Denied),
    };
    Ok((dir, vault))
}

fn checked(dir: &OwnedFd, name: &str, fd: &File) -> Result<()> {
    let path = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let file = fstat(fd)?;
    if !private_file(&file) || !private_file(&path) || !same(&file, &path) {
        return Err(Denied);
    }
    Ok(())
}

fn file_flags() -> OFlags {
    OFlags::RDWR | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC | OFlags::NOFOLLOW
}

fn existing(dir: &OwnedFd, name: &str) -> Result<File> {
    let before = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if !private_file(&before) {
        return Err(Denied);
    }
    let file = File::from(openat(dir, name, file_flags(), Mode::empty())?);
    checked(dir, name, &file)?;
    if !same(&before, &fstat(&file)?) {
        return Err(Denied);
    }
    Ok(file)
}

fn contents(mut file: &File) -> Result<Vec<u8>> {
    let s = fstat(file)?;
    if !private_file(&s) {
        return Err(Denied);
    }
    let mut buf = vec![0; s.st_size as usize];
    file.rewind()?;
    file.read_exact(&mut buf)?;
    if file.read(&mut [0u8; 1])? != 0 {
        return Err(Denied);
    }
    Ok(buf)
}

// A marker lives outside the replaceable directory. Bind it to the exact
// basename so a copied or renamed vault cannot silently start a new ledger.
pub(super) fn marker_name(path: &Path) -> Result<String> {
    let name = path.file_name().ok_or(Denied)?;
    let digest = Sha256::digest(name.as_encoded_bytes());
    Ok(format!("{DIRECTORY}.{digest:x}.marker"))
}

fn identity(marker: &File) -> Result<Hash> {
    if fstat(marker)?.st_size != 32 {
        return Err(Denied);
    }
    let id = contents(marker)?.try_into().map_err(|_| Denied)?;
    if id == [0; 32] {
        return Err(Denied);
    }
    Ok(id)
}

// Only initial enrollment of another vault looks for an existing witness.
// Never make a fresh history after loss of the journal while any marker
// remains. Ordinary signing opens only this vault's marker and the heads.
fn witness(base: &OwnedFd) -> Result<Option<Hash>> {
    let prefix = format!("{DIRECTORY}.");
    for (count, entry) in Dir::read_from(base)?.enumerate() {
        if count >= 65_536 {
            return Err(Denied);
        }
        let entry = entry?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        let Some(hash) = name
            .strip_prefix(&prefix)
            .and_then(|n| n.strip_suffix(".marker"))
        else {
            continue;
        };
        if hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit()) {
            return identity(&existing(base, name)?).map(Some);
        }
    }
    Ok(None)
}

pub(super) struct Journal<'a> {
    path: &'a Path,
    vault: Option<Stat>,
    parent: OwnedFd,
    dir: OwnedFd,
    head: Option<File>,
    marker: Option<File>,
    id: Hash,
}

impl<'a> Journal<'a> {
    pub(super) fn lock(path: &'a Path, install: bool) -> Result<Self> {
        let (base, vault) = parent(path, install)?;
        // Lock a stable inode across replacement, including first use. All
        // writers in this directory serialize, even for different vault names.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match flock(&base, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(Errno::AGAIN | Errno::INTR) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(_) => return Err(Denied),
            }
        }
        let name = marker_name(path)?;
        let marker = match statat(&base, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Some(existing(&base, &name)?),
            Err(Errno::NOENT) if install => None,
            _ => return Err(Denied),
        };
        let prior = match &marker {
            Some(m) => Some(identity(m)?),
            None => witness(&base)?,
        };
        let id = match prior {
            Some(id) => id,
            None => {
                // Initialization must fail if a directory already exists but
                // all independent markers have disappeared.
                let mut id = [0; 32];
                getrandom::fill(&mut id).map_err(|_| Denied)?;
                if id == [0; 32] {
                    return Err(Denied);
                }
                mkdirat(&base, DIRECTORY, Mode::from_raw_mode(0o700))?;
                id
            }
        };
        let dir = openat(&base, DIRECTORY, directory_flags(), Mode::empty())?;
        if !private_dir(&fstat(&dir)?) {
            return Err(Denied);
        }
        // A missing file inside an existing directory is damage, never a
        // request to start a second history.
        let head = if prior.is_none() {
            None
        } else {
            Some(existing(&dir, HEADS)?)
        };
        let journal = Self {
            path,
            vault,
            parent: base,
            dir,
            head,
            marker,
            id,
        };
        journal.check()?;
        Ok(journal)
    }

    fn check(&self) -> Result<()> {
        let (base, vault) = parent(self.path, self.vault.is_none())?;
        let current = statat(&base, DIRECTORY, AtFlags::SYMLINK_NOFOLLOW)?;
        if !same(&fstat(&base)?, &fstat(&self.parent)?)
            || !match (&vault, &self.vault) {
                (None, None) => true,
                (Some(a), Some(b)) => same(a, b),
                _ => false,
            }
            || !private_dir(&current)
            || !same(&current, &fstat(&self.dir)?)
        {
            return Err(Denied);
        }
        if let Some(marker) = &self.marker {
            checked(&self.parent, &marker_name(self.path)?, marker)?;
            if identity(marker)? != self.id {
                return Err(Denied);
            }
        }
        if let Some(head) = &self.head {
            checked(&self.dir, HEADS, head)?
        }
        Ok(())
    }

    pub(super) fn id(&self) -> Hash {
        self.id
    }

    pub(super) fn read(&self) -> Result<Option<Vec<u8>>> {
        self.head.as_ref().map(contents).transpose()
    }

    pub(super) fn replace(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_BYTES {
            return Err(Denied);
        }
        self.check()?;
        // A single fixed stage bounds disk use across crashes. Only an
        // identical, complete staged successor can resume after interruption.
        let staged = match openat(
            &self.dir,
            STAGE,
            file_flags() | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => {
                let mut file = File::from(fd);
                checked(&self.dir, STAGE, &file)?;
                file.write_all(bytes)?;
                file
            }
            Err(Errno::EXIST) => existing(&self.dir, STAGE)?,
            Err(_) => return Err(Denied),
        };
        staged.sync_all()?;
        if contents(&staged)? != bytes {
            return Err(Denied);
        }
        self.check()?;
        checked(&self.dir, STAGE, &staged)?;
        if self.head.is_some() {
            renameat(&self.dir, STAGE, &self.dir, HEADS)?;
        } else {
            renameat_with(&self.dir, STAGE, &self.dir, HEADS, RenameFlags::NOREPLACE)?;
        }
        self.head = Some(staged);
        Ok(())
    }

    pub(super) fn sync(&mut self, expected: &[u8]) -> Result<()> {
        // Retry the full durability barrier even after a previous process
        // renamed the head and died before the directory sync or output.
        let head = self.head.as_ref().ok_or(Denied)?;
        head.sync_all()?;
        fsync(&self.dir)?;
        fsync(&self.parent)?;
        if contents(head)? != expected {
            return Err(Denied);
        }
        self.check()?;
        // Never enroll a marker before checking the existing journal, or
        // before making the empty journal durable during the first init.
        if self.marker.is_none() {
            let name = marker_name(self.path)?;
            let fd = openat(
                &self.parent,
                name.as_str(),
                file_flags() | OFlags::CREATE | OFlags::EXCL,
                Mode::from_raw_mode(0o600),
            )?;
            let mut file = File::from(fd);
            checked(&self.parent, &name, &file)?;
            file.write_all(&self.id)?;
            self.marker = Some(file);
        }
        if self.vault.is_none() {
            self.marker.as_ref().ok_or(Denied)?.sync_all()?;
            fsync(&self.parent)?;
        }
        self.check()
    }
}
