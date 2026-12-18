use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path};

use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags, Stat, fstat, fsync, open, openat, renameat_with,
    statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::{Denied, Result, hex, vault};

pub(super) struct VaultFile<'a> {
    dir: OwnedFd,
    name: &'a OsStr,
}

fn check_file(stat: &Stat) -> Result<()> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != geteuid().as_raw()
        || stat.st_mode & 0o7777 != 0o600
        || stat.st_nlink != 1
    {
        return Err(Denied);
    }
    Ok(())
}

impl<'a> VaultFile<'a> {
    // Keep an open parent descriptor through unlock or atomic installation.
    // Never open a device, symlink, hardlinked file or group-readable vault.
    pub(super) fn open(path: &'a Path) -> Result<Self> {
        if !path.is_absolute()
            || path.as_os_str().as_encoded_bytes()[1..]
                .split(|b| *b == b'/')
                .any(|c| matches!(c, b"" | b"." | b".."))
        {
            return Err(Denied);
        }
        let name = path.file_name().ok_or(Denied)?;
        let parent = path.parent().ok_or(Denied)?;
        let flags = OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC;
        // macOS exposes /tmp and /var through OS aliases. Use their physical
        // paths and keep NOFOLLOW on every component.
        let root = if cfg!(target_os = "macos")
            && (parent.starts_with("/tmp") || parent.starts_with("/var"))
        {
            "/private"
        } else {
            "/"
        };
        let mut dir = open(root, flags, Mode::empty())?;
        let uid = geteuid().as_raw();
        for component in parent.components().skip(1) {
            let Component::Normal(part) = component else {
                return Err(Denied);
            };
            dir = openat(&dir, part, flags, Mode::empty())?;
            let s = fstat(&dir)?;
            if (s.st_uid != uid && s.st_uid != 0)
                || (s.st_mode & 0o022 != 0 && s.st_mode & 0o1000 == 0)
            {
                return Err(Denied);
            }
        }
        let s = fstat(&dir)?;
        if s.st_uid != uid || s.st_mode & 0o7777 != 0o700 {
            return Err(Denied);
        }
        Ok(Self { dir, name })
    }

    pub(super) fn check_absent(&self) -> Result<()> {
        match statat(&self.dir, self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Ok(()),
            _ => Err(Denied),
        }
    }

    pub(super) fn read(&self) -> Result<Vec<u8>> {
        let before = statat(&self.dir, self.name, AtFlags::SYMLINK_NOFOLLOW)?;
        check_file(&before)?;
        let fd = openat(
            &self.dir,
            self.name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        let current = fstat(&fd)?;
        check_file(&current)?;
        let size = usize::try_from(current.st_size).map_err(|_| Denied)?;
        if (before.st_dev, before.st_ino) != (current.st_dev, current.st_ino)
            || !vault::SIZES.contains(&size)
        {
            return Err(Denied);
        }
        let mut data = vec![0; size];
        let mut file = File::from(fd);
        file.read_exact(&mut data)?;
        if file.read(&mut [0u8; 1])? != 0 {
            return Err(Denied);
        }
        Ok(data)
    }

    pub(super) fn install(&self, data: &[u8]) -> Result<()> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| Denied)?;
        let name = format!(".bunker-{}.tmp", hex(&id));
        let tmp = name.as_str();
        let fd = openat(
            &self.dir,
            tmp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let staged = (|| -> Result<()> {
            check_file(&fstat(&fd)?)?;
            let mut file = File::from(fd);
            file.write_all(data)?;
            file.sync_all()?;
            renameat_with(&self.dir, tmp, &self.dir, self.name, RenameFlags::NOREPLACE)?;
            Ok(())
        })();
        if let Err(err) = staged {
            let _ = unlinkat(&self.dir, tmp, AtFlags::empty());
            return Err(err);
        }
        fsync(&self.dir)?;
        Ok(())
    }
}
