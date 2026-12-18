//! Local packager for the reviewed reference guest. It never executes a guest.
use std::{
    env, fs,
    io::{Read, Write},
    path::Path,
};

use anyhow::{Result, bail, ensure};
use bunker_wasm::{MAX_COMPONENT_BYTES, componentize};

fn read_file(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected a regular file"
    );
    let mut bytes = vec![];
    fs::File::open(path)?
        .take(MAX_COMPONENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_COMPONENT_BYTES,
        "input exceeds the component size cap"
    );
    Ok(bytes)
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let (Some(input), Some(output), None) = (args.next(), args.next(), args.next()) else {
        bail!("usage: bunker-component input.wasm output.component.wasm");
    };
    let component = componentize(&read_file(input.as_ref())?)?;
    // Refuse to overwrite unrelated files. Repackaging identical bytes is safe.
    match fs::File::create_new(&output) {
        Ok(mut file) => file.write_all(&component)?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure!(
                read_file(output.as_ref())? == component,
                "output already exists and differs"
            );
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
