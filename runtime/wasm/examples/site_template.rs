//! Offline development tool for the built-in static website template.
use std::{env, fs, io::Write};
fn main() -> anyhow::Result<()> {
    let path = env::args_os()
        .nth(1)
        .expect("path to the static handler core");
    let core = fs::read(path)?;
    let component = bunker_wasm::componentize_local(&core)?;
    std::io::stdout().write_all(&component)?;
    Ok(())
}
