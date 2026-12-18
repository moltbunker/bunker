use std::{env, io, process::ExitCode};

mod invoke;
use bunker_worker::serve_one;

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    match (args.next(), args.next()) {
        (Some(arg), None) if arg == "--version" => {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        (Some(arg), None) if arg == "--stdio" => {}
        _ => {
            eprintln!("usage: bunker-worker --version | --stdio");
            return ExitCode::from(2);
        }
    }

    match serve_one(
        io::stdin().lock(),
        io::stdout().lock(),
        invoke::execute,
        invoke::prepare,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
