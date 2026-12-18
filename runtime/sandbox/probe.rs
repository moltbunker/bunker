//! Synthetic process-boundary test only. Receives paths to disposable
//! canaries and a local test socket, never a credential or signing request.
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

fn main() -> ExitCode {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--stdio"]
        || std::env::vars_os().next().is_some()
    {
        return ExitCode::FAILURE;
    }
    println!("ready");
    if io::stdout().flush().is_err() {
        return ExitCode::FAILURE;
    }
    let mut input = String::new();
    if io::stdin().take(4096).read_to_string(&mut input).is_err() {
        return ExitCode::FAILURE;
    }
    let fields: Vec<_> = input.lines().collect();
    if fields.len() != 5 {
        return ExitCode::FAILURE;
    }
    let denied = |error: &io::Error| error.kind() == io::ErrorKind::PermissionDenied;
    for path in &fields[0..2] {
        match std::fs::File::open(path) {
            Err(e) if denied(&e) => {}
            _ => return ExitCode::FAILURE,
        }
    }
    match std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(fields[2])
    {
        Err(e) if denied(&e) => {}
        _ => return ExitCode::FAILURE,
    }
    match UnixStream::connect(fields[3]) {
        Err(e) if denied(&e) => {}
        _ => return ExitCode::FAILURE,
    }
    let Ok(addr) = fields[4].parse::<std::net::SocketAddr>() else {
        return ExitCode::FAILURE;
    };
    if !addr.ip().is_loopback() {
        return ExitCode::FAILURE;
    }
    match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(1)) {
        Err(e) if denied(&e) => {}
        _ => return ExitCode::FAILURE,
    }
    match std::net::UdpSocket::bind("127.0.0.1:0") {
        Err(e) if denied(&e) => {}
        _ => return ExitCode::FAILURE,
    }
    println!("isolated");
    ExitCode::SUCCESS
}
