//! The name server's own process (phase 2 design §1.1, L10). Started by the
//! network module with a socket to it as standard input; takes no arguments.
//! Before it reads anything it gives up everything it does not need
//! ([`paddock_network::sandbox`]).

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

use paddock_network::dns::split::run_resolver;
use paddock_network::sandbox::confine_resolver;

fn run() -> Result<(), String> {
    let stdin = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("standard input cannot be used: {e}"))?;
    let control = UnixStream::from(stdin);
    control
        .peer_addr()
        .map_err(|_| "glassbox-dns is started by glassbox-network, not by hand".to_string())?;
    run_resolver(control, confine_resolver)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("glassbox-dns: {e}");
        std::process::exit(1);
    }
}
