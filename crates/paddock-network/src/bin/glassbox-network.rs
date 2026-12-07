//! The network module's service (PLG-1): runs as the user `glassbox-net` with
//! `CAP_NET_ADMIN` only, and connects to the core's plugin socket.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use paddock_api::plugin::{socket_path, DEFAULT_PLUGIN_DIR};
use paddock_network::plugin::{run, Options};

const USAGE: &str = "\
Usage: glassbox-network [options]
  --plugin-dir DIR     where glassbox keeps the plugin sockets
                       (default /run/glassbox/plugins)
  --upstream ADDRESS   an outside resolver to ask, such as 192.0.2.1 or
                       192.0.2.1:5300; may be repeated
                       (default: those of /etc/resolv.conf)
  --ingress-file PATH  where the reverse proxy's configuration is proposed;
                       routes.json is written next to it
  --proxy-result PATH  where glassbox-proxy-reload says what it made of it
  --proxy-uid NUMBER   the user the reverse proxy runs as; it may connect to
                       the ingress ports of boxes (default: none; no way in
                       is opened and Status says so)
  --dns-program PATH   the glassbox-dns program (default: next to this one)";

fn resolver(text: &str) -> Result<SocketAddr, String> {
    text.parse::<SocketAddr>()
        .or_else(|_| text.parse::<IpAddr>().map(|a| SocketAddr::new(a, 53)))
        .map_err(|_| format!("{text:?} is not an address"))
}

fn options(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut dir = PathBuf::from(DEFAULT_PLUGIN_DIR);
    let mut upstreams = None::<Vec<SocketAddr>>;
    let mut ingress_file = None;
    let mut proxy_result = None;
    let mut dns_program = None;
    let mut proxy_uid = None;
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--plugin-dir" => dir = value.into(),
            "--upstream" => upstreams
                .get_or_insert_with(Vec::new)
                .push(resolver(&value)?),
            "--ingress-file" => ingress_file = Some(value.into()),
            "--proxy-result" => proxy_result = Some(value.into()),
            "--dns-program" => dns_program = Some(PathBuf::from(value)),
            "--proxy-uid" => {
                proxy_uid = Some(
                    value
                        .parse::<u32>()
                        .ok()
                        .filter(|u| *u != u32::MAX)
                        .ok_or(format!("{value:?} is not a user number"))?,
                )
            }
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    let dns_program = match dns_program {
        Some(p) => p,
        None => std::env::current_exe()
            .map_err(|e| format!("this program's own place cannot be found: {e}"))?
            .with_file_name("glassbox-dns"),
    };
    for path in [&dir, &dns_program] {
        if !path.is_absolute() {
            return Err(format!("{} is not an absolute path", path.display()));
        }
    }
    Ok(Options {
        socket: socket_path(&dir, paddock_network::COMPONENT),
        upstreams,
        ingress_file,
        proxy_result,
        dns_program,
        proxy_uid,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return;
    }
    let result = match options(args) {
        Ok(options) => run(options),
        Err(e) => Err(format!("{e}\n{USAGE}")),
    };
    if let Err(e) = result {
        eprintln!("glassbox-network: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(args: &[&str]) -> Result<Options, String> {
        options(args.iter().map(|a| a.to_string()))
    }

    #[test]
    fn options_are_strict() {
        let o = of(&["--plugin-dir", "/x", "--upstream", "192.0.2.1"]).unwrap();
        assert_eq!(o.socket, PathBuf::from("/x/network/network.sock"));
        assert_eq!(o.upstreams, Some(vec!["192.0.2.1:53".parse().unwrap()]));
        assert!(o.dns_program.ends_with("glassbox-dns"));
        assert_eq!(
            of(&[]).unwrap().socket,
            PathBuf::from("/run/glassbox/plugins/network/network.sock")
        );
        for bad in [
            &["--upstream", "a.example.com"][..],
            &["--plugin-dir", "relative"],
            &["--plugin-dir"],
            &["--frobnicate", "1"],
            &["--proxy-uid", "caddy"],
            &["--proxy-uid", "4294967295"],
        ] {
            assert!(of(bad).is_err(), "{bad:?}");
        }
    }
}
