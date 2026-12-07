//! Validates and installs the reverse proxy fragment the network module
//! proposes, and reloads Caddy (phase 2 design §6). Runs as root from a systemd
//! oneshot; see `paddock_network::proxy`.

use std::path::PathBuf;
use std::process::Command;

use paddock_network::pool::Net;
use paddock_network::proxy::{reload, Reload, INSTALLED_FRAGMENT};

const USAGE: &str = "\
Usage: glassbox-proxy-reload [options]
  --proposed PATH   the module's file (default /var/lib/glassbox/proxy/proposed.caddy)
  --fragment PATH   the file the Caddyfile imports; its folder must be root's and closed
                    to others (default /var/lib/glassbox/proxy-installed/glassbox.caddy)
  --result PATH     (default /run/glassbox/proxy/result)
  --caddyfile PATH  (default /etc/caddy/Caddyfile)
  --admin VALUE     Caddy's admin endpoint, `off` or `unix//run/caddy/admin.sock` (default)
  --assigned PATH  the names the administrator assigned, one per line, written by the core
                    as root (default /var/lib/glassbox/ingress-hosts)
  --pool NET        address range of box networks (default 10.213.0.0/16)
  --caddy PATH      the caddy program (default caddy)";

fn caddy_runner(program: String) -> impl Fn(&[&str]) -> Result<(), String> {
    move |args| {
        let out = Command::new(&program)
            .args(args)
            .output()
            .map_err(|e| format!("{program} could not be run: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&out.stderr);
        let line = text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("no message");
        Err(line.chars().take(300).collect())
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut r = Reload {
        proposed: "/var/lib/glassbox/proxy/proposed.caddy".into(),
        fragment: INSTALLED_FRAGMENT.into(),
        result: "/run/glassbox/proxy/result".into(),
        caddyfile: "/etc/caddy/Caddyfile".into(),
        admin: "unix//run/caddy/admin.sock".into(),
        pool: Net::new(std::net::Ipv4Addr::new(10, 213, 0, 0), 16),
        assigned: "/var/lib/glassbox/ingress-hosts".into(),
    };
    let mut caddy = "caddy".to_string();
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            println!("{USAGE}");
            return;
        }
        let Some(value) = args.next() else {
            eprintln!("glassbox-proxy-reload: {flag} needs a value\n{USAGE}");
            std::process::exit(2);
        };
        match flag.as_str() {
            "--proposed" => r.proposed = PathBuf::from(value),
            "--fragment" => r.fragment = PathBuf::from(value),
            "--result" => r.result = PathBuf::from(value),
            "--assigned" => r.assigned = PathBuf::from(value),
            "--caddyfile" => r.caddyfile = PathBuf::from(value),
            "--admin" => r.admin = value,
            "--caddy" => caddy = value,
            "--pool" => match Net::parse(&value) {
                Some(n) => r.pool = n,
                None => {
                    eprintln!("glassbox-proxy-reload: {value:?} is not a network");
                    std::process::exit(2);
                }
            },
            _ => {
                eprintln!("glassbox-proxy-reload: unknown option {flag}\n{USAGE}");
                std::process::exit(2);
            }
        }
    }
    let out = reload(&r, &caddy_runner(caddy));
    if out.ok() {
        println!("{}", out.message);
    } else {
        eprintln!("glassbox-proxy-reload: {}", out.message);
        std::process::exit(1);
    }
}
