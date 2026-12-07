//! The box side of wiring, done by the box's monitor (phase 2 design §2
//! steps 1, 4 and 5; N2, N3, L1, SEC-8).
//!
//! Between the cgroup and the "go" byte: the monitor checks the box's
//! network namespace (it must be the box's own, never the machine's), hands
//! it to the core on its control socket, gets back settings the core has
//! checked, applies them inside the namespace with the machine's `ip`
//! (absolute path, empty environment, 5 s limit), reads them back and
//! compares, and returns the box's `resolv.conf`. Any failure stops the
//! start at the stage "network": the app never runs.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use paddock_api::plugin::fdio::{self, FdReader};
use paddock_api::plugin::BoxNetConfig;
use paddock_isolation_ns::spawn::NetworkWiring;
use paddock_isolation_ns::NetSettings;
use serde_json::Value;

use crate::network::WIRING_LIMIT;
use crate::shimproto::{WiringAnswer, WiringRequest};

/// Each `ip` run inside the box's namespace (§2 step 4).
const IP_LIMIT: Duration = Duration::from_secs(5);

pub struct ShimWiring<'a> {
    pub control: &'a mut FdReader,
    pub ip: PathBuf,
}

impl NetworkWiring for ShimWiring<'_> {
    fn wire(
        &mut self,
        _init_pid: libc::pid_t,
        netns: BorrowedFd<'_>,
    ) -> io::Result<Option<NetSettings>> {
        // L1: never hand on the machine's own namespace.
        paddock_isolation_ns::netns::check_box_netns(netns)?;
        let stream = self.control.get_ref();
        // The core's own limit is WIRING_LIMIT; a little more here so that
        // its answer, not our timeout, says what went wrong.
        stream.set_read_timeout(Some(WIRING_LIMIT + Duration::from_secs(3)))?;
        fdio::send_message(stream, &WiringRequest::NeedWiring, &[netns])?;
        let answer = match self.control.read::<WiringAnswer>() {
            Ok(Some((answer, fds))) if fds.is_empty() => answer,
            Ok(Some(_)) => return Err(io::Error::other("the core's answer carried descriptors")),
            Ok(None) => return Err(io::Error::other("the core went away during wiring")),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                return Err(io::Error::other("the core did not answer in time"))
            }
            Err(e) => return Err(e),
        };
        let config = match answer {
            WiringAnswer::Refused { reason } => return Err(io::Error::other(reason)),
            WiringAnswer::Wired { config } => config,
        };
        apply(&self.ip, netns, &config)?;
        Ok(Some(NetSettings {
            resolv_conf: config.resolv_conf(),
            hosts: String::new(),
        }))
    }
}

/// Runs the machine's `ip` inside `netns`, in a child of its own, with an
/// empty environment and a time limit.
fn ip_in(
    ip: &Path,
    netns: BorrowedFd<'_>,
    args: &[&str],
    input: Option<&str>,
) -> io::Result<String> {
    let fd = netns.as_raw_fd();
    let mut command = Command::new(ip);
    command
        .args(args)
        .env_clear()
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setns is async-signal-safe; the descriptor is open in the
    // child until exec (close-on-exec closes it only then).
    unsafe {
        command.pre_exec(move || {
            if libc::setns(fd, libc::CLONE_NEWNET) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    if let Some(text) = input {
        let written = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("no input pipe"))
            .and_then(|mut stdin| stdin.write_all(text.as_bytes()));
        if let Err(e) = written {
            let ended = child.kill().and_then(|()| child.wait().map(drop));
            return Err(match ended {
                Ok(()) => e,
                Err(k) => io::Error::other(format!("{e}; and ip could not be ended: {k}")),
            });
        }
    }
    let deadline = Instant::now() + IP_LIMIT;
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if Instant::now() > deadline {
            let ended = child.kill().and_then(|()| child.wait());
            return Err(io::Error::other(match ended {
                Ok(_) => format!("ip {} took too long", args.join(" ")),
                Err(e) => format!(
                    "ip {} took too long and could not be ended: {e}",
                    args.join(" ")
                ),
            }));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "ip {} failed: {}",
            args.join(" "),
            paddock_api::util::shorten(
                &paddock_api::util::printable(String::from_utf8_lossy(&output.stderr).trim()),
                300
            )
        )));
    }
    String::from_utf8(output.stdout).map_err(|_| io::Error::other("ip wrote something unreadable"))
}

fn apply(ip: &Path, netns: BorrowedFd<'_>, config: &BoxNetConfig) -> io::Result<()> {
    ip_in(ip, netns, &["-batch", "-"], Some(&config.commands()))?;
    let addresses = ip_in(ip, netns, &["-j", "-4", "addr", "show"], None)?;
    let routes = ip_in(ip, netns, &["-j", "-4", "route", "show"], None)?;
    read_back(config, &addresses, &routes).map_err(io::Error::other)
}

/// Compares what the namespace holds with what was applied (§2 step 4):
/// exactly the box's address as a /32 on its interface, which is up, and a
/// default route through the gateway on it and no other.
pub fn read_back(config: &BoxNetConfig, addresses: &str, routes: &str) -> Result<(), String> {
    let wrong = |what: &str| format!("after wiring, the box's network was not as set: {what}");
    let links: Vec<Value> =
        serde_json::from_str(addresses).map_err(|_| wrong("its addresses cannot be read"))?;
    let mut found = false;
    for link in &links {
        let name = link.get("ifname").and_then(Value::as_str).unwrap_or("");
        let addrs = link
            .get("addr_info")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for a in &addrs {
            let local = a.get("local").and_then(Value::as_str).unwrap_or("");
            let prefix = a.get("prefixlen").and_then(Value::as_u64);
            match name {
                "lo" if local == "127.0.0.1" => {}
                n if n == config.interface
                    && local == config.address.to_string()
                    && prefix == Some(32)
                    && !found =>
                {
                    let up = link
                        .get("flags")
                        .and_then(Value::as_array)
                        .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("UP")));
                    if !up {
                        return Err(wrong("its interface is not up"));
                    }
                    found = true;
                }
                _ => return Err(wrong("it holds an address that was not given")),
            }
        }
    }
    if !found {
        return Err(wrong("its address is missing"));
    }
    let routes: Vec<Value> =
        serde_json::from_str(routes).map_err(|_| wrong("its routes cannot be read"))?;
    let mut default = 0;
    for r in &routes {
        if r.get("dst").and_then(Value::as_str) == Some("default") {
            default += 1;
            let gateway = r.get("gateway").and_then(Value::as_str);
            let dev = r.get("dev").and_then(Value::as_str);
            if gateway != Some(&config.gateway.to_string()) || dev != Some(&config.interface) {
                return Err(wrong("its default route is not through the bridge"));
            }
        }
    }
    if default != 1 {
        return Err(wrong("it has no single default route"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn config() -> BoxNetConfig {
        BoxNetConfig {
            interface: "eth0".into(),
            address: Ipv4Addr::new(10, 213, 1, 2),
            gateway: Ipv4Addr::new(10, 213, 1, 1),
            nameserver: Ipv4Addr::new(10, 213, 1, 1),
            search: "shop.box".into(),
        }
    }

    const ADDR: &str = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
        {"ifindex":2,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP"],"addr_info":[{"family":"inet","local":"10.213.1.2","prefixlen":32}]}]"#;
    const ROUTES: &str = r#"[{"dst":"default","gateway":"10.213.1.1","dev":"eth0","flags":[]},
        {"dst":"10.213.1.1","dev":"eth0","scope":"link","flags":[]}]"#;

    #[test]
    fn what_was_set_reads_back() {
        assert_eq!(read_back(&config(), ADDR, ROUTES), Ok(()));
    }

    #[test]
    fn anything_else_fails_the_start() {
        // §2 step 4: read-back mismatch is a wiring failure (SEC-8).
        for (addr, routes) in [
            (ADDR.replace("10.213.1.2", "10.213.1.3"), ROUTES.to_string()),
            (
                ADDR.replace(r#""prefixlen":32"#, r#""prefixlen":24"#),
                ROUTES.to_string(),
            ),
            (
                ADDR.replace(r#""MULTICAST","UP""#, r#""MULTICAST""#),
                ROUTES.to_string(),
            ),
            (
                ADDR.replace(r#""ifname":"eth0""#, r#""ifname":"eth1""#),
                ROUTES.to_string(),
            ),
            (
                ADDR.replace(
                    r#""prefixlen":32}]"#,
                    r#""prefixlen":32},{"family":"inet","local":"10.0.0.9","prefixlen":32}]"#,
                ),
                ROUTES.to_string(),
            ),
            (
                ADDR.to_string(),
                ROUTES.replace(r#""gateway":"10.213.1.1""#, r#""gateway":"10.0.0.1""#),
            ),
            (ADDR.to_string(), "[]".to_string()),
            (
                ADDR.to_string(),
                ROUTES.replace(
                    "]",
                    r#",{"dst":"default","gateway":"10.213.1.1","dev":"eth0"}]"#,
                ),
            ),
            ("not json".to_string(), ROUTES.to_string()),
        ] {
            assert!(
                read_back(&config(), &addr, &routes).is_err(),
                "{addr}\n{routes}"
            );
        }
    }
}
