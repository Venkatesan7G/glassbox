//! Configuration for the machine's reverse proxy (NET-6, DESIGN §5: "existing
//! reverse proxy (e.g. Caddy)"; phase 2 design §6). The module proposes a file
//! in Caddy's format; the reload program (`glassbox-proxy-reload`, root)
//! validates it, installs it and reloads Caddy. Caddy obtains certificates for
//! the host names by itself.
//!
//! Host names have been validated ([`crate::model::valid_domain`]), so nothing
//! in the file can come from free text.

use std::collections::BTreeMap;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

/// Host name to the addresses and ports that serve it. An empty list means
/// that no box serving it is connected.
pub type Routes = BTreeMap<String, Vec<(Ipv4Addr, u16)>>;

const HEADER: &str = "# Written by glassbox. Do not edit: it is replaced after every change.\n";
const MARK: &str = "# generation ";

/// The sites only. Its hash is the generation the reload confirms (§6).
fn body(routes: &Routes) -> String {
    let mut out = String::new();
    for (hostname, upstreams) in routes {
        out.push_str(hostname);
        out.push_str(" {\n");
        if upstreams.is_empty() {
            out.push_str("\trespond \"This app is not running.\" 503\n");
        } else {
            out.push_str("\treverse_proxy");
            for (address, port) in upstreams {
                out.push_str(&format!(" {address}:{port}"));
            }
            out.push('\n');
        }
        out.push_str("}\n");
    }
    out
}

/// FNV-1a: a name for the content, not a secret.
pub fn generation_of(routes: &Routes) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in body(routes).bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// The file the module proposes.
pub fn caddyfile(routes: &Routes) -> String {
    caddyfile_as(routes, &generation_of(routes))
}

/// The same under the generation of the proposal it came from (when the reload
/// program dropped sites).
pub fn caddyfile_as(routes: &Routes, generation: &str) -> String {
    format!("{HEADER}{MARK}{generation}\n{}", body(routes))
}

/// `routes.json` for another proxy (§6): host name to `address:port` list.
pub fn routes_json(routes: &Routes) -> String {
    let sites: BTreeMap<&String, Vec<String>> = routes
        .iter()
        .map(|(h, u)| (h, u.iter().map(|(a, p)| format!("{a}:{p}")).collect()))
        .collect();
    serde_json::json!({"generation": generation_of(routes), "routes": sites}).to_string()
}

/// Reads a proposal back, refusing anything the module does not write (L10):
/// only site blocks of valid host names, each a `reverse_proxy` to addresses
/// of the pool or the 503 answer. Returns the generation and the sites.
pub fn parse(text: &str, pool: crate::pool::Net) -> Result<(String, Routes), String> {
    let mut lines = text.lines().enumerate();
    let mut generation = None;
    let mut routes = Routes::new();
    while let Some((n, line)) = lines.next() {
        if line.starts_with('#') {
            if let Some(g) = line.strip_prefix(MARK) {
                if g.is_empty() || g.len() > 32 || !g.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return Err(format!("line {} has a generation that is not valid", n + 1));
                }
                generation = Some(g.to_string());
            }
            continue;
        }
        let host = line
            .strip_suffix(" {")
            .filter(|h| crate::model::valid_domain(h))
            .ok_or_else(|| format!("line {} is not a site of a valid host name", n + 1))?;
        let (n, inner) = lines.next().ok_or("a site is not closed")?;
        let mut upstreams = Vec::new();
        if let Some(list) = inner.strip_prefix("\treverse_proxy ") {
            for item in list.split(' ') {
                let (a, p) = item.rsplit_once(':').ok_or("an upstream has no port")?;
                let a: Ipv4Addr = a.parse().map_err(|_| "an upstream is not an address")?;
                let p: u16 = p
                    .parse()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or("an upstream port is not valid")?;
                if !pool.contains(a) {
                    return Err(format!("upstream {a} is not an address of box networks"));
                }
                upstreams.push((a, p));
            }
        } else if inner != "\trespond \"This app is not running.\" 503" {
            return Err(format!("line {} is not allowed in a site", n + 1));
        }
        if lines.next().map(|(_, l)| l) != Some("}") {
            return Err("a site has more than one line".into());
        }
        if routes.insert(host.to_string(), upstreams).is_some() {
            return Err(format!("host name {host} appears twice"));
        }
    }
    let generation = generation.ok_or("the generation line is missing")?;
    Ok((generation, routes))
}

/// Replaces the file in one step, if its content differs. True when it changed.
/// Never follows a link (L10; [`crate::safefs`]).
pub fn write(path: &Path, content: &str) -> io::Result<bool> {
    crate::safefs::write(path, content)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> crate::pool::Net {
        crate::pool::Net::parse("10.213.0.0/16").unwrap()
    }

    #[test]
    fn one_site_per_host_name() {
        let routes: Routes = [
            (
                "shop.example.com".to_string(),
                vec![
                    ("10.213.1.2".parse().unwrap(), 5000),
                    ("10.213.1.3".parse().unwrap(), 5000),
                ],
            ),
            ("down.example.com".to_string(), vec![]),
        ]
        .into();
        let text = caddyfile(&routes);
        assert!(text
            .contains("shop.example.com {\n\treverse_proxy 10.213.1.2:5000 10.213.1.3:5000\n}\n"));
        assert!(
            text.contains("down.example.com {\n\trespond \"This app is not running.\" 503\n}\n")
        );
        // what is written is read back whole
        let (g, back) = parse(&text, pool()).unwrap();
        assert_eq!(back, routes);
        assert_eq!(g, generation_of(&routes));
    }

    #[test]
    fn a_crafted_fragment_is_refused() {
        // T40 and T41: nothing but sites of canonical names with pool upstreams
        let site = |host: &str, line: &str| format!("# generation 1\n{host} {{\n{line}\n}}\n");
        let up = "\treverse_proxy 10.213.1.2:80";
        assert!(parse(&site("a.example.com", up), pool()).is_ok());
        for bad in [
            site("a.example.com", "\tfile_server"),
            site("a.example.com", "\treverse_proxy 192.0.2.1:80"),
            site("a.example.com", "\treverse_proxy 10.213.1.2:0"),
            site(
                "a.example.com",
                "\treverse_proxy 10.213.1.2:80 evil.example.com:80",
            ),
            "# generation 1\na.example.com {\n\treverse_proxy 10.213.1.2:80\n\tfile_server\n}\n"
                .to_string(),
            "# generation 1\n{\n\tadmin off\n}\n".to_string(),
            "# generation 1\nimport /etc/passwd\n".to_string(),
            "a.example.com {\n\treverse_proxy 10.213.1.2:80\n}\n".to_string(),
            site("A.example.com", up),
            site("a.example.com.", up),
            site("*.example.com", up),
            site("b\u{fc}cher.example.com", up),
            site("a.example.com b.example.com", up),
            site("10.213.1.2", up),
            site("localhost", up),
        ] {
            assert!(parse(&bad, pool()).is_err(), "{bad:?}");
        }
        // an international name only in its xn-- form
        assert!(parse(&site("xn--bcher-kva.example.com", up), pool()).is_ok());
    }

    #[test]
    fn routes_json_names_hosts_and_generation() {
        let routes: Routes = [(
            "a.example.com".to_string(),
            vec![("10.213.1.2".parse().unwrap(), 80)],
        )]
        .into();
        let v: serde_json::Value = serde_json::from_str(&routes_json(&routes)).unwrap();
        assert_eq!(v["routes"]["a.example.com"][0], "10.213.1.2:80");
        assert!(caddyfile(&routes).contains(v["generation"].as_str().unwrap()));
    }

    #[test]
    fn writes_only_changes() {
        let dir = std::env::temp_dir().join(format!("paddock-ingress-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Caddyfile");
        assert!(write(&file, "a").unwrap());
        assert!(!write(&file, "a").unwrap());
        assert!(write(&file, "b").unwrap());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "b");
        assert!(write(&dir.join("missing/Caddyfile"), "a").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
