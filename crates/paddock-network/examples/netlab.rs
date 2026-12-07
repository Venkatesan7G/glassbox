//! TEST FIXTURE, not part of glassbox: drives the network engine from the
//! end-to-end tests, which play the part of the core and the isolation driver.
//! It is not the plugin (that is `glassbox-network`) and defines no interface.
//!
//! The tests name projects and boxes; the fixture numbers them as the core
//! would (every project is user 1000's).
//!
//! Reads one command per line, answers each with one line of JSON:
//! `sync FILE`, `attach PROJECT BOX INSTANCE NETNS_FILE`,
//! `detach PROJECT BOX INSTANCE`, `reconcile`, `status`, `events`, `teardown`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

use paddock_api::plugin::{NetKey, NetProject, Outcome};
use paddock_network::engine::{Config, Engine, Wanted};
use paddock_network::events::EventSink;
use paddock_network::model::Desired;
use paddock_network::system::HostSystem;
use serde_json::{json, Value};

#[derive(Default)]
struct Numbers {
    projects: BTreeMap<String, u32>,
    boxes: BTreeMap<(String, String), u32>,
}

impl Numbers {
    fn wanted(&mut self, desired: Desired) -> Result<Wanted, String> {
        desired.validate()?;
        let mut wanted = Wanted::default();
        for project in desired.projects {
            let next = self.projects.len() as u32 + 1;
            let net_id = *self.projects.entry(project.name.clone()).or_insert(next);
            let mut box_ids = BTreeMap::new();
            for b in &project.boxes {
                let next = self.boxes.len() as u32 + 1;
                let net_box = *self
                    .boxes
                    .entry((project.name.clone(), b.name.clone()))
                    .or_insert(next);
                box_ids.insert(b.name.clone(), net_box);
            }
            wanted.projects.push(NetProject {
                net_id,
                owner: 1000,
                box_ids,
                project,
                reserved_addresses: Vec::new(),
            });
        }
        for route in desired.ingress {
            let net_id = *self
                .projects
                .get(&route.project)
                .ok_or("ingress names an unknown project")?;
            wanted.ingress.push((net_id, route));
        }
        Ok(wanted)
    }

    fn key(&self, words: &[&str]) -> Result<NetKey, String> {
        let unknown = || {
            format!(
                "box {}/{} is not part of the desired state",
                words[0], words[1]
            )
        };
        Ok(NetKey {
            net_id: *self.projects.get(words[0]).ok_or_else(unknown)?,
            net_box: *self
                .boxes
                .get(&(words[0].to_string(), words[1].to_string()))
                .ok_or_else(unknown)?,
            instance: words[2].parse().map_err(|_| "bad instance")?,
        })
    }
}

fn command(engine: &Engine, numbers: &mut Numbers, words: &[&str]) -> Result<Value, String> {
    match words {
        ["sync", file] => {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            let desired: Desired =
                serde_json::from_str(&text).map_err(|e| format!("{file}: {e}"))?;
            let synced = engine.sync(numbers.wanted(desired)?);
            let refused: Vec<String> = synced
                .per_project
                .iter()
                .filter_map(|p| match &p.result {
                    Outcome::Applied => None,
                    Outcome::Refused { reason } => Some(reason.clone()),
                })
                .collect();
            if !refused.is_empty() {
                return Err(refused.join("; "));
            }
            Ok(json!({"status": synced.status}))
        }
        ["attach", rest @ ..] if rest.len() == 4 => {
            let netns = File::open(rest[3]).map_err(|e| format!("{}: {e}", rest[3]))?;
            let config = engine.attach(&numbers.key(rest)?, netns.as_fd())?;
            Ok(
                json!({"commands": config.commands(), "resolv": config.resolv_conf(),
                      "config": config}),
            )
        }
        ["detach", rest @ ..] if rest.len() == 3 => {
            engine.detach(&numbers.key(rest)?)?;
            Ok(json!({}))
        }
        ["reconcile"] => {
            engine.reconcile();
            Ok(json!({}))
        }
        ["status"] => Ok(json!({"status": engine.status()})),
        ["activity"] => Ok(json!({"activity": engine.activity()})),
        ["proxy"] => Ok(json!({"confirmed": engine.proxy_confirmed()})),
        ["events"] => Ok(json!({"events": engine.events.drain()})),
        ["teardown"] => {
            engine.teardown()?;
            Ok(json!({}))
        }
        _ => Err(format!("unknown command {words:?}")),
    }
}

fn run() -> Result<(), String> {
    let mut config = Config::default();
    let mut forbidden = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--proxy-uid" => config.proxy_uid = Some(value.parse().map_err(|_| "bad uid")?),
            "--upstream" => {
                let address: SocketAddr = value.parse().map_err(|_| "bad upstream")?;
                config.upstreams.get_or_insert_with(Vec::new).push(address);
            }
            "--ingress-file" => config.ingress_file = Some(value.into()),
            "--proxy-result" => config.proxy_result = Some(value.into()),
            "--forbid-netns" => forbidden = Some(value.parse::<u64>().map_err(|_| "bad inode")?),
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    // The tests share the kernel and network with other systems: never run in
    // that network.
    let forbidden = forbidden.ok_or("--forbid-netns is needed")?;
    let own = std::fs::metadata("/proc/self/ns/net")
        .map_err(|e| e.to_string())?
        .ino();
    if own == forbidden {
        return Err("refusing to run in the shared network namespace".into());
    }
    let engine = Engine::new(
        Arc::new(HostSystem),
        Arc::new(EventSink::new(2000, false)),
        config,
    );
    let mut numbers = Numbers::default();
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let words: Vec<&str> = line.split_whitespace().collect();
        let reply = match command(&engine, &mut numbers, &words) {
            Ok(mut v) => {
                v["ok"] = json!(true);
                v
            }
            Err(e) => json!({"ok": false, "error": e}),
        };
        writeln!(out, "{reply}")
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("netlab: {e}");
        std::process::exit(1);
    }
}
