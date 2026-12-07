//! Who answers the name lookups of the projects (NET-3).
//!
//! The engine says which zone is to be served on which bridge address; an
//! implementation does it. [`Local`] runs the name servers inside the calling
//! process (tests and the `netlab` fixture). The network module uses
//! [`super::split::Resolver`], which runs them in the separate, unprivileged
//! `glassbox-dns` process (phase 2 design §1.1, L10).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

use paddock_api::util::{lock, unpoison};

use super::server::{Allow, Server, Shared, Zone};
use crate::events::{Kind, NetEvent};

pub trait NameService: Send + Sync {
    /// Makes sure `zone` is served on `address`: starts a server, or gives a
    /// running one the new zone.
    fn serve(&self, address: SocketAddr, zone: Zone) -> Result<(), String>;

    /// Stops serving every network project not listed.
    fn retain(&self, wanted: &BTreeSet<u32>);

    /// The outside resolvers to ask.
    fn upstreams(&self, found: Vec<SocketAddr>);

    /// Waits for what was stopped. Called with no engine lock held.
    fn join(&self) {}
}

#[derive(Default)]
struct Running {
    servers: BTreeMap<u32, Server>,
    finished: Vec<JoinHandle<()>>,
}

/// Name servers as threads of this process.
pub struct Local {
    shared: Arc<Shared>,
    allow: Arc<dyn Allow>,
    running: Mutex<Running>,
}

impl Local {
    pub fn new(shared: Arc<Shared>, allow: Arc<dyn Allow>) -> Local {
        Local {
            shared,
            allow,
            running: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Running> {
        lock(&self.running)
    }
}

impl NameService for Local {
    fn serve(&self, address: SocketAddr, zone: Zone) -> Result<(), String> {
        let id = zone.net_id;
        let mut running = self.lock();
        if let Some(server) = running.servers.get(&id) {
            if server.address == address && server.alive() {
                server.update(zone);
                return Ok(());
            }
        }
        if let Some(old) = running.servers.remove(&id) {
            running.finished.extend(old.stop());
        }
        let server = Server::start(address, zone, self.shared.clone(), self.allow.clone())
            .map_err(|e| format!("the name server could not start on {address}: {e}"))?;
        running.servers.insert(id, server);
        Ok(())
    }

    fn retain(&self, wanted: &BTreeSet<u32>) {
        let mut running = self.lock();
        let gone: Vec<u32> = running
            .servers
            .keys()
            .filter(|id| !wanted.contains(id))
            .copied()
            .collect();
        for id in gone {
            if let Some(server) = running.servers.remove(&id) {
                running.finished.extend(server.stop());
            }
        }
    }

    fn upstreams(&self, found: Vec<SocketAddr>) {
        *self.shared.upstreams.write().unwrap_or_else(unpoison) = found;
    }

    fn join(&self) {
        let finished = std::mem::take(&mut self.lock().finished);
        for thread in finished {
            // a server may call back in, and must not join itself
            if thread.thread().id() != std::thread::current().id() && thread.join().is_err() {
                self.shared.events.emit(NetEvent::new(
                    Kind::Error,
                    "A name server ended unexpectedly.",
                    "Restart the network module.",
                ));
            }
        }
    }
}
