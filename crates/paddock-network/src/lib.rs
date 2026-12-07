//! Project network module (DESIGN §8, phase 2): one bridge per project, one
//! network namespace and address per box, a built-in DNS server, `needs:` edges
//! and default-deny egress compiled to nftables, anti-spoofing, ingress
//! configuration for a host reverse proxy.
//!
//! # How traffic is controlled
//!
//! - Boxes get a `/32` address and a default route to the bridge address. Their
//!   bridge ports are *isolated*, so nothing is switched from box to box: every
//!   packet goes through the machine's IP stack, where the `inet glassbox`
//!   nftables table decides (NET-4, NET-5). If the machine does not forward IPv4
//!   nothing passes between boxes or outward, which is the safe direction
//!   (FAIL-2).
//! - A classic BPF filter on the machine's end of each veth pair drops every
//!   frame that does not carry the box's own hardware and IPv4 address
//!   (NET-6, "anti-spoofing on bridge"). The nftables rules check both
//!   addresses again.
//! - Names are resolved by [`dns`]. An allowed outside address is put into the
//!   box's nftables set, with a timeout, before the answer is sent (NET-5).
//!
//! # Processes
//!
//! The library compiles the policy model (shared with the core, [`model`]) to
//! rules, serves names, sets up and removes bridges and box interfaces, and
//! reconciles ([`engine`]). The program `glassbox-network` makes it a plugin of
//! the core (PLG-1..6, [`plugin`]); the program `glassbox-dns`, which it
//! starts, reads the packets of boxes and holds no capability ([`dns::split`],
//! [`sandbox`]).
//!
//! Boxes and projects are known by the numbers the core assigns
//! (`paddock_api::plugin::NetKey`, phase 2 design §3 I1). Interface, chain and
//! set names come from those numbers; names are display text and the DNS names
//! of one project.
//!
//! # Privilege (DESIGN §4.1)
//!
//! Everything here needs the single capability `CAP_NET_ADMIN` and works as an
//! unprivileged user that has it. It writes no sysctl and changes no firewall
//! rule outside its own table (SEC-5); outside it, only the two routing rules
//! of [`routing`], for its own address range, and the dummy interface they lead
//! to. The name server listens on an
//! unprivileged port; an nftables rule redirects port 53 of the bridge address
//! to it, so no port-binding capability is needed. The one step that needs more
//! is configuring the interface *inside* a box (entering a network namespace
//! needs `CAP_SYS_ADMIN`), so the module does not do it: [`engine::Engine::attach`]
//! returns a [`boxside::BoxNetConfig`] for the isolation driver to apply.
//!
//! # Input from boxes
//!
//! DNS packets are hostile input: see [`dns::wire`]. Everything else a box can
//! send is handled by the kernel.

pub mod boxside;
pub mod bpf;
pub mod dns;
pub mod engine;
pub mod events;
pub mod host;
pub mod ingress;
pub use paddock_api::plugin::model;
pub mod nft;
pub mod plugin;
pub mod pool;
pub mod proxy;
pub mod routing;
pub mod safefs;
pub mod sandbox;
pub mod system;

/// Name of the module as the source of its events.
pub const COMPONENT: &str = "network";
/// Name of the only nftables table glassbox creates (family `inet`).
pub const TABLE: &str = "glassbox";
/// Port the DNS server listens on; port 53 of the bridge address is
/// redirected here.
pub const DNS_PORT: u16 = 5353;

#[cfg(test)]
pub(crate) mod testing {
    use paddock_api::plugin::NetProject;

    /// A desired state written as JSON, for the tests of this crate.
    pub(crate) fn parse(json: &str) -> crate::model::Desired {
        serde_json::from_str(json).unwrap()
    }

    /// The projects of a desired state with the numbers the core would give:
    /// projects from 1, boxes from 1 across all projects, in order; owner
    /// 1000.
    pub(crate) fn projects(desired: &crate::model::Desired) -> Vec<NetProject> {
        let mut next_box = 0;
        desired
            .projects
            .iter()
            .zip(1..)
            .map(|(project, net_id)| {
                let mut box_ids = std::collections::BTreeMap::new();
                for b in &project.boxes {
                    box_ids.entry(b.name.clone()).or_insert_with(|| {
                        next_box += 1;
                        next_box
                    });
                }
                NetProject {
                    net_id,
                    owner: 1000,
                    box_ids,
                    project: project.clone(),
                    reserved_addresses: Vec::new(),
                }
            })
            .collect()
    }
}
