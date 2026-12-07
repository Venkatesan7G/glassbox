//! Subnets, box addresses, hardware addresses and interface names (NET-1,
//! NET-2).
//!
//! Interface, chain and set names come from the numbers the core assigns and
//! from nothing else (phase 2 design §3 I1): no name a user writes can make
//! two boxes share an interface or a rule.
//!
//! Allocation is per project (H1): a project that cannot be placed is refused
//! alone, and what it already holds stays its own.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use paddock_api::plugin::{NetKey, NetProject};

/// An IPv4 network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    pub base: Ipv4Addr,
    pub len: u8,
}

impl Net {
    pub fn new(address: Ipv4Addr, len: u8) -> Net {
        let len = len.min(32);
        Net {
            base: Ipv4Addr::from(u32::from(address) & mask(len)),
            len,
        }
    }

    /// `10.0.0.0/8` or a single address.
    pub fn parse(text: &str) -> Option<Net> {
        let (address, len) = match text.split_once('/') {
            Some((a, l)) => (a, l.parse::<u8>().ok().filter(|l| *l <= 32)?),
            None => (text, 32),
        };
        Some(Net::new(address.parse().ok()?, len))
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.len) == u32::from(self.base)
    }

    pub fn overlaps(&self, other: &Net) -> bool {
        self.contains(other.base) || other.contains(self.base)
    }
}

fn mask(len: u8) -> u32 {
    match len {
        0 => 0,
        l => u32::MAX << (32 - u32::from(l.min(32))),
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.len)
    }
}

/// Private ranges a pool may be taken from.
pub fn is_private(net: &Net) -> bool {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        .iter()
        .filter_map(|n| Net::parse(n))
        .any(|n| n.len <= net.len && n.contains(net.base))
}

/// The address of the bridge in a project's `/24`.
pub fn gateway(subnet: Net) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(subnet.base) + 1)
}

/// Locally administered hardware address derived from the IPv4 address, so
/// that the pair can always be checked against each other.
pub fn mac(address: Ipv4Addr) -> [u8; 6] {
    let [a, b, c, d] = address.octets();
    [0x02, 0x67, a, b, c, d]
}

pub fn mac_text(m: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

/// Start of the name of every bridge and veth glassbox makes.
pub const BRIDGE_PREFIX: &str = "gbp";
pub const VETH_PREFIX: &str = "gbv";

/// `gbp<8 hex>` from the network project's number (I1). Interface names are
/// at most 15 bytes.
pub fn bridge_name(net_id: u32) -> String {
    format!("{BRIDGE_PREFIX}{net_id:08x}")
}

/// `gbv<8 hex><2 hex>` from the box's number and replica (I1).
pub fn veth_name(key: &NetKey) -> String {
    format!("{VETH_PREFIX}{:08x}{:02x}", key.net_box, key.instance)
}

/// Suffix of the names of a box's chain and sets.
pub fn box_id(key: &NetKey) -> String {
    format!("{:08x}{:02x}", key.net_box, key.instance)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Allocation {
    /// By network project number.
    pub subnets: BTreeMap<u32, Net>,
    pub addresses: BTreeMap<NetKey, Ipv4Addr>,
}

impl Allocation {
    /// What this allocation holds for one project.
    pub fn project(&self, net_id: u32) -> Allocation {
        Allocation {
            subnets: self
                .subnets
                .iter()
                .filter(|(id, _)| **id == net_id)
                .map(|(id, n)| (*id, *n))
                .collect(),
            addresses: self
                .addresses
                .iter()
                .filter(|(k, _)| k.net_id == net_id)
                .map(|(k, a)| (*k, *a))
                .collect(),
        }
    }

    fn add(&mut self, other: Allocation) {
        self.subnets.extend(other.subnets);
        self.addresses.extend(other.addresses);
    }
}

/// What allocation must keep clear of.
#[derive(Debug, Clone, Copy)]
pub struct Limits<'a> {
    /// Networks the machine already uses.
    pub taken: &'a [Net],
    /// Subnets the core holds in quarantine (N7, I6).
    pub reserved_subnets: &'a [Ipv4Addr],
    /// Addresses that must go to no box yet, besides each project's own
    /// `reserved_addresses`: those whose connection entries are not deleted.
    pub held: &'a BTreeSet<Ipv4Addr>,
}

#[cfg(test)]
impl Default for Limits<'_> {
    fn default() -> Self {
        static NONE: BTreeSet<Ipv4Addr> = BTreeSet::new();
        Limits {
            taken: &[],
            reserved_subnets: &[],
            held: &NONE,
        }
    }
}

/// Allocation of all projects, and why each project that has none has none.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Placed {
    pub alloc: Allocation,
    pub refused: BTreeMap<u32, String>,
}

/// A box's key, name and the address wished for it.
type Wish<'a> = (NetKey, &'a str, Option<Ipv4Addr>);

/// The keys of a project's boxes with the address wished for each.
fn keys(p: &NetProject) -> Result<Vec<Wish<'_>>, String> {
    p.project
        .boxes
        .iter()
        .map(|b| {
            p.key(&b.name, b.instance)
                .map(|k| (k, b.name.as_str(), b.address))
                .ok_or_else(|| format!("box {} has no number", b.name))
        })
        .collect()
}

fn subnet_for(
    pool: Net,
    p: &NetProject,
    previous: Option<Net>,
    used: &BTreeMap<u32, Net>,
    limits: &Limits<'_>,
) -> Result<Net, String> {
    let reserved = |n: &Net| limits.reserved_subnets.contains(&n.base);
    let free = |n: &Net| {
        !limits.taken.iter().any(|t| t.overlaps(n))
            && !used.iter().any(|(id, u)| *id != p.net_id && u == n)
    };
    let wanted = p.project.subnet.map(|a| Net::new(a, 24)).or(previous);
    if let Some(net) = wanted {
        if !pool.contains(net.base) {
            return Err(format!("its subnet {net} is outside the pool {pool}"));
        }
        if reserved(&net) {
            return Err(format!(
                "its subnet {net} is held back by glassbox for a removed project"
            ));
        }
        if !free(&net) {
            return Err(format!(
                "its subnet {net} is already in use on this machine"
            ));
        }
        return Ok(net);
    }
    let count: u32 = 1 << (24 - u32::from(pool.len));
    let nth = |i: u32| Net::new(Ipv4Addr::from(u32::from(pool.base) + (i << 8)), 24);
    let start = p.net_id.saturating_sub(1) % count;
    (0..count)
        .map(|i| nth((start + i) % count))
        // I6 b: a subnet new to a project holds no address whose connections
        // are still there
        .find(|n| free(n) && !reserved(n) && !limits.held.iter().any(|a| n.contains(*a)))
        .ok_or_else(|| format!("no free subnet is left in the pool {pool}"))
}

fn addresses_for(
    p: &NetProject,
    subnet: Net,
    previous: &Allocation,
    limits: &Limits<'_>,
) -> Result<BTreeMap<NetKey, Ipv4Addr>, String> {
    let usable = |a: Ipv4Addr| subnet.contains(a) && (2..=254).contains(&a.octets()[3]);
    let held = |a: &Ipv4Addr| p.reserved_addresses.contains(a);
    let mut out = BTreeMap::new();
    let mut used = BTreeSet::new();
    let keys = keys(p)?;
    // what the core stored comes first and is never changed
    for (key, name, wish) in &keys {
        if let Some(a) = wish {
            if !usable(*a) || held(a) || !used.insert(*a) {
                return Err(format!("address {a} cannot be given to box {name}"));
            }
            out.insert(*key, *a);
        }
    }
    for (key, _, wish) in &keys {
        if wish.is_none() {
            if let Some(a) = previous.addresses.get(key) {
                if usable(*a) && !held(a) && used.insert(*a) {
                    out.insert(*key, *a);
                }
            }
        }
    }
    for (key, _, _) in &keys {
        if out.contains_key(key) {
            continue;
        }
        let a = (2..=254u32)
            .map(|i| Ipv4Addr::from(u32::from(subnet.base) + i))
            .find(|a| !used.contains(a) && !held(a) && !limits.held.contains(a))
            .ok_or_else(|| format!("no free address is left in {subnet}"))?;
        used.insert(a);
        out.insert(*key, a);
    }
    Ok(out)
}

/// Chooses subnets and addresses, project by project. Wishes from the desired
/// state come first, then what was in use before, then the next free one. A
/// project whose subnet would overlap something is refused rather than moved
/// onto it.
///
/// `kept` are projects that stay as they are (their new description was
/// refused): their earlier allocation is in `previous` and nobody else gets it.
pub fn allocate(
    pool: Net,
    projects: &[&NetProject],
    kept: &BTreeSet<u32>,
    previous: &Allocation,
    limits: &Limits<'_>,
) -> Result<Placed, String> {
    if pool.len > 24 {
        return Err(format!("the address pool {pool} is smaller than a /24"));
    }
    let mut out = Placed::default();
    for id in kept {
        out.alloc.add(previous.project(*id));
    }
    let known =
        |p: &&&NetProject| p.project.subnet.is_some() || previous.subnets.contains_key(&p.net_id);
    // Wishes and earlier choices first, so that new projects do not take them.
    for p in projects
        .iter()
        .filter(known)
        .chain(projects.iter().filter(|p| !known(p)))
    {
        let before = previous.subnets.get(&p.net_id).copied();
        let result = subnet_for(pool, p, before, &out.alloc.subnets, limits).and_then(|net| {
            addresses_for(p, net, previous, limits).map(|addresses| (net, addresses))
        });
        match result {
            Ok((net, addresses)) => {
                out.alloc.subnets.insert(p.net_id, net);
                out.alloc.addresses.extend(addresses);
            }
            Err(e) => {
                out.refused.insert(p.net_id, e);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{parse, projects};

    fn pool() -> Net {
        Net::parse("10.213.0.0/16").unwrap()
    }

    fn two() -> Vec<NetProject> {
        projects(&parse(
            r#"{"projects":[{"name":"a","boxes":[{"name":"x"},{"name":"y"}]},{"name":"b","boxes":[{"name":"x"}]}]}"#,
        ))
    }

    fn place(projects: &[NetProject], previous: &Allocation, taken: &[Net]) -> Placed {
        let limits = Limits {
            taken,
            ..Limits::default()
        };
        let refs: Vec<&NetProject> = projects.iter().collect();
        allocate(pool(), &refs, &BTreeSet::new(), previous, &limits).unwrap()
    }

    #[test]
    fn projects_get_separate_private_subnets_and_boxes_separate_addresses() {
        let got = place(&two(), &Allocation::default(), &[]).alloc;
        let nets: Vec<Net> = got.subnets.values().copied().collect();
        assert_ne!(nets[0], nets[1]);
        assert!(nets
            .iter()
            .all(|n| pool().contains(n.base) && is_private(n)));
        let addresses: BTreeSet<_> = got.addresses.values().collect();
        assert_eq!(addresses.len(), 3);
        for (key, a) in &got.addresses {
            assert!(got.subnets[&key.net_id].contains(*a));
            assert_ne!(*a, gateway(got.subnets[&key.net_id]));
        }
    }

    #[test]
    fn allocation_is_stable_across_changes() {
        let first = place(&two(), &Allocation::default(), &[]).alloc;
        let mut changed = two();
        changed[0].project.boxes.remove(0);
        changed[0].box_ids.remove("x");
        let mut new = changed[0].project.boxes[0].clone();
        new.name = "new".into();
        changed[0].project.boxes.push(new);
        changed[0].box_ids.insert("new".into(), 99);
        let second = place(&changed, &first, &[]).alloc;
        assert_eq!(second.subnets, first.subnets);
        for (key, a) in &second.addresses {
            if let Some(old) = first.addresses.get(key) {
                assert_eq!(old, a);
            }
        }
    }

    #[test]
    fn never_uses_a_subnet_the_machine_already_has() {
        let first = place(&two(), &Allocation::default(), &[]).alloc;
        let used = first.subnets[&1];
        let second = place(&two(), &Allocation::default(), &[used]);
        assert!(second.refused.is_empty());
        assert!(second.alloc.subnets.values().all(|n| *n != used));
        // an earlier choice that now collides is refused, not silently
        // changed, and refuses that project only (H1)
        let again = place(&two(), &first, &[used]);
        assert_eq!(again.refused.keys().collect::<Vec<_>>(), [&1]);
        assert_eq!(again.alloc.subnets.get(&1), None);
        assert_eq!(again.alloc.subnets[&2], first.subnets[&2]);
        let all = Net::parse("10.0.0.0/8").unwrap();
        let none = place(&two(), &Allocation::default(), &[all]);
        assert_eq!(none.refused.len(), 2);
        assert!(none.alloc.subnets.is_empty());
    }

    #[test]
    fn wishes_outside_the_subnet_are_refused() {
        let mut d = two();
        d[0].project.subnet = Some("192.168.1.0".parse().unwrap());
        let got = place(&d, &Allocation::default(), &[]);
        assert_eq!(got.refused.keys().collect::<Vec<_>>(), [&1]);
        assert!(
            got.alloc.subnets.contains_key(&2),
            "the other one is placed"
        );
        let mut d = two();
        d[0].project.boxes[0].address = Some("8.8.8.8".parse().unwrap());
        let got = place(&d, &Allocation::default(), &[]);
        assert_eq!(got.refused.keys().collect::<Vec<_>>(), [&1]);
        assert!(got.alloc.addresses.keys().all(|k| k.net_id == 2));
    }

    #[test]
    fn held_subnets_and_addresses_are_never_given_out() {
        // N7, I6: quarantined subnets, released addresses, and addresses
        // whose connection entries are not deleted yet.
        let first = place(&two(), &Allocation::default(), &[]).alloc;
        let quarantined = [first.subnets[&1].base];
        let refs = two();
        let refs: Vec<&NetProject> = refs.iter().collect();
        let limits = Limits {
            reserved_subnets: &quarantined,
            ..Limits::default()
        };
        let got = allocate(
            pool(),
            &refs,
            &BTreeSet::new(),
            &Allocation::default(),
            &limits,
        )
        .unwrap();
        assert!(got.refused.is_empty());
        assert!(got.alloc.subnets.values().all(|n| n.base != quarantined[0]));
        // an earlier or stored choice that is quarantined refuses the project
        let got = allocate(pool(), &refs, &BTreeSet::new(), &first, &limits).unwrap();
        assert_eq!(got.refused.keys().collect::<Vec<_>>(), [&1]);

        let x = first.addresses[&NetKey {
            net_id: 1,
            net_box: 1,
            instance: 0,
        }];
        let mut released = two();
        released[0].reserved_addresses = vec![x];
        let got = place(&released, &first, &[]);
        assert!(got.refused.is_empty());
        assert!(got.alloc.addresses.values().all(|a| *a != x));
        let held = BTreeSet::from([x]);
        let limits = Limits {
            held: &held,
            ..Limits::default()
        };
        let again = two();
        let again: Vec<&NetProject> = again.iter().collect();
        let got = allocate(
            pool(),
            &again,
            &BTreeSet::new(),
            &Allocation::default(),
            &limits,
        )
        .unwrap();
        assert!(got.alloc.addresses.values().all(|a| *a != x));
    }

    #[test]
    fn a_new_project_gets_no_subnet_with_connections_left() {
        // I6 b: not even other addresses of it, until they are deleted.
        let first = place(&two(), &Allocation::default(), &[]).alloc;
        let left = BTreeSet::from([*first.addresses.values().next().unwrap()]);
        let limits = Limits {
            held: &left,
            ..Limits::default()
        };
        let newcomer = two().remove(0);
        let got = allocate(
            pool(),
            &[&newcomer],
            &BTreeSet::new(),
            &Allocation::default(),
            &limits,
        )
        .unwrap();
        assert_ne!(got.alloc.subnets[&1], first.subnets[&1]);
    }

    #[test]
    fn a_kept_project_keeps_what_it_holds() {
        let first = place(&two(), &Allocation::default(), &[]).alloc;
        let mut newcomer = two().remove(1);
        newcomer.net_id = 3;
        newcomer.project.subnet = Some(first.subnets[&1].base);
        let got = allocate(
            pool(),
            &[&newcomer],
            &BTreeSet::from([1]),
            &first,
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(got.alloc.subnets[&1], first.subnets[&1]);
        assert!(got.refused.contains_key(&3));
    }

    #[test]
    fn names_fit_the_kernel_and_come_from_numbers_only() {
        let key = NetKey {
            net_id: u32::MAX,
            net_box: u32::MAX,
            instance: 255,
        };
        assert_eq!(veth_name(&key), "gbvffffffffff");
        assert_eq!(bridge_name(key.net_id), "gbpffffffff");
        assert!(veth_name(&key).len() <= 15 && bridge_name(1).len() <= 15);
        assert_eq!(bridge_name(1), "gbp00000001");
        // I1, T3: two boxes never share a name, whatever they are called
        let other = NetKey {
            instance: 254,
            ..key
        };
        assert_ne!(veth_name(&key), veth_name(&other));
        assert_ne!(box_id(&key), box_id(&other));
        assert_eq!(
            mac_text(mac("10.213.4.2".parse().unwrap())),
            "02:67:0a:d5:04:02"
        );
    }

    #[test]
    fn networks() {
        let n = Net::parse("10.1.2.3/16").unwrap();
        assert_eq!(n.to_string(), "10.1.0.0/16");
        assert!(n.overlaps(&Net::parse("10.1.9.0/24").unwrap()));
        assert!(n.overlaps(&Net::parse("10.0.0.0/8").unwrap()));
        assert!(!n.overlaps(&Net::parse("10.2.0.0/16").unwrap()));
        assert!(!is_private(&Net::parse("11.0.0.0/16").unwrap()));
        assert!(!is_private(&Net::parse("10.0.0.0/7").unwrap()));
        assert!(Net::parse("10.0.0.0/33").is_none());
    }
}
