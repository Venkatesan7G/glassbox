//! The network's desired state, built from the store, and admission
//! (phase 2 design §1.5; REL-4, H1, H6). Pure functions, so that every rule
//! here has a unit test; the supervisor holds the lock and the store.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use paddock_api::plugin::model::{self, BoxDef, Need, Project};
use paddock_api::plugin::{NetIngress, NetKey, NetProject};
use paddock_spec::project::ProjectFile;

use crate::store::{BoxRow, NetBoxRow, NetLineRow, NetProjectRow};

/// Network projects one user other than root may hold, counting those held
/// in quarantine after their last box was removed (§1.5, H6).
pub const USER_NET_PROJECTS: usize = 8;
/// Wired boxes one user other than root may have (§1.5).
pub const USER_WIRED_BOXES: usize = 64;
/// Subnets all users other than root may hold together: the pool less
/// root's reserve (H6, T29).
pub const OTHERS_SUBNETS: usize = model::POOL_SUBNETS - model::ROOT_RESERVED_SUBNETS;

pub const HELD: &str = "held";
pub const QUARANTINED: &str = "quarantined";
pub const LIVE: &str = "live";
pub const RELEASED: &str = "released";
/// Back in the pool (I6): the module may give it to anyone; the number
/// itself is never used again (I1).
pub const FREE: &str = "free";
/// I6 (a): the longest name lifetime the module gives boxes (3600 s) plus
/// grace. `glassboxd --release-hold-seconds` changes it (tests).
pub const RELEASE_HOLD_MS: u64 = 3_605_000;

/// Whether `owner` may have one more network project (H6). Root's own
/// projects count against the whole pool only, so the reserve stays root's.
pub fn admit_project(rows: &[NetProjectRow], owner: u32) -> Result<(), String> {
    if rows.len() >= model::POOL_SUBNETS {
        return Err(format!(
            "All {} project networks of this machine are in use.",
            model::POOL_SUBNETS
        ));
    }
    if owner == 0 {
        return Ok(());
    }
    let mine = rows.iter().filter(|r| r.owner == owner).count();
    if mine >= USER_NET_PROJECTS {
        return Err(format!(
            "You already have {USER_NET_PROJECTS} network projects (a project whose boxes \
             were all removed keeps its network for a while before it is free again)."
        ));
    }
    let others = rows.iter().filter(|r| r.owner != 0).count();
    if others >= OTHERS_SUBNETS {
        return Err(format!(
            "All {OTHERS_SUBNETS} project networks users may have are in use; the rest are kept \
             for the administrator."
        ));
    }
    Ok(())
}

/// Whether `owner` may have one more wired box (§1.5).
pub fn admit_box(
    projects: &[NetProjectRow],
    boxes: &[NetBoxRow],
    owner: u32,
    box_id: &str,
) -> Result<(), String> {
    if owner == 0 || boxes.iter().any(|b| b.box_id == box_id && b.state == LIVE) {
        return Ok(());
    }
    let mine: BTreeSet<u32> = projects
        .iter()
        .filter(|p| p.owner == owner)
        .map(|p| p.net_id)
        .collect();
    let wired = boxes
        .iter()
        .filter(|b| b.state == LIVE && mine.contains(&b.net_id))
        .count();
    if wired >= USER_WIRED_BOXES {
        return Err(format!(
            "You already have {USER_WIRED_BOXES} boxes connected to a network."
        ));
    }
    Ok(())
}

/// One network project as the module gets it: the boxes of its owner's
/// project that its file mentions (OD-E) and that have a number, their
/// `needs` between those boxes only, unless a person was asked and has not
/// approved them, their egress lines that are open (§4.4, NET-5), and the
/// addresses of removed boxes it still holds (N7). Ingress is not sent
/// before slice 4 (names and ports need the admin): closed.
/// The kind of project a box record downloads for, when it is a build box
/// the core made (§4.6, C1).
pub fn build_of(record: &BoxRow) -> Option<paddock_api::Ecosystem> {
    record.spec.builds_for.as_ref()?;
    Some(record.spec.build.as_ref()?.ecosystem)
}

pub fn net_project(
    row: &NetProjectRow,
    file: &ProjectFile,
    records: &[BoxRow],
    numbers: &[NetBoxRow],
    lines: &[NetLineRow],
) -> NetProject {
    let decided = |name: &str, line: &str| {
        lines
            .iter()
            .find(|l| {
                l.owner == row.owner
                    && l.project == row.project
                    && l.box_name == name
                    && l.line == line
            })
            .map(|l| l.open)
    };
    let mut box_ids = BTreeMap::new();
    let mut members: Vec<(&BoxRow, &NetBoxRow)> = Vec::new();
    for record in records {
        if record.owner_uid != row.owner
            || record.project != row.project
            || record.removed_ms.is_some()
            || !(file.wired(&record.name) || build_of(record).is_some())
        {
            continue;
        }
        if let Some(n) = numbers
            .iter()
            .find(|n| n.box_id == record.id && n.net_id == row.net_id && n.state == LIVE)
        {
            box_ids.insert(record.name.clone(), n.net_box);
            members.push((record, n));
        }
    }
    let names: BTreeSet<&str> = members.iter().map(|(r, _)| r.name.as_str()).collect();
    let boxes = members
        .iter()
        .map(|(record, number)| match build_of(record) {
            // A build box (§4.6): its kind's registries on TCP 443, each only
            // while its line is open, and nothing else; never a file's lines.
            Some(ecosystem) => BoxDef {
                name: record.name.clone(),
                instance: number.instance,
                address: number.address,
                needs: Vec::new(),
                egress: ecosystem
                    .registries()
                    .iter()
                    .filter(|h| {
                        decided(&record.name, &crate::access::registry_line(h)) == Some(true)
                    })
                    .map(|h| model::Egress {
                        domain: h.to_string(),
                        ports: vec![443],
                        protocol: model::Protocol::Tcp,
                    })
                    .collect(),
                listens: Vec::new(),
            },
            None => BoxDef {
                name: record.name.clone(),
                instance: number.instance,
                address: number.address,
                needs: file
                    .boxes
                    .get(&record.name)
                    .map(|d| {
                        d.needs
                            .iter()
                            .filter(|n| names.contains(n.box_name.as_str()))
                            .filter(|n| decided(&record.name, &n.line()) != Some(false))
                            .map(|n| Need {
                                box_name: n.box_name.clone(),
                                ports: n.ports.clone(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                // Only what is open; anything undecided stays closed (FAIL-2).
                egress: file
                    .boxes
                    .get(&record.name)
                    .map(|d| {
                        d.egress
                            .iter()
                            .filter(|e| decided(&record.name, &e.line()) == Some(true))
                            .map(|e| model::Egress {
                                domain: e.domain.clone(),
                                ports: vec![e.port],
                                protocol: match e.protocol {
                                    paddock_spec::project::Protocol::Tcp => model::Protocol::Tcp,
                                    paddock_spec::project::Protocol::Udp => model::Protocol::Udp,
                                },
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                // The owner's own ports (I9, N11): not outside access, never asked
                // (§4.4); as the file writes them, so a removed port leaves.
                listens: file
                    .boxes
                    .get(&record.name)
                    .map(|d| {
                        d.listens
                            .iter()
                            .map(|l| model::Listen {
                                port: l.port,
                                protocol: match l.proto {
                                    paddock_spec::Proto::Tcp => model::Protocol::Tcp,
                                    paddock_spec::Proto::Udp => model::Protocol::Udp,
                                },
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            },
        })
        .collect();
    let mut reserved_addresses: Vec<Ipv4Addr> = numbers
        .iter()
        .filter(|n| n.net_id == row.net_id && n.state == RELEASED)
        .filter_map(|n| n.address)
        .collect();
    reserved_addresses.sort();
    reserved_addresses.dedup();
    NetProject {
        net_id: row.net_id,
        owner: row.owner,
        box_ids,
        project: Project {
            name: row.project.clone(),
            subnet: row.subnet,
            boxes,
        },
        reserved_addresses,
    }
}

/// The ways in of one network project the module gets (NET-6, I7, §4.4):
/// ingress lines of its boxes that are open, and whose name or port the
/// administrator assigned to the project's owner now (`assigned`: what to
/// whom). Root's project may also use one assigned to the folder's owner it
/// was decided for (I4); an assignment taken back closes it at once. A host
/// name goes to the box's first TCP `listens` port (§4.1).
pub fn net_ingress(
    project: &NetProject,
    file: &ProjectFile,
    lines: &[NetLineRow],
    assigned: &BTreeMap<String, u32>,
) -> Vec<NetIngress> {
    use paddock_spec::project::{Ingress, Protocol};
    let mut out = Vec::new();
    for b in project.project.boxes.iter().filter(|b| b.instance == 0) {
        let Some(decl) = file.boxes.get(&b.name) else {
            continue;
        };
        let first_tcp = decl
            .listens
            .iter()
            .find(|l| l.proto == paddock_spec::Proto::Tcp)
            .map(|l| l.port);
        for i in &decl.ingress {
            let open = lines.iter().any(|l| {
                l.owner == project.owner
                    && l.project == project.project.name
                    && l.box_name == b.name
                    && l.line == i.line()
                    && l.open
            });
            let holder = assigned.get(&i.key()).copied();
            let may = holder.is_some_and(|uid| uid == project.owner || project.owner == 0);
            if !open || !may {
                continue;
            }
            let (port, route) = match i {
                Ingress::Http { hostname } => match first_tcp {
                    Some(port) => (
                        port,
                        model::Route::Http {
                            hostname: hostname.clone(),
                        },
                    ),
                    None => continue,
                },
                Ingress::Forward { port, to, protocol } => (
                    *to,
                    model::Route::Forward {
                        host_port: *port,
                        protocol: match protocol {
                            Protocol::Tcp => model::Protocol::Tcp,
                            Protocol::Udp => model::Protocol::Udp,
                        },
                        addresses: vec![],
                    },
                ),
            };
            out.push(NetIngress {
                net_id: project.net_id,
                ingress: model::Ingress {
                    project: project.project.name.clone(),
                    box_name: b.name.clone(),
                    port,
                    route,
                },
            });
        }
    }
    out
}

/// Subnets held in quarantine, which the module must give to nobody (N7).
pub fn reserved_subnets(rows: &[NetProjectRow]) -> Vec<Ipv4Addr> {
    let mut held: Vec<Ipv4Addr> = rows
        .iter()
        .filter(|r| r.state == QUARANTINED)
        .filter_map(|r| r.subnet)
        .collect();
    held.sort();
    held.dedup();
    held
}

/// What may go back to the pool now (I6, N13): released numbers and
/// quarantined projects held for `hold_ms` (a) whose Detach succeeded, i.e.
/// no key of them is still `attached` (b), and that no proxy may still name
/// (c: `proxy_may_name`, by project). A subnet goes only with every number
/// in it free. Returns (net_box numbers, net_ids), each ascending.
pub fn to_free(
    projects: &[NetProjectRow],
    numbers: &[NetBoxRow],
    attached: &[NetKey],
    proxy_may_name: &BTreeSet<u32>,
    now_ms: u64,
    hold_ms: u64,
) -> (Vec<u32>, Vec<u32>) {
    let held_long = |since_ms: u64| now_ms.saturating_sub(since_ms) >= hold_ms;
    let free: Vec<u32> = numbers
        .iter()
        .filter(|n| {
            n.state == RELEASED
                && held_long(n.since_ms)
                && !attached.iter().any(|k| k.net_box == n.net_box)
                && !proxy_may_name.contains(&n.net_id)
        })
        .map(|n| n.net_box)
        .collect();
    let subnets = projects
        .iter()
        .filter(|p| {
            p.state == QUARANTINED
                && held_long(p.since_ms)
                && !proxy_may_name.contains(&p.net_id)
                && numbers
                    .iter()
                    .filter(|n| n.net_id == p.net_id)
                    .all(|n| n.state == FREE || free.contains(&n.net_box))
        })
        .map(|p| p.net_id)
        .collect();
    (free, subnets)
}

/// The address the core stored for `key`, live or released, sent with its
/// `Detach` (API request N10, REL-4): `None` when the module never reported
/// one. Matched by number and project, never by name (I1).
pub fn stored_address(numbers: &[NetBoxRow], key: &NetKey) -> Option<Ipv4Addr> {
    numbers
        .iter()
        .find(|n| n.net_box == key.net_box && n.net_id == key.net_id)
        .and_then(|n| n.address)
}

/// Owners other than root with a wired box that runs or is about to
/// (§1.4: they are told when the module goes and comes back). Root sees
/// glassbox's own history anyway.
pub fn wired_owners(rows: &[BoxRow], numbers: &[NetBoxRow]) -> Vec<u32> {
    use paddock_api::BoxState;
    let mut owners: Vec<u32> = rows
        .iter()
        .filter(|r| {
            r.owner_uid != 0
                && matches!(
                    r.state,
                    BoxState::Starting | BoxState::Running | BoxState::Restarting
                )
                && numbers.iter().any(|n| n.box_id == r.id && n.state == LIVE)
        })
        .map(|r| r.owner_uid)
        .collect();
    owners.sort_unstable();
    owners.dedup();
    owners
}

/// Whether user `uid` may see a module's problem about `net_box` (§1.4,
/// L5): about one of their own boxes only; one about no box (the machine)
/// root only, since its text may name anything.
pub fn sees_problem(
    uid: u32,
    net_box: Option<u32>,
    rows: &[BoxRow],
    numbers: &[NetBoxRow],
) -> bool {
    let Some(net_box) = net_box else {
        return uid == 0;
    };
    numbers
        .iter()
        .filter(|n| n.net_box == net_box)
        .any(|n| rows.iter().any(|r| r.id == n.box_id && r.owner_uid == uid))
}

/// Whether user `uid` may see a module's problem (§1.4, L5; owner decision
/// 2026-12-02): one about a whole project (`net_id`, no box) only by that
/// project's owner; one naming a project glassbox does not hold as one about
/// the machine; otherwise as [`sees_problem`].
pub fn sees_module_problem(
    uid: u32,
    problem: &paddock_api::plugin::Problem,
    rows: &[BoxRow],
    numbers: &[NetBoxRow],
    projects: &[NetProjectRow],
) -> bool {
    match (problem.net_box, problem.net_id) {
        (None, Some(id)) => projects
            .iter()
            .find(|p| p.net_id == id)
            .map_or(uid == 0, |p| p.owner == uid),
        (net_box, _) => sees_problem(uid, net_box, rows, numbers),
    }
}

/// A small stable hash of a project file, to tell "changed since applied"
/// (FNV-1a, 64 bit; not a security measure).
pub fn content_hash(content: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in content.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use paddock_api::{BoxState, Limits, RestartPolicy, Role, RunSpec, Tier, TierInfo};
    use paddock_spec::project::parse_project;

    fn project(net_id: u32, owner: u32, state: &str) -> NetProjectRow {
        NetProjectRow {
            net_id,
            owner,
            project: format!("p{net_id}"),
            subnet: Some(Ipv4Addr::new(10, 213, net_id as u8, 0)),
            state: state.into(),
            since_ms: 0,
        }
    }

    pub(crate) fn record(id: &str, owner: u32, project: &str, name: &str) -> BoxRow {
        BoxRow {
            id: id.into(),
            project: project.into(),
            name: name.into(),
            owner_uid: owner,
            owner_gid: owner,
            owner_role: Role::Human,
            spec: RunSpec {
                name: name.into(),
                project: project.into(),
                source: "/s".into(),
                command: vec!["x".into()],
                programs: vec![],
                packages: vec![],
                libraries: vec![],
                env: vec![],
                port: None,
                restart: RestartPolicy::Never,
                limits: Limits::default(),
                untrusted: false,
                detected: String::new(),
                warnings: vec![],
                project_file: None,
                answers: Vec::new(),
                same_as: None,
                build: None,
                builds_for: None,
            },
            state: BoxState::Running,
            wanted: true,
            restarts: 0,
            failures: 0,
            next_restart_ms: 0,
            slot: 0,
            run: None,
            closure: None,
            tier: TierInfo {
                tier: Tier::Namespace,
                intended: Tier::Namespace,
                weaker_because: vec![],
            },
            problem: None,
            created_ms: 0,
            removed_ms: None,
        }
    }

    fn number(net_box: u32, box_id: &str, net_id: u32, last: u8, state: &str) -> NetBoxRow {
        NetBoxRow {
            net_box,
            box_id: box_id.into(),
            net_id,
            instance: 0,
            address: Some(Ipv4Addr::new(10, 213, net_id as u8, last)),
            state: state.into(),
            since_ms: 0,
        }
    }

    #[test]
    fn only_owners_with_a_wired_box_that_runs_are_told() {
        // §1.4: wired = a live number and running (or starting, restarting).
        let mut stopped = record("s", 7, "p", "s");
        stopped.state = BoxState::Stopped;
        let mut restarting = record("r", 8, "p", "r");
        restarting.state = BoxState::Restarting;
        let rows = [
            record("a", 5, "p", "a"),
            record("b", 5, "q", "b"),
            record("u", 6, "p", "u"), // not wired: no number
            stopped,
            restarting,
            record("g", 9, "p", "g"), // number released
            record("root", 0, "p", "root"),
        ];
        let numbers = [
            number(1, "a", 1, 2, LIVE),
            number(2, "b", 2, 2, LIVE),
            number(3, "s", 1, 3, LIVE),
            number(4, "r", 1, 4, LIVE),
            number(5, "g", 1, 5, "released"),
            number(6, "root", 1, 6, LIVE),
        ];
        assert_eq!(wired_owners(&rows, &numbers), vec![5, 8]);
        assert!(wired_owners(&rows, &[]).is_empty());
    }

    #[test]
    fn a_problem_is_seen_by_its_boxs_owner_only() {
        // L5: another user, even root, does not see a problem about a box
        // that is not theirs; one about no box is root's only.
        let rows = [record("a", 5, "p", "a"), record("b", 6, "p", "b")];
        let numbers = [number(1, "a", 1, 2, LIVE), number(2, "b", 1, 3, LIVE)];
        assert!(sees_problem(5, Some(1), &rows, &numbers));
        assert!(!sees_problem(6, Some(1), &rows, &numbers));
        assert!(!sees_problem(0, Some(1), &rows, &numbers));
        assert!(!sees_problem(5, Some(99), &rows, &numbers));
        assert!(!sees_problem(5, None, &rows, &numbers));
        assert!(sees_problem(0, None, &rows, &numbers));
    }

    #[test]
    fn a_problem_about_a_project_is_seen_by_its_owner_only() {
        // L5, owner decision 2026-12-02: the project's owner, not another
        // owner with a project, not root; an unknown project is the machine.
        let rows = [record("a", 5, "p1", "a"), record("b", 6, "p2", "b")];
        let numbers = [number(1, "a", 1, 2, LIVE), number(2, "b", 2, 2, LIVE)];
        let projects = [project(1, 5, HELD), project(2, 6, QUARANTINED)];
        let problem = |net_id, net_box| paddock_api::plugin::Problem {
            what: "bridge".into(),
            since_ms: 1,
            reason: "r".into(),
            suggested_fix: "f".into(),
            net_box,
            net_id,
        };
        let sees = |uid, p| sees_module_problem(uid, &p, &rows, &numbers, &projects);
        assert!(sees(5, problem(Some(1), None)));
        assert!(!sees(6, problem(Some(1), None)), "another owner");
        assert!(!sees(0, problem(Some(1), None)), "root, not its owner");
        assert!(sees(6, problem(Some(2), None)), "quarantined: its owner");
        assert!(!sees(5, problem(Some(9), None)), "unknown project");
        assert!(sees(0, problem(Some(9), None)), "unknown: the machine");
        assert!(sees(0, problem(None, None)) && !sees(5, problem(None, None)));
        // A box named: its owner, whatever the project says.
        assert!(sees(6, problem(Some(1), Some(2))));
        assert!(!sees(5, problem(Some(1), Some(2))));
    }

    #[test]
    fn detach_names_the_stored_address_when_there_is_one() {
        // N10: live and released numbers alike; nothing when none was
        // stored, or for another project's number.
        let key = |net_id, net_box| NetKey {
            net_id,
            net_box,
            instance: 0,
        };
        let mut unaddressed = number(3, "box-c", 1, 4, LIVE);
        unaddressed.address = None;
        let numbers = vec![
            number(1, "box-a", 1, 2, LIVE),
            number(2, "box-b", 1, 3, "released"),
            unaddressed,
        ];
        assert_eq!(
            stored_address(&numbers, &key(1, 1)),
            Some(Ipv4Addr::new(10, 213, 1, 2))
        );
        assert_eq!(
            stored_address(&numbers, &key(1, 2)),
            Some(Ipv4Addr::new(10, 213, 1, 3))
        );
        assert_eq!(stored_address(&numbers, &key(1, 3)), None);
        assert_eq!(stored_address(&numbers, &key(2, 1)), None, "other project");
        assert_eq!(stored_address(&numbers, &key(1, 9)), None, "unknown number");
    }

    #[test]
    fn a_user_holds_at_most_eight_network_projects_quarantined_ones_counted() {
        // H6: a user cannot cycle projects to take the pool.
        let mut rows: Vec<NetProjectRow> = (1..=7).map(|i| project(i, 65533, HELD)).collect();
        rows.push(project(8, 65533, QUARANTINED));
        let e = admit_project(&rows, 65533).unwrap_err();
        assert!(e.contains("8 network projects"), "{e}");
        assert_eq!(
            admit_project(&rows, 65534),
            Ok(()),
            "another user is not held up"
        );
        assert_eq!(admit_project(&rows, 0), Ok(()));
        rows.pop();
        assert_eq!(admit_project(&rows, 65533), Ok(()));
    }

    #[test]
    fn root_keeps_its_reserve_of_the_pool() {
        // T29: users other than root together stop at 224; root goes on.
        let mut rows = Vec::new();
        let mut net_id = 1;
        for user in 0..28u32 {
            for _ in 0..USER_NET_PROJECTS {
                rows.push(project(net_id, 1000 + user, HELD));
                net_id += 1;
            }
        }
        assert_eq!(rows.len(), OTHERS_SUBNETS);
        let e = admit_project(&rows, 5000).unwrap_err();
        assert!(e.contains("administrator"), "{e}");
        for _ in 0..model::ROOT_RESERVED_SUBNETS {
            assert_eq!(admit_project(&rows, 0), Ok(()));
            rows.push(project(net_id, 0, HELD));
            net_id += 1;
        }
        assert!(
            admit_project(&rows, 0).is_err(),
            "the pool itself is exhausted"
        );
    }

    #[test]
    fn a_user_has_at_most_sixty_four_wired_boxes() {
        let projects = vec![project(1, 65534, HELD), project(2, 65533, HELD)];
        let mut boxes: Vec<NetBoxRow> = (0..USER_WIRED_BOXES as u32)
            .map(|i| number(i + 1, &format!("b{i}"), 1, 2, LIVE))
            .collect();
        assert!(admit_box(&projects, &boxes, 65534, "new").is_err());
        assert_eq!(
            admit_box(&projects, &boxes, 65534, "b3"),
            Ok(()),
            "a re-run"
        );
        assert_eq!(admit_box(&projects, &boxes, 65533, "new"), Ok(()));
        assert_eq!(admit_box(&projects, &boxes, 0, "new"), Ok(()));
        boxes[0].state = "released".into();
        assert_eq!(admit_box(&projects, &boxes, 65534, "new"), Ok(()));
    }

    #[test]
    fn the_module_gets_only_mentioned_boxes_of_the_owner_and_their_needs_between_them() {
        let file = parse_project(
            "boxes:\n  web:\n    needs: [api, db]\n  api: {}\n  db: {}\n  quiet: {}\n",
        )
        .unwrap();
        let row = project(3, 65534, HELD);
        let records = vec![
            record("w", 65534, "p3", "web"),
            record("a", 65534, "p3", "api"),
            record("q", 65534, "p3", "quiet"),
            // same names, another owner or project: never in this one (I1-I3)
            record("x", 65533, "p3", "api"),
            record("y", 65534, "other", "api"),
        ];
        let numbers = vec![
            number(10, "w", 3, 2, LIVE),
            number(11, "a", 3, 3, LIVE),
            number(12, "old", 3, 4, "released"),
            number(13, "x", 9, 2, LIVE),
        ];
        let p = net_project(&row, &file, &records, &numbers, &[]);
        assert_eq!(p.validate(), Ok(()));
        let names: Vec<&str> = p.project.boxes.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, ["web", "api"]);
        assert_eq!(p.box_ids.get("web"), Some(&10));
        let web = &p.project.boxes[0];
        assert_eq!(web.needs.len(), 1, "db has no box yet: {:?}", web.needs);
        assert_eq!(web.needs[0].box_name, "api");
        assert!(
            web.egress.is_empty(),
            "outside access is not sent in slice 1b"
        );
        assert_eq!(p.reserved_addresses, vec![Ipv4Addr::new(10, 213, 3, 4)]);
        assert_eq!(p.project.subnet, Some(Ipv4Addr::new(10, 213, 3, 0)));
    }

    #[test]
    fn listens_ports_are_sent_as_written_and_never_wait_for_a_person() {
        // N11, I9: the owner's own ports; no decision row is needed, and a
        // closed row of the same text opens or closes nothing.
        let file =
            parse_project("boxes:\n  web:\n    listens: [5000, 53/udp]\n  solo: {}\n").unwrap();
        let row = project(3, 65534, HELD);
        let records = vec![
            record("w", 65534, "p3", "web"),
            record("s", 65534, "p3", "solo"),
        ];
        let numbers = vec![number(10, "w", 3, 2, LIVE), number(11, "s", 3, 3, LIVE)];
        let closed = NetLineRow {
            owner: 65534,
            project: "p3".into(),
            box_name: "web".into(),
            line: "listens 5000/tcp".into(),
            open: false,
            how: "x".into(),
            by_uid: None,
            claimed: None,
            at_ms: 0,
        };
        let p = net_project(&row, &file, &records, &numbers, &[closed]);
        assert_eq!(p.validate(), Ok(()));
        let names: Vec<&str> = p.project.boxes.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, ["web"], "listens wires web; solo is not mentioned");
        assert_eq!(
            p.project.boxes[0].listens,
            [
                model::Listen {
                    port: 5000,
                    protocol: model::Protocol::Tcp
                },
                model::Listen {
                    port: 53,
                    protocol: model::Protocol::Udp
                },
            ]
        );
        let narrowed = parse_project("boxes:\n  web:\n    listens: [53/udp]\n").unwrap();
        let p = net_project(&row, &narrowed, &records, &numbers, &[]);
        assert_eq!(p.project.boxes[0].listens.len(), 1, "a removed port leaves");
    }

    #[test]
    fn a_build_box_gets_its_open_registries_and_nothing_of_the_file() {
        // §4.6, T42, T54: wired without being in the file; only its kind's
        // registries, each while its line is open; the app box never.
        let file = parse_project("boxes:\n  web:\n    egress: [a.example.com]\n").unwrap();
        let row = project(3, 65534, HELD);
        let mut build = record("b", 65534, "p3", "web-build");
        build.spec.build = Some(paddock_api::Build {
            ecosystem: paddock_api::Ecosystem::Go,
            packages: vec![],
        });
        build.spec.builds_for = Some("web".into());
        // A box that claims a build without being the core's (no builds_for).
        let mut fake = record("f", 65534, "p3", "fake");
        fake.spec.build = build.spec.build.clone();
        let records = vec![record("w", 65534, "p3", "web"), build, fake];
        let numbers = vec![
            number(10, "w", 3, 2, LIVE),
            number(11, "b", 3, 3, LIVE),
            number(12, "f", 3, 4, LIVE),
        ];
        let line = |name: &str, l: &str| NetLineRow {
            owner: 65534,
            project: "p3".into(),
            box_name: name.into(),
            line: l.into(),
            open: true,
            how: "x".into(),
            by_uid: None,
            claimed: None,
            at_ms: 0,
        };
        let lines = vec![
            line("web-build", "egress proxy.golang.org:443/tcp"),
            line("web-build", "egress a.example.com:443/tcp"),
            line("web", "egress proxy.golang.org:443/tcp"),
        ];
        let p = net_project(&row, &file, &records, &numbers, &lines);
        assert_eq!(p.validate(), Ok(()));
        let names: Vec<&str> = p.project.boxes.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, ["web", "web-build"], "the fake is not wired");
        let b = &p.project.boxes[1];
        let egress: Vec<&str> = b.egress.iter().map(|e| e.domain.as_str()).collect();
        assert_eq!(egress, ["proxy.golang.org"], "sum.golang.org is not open");
        assert!(b.needs.is_empty() && b.listens.is_empty());
        let web: Vec<&str> = p.project.boxes[0]
            .egress
            .iter()
            .map(|e| e.domain.as_str())
            .collect();
        assert!(web.is_empty(), "the file's line is undecided for web");
    }

    #[test]
    fn only_open_egress_lines_are_sent_and_needs_a_person_closed_are_not() {
        // §4.4, NET-5, FAIL-2: undecided outside access stays closed; a
        // decision of another owner or project never counts (I1).
        let file = parse_project(
            "boxes:\n  web:\n    needs: [api, db]\n    egress: [a.example.com, \
             b.example.com:853/udp, c.example.com]\n  api: {}\n  db: {}\n",
        )
        .unwrap();
        let row = project(3, 65534, HELD);
        let records = vec![
            record("w", 65534, "p3", "web"),
            record("a", 65534, "p3", "api"),
            record("d", 65534, "p3", "db"),
        ];
        let numbers = vec![
            number(10, "w", 3, 2, LIVE),
            number(11, "a", 3, 3, LIVE),
            number(12, "d", 3, 4, LIVE),
        ];
        let line = |owner, project: &str, l: &str, open| NetLineRow {
            owner,
            project: project.into(),
            box_name: "web".into(),
            line: l.into(),
            open,
            how: "x".into(),
            by_uid: None,
            claimed: None,
            at_ms: 0,
        };
        let lines = vec![
            line(65534, "p3", "egress a.example.com:443/tcp", true),
            line(65534, "p3", "egress b.example.com:853/udp", true),
            line(65534, "p3", "needs db", false),
            // the same lines of another owner and another project
            line(65533, "p3", "egress c.example.com:443/tcp", true),
            line(65534, "p4", "egress c.example.com:443/tcp", true),
            line(65533, "p3", "needs api", false),
        ];
        let p = net_project(&row, &file, &records, &numbers, &lines);
        assert_eq!(p.validate(), Ok(()));
        let web = p.project.boxes.iter().find(|b| b.name == "web").unwrap();
        let egress: Vec<(&str, &[u16], model::Protocol)> = web
            .egress
            .iter()
            .map(|e| (e.domain.as_str(), e.ports.as_slice(), e.protocol))
            .collect();
        assert_eq!(
            egress,
            [
                ("a.example.com", &[443u16][..], model::Protocol::Tcp),
                ("b.example.com", &[853u16][..], model::Protocol::Udp)
            ]
        );
        let needs: Vec<&str> = web.needs.iter().map(|n| n.box_name.as_str()).collect();
        assert_eq!(needs, ["api"], "db waits for a person");
        // Nothing decided (a file of before slice 3): needs open, egress closed.
        let p = net_project(&row, &file, &records, &numbers, &[]);
        let web = p.project.boxes.iter().find(|b| b.name == "web").unwrap();
        assert!(web.egress.is_empty());
        assert_eq!(web.needs.len(), 2);
    }

    #[test]
    fn only_open_assigned_ways_in_are_sent_to_the_box_port() {
        // NET-6, I7, §4.1, §4.4: open and assigned to the owner now; a host
        // name to the first TCP listens port; root may use the folder
        // owner's (I4).
        let file = parse_project(
            "boxes:\n  web:\n    listens: [53/udp, 5000, 8000]\n    ingress: [a.example.com, \
             b.example.com, { port: 2222, to: 22 }, { port: 5353, to: 53, protocol: udp }]\n",
        )
        .unwrap();
        let row = project(3, 65534, HELD);
        let records = vec![record("w", 65534, "p3", "web")];
        let numbers = vec![number(10, "w", 3, 2, LIVE)];
        let open = |line: &str, open| NetLineRow {
            owner: 65534,
            project: "p3".into(),
            box_name: "web".into(),
            line: line.into(),
            open,
            how: "x".into(),
            by_uid: None,
            claimed: None,
            at_ms: 0,
        };
        let lines = vec![
            open("ingress a.example.com", true),
            open("ingress b.example.com", true),
            open("ingress 2222:22/tcp", true),
            open("ingress 5353:53/udp", false),
        ];
        let p = net_project(&row, &file, &records, &numbers, &lines);
        let assigned: BTreeMap<String, u32> = [
            ("a.example.com", 65534),
            ("b.example.com", 65533),
            ("2222/tcp", 65534),
            ("5353/udp", 65534),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let ways = net_ingress(&p, &file, &lines, &assigned);
        let shown: Vec<(u16, &model::Route)> = ways
            .iter()
            .map(|w| (w.ingress.port, &w.ingress.route))
            .collect();
        assert_eq!(
            shown,
            [
                (
                    5000,
                    &model::Route::Http {
                        hostname: "a.example.com".into()
                    }
                ),
                (
                    22,
                    &model::Route::Forward {
                        host_port: 2222,
                        protocol: model::Protocol::Tcp,
                        addresses: vec![]
                    }
                ),
            ],
            "b is another user's; 5353 is closed"
        );
        assert!(ways
            .iter()
            .all(|w| w.net_id == 3 && w.ingress.box_name == "web"));
        assert!(
            paddock_api::plugin::validate_ingress(std::slice::from_ref(&p), &ways)
                .iter()
                .all(Result::is_ok)
        );
        // Taken back by the administrator: gone at once.
        let none = net_ingress(&p, &file, &lines, &BTreeMap::new());
        assert!(none.is_empty());
        // Root's project may use the folder owner's assignment (I4).
        let mut root = p.clone();
        root.owner = 0;
        let root_lines: Vec<NetLineRow> = lines
            .iter()
            .map(|l| NetLineRow {
                owner: 0,
                ..l.clone()
            })
            .collect();
        assert_eq!(net_ingress(&root, &file, &root_lines, &assigned).len(), 3);
    }

    #[test]
    fn quarantined_subnets_are_held_back_from_everyone() {
        let rows = vec![
            project(1, 65534, HELD),
            project(2, 65534, QUARANTINED),
            project(3, 65533, QUARANTINED),
        ];
        assert_eq!(
            reserved_subnets(&rows),
            vec![Ipv4Addr::new(10, 213, 2, 0), Ipv4Addr::new(10, 213, 3, 0)]
        );
    }

    #[test]
    fn an_address_or_subnet_goes_back_to_the_pool_only_under_all_of_i6() {
        // N13, I6 (a) held long enough, (b) its Detach succeeded, (c) no
        // proxy can name it; H6: a freed subnet no longer counts.
        let hold = RELEASE_HOLD_MS;
        assert_eq!(hold, 3_605_000, "1 h 5 s");
        let now = 10 * hold;
        let mut projects = vec![
            project(1, 65534, HELD),
            project(2, 65534, QUARANTINED),
            project(3, 65533, QUARANTINED),
            project(4, 65533, QUARANTINED),
        ];
        projects[1].since_ms = now - hold;
        projects[2].since_ms = now - hold + 1; // not long enough
        let mut numbers = vec![
            number(10, "a", 1, 2, LIVE),     // live: never
            number(11, "b", 1, 3, RELEASED), // long enough, detached: free
            number(12, "c", 1, 4, RELEASED), // its Detach is owed (b)
            number(13, "d", 1, 5, RELEASED), // released just now (a)
            number(20, "e", 2, 2, RELEASED), // lets project 2 go too
            number(40, "f", 4, 2, RELEASED), // a proxy may name project 4 (c)
            number(41, "g", 4, 3, FREE),     // freed before
        ];
        numbers[1].since_ms = now - hold;
        numbers[3].since_ms = now - 1;
        let owed = |net_id, net_box| NetKey {
            net_id,
            net_box,
            instance: 0,
        };
        let proxy: BTreeSet<u32> = [4].into();
        let (free, subnets) = to_free(&projects, &numbers, &[owed(1, 12)], &proxy, now, hold);
        assert_eq!(free, [11, 20]);
        assert_eq!(subnets, [2], "3 is not held long enough, 4 may be named");
        // A subnet goes only once every address in it is free.
        let (free, subnets) = to_free(
            &projects,
            &numbers,
            &[owed(2, 20)],
            &BTreeSet::new(),
            now,
            hold,
        );
        assert_eq!(free, [11, 12, 40]);
        assert_eq!(subnets, [4]);
        // A held project is never freed, whatever its numbers.
        projects[1].state = HELD.into();
        let (_, subnets) = to_free(&projects, &numbers, &[], &BTreeSet::new(), now, hold);
        assert_eq!(subnets, [4]);
        // What is free is no longer held back from the module (N7).
        numbers[1].state = FREE.into();
        let p = net_project(&projects[0], &ProjectFile::default(), &[], &numbers, &[]);
        assert_eq!(
            p.reserved_addresses,
            [Ipv4Addr::new(10, 213, 1, 4), Ipv4Addr::new(10, 213, 1, 5)]
        );
    }

    #[test]
    fn the_content_hash_is_stable_and_tells_files_apart() {
        assert_eq!(content_hash("a"), content_hash("a"));
        assert_ne!(content_hash("a"), content_hash("b"));
        assert_eq!(content_hash("").len(), 16);
    }
}
