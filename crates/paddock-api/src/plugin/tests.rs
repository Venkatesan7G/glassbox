//! Tests of the plugin contract [PLG-2, PLG-3, PLG-6, H1, I1, T9, FAIL-2].

use super::model::{BoxDef, Need, Project};
use super::*;
use crate::{read_message, write_message};

/// A named change to a value, for tables of cases.
type Case<T> = (&'static str, Box<dyn Fn(&mut T)>);

fn manifest() -> Manifest {
    Manifest {
        name: "network".into(),
        version: "0.0.0".into(),
        api_version: PLUGIN_API_VERSION,
        capabilities: vec!["CAP_NET_ADMIN".into()],
        events: shipped("network")
            .map(|s| s.events.iter().map(|e| e.to_string()).collect())
            .unwrap_or_default(),
    }
}

#[test]
fn the_shipped_network_manifest_is_accepted() {
    assert_eq!(manifest().check(), Ok(()));
    let mut fewer = manifest();
    fewer.capabilities.clear();
    fewer.events.truncate(2);
    assert_eq!(fewer.check(), Ok(()), "asking for less is fine");
}

#[test]
fn manifests_the_core_must_not_accept_are_refused() {
    let cases: Vec<Case<Manifest>> = vec![
        ("wrong API version", Box::new(|m| m.api_version = 2)),
        ("API version 0", Box::new(|m| m.api_version = 0)),
        (
            "capability beyond the shipped table",
            Box::new(|m| m.capabilities.push("CAP_SYS_ADMIN".into())),
        ),
        (
            "capability spelt differently",
            Box::new(|m| m.capabilities = vec!["cap_net_admin".into()]),
        ),
        (
            "capability listed twice",
            Box::new(|m| m.capabilities.push("CAP_NET_ADMIN".into())),
        ),
        (
            "event kind the plugin may not emit",
            Box::new(|m| m.events.push("box.started".into())),
        ),
        (
            "unknown event kind",
            Box::new(|m| m.events.push("network.whatever".into())),
        ),
        (
            "event listed twice",
            Box::new(|m| m.events.push("dns.blocked".into())),
        ),
        ("invalid name", Box::new(|m| m.name = "Net/../x".into())),
        ("empty version", Box::new(|m| m.version = String::new())),
        (
            "version with control characters",
            Box::new(|m| m.version = "1\n2".into()),
        ),
        ("version too long", Box::new(|m| m.version = "1".repeat(65))),
        (
            "too many events",
            Box::new(|m| m.events = (0..40).map(|i| format!("e{i}")).collect()),
        ),
    ];
    for (what, change) in cases {
        let mut m = manifest();
        change(&mut m);
        assert!(m.check().is_err(), "{what} was accepted");
    }
}

#[test]
fn only_shipped_plugins_may_hold_capabilities() {
    // PLG-6: a third-party plugin asking for CAP_NET_ADMIN is refused.
    let mut m = manifest();
    m.name = "my-network".into();
    m.events = vec!["core.warning".into()];
    assert!(m.check().is_err(), "an unshipped plugin got CAP_NET_ADMIN");
    m.capabilities.clear();
    assert_eq!(
        m.check(),
        Ok(()),
        "an unshipped plugin without capabilities"
    );
    m.events.push("denied.network".into());
    assert!(
        m.check().is_err(),
        "an unshipped plugin may not speak for a box's security"
    );
}

#[test]
fn manifests_with_unknown_fields_do_not_parse() {
    let text = r#"{"name":"network","version":"1","api_version":1,"capabilities":[],"events":[],"root":true}"#;
    assert!(serde_json::from_str::<Manifest>(text).is_err());
}

fn boxdef(name: &str, instance: u8) -> BoxDef {
    BoxDef {
        name: name.into(),
        instance,
        address: None,
        needs: vec![],
        egress: vec![],
        listens: vec![],
    }
}

fn project(net_id: u32, owner: u32, name: &str, boxes: &[(&str, u32)]) -> NetProject {
    NetProject {
        net_id,
        owner,
        box_ids: boxes.iter().map(|(b, id)| (b.to_string(), *id)).collect(),
        project: Project {
            name: name.into(),
            subnet: None,
            boxes: boxes.iter().map(|(b, _)| boxdef(b, 0)).collect(),
        },
        reserved_addresses: vec![],
    }
}

#[test]
fn keys_are_numbers_and_replicas_share_the_box_number() {
    let mut p = project(7, 65534, "shop", &[("web", 11), ("db", 12)]);
    p.project.boxes.push(boxdef("db", 1));
    assert_eq!(p.validate(), Ok(()));
    assert_eq!(
        p.key("db", 1),
        Some(NetKey {
            net_id: 7,
            net_box: 12,
            instance: 1
        })
    );
    assert_eq!(p.key("web", 0).map(|k| k.net_box), Some(11));
    assert_eq!(p.key("web", 1), None, "no such replica");
    assert_eq!(p.key("ghost", 0), None);
    assert_eq!(p.key("db", 1).map(|k| k.to_string()), Some("7/12.1".into()));
}

#[test]
fn a_project_is_refused_for_its_own_faults() {
    let good = project(1, 65534, "shop", &[("web", 1)]);
    let cases: Vec<(&str, NetProject)> = vec![
        ("net_id 0", project(0, 65534, "shop", &[("web", 1)])),
        ("net_box 0", project(1, 65534, "shop", &[("web", 0)])),
        ("box without a number", {
            let mut p = good.clone();
            p.box_ids.clear();
            p
        }),
        ("number for a box not in the project", {
            let mut p = good.clone();
            p.box_ids.insert("ghost".into(), 9);
            p
        }),
        ("two boxes, one number", {
            let mut p = project(1, 65534, "shop", &[("web", 1), ("db", 1)]);
            p.project.boxes[1].needs.push(Need {
                box_name: "web".into(),
                ports: vec![],
            });
            p
        }),
        ("the model's own rules", {
            let mut p = good.clone();
            p.project.boxes.push(boxdef("web", 0));
            p
        }),
        ("invalid project name", {
            let mut p = good.clone();
            p.project.name = "Shop".into();
            p
        }),
    ];
    for (what, p) in cases {
        assert!(p.validate().is_err(), "{what} was accepted");
    }
}

#[test]
fn one_projects_error_never_refuses_another() {
    // H1: user 65533 sends nonsense; user 65534's project still applies.
    let mut bad = project(2, 65533, "shop", &[("web", 2)]);
    bad.project.boxes[0].egress.push(model::Egress {
        domain: "10.0.0.1".into(),
        ports: vec![443],
        protocol: model::Protocol::Tcp,
    });
    let good = project(1, 65534, "shop", &[("web", 1)]);
    let results = validate_each(&[good, bad]);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0], (1, Ok(())));
    assert_eq!(results[1].0, 2);
    assert!(results[1].1.is_err());
}

#[test]
fn two_owners_may_use_one_project_name() {
    // C6: same name, different owners, different numbers.
    let a = project(1, 65534, "shop", &[("web", 1)]);
    let b = project(2, 65533, "shop", &[("web", 2)]);
    for (_, r) in validate_each(&[a, b]) {
        assert_eq!(r, Ok(()));
    }
}

#[test]
fn clashing_numbers_refuse_every_project_involved() {
    let a = project(1, 65534, "shop", &[("web", 1)]);
    let same_id = project(1, 65533, "blog", &[("web", 2)]);
    let other = project(3, 0, "tools", &[("cli", 3)]);
    let r = validate_each(&[a.clone(), same_id, other.clone()]);
    assert!(r[0].1.is_err() && r[1].1.is_err(), "{r:?}");
    assert_eq!(r[2], (3, Ok(())));

    let same_box = project(4, 65533, "blog", &[("web", 1)]);
    let r = validate_each(&[a.clone(), same_box, other.clone()]);
    assert!(r[0].1.is_err() && r[1].1.is_err(), "{r:?}");
    assert_eq!(r[2], (3, Ok(())));

    let same_owner_and_name = project(5, 65534, "shop", &[("api", 5)]);
    let r = validate_each(&[a, same_owner_and_name, other]);
    assert!(r[0].1.is_err() && r[1].1.is_err(), "{r:?}");
    assert_eq!(r[2], (3, Ok(())));
}

#[test]
fn projects_beyond_the_limit_are_refused_not_the_whole_state() {
    let many: Vec<NetProject> = (1..=(model::MAX_PROJECTS as u32 + 2))
        .map(|i| project(i, 65534, &format!("p{i}"), &[("web", i)]))
        .collect();
    let r = validate_each(&many);
    assert!(r[..model::MAX_PROJECTS].iter().all(|(_, r)| r.is_ok()));
    assert!(r[model::MAX_PROJECTS..].iter().all(|(_, r)| r.is_err()));
}

fn config() -> BoxNetConfig {
    BoxNetConfig {
        interface: BOX_INTERFACE.into(),
        address: Ipv4Addr::new(10, 213, 4, 7),
        gateway: Ipv4Addr::new(10, 213, 4, 1),
        nameserver: Ipv4Addr::new(10, 213, 4, 1),
        search: "shop.box".into(),
    }
}

#[test]
fn the_core_checks_what_the_module_returns() {
    // T9: a broken or compromised module cannot hand a box a foreign address
    // or inject commands into the box side.
    let subnet = Ipv4Addr::new(10, 213, 4, 0);
    let at = Ipv4Addr::new(10, 213, 4, 7);
    assert_eq!(config().check(at, subnet), Ok(()));
    let cases: Vec<Case<BoxNetConfig>> = vec![
        (
            "interface other than eth0",
            Box::new(|c| c.interface = "eth1".into()),
        ),
        (
            "commands in the interface name",
            Box::new(|c| c.interface = "eth0\nlink set dev eth0 down".into()),
        ),
        (
            "another address",
            Box::new(|c| c.address = Ipv4Addr::new(10, 213, 4, 8)),
        ),
        (
            "gateway outside the subnet",
            Box::new(|c| c.gateway = Ipv4Addr::new(10, 213, 5, 1)),
        ),
        (
            "gateway not the bridge address",
            Box::new(|c| c.gateway = Ipv4Addr::new(10, 213, 4, 9)),
        ),
        (
            "name server elsewhere",
            Box::new(|c| c.nameserver = Ipv4Addr::new(8, 8, 8, 8)),
        ),
        (
            "search with a newline",
            Box::new(|c| c.search = "shop.box\nnameserver 8.8.8.8".into()),
        ),
        ("empty search", Box::new(|c| c.search = String::new())),
    ];
    for (what, change) in cases {
        let mut c = config();
        change(&mut c);
        assert!(c.check(at, subnet).is_err(), "{what} was accepted");
    }
    // The stored address itself must lie in the subnet.
    assert!(config()
        .check(Ipv4Addr::new(10, 213, 5, 7), Ipv4Addr::new(10, 213, 5, 0))
        .is_err());
    // An address that is the bridge's, the network's or the broadcast.
    for last in [0, 1, 255] {
        let mut c = config();
        c.address = Ipv4Addr::new(10, 213, 4, last);
        assert!(c.check(c.address, subnet).is_err(), "address .{last}");
    }
}

#[test]
fn the_box_side_commands_are_the_ones_the_module_had() {
    let c = config();
    assert_eq!(c.resolv_conf(), "nameserver 10.213.4.1\nsearch shop.box\n");
    let commands = c.commands();
    assert!(commands.contains("address replace 10.213.4.7/32 dev eth0\n"));
    assert!(commands.contains("route replace default via 10.213.4.1 dev eth0\n"));
}

#[test]
fn only_attach_carries_a_descriptor() {
    let key = NetKey {
        net_id: 1,
        net_box: 2,
        instance: 0,
    };
    let attach = ToPlugin::Attach { req: 1, key };
    assert_eq!(attach.fds(), 1);
    assert_eq!(attach.check_fds(1), Ok(()));
    assert!(attach.check_fds(0).is_err(), "attach without a namespace");
    assert!(attach.check_fds(2).is_err(), "attach with two");
    for m in [
        ToPlugin::Detach {
            req: 1,
            key,
            address: None,
        },
        ToPlugin::Ping { seq: 1 },
        ToPlugin::Welcome {
            version: PLUGIN_API_VERSION,
        },
    ] {
        assert_eq!(m.fds(), 0);
        assert_eq!(m.check_fds(0), Ok(()));
        assert!(m.check_fds(1).is_err(), "{m:?} with a descriptor");
    }
    let pong = ToCore::Pong {
        seq: 1,
        problems: vec![],
        checks: vec![],
        activity: None,
    };
    assert_eq!(pong.check_fds(0), Ok(()));
    assert!(pong.check_fds(1).is_err(), "a plugin sent a descriptor");
}

#[test]
fn messages_travel_with_the_client_framing() {
    let messages = vec![
        ToCore::Hello {
            manifest: manifest(),
        },
        ToCore::Status {
            generation: 3,
            per_project: vec![
                ProjectResult {
                    net_id: 1,
                    result: Outcome::Applied,
                },
                ProjectResult {
                    net_id: 2,
                    result: Outcome::Refused {
                        reason: "no".into(),
                    },
                },
            ],
            status: ModuleStatus::default(),
        },
        ToCore::Attached {
            req: 4,
            result: AttachResult::Attached { config: config() },
        },
        ToCore::Events {
            seq: 5,
            events: vec![PluginEvent {
                time: 1,
                kind: "denied.network".into(),
                net_id: Some(1),
                net_box: Some(2),
                reason: "r".into(),
                class: Class::None,
                suggested_fix: "f".into(),
                requires_human: false,
            }],
        },
    ];
    let mut wire = Vec::new();
    for m in &messages {
        write_message(&mut wire, m).unwrap();
    }
    let mut input = &wire[..];
    for m in &messages {
        let back: ToCore = read_message(&mut input, MAX_PLUGIN_MESSAGE)
            .unwrap()
            .unwrap();
        assert_eq!(&back, m);
    }
    let mut held = project(1, 65534, "shop", &[("web", 1)]);
    held.reserved_addresses = vec![Ipv4Addr::new(10, 213, 1, 9)];
    let desired = ToPlugin::Desired {
        generation: 9,
        projects: vec![held],
        reserved_subnets: vec![Ipv4Addr::new(10, 213, 7, 0)],
        ingress: vec![],
    };
    let mut wire = Vec::new();
    write_message(&mut wire, &desired).unwrap();
    let back: ToPlugin = read_message(&mut &wire[..], MAX_PLUGIN_MESSAGE)
        .unwrap()
        .unwrap();
    assert_eq!(back, desired);
}

#[test]
fn held_subnets_and_addresses_travel_and_old_senders_still_parse() {
    // N7: absent means none held.
    let old = r#"{"type":"Desired","generation":1,"projects":[]}"#;
    match serde_json::from_str::<ToPlugin>(old).unwrap() {
        ToPlugin::Desired {
            reserved_subnets, ..
        } => assert!(reserved_subnets.is_empty()),
        other => panic!("{other:?}"),
    }
    // A held address given to a box of the same project is a contradiction.
    let mut p = project(1, 65534, "shop", &[("web", 1)]);
    p.project.boxes[0].address = Some(Ipv4Addr::new(10, 213, 1, 2));
    p.reserved_addresses = vec![Ipv4Addr::new(10, 213, 1, 2)];
    assert!(p.validate().is_err());
    p.reserved_addresses = vec![Ipv4Addr::new(10, 213, 1, 3)];
    assert_eq!(p.validate(), Ok(()));
}

#[test]
fn detach_carries_the_stored_address_and_old_senders_still_parse() {
    // N10: the address travels when the core stored one, and is absent
    // otherwise; an older core's message (no field) still parses. The
    // plugin API version is unchanged (additions only).
    assert_eq!(PLUGIN_API_VERSION, 1);
    let key = NetKey {
        net_id: 3,
        net_box: 7,
        instance: 0,
    };
    let with = ToPlugin::Detach {
        req: 5,
        key,
        address: Some(Ipv4Addr::new(10, 213, 3, 9)),
    };
    let text = serde_json::to_string(&with).unwrap();
    assert!(text.contains(r#""address":"10.213.3.9""#), "{text}");
    let mut wire = Vec::new();
    write_message(&mut wire, &with).unwrap();
    let back: ToPlugin = read_message(&mut &wire[..], MAX_PLUGIN_MESSAGE)
        .unwrap()
        .unwrap();
    assert_eq!(back, with);
    let without = ToPlugin::Detach {
        req: 5,
        key,
        address: None,
    };
    let text = serde_json::to_string(&without).unwrap();
    assert!(!text.contains("address"), "{text}");
    assert_eq!(serde_json::from_str::<ToPlugin>(&text).unwrap(), without);
    let old = r#"{"type":"Detach","req":5,"key":{"net_id":3,"net_box":7,"instance":0}}"#;
    assert_eq!(serde_json::from_str::<ToPlugin>(old).unwrap(), without);
    // Still strict: not an address, or another field, is refused.
    let bad =
        r#"{"type":"Detach","req":5,"key":{"net_id":3,"net_box":7,"instance":0},"address":"x"}"#;
    assert!(serde_json::from_str::<ToPlugin>(bad).is_err());
    let extra = r#"{"type":"Detach","req":5,"key":{"net_id":3,"net_box":7,"instance":0},"subnet":"10.0.0.0"}"#;
    assert!(serde_json::from_str::<ToPlugin>(extra).is_err());
}

#[test]
fn the_limit_of_projects_is_the_pool_not_less() {
    // N6: every /24 of the pool can be a project; root's reserve is the
    // core's admission.
    assert_eq!(model::MAX_PROJECTS, model::POOL_SUBNETS);
    assert_eq!(model::POOL_SUBNETS, 256);
    const { assert!(model::ROOT_RESERVED_SUBNETS < model::POOL_SUBNETS) };
}

#[test]
fn descriptors_travel_with_the_message_they_belong_to() {
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    let (a, b) = UnixStream::pair().unwrap();
    let (x, _y) = UnixStream::pair().unwrap();
    let ping = ToPlugin::Ping { seq: 1 };
    let attach = ToPlugin::Attach {
        req: 7,
        key: NetKey {
            net_id: 1,
            net_box: 2,
            instance: 0,
        },
    };
    fdio::send_message(&a, &ping, &[]).unwrap();
    fdio::send_message(&a, &attach, &[x.as_fd()]).unwrap();
    fdio::send_message(&a, &ping, &[]).unwrap();
    let mut reader = fdio::FdReader::new(b, MAX_PLUGIN_MESSAGE);
    let (m, fds) = reader.read::<ToPlugin>().unwrap().unwrap();
    assert_eq!((m, fds.len()), (ping.clone(), 0));
    let (m, fds) = reader.read::<ToPlugin>().unwrap().unwrap();
    assert_eq!(m, attach);
    assert_eq!(fds.len(), 1);
    assert_eq!(m.check_fds(fds.len()), Ok(()));
    let (m, fds) = reader.read::<ToPlugin>().unwrap().unwrap();
    assert_eq!((m, fds.len()), (ping, 0));
    drop(a);
    assert!(reader.read::<ToPlugin>().unwrap().is_none());
}

#[test]
fn an_oversized_line_is_an_error_not_a_hang() {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    let (mut a, b) = UnixStream::pair().unwrap();
    let writer = std::thread::spawn(move || {
        let chunk = vec![b'x'; 4096];
        for _ in 0..64 {
            if a.write_all(&chunk).is_err() {
                return;
            }
        }
    });
    let mut reader = fdio::FdReader::new(b, 64 * 1024);
    let e = reader.read::<ToPlugin>().unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    drop(reader);
    writer.join().unwrap();
}

#[test]
fn unknown_message_fields_and_types_are_refused() {
    for text in [
        r#"{"type":"Ping","seq":1,"extra":1}"#,
        r#"{"type":"Shell","cmd":"x"}"#,
        r#"{"type":"Attach","req":1,"key":{"net_id":1,"net_box":2,"project":"x"}}"#,
    ] {
        assert!(serde_json::from_str::<ToPlugin>(text).is_err(), "{text}");
    }
    assert!(serde_json::from_str::<ToCore>(r#"{"type":"Pong","seq":1,"root":true}"#).is_err());
}

#[test]
fn a_problem_may_name_its_project_and_an_earlier_one_still_reads() {
    // L5, owner decision 2026-12-02: `net_id` for a problem about a project.
    let old = r#"{"what":"w","since_ms":1,"reason":"r","suggested_fix":"f","net_box":null}"#;
    let p: Problem = serde_json::from_str(old).unwrap();
    assert_eq!((p.net_box, p.net_id), (None, None));
    assert!(!serde_json::to_string(&p).unwrap().contains("net_id"));
    let new = r#"{"what":"w","since_ms":1,"reason":"r","suggested_fix":"f","net_id":3}"#;
    let p: Problem = serde_json::from_str(new).unwrap();
    assert_eq!((p.net_box, p.net_id), (None, Some(3)));
    let back = serde_json::to_string(&p).unwrap();
    assert_eq!(serde_json::from_str::<Problem>(&back).unwrap(), p);
}

#[test]
fn the_socket_lives_in_its_own_folder() {
    assert_eq!(
        socket_path(Path::new(DEFAULT_PLUGIN_DIR), "network"),
        PathBuf::from("/run/glassbox/plugins/network/network.sock")
    );
}

fn way_in(net_id: u32, project: &str, box_name: &str, route: model::Route) -> NetIngress {
    NetIngress {
        net_id,
        ingress: model::Ingress {
            project: project.into(),
            box_name: box_name.into(),
            port: 5000,
            route,
        },
    }
}

fn http(host: &str) -> model::Route {
    model::Route::Http {
        hostname: host.into(),
    }
}

#[test]
fn each_way_in_is_checked_alone_and_clashes_refuse_every_one_involved() {
    // NET-6, I7, H1: names a sent project's box; one name or port, one place.
    let projects = [
        project(1, 65534, "shop", &[("web", 1)]),
        project(2, 65533, "shop", &[("web", 2)]),
    ];
    let forward = |port| model::Route::Forward {
        host_port: port,
        protocol: model::Protocol::Tcp,
        addresses: vec![],
    };
    let ways = [
        way_in(1, "shop", "web", http("a.example.com")),
        way_in(2, "shop", "web", http("b.example.com")),
        way_in(1, "shop", "web", http("c.example.com")),
        way_in(2, "shop", "web", http("c.example.com")),
        way_in(1, "shop", "db", http("d.example.com")),
        way_in(9, "shop", "web", http("e.example.com")),
        way_in(1, "other", "web", http("f.example.com")),
        way_in(1, "shop", "web", forward(2222)),
        way_in(2, "shop", "web", forward(2222)),
        way_in(2, "shop", "web", forward(2223)),
        way_in(1, "shop", "web", http("G.example.com")),
    ];
    let ok: Vec<bool> = validate_ingress(&projects, &ways)
        .iter()
        .map(Result::is_ok)
        .collect();
    assert_eq!(
        ok,
        [true, true, false, false, false, false, false, false, false, true, false]
    );
}

#[test]
fn ways_in_proxy_word_and_activity_travel_and_old_senders_still_parse() {
    // Slice 4: all three are optional on the wire, so a module of an
    // earlier build reads the desired state, and a core reads its answers.
    let desired = ToPlugin::Desired {
        generation: 2,
        projects: vec![project(1, 65534, "shop", &[("web", 1)])],
        reserved_subnets: vec![],
        ingress: vec![way_in(1, "shop", "web", http("a.example.com"))],
    };
    let wire = serde_json::to_string(&desired).unwrap();
    assert_eq!(serde_json::from_str::<ToPlugin>(&wire).unwrap(), desired);
    let none = ToPlugin::Desired {
        generation: 2,
        projects: vec![],
        reserved_subnets: vec![],
        ingress: vec![],
    };
    assert!(!serde_json::to_string(&none).unwrap().contains("ingress"));
    let old = r#"{"type":"Pong","seq":1}"#;
    assert_eq!(
        serde_json::from_str::<ToCore>(old).unwrap(),
        ToCore::Pong {
            seq: 1,
            problems: vec![],
            checks: vec![],
            activity: None
        }
    );
    let status: ModuleStatus = serde_json::from_str("{}").unwrap();
    assert_eq!(status.proxy_confirmed, None);
    let pong = ToCore::Pong {
        seq: 2,
        problems: vec![],
        checks: vec![],
        activity: Some(Activity {
            at_ms: 5,
            boxes: vec![BoxTraffic {
                key: NetKey {
                    net_id: 1,
                    net_box: 1,
                    instance: 0,
                },
                sent_packets: 1,
                sent_bytes: 2,
                received_packets: 3,
                received_bytes: 4,
                refused: 0,
                last_seen_ms: None,
            }],
            flows: vec![Flow {
                net_id: 1,
                from: Some(1),
                to: None,
                peer: Some("api.example.com".into()),
                kind: FlowKind::Egress,
                port: Some(443),
                protocol: model::Protocol::Tcp,
                packets: 7,
                bytes: 700,
                refused: 0,
                last_seen_ms: Some(4),
            }],
        }),
    };
    let wire = serde_json::to_string(&pong).unwrap();
    assert_eq!(serde_json::from_str::<ToCore>(&wire).unwrap(), pong);
}
