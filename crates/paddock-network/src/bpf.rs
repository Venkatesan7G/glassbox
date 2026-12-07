//! Anti-spoofing on the bridge (NET-6): a classic BPF program on the machine's
//! end of a box's veth pair, run for every frame the box sends, before the
//! bridge sees it.
//!
//! The kernel offers no nftables bridge family on some systems, and drop
//! actions of `tc` are optional too; `cls_bpf` in direct-action mode needs
//! neither. The program allows exactly:
//!
//! - IPv4 frames from the box's hardware address with its IPv4 source address,
//! - ARP from the box's hardware address announcing its own two addresses.
//!
//! Everything else is dropped: other source addresses, VLAN tags, IPv6 and any
//! other protocol. A classic BPF load beyond the end of a packet ends the
//! program with result 0, which means "pass", so every load is preceded by a
//! length check.

use std::net::Ipv4Addr;

const LD_W_ABS: u16 = 0x20;
const LD_H_ABS: u16 = 0x28;
const LD_W_LEN: u16 = 0x80;
const JEQ: u16 = 0x15;
const JGE: u16 = 0x35;
const RET: u16 = 0x06;
/// Ancillary load: whether the frame carries a VLAN tag.
const VLAN_PRESENT: u32 = 0xffff_f000 + 48;

/// `tc` verdicts.
pub const PASS: u32 = 0;
pub const DROP: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum To {
    Next,
    Arp,
    Pass,
    Drop,
}

pub fn program(mac: [u8; 6], address: Ipv4Addr) -> Vec<Insn> {
    let mac_high = u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let mac_low = u32::from(u16::from_be_bytes([mac[4], mac[5]]));
    let ip = u32::from(address);

    let load = |code, k| (code, k, To::Next, To::Next);
    let eq = |k| (JEQ, k, To::Next, To::Drop);
    let at_least = |k| (JGE, k, To::Next, To::Drop);

    let mut source = vec![
        load(LD_W_ABS, VLAN_PRESENT),
        eq(0),
        // an Ethernet header and an IPv4 header
        load(LD_W_LEN, 0),
        at_least(34),
        load(LD_W_ABS, 6),
        eq(mac_high),
        load(LD_H_ABS, 10),
        eq(mac_low),
        load(LD_H_ABS, 12),
        (JEQ, 0x0806, To::Arp, To::Next),
        eq(0x0800),
        load(LD_W_ABS, 26),
        (JEQ, ip, To::Pass, To::Drop),
    ];
    let arp = source.len();
    source.extend([
        load(LD_W_LEN, 0),
        at_least(42),
        // Ethernet and IPv4, with their address lengths
        load(LD_H_ABS, 14),
        eq(1),
        load(LD_H_ABS, 16),
        eq(0x0800),
        load(LD_H_ABS, 18),
        eq(0x0604),
        load(LD_W_ABS, 22),
        eq(mac_high),
        load(LD_H_ABS, 26),
        eq(mac_low),
        load(LD_W_ABS, 28),
        (JEQ, ip, To::Pass, To::Drop),
    ]);
    let pass = source.len();
    let drop = pass + 1;
    let mut out: Vec<Insn> = source
        .iter()
        .enumerate()
        .map(|(i, &(code, k, t, f))| {
            // Jumps are relative to the next instruction. The program is far
            // shorter than the 255 a jump can span.
            let offset = |to: To| match to {
                To::Next => 0,
                To::Arp => (arp - i - 1) as u8,
                To::Pass => (pass - i - 1) as u8,
                To::Drop => (drop - i - 1) as u8,
            };
            Insn {
                code,
                jt: offset(t),
                jf: offset(f),
                k,
            }
        })
        .collect();
    for k in [PASS, DROP] {
        out.push(Insn {
            code: RET,
            jt: 0,
            jf: 0,
            k,
        });
    }
    out
}

/// The form `tc ... bpf bytecode` takes: `count,code jt jf k,...`.
pub fn bytecode(program: &[Insn]) -> String {
    let mut out = program.len().to_string();
    for i in program {
        out.push_str(&format!(",{} {} {} {}", i.code, i.jt, i.jf, i.k));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the program as the kernel does, including "a load past the end
    /// returns 0".
    fn run(p: &[Insn], frame: &[u8], vlan: bool) -> u32 {
        let (mut a, mut pc) = (0u32, 0usize);
        loop {
            let i = p[pc];
            pc += 1;
            match i.code {
                LD_W_ABS if i.k == VLAN_PRESENT => a = u32::from(vlan),
                LD_W_ABS => match frame.get(i.k as usize..i.k as usize + 4) {
                    Some(b) => a = u32::from_be_bytes(b.try_into().unwrap()),
                    None => return 0,
                },
                LD_H_ABS => match frame.get(i.k as usize..i.k as usize + 2) {
                    Some(b) => a = u32::from(u16::from_be_bytes(b.try_into().unwrap())),
                    None => return 0,
                },
                LD_W_LEN => a = frame.len() as u32,
                JEQ => pc += usize::from(if a == i.k { i.jt } else { i.jf }),
                JGE => pc += usize::from(if a >= i.k { i.jt } else { i.jf }),
                RET => return i.k,
                other => panic!("unknown instruction {other}"),
            }
        }
    }

    const MAC: [u8; 6] = [2, 0x67, 10, 1, 1, 2];
    const IP: [u8; 4] = [10, 1, 1, 2];

    fn ipv4(mac: [u8; 6], ip: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend(mac);
        f.extend([0x08, 0x00, 0x45]);
        f.resize(26, 0);
        f.extend(ip);
        f.resize(60, 0);
        f
    }

    fn arp(eth: [u8; 6], sha: [u8; 6], spa: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend(eth);
        f.extend([0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        f.extend(sha);
        f.extend(spa);
        f.resize(42, 0);
        f
    }

    #[test]
    fn only_the_boxes_own_addresses_pass() {
        let p = program(MAC, IP.into());
        assert_eq!(run(&p, &ipv4(MAC, IP), false), PASS);
        assert_eq!(run(&p, &arp(MAC, MAC, IP), false), PASS);
        let other_mac = [2, 0x67, 10, 1, 1, 3];
        let other_mac_high = [6, 0x67, 10, 1, 1, 2];
        let other_ip = [10, 1, 1, 3];
        for frame in [
            ipv4(MAC, other_ip),
            ipv4(MAC, [0, 0, 0, 0]),
            ipv4(other_mac, IP),
            ipv4(other_mac_high, IP),
            arp(MAC, MAC, other_ip),
            arp(MAC, MAC, [10, 1, 1, 1]),
            arp(MAC, other_mac, IP),
            arp(other_mac, MAC, IP),
            arp(MAC, MAC, [0, 0, 0, 0]),
        ] {
            assert_eq!(run(&p, &frame, false), DROP, "{frame:02x?}");
        }
        assert_eq!(run(&p, &ipv4(MAC, IP), true), DROP, "VLAN tagged");
    }

    #[test]
    fn other_protocols_and_short_frames_are_dropped() {
        let p = program(MAC, IP.into());
        for ethertype in [
            [0x86u8, 0xdd],
            [0x81, 0x00],
            [0x88, 0xa8],
            [0x88, 0xcc],
            [0, 46],
        ] {
            let mut f = ipv4(MAC, IP);
            f[12..14].copy_from_slice(&ethertype);
            assert_eq!(run(&p, &f, false), DROP, "{ethertype:02x?}");
        }
        for good in [ipv4(MAC, IP), arp(MAC, MAC, IP)] {
            let minimum = if good[13] == 6 { 42 } else { 34 };
            for len in 0..good.len() {
                let verdict = run(&p, &good[..len], false);
                assert_eq!(verdict, if len < minimum { DROP } else { PASS }, "{len}");
            }
        }
    }

    #[test]
    fn text_form_for_tc() {
        let p = program(MAC, IP.into());
        let text = bytecode(&p);
        assert!(text.starts_with(&format!("{},32 0 ", p.len())));
        assert!(text.ends_with(",6 0 0 0,6 0 0 2"));
    }
}
