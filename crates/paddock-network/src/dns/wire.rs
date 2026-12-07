//! The little of the DNS wire format the module needs (NET-3, NET-5).
//!
//! Queries come from boxes and answers from outside; both are hostile input.
//! Every read is bounds-checked, every loop is bounded, and nothing received is
//! copied into an answer except the question of the query being answered:
//! answers are built here from parsed addresses.

use std::net::Ipv4Addr;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;

pub const NOERROR: u8 = 0;
pub const FORMERR: u8 = 1;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const NOTIMP: u8 = 4;
pub const REFUSED: u8 = 5;

/// Largest answer sent to a box.
pub const MAX_ANSWER: usize = 512;
const HEADER: usize = 12;
const MAX_NAME: usize = 255;
const MAX_JUMPS: usize = 32;
const MAX_RECORDS: usize = 128;
const MAX_CHAIN: usize = 8;

#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub id: u16,
    pub recursion_desired: bool,
    /// Lowercase, without the trailing dot; empty for the root.
    pub name: String,
    pub kind: u16,
    pub class: u16,
    /// The question exactly as sent, for the answer.
    pub question: Vec<u8>,
}

/// Why a query is not answered normally.
#[derive(Debug, Clone, PartialEq)]
pub enum Reject {
    /// Not a query at all: nothing is sent back.
    Silent,
    /// Answered with this code and no question.
    Code {
        id: u16,
        code: u8,
        why: &'static str,
    },
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from(u16_at(data, at)?) << 16 | u32::from(u16_at(data, at + 2)?))
}

/// Reads a name starting at `at`; returns it in lowercase together with the
/// position after it. Compression pointers are followed only when `pointers`
/// is set, only backwards and only a limited number of times.
fn read_name(data: &[u8], at: usize, pointers: bool) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut wire = 1;
    let mut position = at;
    let mut end = None;
    let mut jumps = 0;
    // each label adds to `wire` and each jump to `jumps`: the loop ends
    loop {
        let length = usize::from(*data.get(position)?);
        match length & 0xc0 {
            0x00 if length == 0 => break,
            0x00 => {
                wire += length + 1;
                if wire > MAX_NAME {
                    return None;
                }
                let label = data.get(position + 1..position + 1 + length)?;
                // Anything else (dots, spaces, control bytes) could change the
                // meaning of the text form.
                if !label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                {
                    return None;
                }
                if !name.is_empty() {
                    name.push('.');
                }
                name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
                position += 1 + length;
            }
            0xc0 if pointers => {
                let target = usize::from(u16_at(data, position)? & 0x3fff);
                jumps += 1;
                if jumps > MAX_JUMPS || target >= position || target < HEADER {
                    return None;
                }
                end.get_or_insert(position + 2);
                position = target;
            }
            _ => return None,
        }
    }
    Some((name, end.unwrap_or(position + 1)))
}

pub fn parse_query(data: &[u8]) -> Result<Query, Reject> {
    if data.len() < HEADER {
        return Err(Reject::Silent);
    }
    let (Some(id), Some(flags), Some(questions)) =
        (u16_at(data, 0), u16_at(data, 2), u16_at(data, 4))
    else {
        return Err(Reject::Silent);
    };
    // never answer an answer: two servers could talk to each other for ever
    if flags & 0x8000 != 0 {
        return Err(Reject::Silent);
    }
    let reject = |code, why| Err(Reject::Code { id, code, why });
    if flags & 0x7800 != 0 {
        return reject(NOTIMP, "an operation other than a lookup");
    }
    if questions != 1 {
        return reject(FORMERR, "not exactly one question");
    }
    let Some((name, after)) = read_name(data, HEADER, false) else {
        return reject(
            FORMERR,
            "a name that is malformed or has unusual characters",
        );
    };
    let (Some(kind), Some(class)) = (u16_at(data, after), u16_at(data, after + 2)) else {
        return reject(FORMERR, "a question that is cut off");
    };
    Ok(Query {
        id,
        recursion_desired: flags & 0x0100 != 0,
        name,
        kind,
        class,
        question: data[HEADER..after + 4].to_vec(),
    })
}

fn header(id: u16, flags: u16, questions: u16, answers: u16, additional: u16) -> Vec<u8> {
    [id, flags, questions, answers, 0, additional]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect()
}

pub fn error_answer(id: u16, code: u8) -> Vec<u8> {
    header(id, 0x8080 | u16::from(code), 0, 0, 0)
}

/// An answer to `query`. Addresses that would make it longer than
/// [`MAX_ANSWER`] are left out.
pub fn answer(query: &Query, code: u8, addresses: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
    const RECORD: usize = 16;
    let room = MAX_ANSWER.saturating_sub(HEADER + query.question.len()) / RECORD;
    let addresses = &addresses[..addresses.len().min(room)];
    let flags = 0x8080 | u16::from(query.recursion_desired) << 8 | u16::from(code);
    let mut out = header(query.id, flags, 1, addresses.len() as u16, 0);
    out.extend(&query.question);
    for address in addresses {
        // the name is a pointer to the question
        out.extend([0xc0, HEADER as u8]);
        out.extend(TYPE_A.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out.extend(ttl.to_be_bytes());
        out.extend(4u16.to_be_bytes());
        out.extend(address.octets());
    }
    out
}

/// A query sent to an outside resolver. `name` has been parsed by this module
/// or validated by the policy.
pub fn upstream_query(id: u16, name: &str) -> Option<Vec<u8>> {
    // recursion desired, one question, one additional record
    let mut out = header(id, 0x0100, 1, 0, 1);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend(label.bytes());
    }
    out.push(0);
    out.extend(TYPE_A.to_be_bytes());
    out.extend(CLASS_IN.to_be_bytes());
    // EDNS: allow 1232 bytes over UDP
    out.push(0);
    out.extend(TYPE_OPT.to_be_bytes());
    out.extend(1232u16.to_be_bytes());
    out.extend([0; 6]);
    Some(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub code: u8,
    pub truncated: bool,
    pub addresses: Vec<Ipv4Addr>,
    /// Shortest lifetime along the way to the addresses, in seconds.
    pub ttl: u32,
}

/// Reads an outside resolver's answer to the question `name`/A with `id`.
/// `None` means that it is not that answer or is malformed.
pub fn parse_response(data: &[u8], id: u16, name: &str) -> Option<Resolved> {
    let flags = u16_at(data, 2)?;
    if u16_at(data, 0)? != id || flags & 0x8000 == 0 || flags & 0x7800 != 0 {
        return None;
    }
    if u16_at(data, 4)? != 1 {
        return None;
    }
    let (asked, mut at) = read_name(data, HEADER, false)?;
    if asked != name || u16_at(data, at)? != TYPE_A || u16_at(data, at + 2)? != CLASS_IN {
        return None;
    }
    at += 4;
    let mut out = Resolved {
        code: (flags & 0x000f) as u8,
        truncated: flags & 0x0200 != 0,
        addresses: Vec::new(),
        ttl: u32::MAX,
    };
    if out.truncated || out.code != NOERROR {
        return Some(out);
    }
    let count = usize::from(u16_at(data, 6)?).min(MAX_RECORDS);
    let mut aliases = Vec::new();
    let mut found = Vec::new();
    for _ in 0..count {
        let (owner, after) = read_name(data, at, true)?;
        let kind = u16_at(data, after)?;
        let class = u16_at(data, after + 2)?;
        // a lifetime with the top bit set counts as zero (RFC 2181)
        let ttl = u32_at(data, after + 4)?;
        let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };
        let length = usize::from(u16_at(data, after + 8)?);
        let start = after + 10;
        let body = data.get(start..start + length)?;
        if class == CLASS_IN {
            if kind == TYPE_A {
                let octets: [u8; 4] = body.try_into().ok()?;
                found.push((owner, Ipv4Addr::from(octets), ttl));
            } else if kind == TYPE_CNAME {
                let (target, end) = read_name(data, start, true)?;
                if end > start + length {
                    return None;
                }
                aliases.push((owner, target, ttl));
            }
        }
        at = start + length;
    }
    // only addresses of the asked name or of what it is an alias for
    let mut chain = vec![name.to_string()];
    let mut ttl = u32::MAX;
    while chain.len() <= MAX_CHAIN {
        let last = &chain[chain.len() - 1];
        let Some((_, target, t)) = aliases.iter().find(|(owner, ..)| owner == last) else {
            break;
        };
        if chain.contains(target) {
            break;
        }
        ttl = ttl.min(*t);
        chain.push(target.clone());
    }
    for (owner, address, t) in found {
        if chain.contains(&owner) && !out.addresses.contains(&address) {
            out.addresses.push(address);
            ttl = ttl.min(t);
        }
    }
    out.ttl = ttl;
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn name_bytes(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend(label.bytes());
        }
        out.push(0);
        out
    }

    pub(crate) fn query(id: u16, name: &str, kind: u16) -> Vec<u8> {
        let mut out = header(id, 0x0100, 1, 0, 0);
        out.extend(name_bytes(name));
        out.extend(kind.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out
    }

    fn record(owner: &[u8], kind: u16, ttl: u32, body: &[u8]) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend(kind.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out.extend(ttl.to_be_bytes());
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    fn response(id: u16, name: &str, records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = header(id, 0x8180, 1, records.len() as u16, 0);
        out.extend(name_bytes(name));
        out.extend([0, 1, 0, 1]);
        for r in records {
            out.extend(r);
        }
        out
    }

    #[test]
    fn reads_a_query_and_keeps_its_spelling() {
        let data = query(7, "Api.Example.COM", TYPE_A);
        let q = parse_query(&data).unwrap();
        assert_eq!(q.name, "api.example.com");
        assert_eq!((q.id, q.kind, q.class), (7, TYPE_A, CLASS_IN));
        let a = answer(&q, NOERROR, &["1.2.3.4".parse().unwrap()], 60);
        assert_eq!(&a[HEADER..HEADER + q.question.len()], &data[HEADER..]);
        let r = parse_response(&a, 7, "api.example.com").unwrap();
        assert_eq!(r.addresses, ["1.2.3.4".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(r.ttl, 60);
    }

    #[test]
    fn hostile_queries_are_rejected() {
        let code = |data: &[u8]| match parse_query(data) {
            Err(Reject::Code { code, .. }) => Some(code),
            Err(Reject::Silent) => None,
            Ok(q) => panic!("accepted {q:?}"),
        };
        assert_eq!(code(&[0; 5]), None);
        let mut data = query(1, "a.com", 1);
        data[2] |= 0x80;
        assert_eq!(code(&data), None, "an answer is not answered");
        let mut data = query(1, "a.com", 1);
        data[2] |= 0x28;
        assert_eq!(code(&data), Some(NOTIMP));
        let mut data = query(1, "a.com", 1);
        data[5] = 2;
        assert_eq!(code(&data), Some(FORMERR));
        // pointer in a question, to itself
        let mut data = header(1, 0, 1, 0, 0);
        data.extend([0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(code(&data), Some(FORMERR));
        // a dot, a space and a zero byte inside a label
        for label in [&b"a.b"[..], b"a b", b"a\0", b"\xff"] {
            let mut data = header(1, 0, 1, 0, 0);
            data.push(label.len() as u8);
            data.extend(label);
            data.extend([0, 0, 1, 0, 1]);
            assert_eq!(code(&data), Some(FORMERR), "{label:?}");
        }
        // longer than 255 bytes
        let long = vec!["a".repeat(63); 5].join(".");
        assert_eq!(code(&query(1, &long, 1)), Some(FORMERR));
    }

    #[test]
    fn every_truncation_and_bit_flip_is_handled() {
        let name = "x.example.com";
        let good_query = query(3, name, 1);
        let alias = name_bytes("y.example.net");
        let good_response = response(
            3,
            name,
            &[
                record(&[0xc0, 12], TYPE_CNAME, 30, &alias),
                record(&alias, TYPE_A, 90, &[93, 184, 0, 1]),
            ],
        );
        for data in [&good_query, &good_response] {
            for cut in 0..data.len() {
                let _ignored = parse_query(&data[..cut]);
                let _ignored = parse_response(&data[..cut], 3, name);
            }
            for i in 0..data.len() {
                for bit in 0..8 {
                    let mut changed = data.clone();
                    changed[i] ^= 1 << bit;
                    let _ignored = parse_query(&changed);
                    let _ignored = parse_response(&changed, 3, name);
                }
            }
        }
        // pseudo-random packets
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for round in 0..20_000 {
            let mut data = Vec::new();
            for _ in 0..(round % 80) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                data.push(state as u8);
            }
            let _ignored = parse_query(&data);
            if data.len() > 6 {
                data[0..6].copy_from_slice(&[0, 3, 0x81, 0x80, 0, 1]);
            }
            let _ignored = parse_response(&data, 3, name);
        }
    }

    #[test]
    fn follows_aliases_but_ignores_unrelated_records() {
        let alias = name_bytes("y.example.net");
        let other = name_bytes("evil.test");
        let data = response(
            9,
            "x.example.com",
            &[
                record(&other, TYPE_A, 1, &[1, 1, 1, 1]),
                record(&[0xc0, 12], TYPE_CNAME, 30, &alias),
                record(&alias, TYPE_A, 90, &[93, 184, 0, 1]),
            ],
        );
        let r = parse_response(&data, 9, "x.example.com").unwrap();
        assert_eq!(r.addresses, ["93.184.0.1".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(r.ttl, 30);
        assert!(parse_response(&data, 8, "x.example.com").is_none(), "id");
        assert!(parse_response(&data, 9, "z.example.com").is_none(), "name");
    }

    #[test]
    fn pointer_loops_end() {
        // an owner name that points forward, and one that points at itself
        for target in [40u8, 31] {
            let mut data = response(1, "a.com", &[]);
            data[7] = 1;
            let at = data.len();
            data.extend([0xc0, target.max(at as u8)]);
            data.extend([0; 20]);
            assert!(parse_response(&data, 1, "a.com").is_none());
        }
    }

    #[test]
    fn answers_stay_small() {
        let q = parse_query(&query(1, &vec!["a".repeat(60); 4].join("."), 1)).unwrap();
        let many: Vec<Ipv4Addr> = (0..200).map(|i| Ipv4Addr::new(1, 1, 1, i)).collect();
        let a = answer(&q, NOERROR, &many, 5);
        assert!(a.len() <= MAX_ANSWER);
        assert!(u16_at(&a, 6).unwrap() > 0);
    }

    #[test]
    fn upstream_query_is_well_formed() {
        let data = upstream_query(5, "a.example.com").unwrap();
        let q = parse_query(&data).unwrap();
        assert_eq!(q.name, "a.example.com");
        assert!(upstream_query(5, "a..com").is_none());
    }
}
