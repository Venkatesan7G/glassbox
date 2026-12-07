//! Version requirements such as `>=3.8,<4` (Python) or `^18 || >=20` (Node).

/// "3.12.3" as numbers; stops at the first part that is not a number.
pub fn parse(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for part in text.trim().trim_start_matches('v').split('.') {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        match digits.parse() {
            Ok(n) => out.push(n),
            Err(_) => break,
        }
        if digits.len() != part.len() {
            break;
        }
    }
    out
}

fn compare(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let len = a.len().max(b.len());
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    (0..len)
        .map(|i| at(a, i).cmp(&at(b, i)))
        .find(|o| o.is_ne())
        .unwrap_or(std::cmp::Ordering::Equal)
}

fn one(version: &[u64], clause: &str) -> Option<bool> {
    let clause = clause.trim();
    if clause.is_empty() || clause == "*" {
        return Some(true);
    }
    let operator: String = clause
        .chars()
        .take_while(|c| "<>=!~^".contains(*c))
        .collect();
    let rest = clause[operator.len()..].trim();
    let wildcard = rest.ends_with(".*") || rest.ends_with(".x");
    let wanted = parse(rest);
    if wanted.is_empty() {
        return None;
    }
    let order = compare(version, &wanted);
    let prefix = |n: usize| (0..n).all(|i| version.get(i).copied().unwrap_or(0) == wanted[i]);
    Some(match operator.as_str() {
        ">=" => order.is_ge(),
        ">" => order.is_gt(),
        "<=" => order.is_le(),
        "<" => order.is_lt(),
        "!=" if wildcard => !prefix(wanted.len()),
        "!=" => order.is_ne(),
        "==" | "=" | "" if wildcard || operator != "==" => prefix(wanted.len()),
        "==" => order.is_eq(),
        "~=" => order.is_ge() && prefix(wanted.len().saturating_sub(1).max(1)),
        "~" => order.is_ge() && prefix(wanted.len().min(2)),
        // Same leftmost non-zero part.
        "^" => {
            let fixed = wanted.iter().position(|n| *n != 0).map_or(1, |i| i + 1);
            order.is_ge() && prefix(fixed)
        }
        _ => return None,
    })
}

/// Whether `version` satisfies `requirement`. Alternatives are separated by
/// `||`; all clauses of one alternative (separated by `,` or spaces) must
/// hold. `None` when the requirement cannot be understood.
pub fn satisfies(version: &str, requirement: &str) -> Option<bool> {
    let version = parse(version);
    if version.is_empty() {
        return None;
    }
    let mut any = false;
    for alternative in requirement.split("||") {
        // Join an operator with a following space to its number.
        let mut clauses: Vec<String> = Vec::new();
        let mut pending = String::new();
        for token in alternative.split([',', ' ']).filter(|t| !t.is_empty()) {
            pending.push_str(token);
            if !token.chars().all(|c| "<>=!~^".contains(c)) {
                clauses.push(std::mem::take(&mut pending));
            }
        }
        if !pending.is_empty() {
            return None;
        }
        let mut all = true;
        for clause in &clauses {
            all &= one(&version, clause)?;
        }
        any |= all;
    }
    Some(any)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements() {
        for (version, requirement, expected) in [
            ("3.12.3", ">=3.8", true),
            ("3.12.3", ">= 3.8, <3.12", false),
            ("3.12.3", "==3.12.*", true),
            ("3.12.3", "~=3.10", true),
            ("3.12.3", "!=3.12.*", false),
            ("18.19.1", ">=20", false),
            ("18.19.1", "^18.0.0 || >=20", true),
            ("18.19.1", "18.x", true),
            ("18.19.1", "18", true),
            ("18.19.1", "~18.18.0", false),
            ("0.3.0", "^0.2.0", false),
        ] {
            assert_eq!(
                satisfies(version, requirement),
                Some(expected),
                "{version} {requirement}"
            );
        }
        assert_eq!(satisfies("1.0", "latest"), None);
    }
}
