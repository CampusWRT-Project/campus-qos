//! Compare nft's numeric rendering with the complete intended table. Only
//! anonymous set order and kernel-normalized ranges may vary, never rule order.
use super::{HW_NFT_TABLE, NFT_TABLE};
use std::{
    io::Read,
    process::{Command, Stdio},
};

const OWNER: &str = "comment \"campus-qos/v1\"";

fn dump(args: &[&str]) -> Option<String> {
    let mut child = Command::new("nft")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut text = String::new();
    let n = child.stdout.take()?.take(32769).read_to_string(&mut text);
    (child.wait().ok()?.success() && n.ok()? <= 32768).then_some(text)
}

fn canonical_set(value: &str) -> Option<String> {
    let mut items: Vec<_> = value.split(',').map(str::trim).collect();
    if items.is_empty() || items.iter().any(|s| s.is_empty()) {
        return None;
    }
    if items
        .iter()
        .all(|s| s.as_bytes()[0].is_ascii_digit() && !s.contains('.') && !s.contains('x'))
    {
        let mut ranges = Vec::new();
        for item in items {
            let (lo, hi) = item.split_once('-').unwrap_or((item, item));
            let pair = (lo.parse::<u16>().ok()?, hi.parse::<u16>().ok()?);
            if pair.0 > pair.1 {
                return None;
            }
            ranges.push(pair);
        }
        ranges.sort_unstable();
        let mut out: Vec<(u16, u16)> = Vec::new();
        for (lo, hi) in ranges {
            if let Some(last) = out.last_mut() {
                if last.1 >= lo {
                    return None;
                }
                if last.1.checked_add(1) == Some(lo) {
                    last.1 = hi;
                    continue;
                }
            }
            out.push((lo, hi));
        }
        return Some(format!("{out:?}"));
    }
    items.sort_unstable();
    Some(items.join(","))
}

fn normalize(text: &str) -> Option<Vec<String>> {
    let mut lines = Vec::new();
    for line in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let mut rule = line
            .replace("priority filter + 2;", "priority 2;")
            .replace("priority mangle - 1;", "priority -151;")
            .replace("ip protocol icmp ", "ip protocol 1 ")
            .replace("{ ef, cs5, cs6 }", "{ 0x2e, 0x28, 0x30 }")
            .replace("0x01000000 != 0 ", "0x01000000 != 0x00000000 ");
        while let Some((pre, rest)) = rule.split_once("{ ") {
            let (set, post) = rest.split_once(" }")?;
            rule = format!("{pre}{}{post}", canonical_set(set)?);
        }
        lines.push(rule);
        if lines.len() > 16 {
            return None;
        }
    }
    Some(lines)
}

fn read(table: &str) -> Option<String> {
    dump(&["-n", "-y", "list", "table", "inet", table])
}

pub(super) fn verified(rules: &str) -> bool {
    let Some(table) = table_name(rules) else {
        return false;
    };
    let Some(found) = read(table) else {
        return false;
    };
    let Some(expected) = rules.splitn(3, '\n').nth(2).and_then(normalize) else {
        return false;
    };
    normalize(&found).is_some_and(|lines| lines == expected)
}

pub(super) fn table_name(rules: &str) -> Option<&'static str> {
    [HW_NFT_TABLE, NFT_TABLE]
        .into_iter()
        .find(|name| rules.starts_with(&format!("table inet {name}\n")))
}

pub(super) enum Ownership {
    Ours,
    Absent,
    Unknown,
}
pub(super) fn ownership(table: &str) -> Ownership {
    if let Some(text) = read(table) {
        if text.lines().nth(1).map(str::trim) == Some(OWNER) {
            return Ownership::Ours;
        }
    } else if let Some(tables) = dump(&["list", "tables"]) {
        if !tables
            .lines()
            .any(|s| s.split_whitespace().take(3).eq(["table", "inet", table]))
        {
            return Ownership::Absent;
        }
    }
    Ownership::Unknown
}
