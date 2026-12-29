use std::collections::BTreeMap;

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub(in crate::nss_qdisc) struct Identity {
    pub(super) boot: String,
    pub(super) index: u32,
    pub(super) mtu: u32,
}
impl Identity {
    pub(in crate::nss_qdisc) fn read(dev: &str) -> Option<Self> {
        let base = format!("/sys/class/net/{dev}");
        let index = super::super::read_sysfs_u64(&format!("{base}/ifindex"))?
            .try_into()
            .ok()?;
        if index == 0 {
            return None;
        }
        Some(Self {
            boot: crate::records::boot().ok()?,
            index,
            mtu: super::super::read_iface_mtu(dev)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Observed {
    identity: Identity,
    pub nodes: BTreeMap<String, Node>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Node {
    pub kind: String,
    parent: String,
    default: bool,
    options: BTreeMap<String, u64>,
}

pub(super) fn number(field: &str, token: &str) -> Option<u64> {
    let token = token.to_ascii_lowercase();
    let split = token
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(token.len());
    let (raw, unit) = token.split_at(split);
    let factor = match (field, unit) {
        ("rate", "kbit") => 1_000,
        ("rate", "mbit") => 1_000_000,
        ("rate", "gbit") => 1_000_000_000,
        ("rate", "bit") => 1,
        ("interval" | "target", "ms") => 1000,
        ("interval" | "target", "us") => 1,
        ("burst" | "mtu" | "quantum", "" | "b")
        | ("limit", "" | "p")
        | ("bands" | "flows" | "accel_mode" | "refcnt", "") => 1,
        _ => return None,
    };
    let (whole, frac) = raw.split_once('.').unwrap_or((raw, ""));
    if whole.is_empty() || frac.len() > 6 || raw.ends_with('.') {
        return None;
    }
    let denom = 10u64.pow(frac.len() as u32);
    let rem = if frac.is_empty() {
        0
    } else {
        frac.parse::<u64>().ok()?.checked_mul(factor)?
    };
    if rem % denom != 0 {
        return None;
    }
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(factor)?
        .checked_add(rem / denom)
}

impl Node {
    fn parse(kind: &str, parent: &str, mut opts: &[&str]) -> Option<Self> {
        if !matches!(kind, "nsstbl" | "nssprio" | "nssfq_codel" | "nsspfifo") {
            return None;
        }
        let mut node = Self {
            kind: kind.into(),
            parent: parent.into(),
            default: false,
            options: BTreeMap::new(),
        };
        while let Some((&name, rest)) = opts.split_first() {
            if name == "set_default" && !node.default {
                node.default = true;
                opts = rest;
                continue;
            }
            let (&value, rest) = rest.split_first()?;
            let value = number(name, value)?;
            if name != "refcnt" && node.options.insert(name.into(), value).is_some() {
                return None;
            }
            opts = rest;
        }
        Some(node)
    }
    pub fn command(cmd: &[String]) -> Option<Self> {
        let fields: Vec<_> = cmd.iter().map(String::as_str).collect();
        match fields.get(6..)? {
            ["root", kind, opts @ ..] => Self::parse(kind, "root", opts),
            ["parent", parent, kind, opts @ ..] => Self::parse(kind, parent, opts),
            _ => None,
        }
    }
}

impl Observed {
    pub fn from_plan(identity: &Identity, plan: &[Vec<String>]) -> Option<Self> {
        let mut nodes = BTreeMap::new();
        for cmd in plan {
            if nodes
                .insert(cmd.get(5)?.clone(), Node::command(cmd)?)
                .is_some()
            {
                return None;
            }
        }
        Some(Self {
            identity: identity.clone(),
            nodes,
        })
    }
    pub fn parse(identity: Identity, text: &str) -> Option<Self> {
        if text.len() > 32768 {
            return None;
        }
        let mut nodes = BTreeMap::new();
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("qdisc "))
        {
            let fields: Vec<_> = line.split_whitespace().collect();
            let (handle, node) = match fields.as_slice() {
                ["qdisc", "clsact" | "ingress", "ffff:", "parent", ..] => continue,
                ["qdisc", kind, id, "root", opts @ ..] => (*id, Node::parse(kind, "root", opts)?),
                ["qdisc", kind, id, "parent", parent, opts @ ..] => {
                    (*id, Node::parse(kind, parent, opts)?)
                }
                _ => return None,
            };
            if nodes.len() >= 6 || nodes.insert(handle.to_owned(), node).is_some() {
                return None;
            }
        }
        if nodes.get("1:")?.parent != "root"
            || nodes.values().filter(|n| n.parent == "root").count() != 1
        {
            return None;
        }
        Some(Self { identity, nodes })
    }
}
