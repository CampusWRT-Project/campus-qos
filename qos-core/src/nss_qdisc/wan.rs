use crate::mwan_snapshot::{valid_dev as is_valid_dev_token, MwanSnapshot};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn parse_default_route_devs(proc_route: &str) -> Vec<String> {
    let mut devs = BTreeSet::new();
    for line in proc_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8
            || cols[1] != "00000000"
            || cols[7] != "00000000"
            || !u16::from_str_radix(cols[3], 16).is_ok_and(|flags| flags & 0x201 == 1)
        {
            continue;
        }
        let dev = cols[0];
        if !is_valid_dev_token(dev)
            || dev == "lo"
            || dev.starts_with("br-")
            || dev.starts_with("wg")
            || dev.starts_with("tun")
            || dev.starts_with("tap")
        {
            continue;
        }
        devs.insert(dev.to_string());
    }
    devs.into_iter().collect()
}

pub(super) fn discover_wan_devs(snapshot: Option<&MwanSnapshot>) -> Vec<String> {
    if let Some(s) = snapshot {
        if s.devices
            .iter()
            .all(|d| Path::new(&format!("/sys/class/net/{d}")).exists())
        {
            return s.devices.clone();
        }
        // Do not silently shape a subset when one configured interface is missing.
        return Vec::new();
    }
    if let Ok(route) = fs::read_to_string("/proc/net/route") {
        return parse_default_route_devs(&route);
    }
    Vec::new()
}

use std::collections::BTreeMap;

const NODE_LIMIT: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Node {
    index: u32,
    mtu: u32,
    driver: Option<String>,
    lowers: BTreeSet<String>,
    conduit: bool,
    bridge: bool,
    session: Option<(u16, String)>,
}

// /proc/net/pppoe identifies a parent, not the ppp netdev. A single row on
// some other port is never a substitute for a kernel-proven lower edge.
fn session(rows: &str, lower: &str) -> Option<(u16, String)> {
    let mut found = None;
    for row in rows.lines().skip(1) {
        let mut fields = row.split_whitespace();
        let id = u16::from_str_radix(fields.next()?, 16).ok()?;
        let mac = fields.next()?;
        let dev = fields.next()?;
        if fields.next().is_some() {
            return None;
        }
        if dev == lower {
            if id == 0
                || found.is_some()
                || mac.len() != 17
                || mac.split(':').count() != 6
                || !mac
                    .split(':')
                    .all(|part| part.len() == 2 && u8::from_str_radix(part, 16).is_ok())
            {
                return None;
            }
            found = Some((id, mac.into()));
        }
    }
    found
}

fn read_node(dev: &str) -> Option<Node> {
    let path = Path::new("/sys/class/net").join(dev);
    let number = |name: &str| {
        fs::read_to_string(path.join(name))
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()
    };
    let index = number("ifindex")?;
    let mtu = number("mtu")?;
    if index == 0 || mtu == 0 {
        return None;
    }
    let mut lowers = BTreeSet::<String>::new();
    for item in fs::read_dir(&path).ok()? {
        let item = item.ok()?;
        let name = item.file_name();
        if let Some(lower) = name.to_str()?.strip_prefix("lower_") {
            if !is_valid_dev_token(lower)
                || lowers.len() >= NODE_LIMIT
                || fs::canonicalize(item.path()).ok()?
                    != fs::canonicalize(Path::new("/sys/class/net").join(lower)).ok()?
            {
                return None;
            }
            lowers.insert(lower.into());
        }
    }
    let driver = match fs::read_link(path.join("device/driver")) {
        Ok(link) => Some(link.file_name()?.to_str()?.to_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };
    let session = if dev.starts_with("pppoe-") || number("type")? == 512 {
        if lowers.len() != 1 {
            return None;
        }
        Some(session(
            &fs::read_to_string("/proc/net/pppoe").ok()?,
            lowers.first()?,
        )?)
    } else {
        None
    };
    if number("ifindex")? != index {
        return None;
    }
    Some(Node {
        index,
        mtu,
        driver,
        lowers,
        session,
        conduit: path.join("dsa/tagging").try_exists().ok()?,
        bridge: path.join("bridge").try_exists().ok()?,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Graph {
    roots: BTreeSet<String>,
    nodes: BTreeMap<String, Node>,
}

impl Graph {
    pub fn read(roots: &[String]) -> Option<Self> {
        Self::build(roots, read_node)
    }
    fn build(roots: &[String], mut read: impl FnMut(&str) -> Option<Node>) -> Option<Self> {
        if roots.is_empty() || roots.len() > NODE_LIMIT {
            return None;
        }
        let mut graph = Self {
            roots: roots.iter().cloned().collect(),
            nodes: BTreeMap::new(),
        };
        let mut todo: Vec<_> = graph.roots.iter().cloned().collect();
        let mut indices = BTreeSet::new();
        while let Some(dev) = todo.pop() {
            if graph.nodes.contains_key(&dev) {
                continue;
            }
            if !is_valid_dev_token(&dev) || graph.nodes.len() >= NODE_LIMIT {
                return None;
            }
            let node = read(&dev)?;
            if !indices.insert(node.index)
                || node.index == 0
                || node.mtu == 0
                || (dev.starts_with("pppoe-") && (node.session.is_none() || node.lowers.len() != 1))
            {
                return None;
            }
            todo.extend(
                node.lowers
                    .iter()
                    .filter(|v| !todo.contains(v))
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            if todo.len() > NODE_LIMIT {
                return None;
            }
            graph.nodes.insert(dev, node);
        }
        // Memoize the longest path, including paths through shared conduits.
        let mut heights = BTreeMap::new();
        for root in &graph.roots {
            graph.height(root, 0, &mut heights)?;
        }
        Some(graph)
    }

    fn height<'a>(
        &'a self,
        dev: &'a str,
        depth: usize,
        seen: &mut BTreeMap<&'a str, Option<usize>>,
    ) -> Option<usize> {
        if depth > 4 {
            return None;
        }
        if let Some(h) = seen.get(dev) {
            return (*h).filter(|v| v + depth <= 4);
        }
        seen.insert(dev, None);
        let mut h = 0;
        for lower in &self.nodes.get(dev)?.lowers {
            h = h.max(1 + self.height(lower, depth + 1, seen)?);
        }
        seen.insert(dev, Some(h));
        Some(h)
    }
    pub fn covers(&self, roots: &[String]) -> bool {
        self.roots == roots.iter().cloned().collect()
    }
    pub fn unchanged(&self) -> bool {
        self.nodes
            .iter()
            .all(|(name, n)| read_node(name).as_ref() == Some(n))
    }
    pub fn marks(&self) -> Vec<String> {
        let mut pending = self.roots.clone();
        let mut out = BTreeSet::new();
        while let Some(dev) = pending.pop_first() {
            let Some(n) = self.nodes.get(&dev) else {
                return Vec::new();
            };
            if !n.conduit && !n.bridge && out.insert(dev) {
                pending.extend(n.lowers.iter().cloned());
            }
        }
        out.into_iter().collect()
    }
    pub fn mtu(&self) -> Option<u32> {
        super::shared_mtu(
            self.roots
                .iter()
                .map(|root| self.nodes.get(root).map(|n| n.mtu)),
        )
    }
    pub fn shaping(&self, backend: super::HwOffloadBackend) -> Option<(String, bool)> {
        let ppe = backend == super::HwOffloadBackend::QcaPpe;
        let mut pending = self.roots.clone();
        let mut ports = BTreeSet::new();
        while let Some(dev) = pending.pop_first() {
            let n = self.nodes.get(&dev)?;
            if n.bridge {
                return None;
            }
            if (ppe && n.driver.as_deref() == Some("qca-ppe"))
                || (!ppe && (n.conduit || n.lowers.is_empty()))
            {
                ports.insert((dev, n.conduit));
            } else {
                if n.lowers.is_empty() {
                    return None;
                }
                pending.extend(n.lowers.iter().cloned());
            }
        }
        if ports.len() != 1 {
            return None;
        }
        ports.pop_first()
    }
}

#[cfg(test)]
fn resolve_ppe_shaping_port_with(
    roots: &[String],
    mut driver: impl FnMut(&str) -> Option<String>,
    mut lowers: impl FnMut(&str) -> Vec<String>,
) -> Option<String> {
    let mut index = 0;
    Graph::build(roots, |dev| {
        index += 1;
        Some(Node {
            index,
            mtu: 1500,
            driver: driver(dev),
            lowers: lowers(dev).into_iter().collect(),
            ..Default::default()
        })
    })?
    .shaping(super::HwOffloadBackend::QcaPpe)
    .map(|v| v.0)
}

#[cfg(test)]
mod graph_tests {
    use super::*;
    #[test]
    #[ignore = "requires fresh network namespace with sysfs mounted"]
    fn vlan_identity() {
        use std::process::Command;
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            fs::read_link("/proc/1/ns/net").unwrap()
        );
        let ip = |args: &str| {
            assert!(Command::new("ip")
                .args(args.split_whitespace())
                .status()
                .unwrap()
                .success())
        };
        ip("link add edge type dummy");
        let stack = || {
            ip("link add link edge name middle type vlan id 123");
            ip("link add link middle name dial type vlan id 124");
        };
        stack();
        let roots = ["dial".to_string()];
        let graph = Graph::read(&roots).unwrap();
        assert!(graph.unchanged());
        assert_eq!(graph.nodes.len(), 3);
        ip("link del dial");
        ip("link del middle");
        stack();
        let next = Graph::read(&roots).unwrap();
        assert!(next.unchanged() && !graph.unchanged());
        assert_eq!(graph.nodes["edge"].index, next.nodes["edge"].index);
        assert_ne!(graph.nodes["middle"].index, next.nodes["middle"].index);
        println!(
            "VLAN middle {} → {}, leaf {} unchanged",
            graph.nodes["middle"].index, next.nodes["middle"].index, graph.nodes["edge"].index
        );
    }
    #[test]
    fn complete_graph_only() {
        let build = |roots: &[String], edges: usize, middle: u32, tail: Option<&str>| {
            Graph::build(roots, |name| {
                let i: usize = name.strip_prefix('d')?.parse().ok()?;
                let lower = if i < edges {
                    Some(format!("d{}", i + 1))
                } else {
                    tail.map(String::from)
                };
                Some(Node {
                    index: if i == 2 { middle } else { 10 + i as u32 },
                    mtu: 1500,
                    lowers: lower.into_iter().collect(),
                    ..Default::default()
                })
            })
        };
        let roots = ["d0".into(), "d1".into()];
        let a = build(&roots, 4, 50, None).unwrap();
        assert_eq!(a, build(&["d1".into(), "d0".into()], 4, 50, None).unwrap());
        assert_ne!(a, build(&roots, 4, 51, None).unwrap());
        assert!(build(&roots, 5, 50, None).is_none());
        assert!(build(&roots, 2, 50, Some("d1")).is_none());
        assert!(Graph::build(&roots, |_| None).is_none());
        let row = "Id Address Device\n0001 00:11:22:33:44:55 eth1";
        assert_eq!(session(row, "eth0"), None);
        assert_eq!(session(row, "eth1").unwrap().0, 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_interface_names_and_non_default_routes() {
        for name in [
            ".",
            "..",
            "eth 1",
            "wan/1",
            "-i",
            "wan\n",
            "0123456789abcdef",
        ] {
            assert!(!is_valid_dev_token(name));
        }
        let routes = "header\nwan 00000000 00000000 0000 0 0 0 00000000\neth1 00000000 00000000 0001 0 0 0 00000080\n";
        assert!(parse_default_route_devs(routes).is_empty());
    }

    #[test]
    fn parses_wan_devs_from_mwan_stats_and_proc_route() {
        let json = r#"{"ts":1,"mode":"weighted","enabled":true,"global":{"healthy_wans":2,"configured_wans":3},"wans":[{"dev":"mdw1","enabled":true,"up":true},{"dev":"mdm2","enabled":true,"up":false},{"dev":"mdm3","enabled":true,"up":true}]}"#;
        let view = MwanSnapshot::parse(json, 1, std::time::Duration::ZERO).unwrap();
        assert_eq!(view.devices, ["mdm2", "mdm3", "mdw1"]);
        assert_eq!(view.healthy_devices, ["mdm3", "mdw1"]);

        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask
wan\t00000000\tFED4090A\t0003\t0\t0\t10\t00000000
wg_admin\t00000000\t00000000\t0001\t0\t0\t20\t00000000
br-lan\t0003A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF
";
        assert_eq!(parse_default_route_devs(route), vec!["wan".to_string()]);
    }

    #[test]
    fn resolves_shared_qca_ppe_user_port_above_dsa_conduit() {
        let drv = |d: &str| match d {
            "wan" | "lan1" => Some("qca-ppe".to_string()),
            "eth0" => Some("qca-edma".to_string()),
            _ => None,
        };
        let low = |d: &str| match d {
            "mdw1" | "mdm2" => vec!["wan".to_string()],
            "wan" | "lan1" => vec!["eth0".to_string()],
            _ => Vec::new(),
        };
        assert_eq!(
            resolve_ppe_shaping_port_with(&["mdw1".into(), "mdm2".into()], drv, low),
            Some("wan".to_string())
        );
        // Two independent PPE ports must not be shaped asymmetrically.
        assert_eq!(
            resolve_ppe_shaping_port_with(&["mdw1".into(), "lan1".into()], drv, low),
            None
        );
        // A PPPoE session with no unique lower device is ambiguous even
        // when both paths would eventually lead to the same PPE port.
        assert_eq!(
            resolve_ppe_shaping_port_with(&["pppoe-wan".into()], drv, |d| {
                if d == "pppoe-wan" {
                    vec!["mdw1".into(), "mdm2".into()]
                } else {
                    low(d)
                }
            }),
            None
        );
        // Non-PPE WAN returns None.
        assert_eq!(
            resolve_ppe_shaping_port_with(&["eth1".into()], |_| None, |_| Vec::new()),
            None
        );
        assert_eq!(resolve_ppe_shaping_port_with(&[], drv, low), None);
    }
}
