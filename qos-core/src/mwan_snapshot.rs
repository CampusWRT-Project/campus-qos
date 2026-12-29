//! A single, bounded projection of one atomic publication. Unknown fields are
//! parsed (including strings and nested containers), never searched as text.
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LIMIT: usize = 64 * 1024;
const MAX_AGE: Duration = Duration::from_secs(15);

#[derive(Debug, PartialEq, Eq)]
pub struct MwanSnapshot {
    pub mode: &'static str,
    pub healthy_wans: u32,
    pub effective_healthy_wans: u32,
    pub effective_configured_wans: u32,
    pub configured_wans: u32,
    // Include down links for topology safety: a shared shaper must cover failover.
    pub devices: Vec<String>,
    pub healthy_devices: Vec<String>,
}

pub fn valid_dev(dev: &str) -> bool {
    !dev.is_empty()
        && dev.len() <= 15
        && dev != "."
        && !dev.starts_with('-')
        && !dev.contains("..")
        && dev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

// Unknown gateways share the device's known capacity. Only an additional
// distinct, non-empty gateway is evidence of another path on that device.
#[derive(Default)]
struct Paths(HashMap<String, HashSet<std::net::IpAddr>>);

impl Paths {
    fn add(&mut self, dev: &str, gateway: Option<std::net::IpAddr>) {
        self.0.entry(dev.to_owned()).or_default().extend(gateway);
    }

    fn count(&self) -> u64 {
        self.0.values().map(|ips| ips.len().max(1) as u64).sum()
    }
}

impl MwanSnapshot {
    pub fn read(path: &Path) -> Option<Self> {
        let file = File::open(path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.len() > LIMIT as u64 {
            return None;
        }
        let modified = metadata.modified().ok()?;
        let now = SystemTime::now();
        let age = now.duration_since(modified).ok()?;
        if age > MAX_AGE {
            return None;
        }
        let mut raw = String::with_capacity(metadata.len() as usize);
        file.take(LIMIT as u64 + 1).read_to_string(&mut raw).ok()?;
        Self::parse(&raw, now.duration_since(UNIX_EPOCH).ok()?.as_secs(), age)
    }

    pub fn parse(raw: &str, now: u64, mtime_age: Duration) -> Option<Self> {
        if raw.len() > LIMIT || mtime_age > MAX_AGE {
            return None;
        }
        let mut json = Json(raw);
        let (mut ts, mut mode, mut enabled, mut healthy, mut configured) =
            (None, None, None, None, None);
        let (mut effective_healthy, mut effective_configured) = (None, None);
        let mut healthy_paths = Paths::default();
        let mut configured_paths = Paths::default();
        let mut count = 0;
        let mut devices = Vec::new();
        let mut healthy_devices = Vec::new();
        let mut wans = false;
        json.object(|key, j| {
            match key {
                "ts" => ts = Some(j.uint()?),
                "enabled" => enabled = Some(j.boolean()?),
                "mode" => {
                    mode = Some(match j.string()?.as_ref() {
                        "weighted" => "weighted",
                        "lowest_rtt" => "lowest_rtt",
                        "failover" => "failover",
                        _ => return None,
                    })
                }
                "effective_healthy_wans" => effective_healthy = Some(j.uint()?),
                "effective_configured_wans" => effective_configured = Some(j.uint()?),
                "global" => j.object(|key, j| {
                    match key {
                        "healthy_wans" => healthy = Some(j.uint()?),
                        "configured_wans" => configured = Some(j.uint()?),
                        _ => j.skip(0)?,
                    }
                    Some(())
                })?,
                "wans" => {
                    wans = true;
                    j.array(|j| {
                        count += 1;
                        if count > 24 {
                            return None;
                        }
                        let mut gateway = None;
                        let (mut dev, mut active, mut up) = (None, None, None);
                        j.object(|k, j| {
                            match k {
                                "gateway" => {
                                    let value = j.string()?;
                                    if !value.is_empty() {
                                        gateway = Some(value.parse::<std::net::IpAddr>().ok()?);
                                    }
                                }
                                "dev" => dev = Some(j.string()?.into_owned()),
                                "enabled" => active = Some(j.boolean()?),
                                "up" => up = Some(j.boolean()?),
                                _ => j.skip(0)?,
                            }
                            Some(())
                        })?;
                        if active? {
                            let dev = dev.filter(|d| valid_dev(d))?;
                            configured_paths.add(&dev, gateway);
                            if up? {
                                healthy_paths.add(&dev, gateway);
                                healthy_devices.push(dev.clone());
                            }
                            devices.push(dev);
                        }
                        Some(())
                    })?;
                }
                _ => j.skip(0)?,
            }
            Some(())
        })?;
        if !json.ws().is_empty()
            || !enabled?
            || !wans
            || now.checked_sub(ts?)? > MAX_AGE.as_secs()
            || configured? != count
            || healthy? != healthy_devices.len() as u64
        {
            return None;
        }
        // Preserve logical row counts for telemetry. Older producers omitted
        // gateways, so repeated names then describe only one known path.
        let capacity = effective_healthy.unwrap_or_else(|| healthy_paths.count());
        if capacity > healthy? || effective_configured.is_some_and(|n| n > count || n < capacity) {
            return None;
        }
        devices.sort_unstable();
        devices.dedup();
        healthy_devices.sort_unstable();
        healthy_devices.dedup();
        Some(Self {
            mode: mode?,
            healthy_wans: healthy? as u32,
            configured_wans: count as u32,
            effective_healthy_wans: capacity as u32,
            effective_configured_wans: effective_configured
                .unwrap_or_else(|| configured_paths.count())
                as u32,
            devices,
            healthy_devices,
        })
    }
}

struct Json<'a>(&'a str);

impl<'a> Json<'a> {
    fn ws(&mut self) -> &'a str {
        self.0 = self.0.trim_start_matches([' ', '\n', '\r', '\t']);
        self.0
    }
    fn eat(&mut self, s: &str) -> bool {
        if let Some(rest) = self.0.strip_prefix(s) {
            self.0 = rest;
            true
        } else {
            false
        }
    }
    fn object(&mut self, mut field: impl FnMut(&str, &mut Self) -> Option<()>) -> Option<()> {
        self.ws();
        self.eat("{").then_some(())?;
        self.ws();
        if self.eat("}") {
            return Some(());
        }
        let mut keys = HashSet::new();
        loop {
            let key = self.string()?;
            self.ws();
            self.eat(":").then_some(())?;
            field(&key, self)?;
            keys.insert(key).then_some(())?;
            self.ws();
            if self.eat("}") {
                return Some(());
            }
            self.eat(",").then_some(())?;
        }
    }
    fn array(&mut self, mut item: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        self.ws();
        self.eat("[").then_some(())?;
        self.ws();
        if self.eat("]") {
            return Some(());
        }
        loop {
            item(self)?;
            self.ws();
            if self.eat("]") {
                return Some(());
            }
            self.eat(",").then_some(())?;
        }
    }
    fn hex(&mut self) -> Option<u32> {
        let digits = self.0.get(..4)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.0 = &self.0[4..];
        u32::from_str_radix(digits, 16).ok()
    }
    fn string(&mut self) -> Option<Cow<'a, str>> {
        self.ws();
        self.eat("\"").then_some(())?;
        let mut out = String::new();
        loop {
            let i = self
                .0
                .bytes()
                .position(|b| b < 0x20 || matches!(b, b'"' | b'\\'))?;
            let part = &self.0[..i];
            self.0 = &self.0[i..];
            if self.eat("\"") {
                if out.is_empty() {
                    return Some(Cow::Borrowed(part));
                }
                out.push_str(part);
                return Some(Cow::Owned(out));
            }
            self.eat("\\").then_some(())?;
            out.push_str(part);
            let escape = self.0.chars().next()?;
            self.0 = &self.0[escape.len_utf8()..];
            out.push(match escape {
                '"' | '\\' | '/' => escape,
                'b' => '\x08',
                'f' => '\x0c',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => {
                    let mut cp = self.hex()?;
                    if (0xd800..=0xdbff).contains(&cp) {
                        self.eat("\\u").then_some(())?;
                        let low = self.hex()?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return None;
                        }
                        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                    }
                    char::from_u32(cp)?
                }
                _ => return None,
            });
        }
    }
    fn digits(&mut self) -> Option<()> {
        let n = self.0.bytes().take_while(u8::is_ascii_digit).count();
        self.0 = &self.0[n..];
        (n > 0).then_some(())
    }
    fn integer(&mut self) -> Option<()> {
        if !self.eat("0") {
            self.digits()?;
        }
        Some(())
    }
    fn uint(&mut self) -> Option<u64> {
        let raw = self.ws();
        self.integer()?;
        raw[..raw.len() - self.0.len()].parse().ok()
    }
    fn boolean(&mut self) -> Option<bool> {
        self.ws();
        if self.eat("true") {
            Some(true)
        } else {
            self.eat("false").then_some(false)
        }
    }
    fn skip(&mut self, depth: u8) -> Option<()> {
        if depth >= 16 {
            return None;
        }
        match self.ws().as_bytes().first()? {
            b'{' => self.object(|_, j| j.skip(depth + 1)),
            b'[' => self.array(|j| j.skip(depth + 1)),
            b'"' => self.string().map(drop),
            b't' | b'f' => self.boolean().map(drop),
            b'n' => self.eat("null").then_some(()),
            _ => {
                self.eat("-");
                self.integer()?;
                if self.eat(".") {
                    self.digits()?;
                }
                if self.eat("e") || self.eat("E") {
                    if !self.eat("-") {
                        self.eat("+");
                    }
                    self.digits()?;
                }
                Some(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRETTY: &str = r#"{
        "wans": [
          { "up": false, "enabled": true, "dev": "eth2" },
          { "dev": "e\u0074h1", "enabled": true, "up": true },
          { "dev": "eth0", "enabled": false, "up": true }
        ],
        "rules": [{ "enabled": false, "note": "}\",\ud83d\ude00", "other":[null,-2.5e+3] }],
        "global": {"configured_wans": 3, "healthy_wans": 1},
        "enabled": true, "mo\u0064e": "weighted", "ts": 100
    }"#;

    #[test]
    fn parses_reordered_escaped_json_and_separates_down_links() {
        let s = MwanSnapshot::parse(PRETTY, 115, MAX_AGE).unwrap();
        assert_eq!(s.devices, ["eth1", "eth2"]);
        assert_eq!(s.healthy_devices, ["eth1"]);
        assert_eq!(s.mode, "weighted");
        assert_eq!(
            MwanSnapshot::parse(
                &PRETTY.split_whitespace().collect::<String>(),
                100,
                Duration::ZERO
            ),
            Some(s)
        );
        assert!(MwanSnapshot::parse(PRETTY, 116, Duration::ZERO).is_none());
        assert!(MwanSnapshot::parse(PRETTY, 99, Duration::ZERO).is_none());
        assert!(MwanSnapshot::parse(PRETTY, 115, MAX_AGE + Duration::from_nanos(1)).is_none());
        println!("X02 compact and escaped pretty JSON OK, topology 2, healthy 1");
    }

    #[test]
    fn checks_configured_and_healthy_counts_at_capacity() {
        for count in [0, 1, 2, 24, 25] {
            let wans = (0..count)
                .map(|i| format!(r#"{{"dev":"wan{i}","enabled":true,"up":true}}"#))
                .collect::<Vec<_>>()
                .join(",");
            let raw = format!(
                r#"{{"ts":1,"enabled":true,"mode":"weighted","global":{{"healthy_wans":{count},"configured_wans":{count}}},"wans":[{wans}]}}"#
            );
            let parsed = MwanSnapshot::parse(&raw, 1, Duration::ZERO);
            assert_eq!(parsed.is_some(), count <= 24);
            if let Some(view) = parsed {
                assert_eq!(view.healthy_devices.len(), count);
            }
        }
    }

    #[test]
    fn rejects_malformed_oversize_and_inconsistent_publications() {
        for bad in [
            "01",
            "1.",
            "1e",
            "truex",
            r#""\uD800""#,
            r#""\q""#,
            "[0,]",
            r#"{"x":0,"x":1}"#,
            &"[".repeat(20),
        ] {
            assert!(
                MwanSnapshot::parse(&PRETTY.replace("-2.5e+3", bad), 100, Duration::ZERO).is_none()
            );
        }
        for bad in [
            PRETTY.replace("weighted", "other"),
            PRETTY.replace("eth2", "../wan"),
            PRETTY.replace(": 3", ": 2"),
            PRETTY.replace(": 1}", ": 2}"),
            PRETTY.to_owned() + &" ".repeat(LIMIT),
            PRETTY.to_owned() + "{}",
        ] {
            assert!(MwanSnapshot::parse(&bad, 100, Duration::ZERO).is_none());
        }
    }
}
