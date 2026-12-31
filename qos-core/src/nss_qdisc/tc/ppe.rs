//! QCA PPE attaches to the DSA user port. Its ordinary Linux TBF and
//! optional RED child are intentionally separate from the NSS firmware tree.
use super::{readback::number, root_available, run_tc, tc_show_qdisc, Identity, MAX_BURST_BYTES};

const PPE_MIN_BURST_BYTES: u32 = 16_000;
const PPE_LIMIT_MIN_BYTES: u64 = 65_536;
const PPE_LIMIT_MAX_BYTES: u64 = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::nss_qdisc) struct PpeTreeParams {
    pub(in crate::nss_qdisc) rate_kbit: u64,
    pub(super) burst: u32,
    pub(super) limit: u32,
}

/// Computes `qca_ppe_scheduler` root `tbf` parameters within hardware bucket limits.
pub(in crate::nss_qdisc) fn calc_ppe_params(
    rate_kbit: u64,
    base_mtu: u32,
    burst_ms: u64,
) -> PpeTreeParams {
    let min_burst = base_mtu
        .saturating_mul(2)
        .clamp(PPE_MIN_BURST_BYTES, MAX_BURST_BYTES);
    let raw_burst = rate_kbit
        .saturating_mul(burst_ms.clamp(5, 200))
        .saturating_div(8);
    let burst = raw_burst.clamp(u64::from(min_burst), u64::from(MAX_BURST_BYTES)) as u32;
    let limit = rate_kbit
        .saturating_mul(125)
        .saturating_mul(100)
        .saturating_div(1000)
        .clamp(PPE_LIMIT_MIN_BYTES, PPE_LIMIT_MAX_BYTES) as u32;
    PpeTreeParams {
        rate_kbit,
        burst,
        limit,
    }
}

fn build_ppe_root_cmd(phys_dev: &str, p: &PpeTreeParams) -> Vec<String> {
    vec![
        "qdisc".into(),
        "add".into(),
        "dev".into(),
        phys_dev.into(),
        "root".into(),
        "handle".into(),
        "1:".into(),
        "tbf".into(),
        "rate".into(),
        format!("{}kbit", p.rate_kbit),
        "burst".into(),
        p.burst.to_string(),
        "limit".into(),
        p.limit.to_string(),
    ]
}

/// Hardware WRED child under `tbf 1:1` (no `ecn` / `nodrop`; within PPE 524KB ceiling).
fn build_ppe_red_cmd(phys_dev: &str) -> Vec<String> {
    vec![
        "qdisc".into(),
        "add".into(),
        "dev".into(),
        phys_dev.into(),
        "parent".into(),
        "1:1".into(),
        "handle".into(),
        "10:".into(),
        "red".into(),
        "limit".into(),
        "196608".into(),
        "min".into(),
        "32768".into(),
        "max".into(),
        "98304".into(),
        "avpkt".into(),
        "1000".into(),
        "burst".into(),
        "64".into(),
        "probability".into(),
        "0.02".into(),
    ]
}

fn matches_ppe_root(output: &str) -> bool {
    output.lines().any(|line| {
        line.split_whitespace()
            .take(4)
            .eq(["qdisc", "tbf", "1:", "root"])
    })
}

fn fingerprint(text: &str, rate: u64) -> Option<String> {
    if !matches_ppe_root(text) {
        return None;
    }
    let mut root = None;
    let mut red = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| s.starts_with("qdisc "))
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["qdisc", "tbf", "1:", "root", opts @ ..] if root.is_none() => {
                let raw = opts.windows(2).find(|v| v[0] == "rate")?[1];
                let bits = number("rate", raw)?;
                if bits != rate.checked_mul(1000)? {
                    return None;
                }
                root = Some(line);
            }
            ["qdisc", "red", "10:", "parent", "1:1", ..] if red.is_none() => red = Some(line),
            ["qdisc", "clsact" | "ingress", "ffff:", "parent", ..] => {}
            _ => return None,
        }
    }
    Some(format!("{}\n{}", root?, red.unwrap_or_default()))
}

pub(in crate::nss_qdisc) struct Tree {
    pub(in crate::nss_qdisc) dev: String,
    pub(in crate::nss_qdisc) params: PpeTreeParams,
    identity: Identity,
    saved: String,
    pressure: super::Pressure,
}

impl Tree {
    pub(in crate::nss_qdisc) fn install(dev: &str, params: PpeTreeParams) -> Option<Self> {
        let identity = Identity::read(dev)?;
        if !root_available(&tc_show_qdisc(dev)?)
            || Identity::read(dev)? != identity
            || !run_tc(&build_ppe_root_cmd(dev, &params))
        {
            return None;
        }
        let root = fingerprint(&tc_show_qdisc(dev)?, params.rate_kbit)?;
        if Identity::read(dev)? != identity || !root.ends_with('\n') {
            return None;
        }
        // RED is optional on older drivers. A verified TBF still enforces the upload cap.
        if !run_tc(&build_ppe_red_cmd(dev)) {
            eprintln!("[qos-core] optional PPE WRED unavailable on {dev}, retaining TBF");
        }
        let text = tc_show_qdisc(dev)?;
        let saved = fingerprint(&text, params.rate_kbit)?;
        let mut pressure = super::Pressure::default();
        pressure.update(dev, identity.index, &text);
        if Identity::read(dev)? != identity || !saved.starts_with(&root) {
            return None;
        }
        Some(Self {
            dev: dev.to_owned(),
            params,
            identity,
            saved,
            pressure,
        })
    }

    fn checked(&self) -> Option<String> {
        if Identity::read(&self.dev).as_ref() != Some(&self.identity) {
            return None;
        }
        let text = tc_show_qdisc(&self.dev)?;
        (fingerprint(&text, self.params.rate_kbit).as_ref() == Some(&self.saved)
            && Identity::read(&self.dev).as_ref() == Some(&self.identity))
        .then_some(text)
    }
    pub(in crate::nss_qdisc) fn verified(&mut self) -> bool {
        let Some(text) = self.checked() else {
            return false;
        };
        self.pressure.update(&self.dev, self.identity.index, &text);
        true
    }
    pub(in crate::nss_qdisc) fn pressure(&self) -> serde_json::Value {
        self.pressure
            .json(self.params.rate_kbit.saturating_mul(125))
    }

    pub(in crate::nss_qdisc) fn remove(&self) -> bool {
        self.checked().is_some()
            && run_tc(&["qdisc", "del", "dev", &self.dev, "root", "handle", "1:"].map(String::from))
            && tc_show_qdisc(&self.dev).is_some_and(|s| root_available(&s))
            && Identity::read(&self.dev).as_ref() == Some(&self.identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppe_fingerprint_rejects_foreign_rate_parent_and_extra_children() {
        let tbf = "qdisc tbf 1: root refcnt 2 rate 50Mbit burst 125000b/1";
        let both = format!("{tbf}\n Sent 20 bytes\nqdisc red 10: parent 1:1 limit 192Kb");
        assert!(fingerprint(tbf, 50_000).is_some());
        assert!(fingerprint(&tbf.replace("50Mbit", "12.345Mbit"), 12_345).is_some());
        assert!(fingerprint(&both, 50_000).is_some());
        assert!(fingerprint(&both, 51_000).is_none());
        assert!(fingerprint(&both.replace("1:1", "1:2"), 50_000).is_none());
        assert!(fingerprint(&format!("{both}\nqdisc cake 2: parent 1:1"), 50_000).is_none());
    }

    #[test]
    fn calculates_safe_ppe_tbf_and_red_commands() {
        let p = calc_ppe_params(50_000, 1500, 20);
        assert_eq!(p.rate_kbit, 50_000);
        assert_eq!(p.burst, 125_000);
        assert!(p.limit >= PPE_LIMIT_MIN_BYTES as u32 && p.limit <= PPE_LIMIT_MAX_BYTES as u32);

        assert_eq!(
            calc_ppe_params(u64::MAX, u32::MAX, 200).burst,
            MAX_BURST_BYTES
        );
        let root_cmd = build_ppe_root_cmd("wan", &p);
        assert!(root_cmd.contains(&"tbf".to_string()));
        assert!(root_cmd.contains(&"50000kbit".to_string()));

        let red_cmd = build_ppe_red_cmd("wan");
        assert!(red_cmd.contains(&"red".to_string()));
        assert!(!red_cmd.contains(&"ecn".to_string()));
        assert!(!red_cmd.contains(&"nodrop".to_string()));

        assert!(matches_ppe_root("qdisc tbf 1: root refcnt 2 rate 50Mbit"));
        assert!(!matches_ppe_root("qdisc cake 8001: root"));
        assert!(!matches_ppe_root("qdisc tbf 2: root"));
    }
}
