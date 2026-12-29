use crate::mwan_snapshot::MwanSnapshot;
use std::path::PathBuf;

pub const DEFAULT_MWAN_STATS_PATH: &str = "/tmp/campus-mwan/mwan_stats.json";

const MAX_SCALE_WANS: u32 = 24;

#[derive(Clone, Debug)]
pub struct MwanSyncConfig {
    pub enabled: bool,
    pub flow_cap_enabled: bool,
    pub stats_path: PathBuf,
}

impl Default for MwanSyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            flow_cap_enabled: true,
            stats_path: PathBuf::from(DEFAULT_MWAN_STATS_PATH),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MwanSyncSnapshot {
    pub sync_enabled: bool,
    pub flow_cap_enabled: bool,
    pub detected: bool,
    pub mode: &'static str,
    pub healthy_wans: u32,
    pub effective_healthy_wans: u32,
    pub effective_configured_wans: u32,
    pub configured_wans: u32,
    pub scale_factor: u32,
    pub base_dl_bps: u64,
    pub base_ul_bps: u64,
    pub scaled_dl_bps: u64,
    pub scaled_ul_bps: u64,
    pub flow_dl_bps: u64,
    pub flow_ul_bps: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateSource {
    Policy,
    AutoRate,
}

pub fn compute_mwan_sync(
    cfg: &MwanSyncConfig,
    parsed: Option<&MwanSnapshot>,
    base_dl_bps: u64,
    base_ul_bps: u64,
    source: RateSource,
) -> MwanSyncSnapshot {
    let mut snap = MwanSyncSnapshot {
        sync_enabled: cfg.enabled,
        flow_cap_enabled: cfg.flow_cap_enabled,
        detected: false,
        mode: "none",
        healthy_wans: 0,
        effective_healthy_wans: 0,
        effective_configured_wans: 0,
        configured_wans: 0,
        scale_factor: 1,
        base_dl_bps,
        base_ul_bps,
        scaled_dl_bps: base_dl_bps,
        scaled_ul_bps: base_ul_bps,
        flow_dl_bps: 0,
        flow_ul_bps: 0,
    };

    let Some(parsed) = parsed else {
        return snap;
    };
    snap.detected = true;
    snap.mode = parsed.mode;
    snap.healthy_wans = parsed.healthy_wans;
    snap.effective_healthy_wans = parsed.effective_healthy_wans;
    snap.effective_configured_wans = parsed.effective_configured_wans;
    snap.configured_wans = parsed.configured_wans;

    // Only `weighted` mode aggregates bandwidth across multiple WANs simultaneously;
    // `failover` and `lowest_rtt` carry active traffic on 1 WAN at a time.
    let agg_wans = if parsed.mode == "weighted" && parsed.effective_healthy_wans >= 1 {
        parsed.effective_healthy_wans.min(MAX_SCALE_WANS)
    } else {
        1
    };

    if cfg.enabled && source == RateSource::Policy {
        snap.scale_factor = agg_wans;
        snap.scaled_dl_bps = base_dl_bps.saturating_mul(agg_wans as u64);
        snap.scaled_ul_bps = base_ul_bps.saturating_mul(agg_wans as u64);
        if cfg.flow_cap_enabled && agg_wans >= 2 {
            snap.flow_dl_bps = base_dl_bps;
            snap.flow_ul_bps = base_ul_bps;
        }
    }

    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_3WAN_WEIGHTED: &str = r#"{"ts":1700000100,"uptime_s":42,"abi_version":2,"iface":"br-lan","enabled":true,"mode":"weighted","sticky_mode":"flow","global":{"healthy_wans":3,"configured_wans":3},"wans":[{"dev":"wan","enabled":true,"up":true},{"dev":"wan2","enabled":true,"up":true},{"dev":"wan3","enabled":true,"up":true}]}"#;
    const SAMPLE_2WAN_FAILOVER: &str = r#"{"ts":1700000100,"uptime_s":42,"enabled":true,"mode":"failover","global":{"healthy_wans":2,"configured_wans":2},"wans":[{"dev":"wan","enabled":true,"up":true},{"dev":"wan2","enabled":true,"up":true}]}"#;

    #[test]
    fn capacity_counts_paths_and_respects_producer_counts() {
        let cfg = MwanSyncConfig {
            enabled: true,
            ..Default::default()
        };
        let distinct = SAMPLE_2WAN_FAILOVER.replace("failover", "weighted");
        let aliases = distinct.replace("wan2", "wan");
        let same = aliases.replace(r#""dev":"wan""#, r#""dev":"wan","gateway":"192.0.2.1""#);
        let mixed = same.replacen("192.0.2.1", "", 1);
        let split = same.replacen("192.0.2.1", "192.0.2.2", 1);
        let modern = distinct.replace(
            r#""ts":"#,
            r#""effective_healthy_wans":1,"effective_configured_wans":1,"ts":"#,
        );
        let parse = |raw: &str| MwanSnapshot::parse(raw, 1700000100, std::time::Duration::ZERO);
        for (label, raw, factor) in [
            ("legacy aliases", &aliases, 1),
            ("same gateway", &same, 1),
            ("one unknown gateway", &mixed, 1),
            ("different gateways", &split, 2),
            ("distinct devices", &distinct, 2),
            ("producer override", &modern, 1),
        ] {
            let publication = parse(raw).unwrap();
            let snap = compute_mwan_sync(
                &cfg,
                Some(&publication),
                5_750_000,
                2_250_000,
                RateSource::Policy,
            );
            assert_eq!(
                (
                    snap.healthy_wans,
                    snap.effective_healthy_wans,
                    snap.scale_factor
                ),
                (2, factor, factor)
            );
            assert_eq!(
                (snap.scaled_dl_bps, snap.scaled_ul_bps),
                (5_750_000 * u64::from(factor), 2_250_000 * u64::from(factor))
            );
            println!(
                "{label}: effective={factor} dl={} ul={} B/s",
                snap.scaled_dl_bps, snap.scaled_ul_bps
            );
        }
        assert!(parse(&modern.replace("_wans\":1", "_wans\":3")).is_none());
        assert!(parse(&same.replace("192.0.2.1", "bad")).is_none());
    }

    #[test]
    fn scales_bandwidth_and_sets_single_line_flow_cap_for_weighted_multiwan() {
        let cfg = MwanSyncConfig {
            enabled: true,
            flow_cap_enabled: true,
            stats_path: PathBuf::from("/nonexistent"),
        };
        let base_dl = 5_750_000; // 46 Mbps
        let base_ul = 2_250_000; // 18 Mbps

        let snap = compute_mwan_sync(
            &cfg,
            MwanSnapshot::parse(SAMPLE_3WAN_WEIGHTED, 1700000105, std::time::Duration::ZERO)
                .as_ref(),
            base_dl,
            base_ul,
            RateSource::Policy,
        );
        assert!(snap.detected);
        assert_eq!(snap.mode, "weighted");
        assert_eq!(snap.healthy_wans, 3);
        assert_eq!(snap.scale_factor, 3);
        assert_eq!(snap.scaled_dl_bps, base_dl * 3);
        assert_eq!(snap.scaled_ul_bps, base_ul * 3);
        assert_eq!(snap.flow_dl_bps, base_dl);
        assert_eq!(snap.flow_ul_bps, base_ul);
    }

    #[test]
    fn autorate_retains_telemetry_without_multiplying_rates() {
        let cfg = MwanSyncConfig {
            enabled: true,
            ..Default::default()
        };
        let snap = compute_mwan_sync(
            &cfg,
            MwanSnapshot::parse(SAMPLE_3WAN_WEIGHTED, 1700000101, std::time::Duration::ZERO)
                .as_ref(),
            50,
            30,
            RateSource::AutoRate,
        );
        assert_eq!(snap.healthy_wans, 3);
        assert_eq!((snap.scaled_dl_bps, snap.scaled_ul_bps), (50, 30));
        assert_eq!((snap.flow_dl_bps, snap.flow_ul_bps), (0, 0));
    }

    #[test]
    fn keeps_factor_1_for_failover_stale_or_disabled_sync() {
        let cfg_on = MwanSyncConfig {
            enabled: true,
            flow_cap_enabled: true,
            stats_path: PathBuf::from("/nonexistent"),
        };
        let base_dl = 5_750_000;
        let base_ul = 2_250_000;

        // Failover mode: only 1 active WAN carries traffic at a time
        let fo = compute_mwan_sync(
            &cfg_on,
            MwanSnapshot::parse(SAMPLE_2WAN_FAILOVER, 1700000102, std::time::Duration::ZERO)
                .as_ref(),
            base_dl,
            base_ul,
            RateSource::Policy,
        );
        assert!(fo.detected);
        assert_eq!(fo.scale_factor, 1);
        assert_eq!(fo.scaled_dl_bps, base_dl);
        assert_eq!(fo.flow_dl_bps, 0);

        // Stale stats (>15s old): treated as not running
        let stale = compute_mwan_sync(
            &cfg_on,
            MwanSnapshot::parse(SAMPLE_3WAN_WEIGHTED, 1700000200, std::time::Duration::ZERO)
                .as_ref(),
            base_dl,
            base_ul,
            RateSource::Policy,
        );
        assert!(!stale.detected);
        assert_eq!(stale.scale_factor, 1);
        assert_eq!(stale.scaled_dl_bps, base_dl);
        assert_eq!(stale.flow_dl_bps, 0);

        // Sync disabled: still detects MWAN passively for UI telemetry, but does not scale
        let cfg_off = MwanSyncConfig {
            enabled: false,
            flow_cap_enabled: true,
            stats_path: PathBuf::from("/nonexistent"),
        };
        let off = compute_mwan_sync(
            &cfg_off,
            MwanSnapshot::parse(SAMPLE_3WAN_WEIGHTED, 1700000105, std::time::Duration::ZERO)
                .as_ref(),
            base_dl,
            base_ul,
            RateSource::Policy,
        );
        assert!(off.detected);
        assert_eq!(off.healthy_wans, 3);
        assert_eq!(off.scale_factor, 1);
        assert_eq!(off.scaled_dl_bps, base_dl);
        assert_eq!(off.flow_dl_bps, 0);
    }
}
