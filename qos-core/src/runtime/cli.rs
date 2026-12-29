use std::{env, path::PathBuf};
pub struct CliArgs {
    pub ebpf_obj: PathBuf,
    pub iface: String,
    pub policy_path: PathBuf,
    pub stats_file: Option<PathBuf>,
    pub stats_interval_ms: u64,
    pub enable_tuner: bool,
}

pub fn parse_args() -> CliArgs {
    let mut cfg = CliArgs {
        ebpf_obj: PathBuf::from("/usr/lib/campus-qos/qos-ebpf"),
        iface: "br-lan".to_string(),
        policy_path: PathBuf::from("/tmp/campus-qos/policy.conf"),
        stats_file: Some(PathBuf::from("/tmp/campus-qos/qos_stats.json")),
        stats_interval_ms: 1000,
        enable_tuner: true,
    };
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ebpf" if i + 1 < args.len() => {
                cfg.ebpf_obj = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--iface" if i + 1 < args.len() => {
                cfg.iface = args[i + 1].clone();
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                cfg.policy_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--stats-file" if i + 1 < args.len() => {
                cfg.stats_file = if args[i + 1].is_empty() || args[i + 1] == "none" {
                    None
                } else {
                    Some(PathBuf::from(&args[i + 1]))
                };
                i += 2;
            }
            "--stats-interval-ms" if i + 1 < args.len() => {
                cfg.stats_interval_ms =
                    args[i + 1].parse::<u64>().unwrap_or(1000).clamp(250, 10000);
                i += 2;
            }
            "--no-tuner" => {
                cfg.enable_tuner = false;
                i += 1;
            }
            "-h" | "--help" => {
                eprintln!(
                    "qos-core: Rust + Aya eBPF QoS and AutoRate\n\
                     Options:\n\
                       --ebpf <PATH>              Path to compiled qos-ebpf ELF\n\
                       --iface <IFACE>            LAN bridge interface (default: br-lan)\n\
                       --check-policy <PATH>      Validate without attaching or writing maps\n\
                       --policy-identity          Render a boot-scoped policy header for init\n\
                       --check-receipt <PATH> <ID> Match a policy and its reload acknowledgement\n\
                       --policy <PATH>            Policy file path, hot-reloaded on SIGHUP\n\
                       --stats-file <PATH|none>   Atomic JSON telemetry path in tmpfs\n\
                       --stats-interval-ms <MS>   Telemetry interval in ms (default: 1000)\n\
                       --no-tuner                 Skip adaptive kernel tuning"
                );
                std::process::exit(0);
            }
            _ => i += 1,
        }
    }
    cfg
}
