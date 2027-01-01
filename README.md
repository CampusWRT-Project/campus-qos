# campus-qos

CampusQoS runs a Rust daemon and two Aya eBPF traffic classifiers on OpenWrt.
The classifiers meter downloads on LAN egress and uploads on LAN ingress, before NAT.
Aya 0.13.1 selects TCX on Linux 6.6 and newer and falls back to netlink and clsact on older kernels.
The classifiers let other programs on the bridge run, including [`CampusWRT-Project/ua2f-rs`](https://github.com/CampusWRT-Project/ua2f-rs).

## Configuration

Edit `/etc/config/campusqos` or use the CampusQoS page in LuCI.
The default LAN device is `br-lan`.
Global rates use Mbps, per-client rates use decimal KB/s, and zero means unlimited.
With AutoRate off, a zero cap in both directions leaves global shaping disabled.

* P0 traffic, including pure TCP acknowledgements and configured game ports,
  bypasses the global cap.
  Per-client caps still apply except to pure TCP acknowledgements.
* A CPU must observe at least 20 qualifying packets in one second to activate
  the three-second gaming window.
  The default bandwidth reserve is 15%.
* MWAN sync defaults to enabled. A verified v2 snapshot supplies directional
  capacity. Weighted mode caps the sum of distinct mature paths at each
  group's ceiling. Single-active mode uses the selected path. Configured
  rates are the fallback when capacity is unknown. Zero remains unlimited.
* AutoRate requires verified handling and two complete intervals after a
  baseline. Missing or unqualified offload counters pause adaptation.
  Device counters can include local traffic. Client totals cover LAN TC only.
* A finite limit stays between 1 B/s and the configured cap. At 0.50 Mbps
  and 15% active reserve, ordinary traffic gets 53,125 B/s. The classifier
  charges the full skb length including GSO and rounds service time up.
* ABI v3 publishes verified global and per-flow rates, IPv4 client policy,
  custom ports and media hints through one two-bank selector. Up to 256
  finite IPv4 client clocks survive eviction from the 512-row telemetry LRU.
  A transition needing more than 256 old and new clocks combined is rejected.
  Native IPv6 host limits remain unsupported.
* Guard may publish a complete, root-private IPv4 destination lease in
  `/tmp/campusguard/media-v1.json`. The upload hook checks the selected LAN,
  generation and boot-clock deadline before policing. The lease is at most
  six seconds. Empty sets revoke all hints. The existing media mark stays
  read-only. Per-direction `reasons` in the stats file distinguish mirror
  hits, expired evidence, ECN outcomes, missing clocks and CAS exhaustion.
* NSS upload requests below 1,000 kbit/s are unsupported. The software
  planner requires an exact same-boot hierarchy and device identity. It
  changes rates in place and verifies rollback after partial failure.
  Unknown trees are left untouched. An uncertain rollback blocks further
  changes pending inspection. Readback alone cannot certify QCA hardware.

Validate a rendered policy with `qos-core --check-policy PATH`. Rates must
convert to whole bytes per second. Reload with `/etc/init.d/campusqos reload`.
The daemon checks both hooks every second and retries pending reloads when
links and memory recover. A device change requires a restart.

Check `logread -e qos-core` and the root-private files in `/tmp/campus-qos`.
The v1 receipt identifies the verified operation independently of v2
`qos_stats.json`. `obligations.json` declares the required CPU work for
Guard. A null rate indicates a gap. A verified idle sample reports zero.
`summary_v2` exposes anonymous counts and state for read-only accounts.

## OpenWrt packaging

`campus-qos` declares `+tc-full` to match `campus-mwan`. Keep all
`CampusWRT-CI` profiles on `tc-full` as well. The full and tiny variants
both declare `PROVIDES:=tc`, so OpenWrt's APK solver rejects images that
select both.

## Build on Linux

Use stable Rust for the workspace.
The eBPF build also requires the pinned nightly, Rust sources and `bpf-linker` 0.13.0 on PATH.
The release task replaces the packaged object. The daemon pins the ABI v3
ELF digest in the loader. Update that digest and the workflow together only
after two independent locked builds agree and the verifier accepts the result.

```sh
cargo +stable test --workspace --locked
rustup toolchain install nightly-2025-12-01 --component rust-src
cargo +stable run --locked -p xtask -- build-ebpf --release
```

To build a static x86-64 daemon, install the musl toolchain and run the following commands.

```sh
rustup target add x86_64-unknown-linux-musl --toolchain stable
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
  cargo +stable build --locked -p qos-core --release --target x86_64-unknown-linux-musl
```

## License

MIT
