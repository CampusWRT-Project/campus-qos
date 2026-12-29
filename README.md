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
* In weighted CampusMWAN mode, enter per-line rates.
  AutoRate takes precedence over MWAN scaling when enabled.
* On supported Qualcomm devices, the NSS backend shapes WAN uploads.
  Offloaded traffic contributes to aggregate statistics, but per-client
  counters can miss packets that bypass the LAN classifier.

Reload the policy with `/etc/init.d/campusqos reload`.
A device change requires a restart.
For other changes the service sends SIGHUP, which the daemon checks every 250 ms.
Check `logread -e qos-core` for apply failures and `/tmp/campus-qos/qos_stats.json` for current telemetry.

## Build on Linux

Use stable Rust for the workspace.
The eBPF build also requires the pinned nightly, Rust sources and `bpf-linker` 0.13.0 on PATH.
The release task replaces `openwrt/campus-qos/files/qos-ebpf` with the new object.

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
