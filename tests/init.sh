#!/bin/sh
# Isolated BusyBox test of the same renderer used by procd.
set -eu
QOS_BIN="$1"
QOS_DIR="$(mktemp -d)"
trap 'rm -f "$QOS_DIR"/policy.* "$QOS_DIR"/functions "$QOS_DIR"/calls; rmdir "$QOS_DIR"' EXIT
QOS_POLICY="$QOS_DIR/policy.conf"
sed -n '/^_is_valid_ipv4()/,$p' openwrt/campus-qos/files/campusqos.init > "$QOS_DIR/functions"
. "$QOS_DIR/functions"
network_flush_cache() { :; }
network_get_device() { device=br-test; }
network_get_ipaddrs() { lan_ip=192.0.2.1; }
network_get_subnet() { subnet=192.0.2.0/24; }
_prepare_qos_dir() { :; }
_qos_bridger_sync() { echo changed >> "$QOS_DIR/calls"; }
uci() { echo changed >> "$QOS_DIR/calls"; }
config_foreach() {
	_write_client_rule a
	if [ "$duplicate" = yes ]; then _write_client_rule b; fi
	return 0
}
config_get() {
	case "$3" in
		dl_mbps) dl_mbps="$rate" ;;
		ip) ip='192.0.2.2' ;;
		game_ports) game_ports="$ports" ;;
		reflectors) reflectors='' ;;
		*) export "$1=$4" ;;
	esac
}
duplicate=no
ports='udp:22,100-120'
rate=12.350
qos_generate_policy br-test
grep -q '^mwan_sync=1$' "$QOS_POLICY"
grep -q '^dl_mbps=12.350$' "$QOS_POLICY"
before="$(cksum "$QOS_POLICY")"
reject() {
	if qos_generate_policy br-test; then exit 1; fi
	[ "$before" = "$(cksum "$QOS_POLICY")" ]
	[ ! -e "$QOS_DIR/calls" ]
}
for rate in 0.000001 NaN bad -1; do reject; done
rate=0.000008
duplicate=yes
reject
duplicate=no
ports='1-129'
reject
echo 'init default sync=1, six invalid candidates preserved policy, bridge and UCI writes=0'
