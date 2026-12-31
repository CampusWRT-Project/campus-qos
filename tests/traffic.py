"""Run under unshare -mn --propagation private, with a fresh QOS_TEST_TMP.
Arguments are the new daemon, v2 daemon and v2 object. No named namespace or
pinned BPF object is created. The test needs iperf3, iproute2 and bpftool.
"""
import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from netns import bpf, owned, run, wait_for

ROOT = Path("/tmp/campus-qos")
POLICY = ROOT / "policy.conf"
MEDIA = Path("/tmp/campusguard/media-v1.json")
ELF = "openwrt/campus-qos/files/qos-ebpf"
DEST = "203.0.113.10"
CLIENT = "10.0.0.2"
BASE = ("mwan_sync=0\nnss_qdisc=0\nlan_ip=10.0.0.1\nlan_mask=255.255.252.0\n"
        "game_prio=1\ngame_reserve_pct=15\necn=1\n")
CAP = "ul_mbps=0.50\n"


def stats():
    return json.loads((ROOT / "qos_stats.json").read_text())


def reasons():
    return stats()["directions"]["up"]["reasons"]


def policy(text):
    request = os.urandom(16).hex()
    POLICY.write_text("request_id=" + request + "\n" + BASE + text)
    return request


def reload(daemon, text):
    request = policy(text)
    daemon.send_signal(signal.SIGHUP)
    wait_for(lambda: stats()["accepted_request"] == request)


@contextmanager
def process(*cmd):
    with subprocess.Popen(cmd, stdout=subprocess.DEVNULL) as child:
        try:
            yield child
        finally:
            child.terminate()
            child.wait(timeout=10)


def args(binary, obj):
    return [binary, "--ebpf", obj, "--iface", "brtest", "--policy", POLICY,
            "--no-tuner", "--stats-interval-ms", "250"]


# A UDP background stream on a dedicated socket keeps the game window open.
# The churn mode uses 513 actual addresses, without synthetic BPF map writes.
SENDER = """
import socket, sys, time
sockets=[]
for addr in sys.argv[3:]:
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind((addr, 41000))
    sockets.append(s)
while True:
    for i, s in enumerate(sockets):
        if i % 64 == 63:
            time.sleep(0.0005)
        s.sendto(bytes(int(sys.argv[2])), ("203.0.113.10",int(sys.argv[1])))
    time.sleep(0.05 if len(sockets)>1 else 0.004)
"""


def iperf(peer, expected, seconds):
    # UDP payload excludes Ethernet + IP + UDP, which TC charges per packet.
    out = subprocess.run([*peer, "iperf3", "-c", DEST, "-B", CLIENT, "-p", "42555",
                                   "--cport", "44000", "-u", "-b", "12M", "-l", "900",
                                   "-t", str(seconds), "-J", "--tos", "2"],
                                  check=True, timeout=seconds + 15, text=True, stdout=subprocess.PIPE).stdout
    result = json.loads(out)
    assert "error" not in result, result.get("error")
    received = result["end"]["sum_received"]
    payload = received["bytes"] / received["seconds"]
    accounted = payload * (900 + 42) / 900
    print("iperf3 UDP", received["bytes"], "bytes", round(received["seconds"], 3),
          "seconds", round(payload, 1), "payload B/s", round(accounted, 1),
          "TC B/s, target", expected)
    assert expected * 0.92 < accounted < expected * 1.025
    return accounted


def media(daemon, peer):
    reload(daemon, CAP)
    def publish(seq, entries, lifetime=5000):
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
        s = stats()
        rows = [{"family": 4, "address": ip, "expires_ms": now+lifetime} for ip in entries]
        data = {"schema_version": 1, "boot_id": s["boot_id"], "instance_id": "a"*32,
                "seq": seq, "owner_generation": s["owner_generation"],
                "applied_generation": s["applied_generation"], "media_generation": seq,
                "lan_ifindex": s["ifindex"], "monotonic_ms": now, "expires_ms": now+6000,
                "complete": True, "entries": rows}
        tmp = MEDIA.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        tmp.replace(MEDIA)

    def stopped():
        before = stats()
        hits = before["directions"]["up"]["reasons"]["media_mirror_hits"]
        wait_for(lambda: stats()["seq"] >= before["seq"]+4)
        assert reasons()["media_mirror_hits"] == hits
        assert stats()["global"]["tx_bytes"] > before["global"]["tx_bytes"]
        return hits

    with process(*peer, "python3", "-c", SENDER, "45000", "900", CLIENT):
        publish(1, [DEST], 2400)
        wait_for(lambda: stats()["media_generation"] == 1 and reasons()["media_mirror_hits"] > 0)
        assert reasons()["media_admitted_bytes"] > 0
        wait_for(lambda: reasons()["media_mirror_expired"] > 0)
        expired = stopped()
        publish(2, [DEST])
        wait_for(lambda: stats()["media_generation"] == 2 and reasons()["media_mirror_hits"] > expired)
        publish(3, [])
        wait_for(lambda: stats()["media_generation"] == 3)
        revoked = stopped()
        assert reasons()["media_flag_hits"] == 0
        print("mirror stopped at expiry", expired, "and revocation", revoked,
              "expired lookups", reasons()["media_mirror_expired"],
              "admitted media bytes", reasons()["media_admitted_bytes"])


def exercise(peer, senders):
    new, old, v2 = sys.argv[1:]
    policy(CAP)
    bad = subprocess.run(args(new, v2), capture_output=True, text=True, timeout=10, check=False)
    assert bad.returncode != 0 and "ABI v3 SHA-256 mismatch" in bad.stderr, bad.stderr
    print("v2 rejected by v3 loader")
    for binary, obj, expected in [(old, v2, 125000), (new, ELF, 53125)]:
        policy(CAP)
        with process(*args(binary, obj)) as daemon:
            wait_for(lambda: (ROOT / "qos_stats.json").exists() and stats()["pid"] == daemon.pid)
            links = owned(daemon.pid, "link_id")
            assert len(links) == 2, links
            print("TCX links", sorted(links))
            with process(*peer, "python3", "-c", SENDER, "7500", "60", CLIENT):
                wait_for(lambda: stats()["config"]["game_active"])
                assert stats()["config"]["eff_ul_bps"] == expected
                iperf(peer, expected, 30)
                assert stats()["config"]["game_active"]
            if binary == old:
                continue
            counters = reasons()
            print("CE", counters["ce_marked"], "non-ECT", counters["ce_non_ect"],
                  "helper errors", counters["ce_helper_err"], "checksum drops", counters["csum_repair_drop"])
            assert counters["ce_marked"] > 0 and counters["csum_repair_drop"] == 0
            reload(daemon, "client 10.0.0.2 0 50 normal\n")
            ids = owned(daemon.pid, "map_id")
            maps = {m["name"]: m for m in bpf("map", "show") if m["id"] in ids}
            assert maps["LIMIT_CLOCK"]["type"] == "hash" and maps["LIMIT_CLOCK"]["max_entries"] == 256
            assert maps["CLIENT_STATE"]["type"] == "lru_hash" and maps["CLIENT_STATE"]["max_entries"] == 512
            # Verify every source at the receiver. A kernel LRU evicts in
            # batches and need not be precisely full at the instant of a dump.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                receiver.bind((DEST, 53))
                receiver.settimeout(2)
                with process(*peer, "python3", "-c", SENDER, "53", "60", *senders) as churn:
                    seen = set()
                    deadline = time.monotonic()+4
                    while len(seen) < len(senders) and time.monotonic() < deadline:
                        seen.add(receiver.recvfrom(128)[1][0])
                    assert seen == set(senders), len(seen)
                    iperf(peer, 50000, 10)
                    assert churn.poll() is None
            rows = bpf("map", "dump", "id", str(maps["CLIENT_STATE"]["id"]))
            clocks = bpf("map", "dump", "id", str(maps["LIMIT_CLOCK"]["id"]))
            print("churn", len(senders), "observed", len(rows), "protected clocks", len(clocks))
            assert 0 < len(rows) <= 512 < len(seen) and len(clocks) == 1
            assert int.from_bytes(bytes(int(x, 16) for x in clocks[0]["value"][8:]), "little") > 0
            assert reasons()["missing_limit_clock"] == 0
            # Refresh the verify interval, then delete only this daemon's map key.
            reload(daemon, "client 10.0.0.2 0 50 normal\n")
            run("bpftool", "map", "delete", "id", str(maps["LIMIT_CLOCK"]["id"]),
                "key", *clocks[0]["key"])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                receiver.bind((DEST, 45000))
                with process(*peer, "python3", "-c", SENDER, "45000", "900", CLIENT):
                    wait_for(lambda: reasons()["missing_limit_clock"] > 0)
                    receiver.setblocking(False)
                    try:
                        receiver.recv(2048)
                    except BlockingIOError:
                        print("missing clock rejected", reasons()["missing_limit_clock"], "received 0")
                    else:
                        raise AssertionError("mandatory clock missing but packet forwarded")
            media(daemon, peer)


def main(runner=exercise, lifetime=240):
    for ns in ("net", "mnt"):
        assert os.readlink("/proc/self/ns/" + ns) != os.readlink("/proc/1/ns/" + ns)
    os.umask(0o077)
    run("mount", "-t", "sysfs", "sys", "/sys")
    run("mount", "--bind", os.environ["QOS_TEST_TMP"], "/tmp")
    ROOT.mkdir()
    MEDIA.parent.mkdir()
    run("ip", "link", "set", "lo", "up")
    run("ip", "addr", "add", DEST+"/32", "dev", "lo")
    run("ip", "link", "add", "brtest", "type", "veth", "peer", "name", "client")
    run("ip", "addr", "add", "10.0.0.1/22", "dev", "brtest")
    run("ip", "link", "set", "brtest", "up")
    with process("unshare", "-n", "sleep", str(lifetime)) as child:
        wait_for(lambda: os.readlink(f"/proc/{child.pid}/ns/net") != os.readlink("/proc/self/ns/net"))
        peer = ["nsenter", "-t", str(child.pid), "-n"]
        run("ip", "link", "set", "client", "netns", str(child.pid))
        run(*peer, "ip", "addr", "add", CLIENT+"/22", "dev", "client")
        run(*peer, "ip", "link", "set", "client", "up")
        run(*peer, "ip", "route", "add", "default", "via", "10.0.0.1")
        senders = [str(ipaddress.IPv4Address("10.0.0.3")+n) for n in range(513)]
        subprocess.run([*peer, "ip", "-batch", "-"], check=True, text=True,
                       input="".join(f"addr add {ip}/32 dev client\n" for ip in senders))
        with process("iperf3", "-s", "-B", DEST, "-p", "42555"):
            runner(peer, senders)


if __name__ == "__main__":
    main()
