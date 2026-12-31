"""Run with sudo unshare -mn --propagation private python3 tests/netns.py ./daemon [baseline]."""

import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path


def run(*argv):
    return subprocess.check_output(argv, text=True, timeout=5)


def bpf(*args):
    return json.loads(run("bpftool", "-j", *args))


def wait_for(check):
    for _ in range(140):
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("timed out waiting for " + check.__name__)


def owned(pid, field):
    rows = [p.read_text() for p in Path(f"/proc/{pid}/fdinfo").glob("*")]
    return {int(i) for row in rows for i in re.findall(rf"^{field}:\s+(\d+)$", row, re.MULTILINE)}


def hooks(direction, index):
    current = [r for r in bpf("link", "show") if r.get("devname") == "brtest"
               and r.get("attach_type") == "tcx_" + direction]
    assert int(Path("/sys/class/net/brtest/ifindex").read_text()) == index
    assert all(r["ifindex"] == index for r in current), current
    assert len(current) <= 1, ("duplicate TCX links", current)
    return [r["id"] for r in current]


def observe_detach(daemon, direction, index, old, baseline):
    deadline = time.monotonic() + (2.2 if baseline else 8)
    while True:
        current = hooks(direction, index)
        assert daemon.poll() is None, ("daemon exited", daemon.returncode)
        if baseline:
            assert not current, ("unexpected recovery", direction, current)
        elif current and current[0] != old and current[0] in owned(daemon.pid, "link_id"):
            return current
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if baseline:
                return current
            raise AssertionError(("no owned replacement", direction, index, old, current))
        time.sleep(min(0.05, remaining))


def probe(daemon, folder, baseline):
    pid = daemon.pid
    wait_for(lambda: (folder / "qos_stats.json").exists())
    index = int(Path("/sys/class/net/brtest/ifindex").read_text())
    for direction in ("ingress", "egress"):
        old, = hooks(direction, index)
        assert old in owned(pid, "link_id")
        run("bpftool", "link", "detach", "id", str(old))
        current = observe_detach(daemon, direction, index, old, baseline)
        print(direction, "before", old, "after", current, "ifindex", index)
    if baseline:
        return
    for name, limit in [("receipt", 4096), ("obligations", 32768), ("qos_stats", 65536)]:
        f = folder / (name + ".json")
        m = f.stat()
        assert m.st_uid == 0 and stat.S_IMODE(m.st_mode) == 0o600 and m.st_size <= limit
        record = json.loads(f.read_text())
        print(name, m.st_size, "bytes", oct(stat.S_IMODE(m.st_mode)), record["schema_version"])
        if name == "receipt":
            assert record["ready"] and all(record["checks"].values())
        if name == "qos_stats":
            assert record["config"]["dl_rate_bps"] == 1543750 and record["schema_version"] == 2
            assert record["directions"]["up"]["media"]["coverage_state"] == "unknown"
            assert record["abi_version"] == 3 and not record["low_rate_floor_active"]
            print("sample", record["coverage_state"], record["global"]["dl_bps"], record["reason"])

    def receipt():
        return json.loads((folder / "receipt.json").read_text())

    ids = owned(pid, "map_id")
    maps = {m["name"]: str(m["id"]) for m in bpf("map", "show") if m["id"] in ids}
    def active():
        selector, = bpf("map", "dump", "id", maps["POLICY_SELECTOR"])
        raw = bytes(int(x, 16) for x in selector["value"])
        return int.from_bytes(raw[:4], "little"), int.from_bytes(raw[4:], "little")

    # FLOW_CAP directions and media_generation live in the same scalar snapshot.
    for name, offset in [("GLOBAL_CFG", 0), ("CLIENT_POLICY", 0), ("PORT_POLICY", 0),
                         ("GLOBAL_CFG", 48), ("GLOBAL_CFG", 56), ("GLOBAL_CFG", 64)]:
        generation, bank = active()
        target = maps[f"{name}_{bank}"]
        before = bpf("map", "dump", "id", target)
        key = before[0]["key"]
        if name in ("CLIENT_POLICY", "PORT_POLICY"):
            run("bpftool", "map", "delete", "id", target, "key", *key)
        else:
            value = before[0]["value"].copy()
            value[offset] = str(int(value[offset], 16) ^ 1)
            run("bpftool", "map", "update", "id", target, "key", *key, "value", *value)
        previous = receipt()["desired_generation"]
        os.kill(pid, 1)
        wait_for(lambda prior=previous: receipt()["desired_generation"] > prior
                 and receipt()["phase"] == "failed")
        assert receipt()["applied_generation"] == 1 and not receipt()["ready"]
        wait_for(lambda prior=generation: active()[0] > prior)
        assert active()[1] != bank
        assert bpf("map", "dump", "id", maps[f"{name}_{active()[1]}"]) == before
        print(name, offset, "detected and restored through verified bank switch")
    policy = folder / "policy.conf"
    policy.write_text(policy.read_text().replace("a" * 32, "b" * 32))
    os.kill(pid, 1)
    wait_for(lambda: receipt()["ready"])
    r = receipt()
    assert r["request_id"] == "b" * 32 and r["applied_generation"] == r["desired_generation"] > 1
    print("reapplied generation", r["applied_generation"])
    integration(pid, folder, policy)


def integration(pid, folder, policy):
    def stats():
        return json.loads((folder / "qos_stats.json").read_text())

    def publish(path, data):
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        tmp.replace(path)

    def next_tick():
        seq = stats()["seq"]
        wait_for(lambda: stats()["seq"] > seq)
        return stats()

    root = folder.parent / "campus-mwan"
    root.mkdir(mode=0o700)
    boot = stats()["boot_id"]
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000
    common = {"boot_id": boot, "instance_id": "e" * 32, "role": "main", "operation_id": "f" * 32,
              "applied_generation": 101, "owner_generation": 5, "topology_generation": 10}
    publish(root / "receipt.json", dict(common, schema_version=1, owner="campus-mwan",
                                       phase="applied", ready=True))
    wans = [{"slot": i, "line_id": str(i), "ifindex": 10+i, "path_epoch": 2, "dev": f"wan{i}",
             "enabled": True, "up": True, "route_ready": True, "accept_new": True, "retain_existing": True,
             "maturity": "mature", "group_id": i//2, "counter_id": i,
             "dl_Bps": 125000*d, "ul_Bps": 125000*u}
            for i, (d, u) in enumerate([(100, 10), (100, 10), (30, 5)])]
    snapshot = dict(common, schema_version=2, producer="campus-mwan", instance_start_ms=now-1000,
                    monotonic_ms=now, published_ms=now, seq=1, interval_ms=1000, valid_for_ms=10000,
                    enabled=True, mode="weighted", validity={"topology": True, "capacity": True},
                    wans=wans, groups=[{"group_id": i, "dl_Bps": d*125000, "ul_Bps": u*125000}
                                       for i, (d, u) in enumerate([(100, 10), (30, 5)])])
    snapshot["global"] = {"healthy_wans": 3, "configured_wans": 3}
    publish(root / "mwan_stats.json", snapshot)
    policy.write_text("request_id=" + "c"*32 + "\nmwan_sync=1\ndl_mbps=100\nul_mbps=10\n")
    os.kill(pid, 1)
    wait_for(lambda: stats()["accepted_request"] == "c"*32)
    s = stats()
    assert s["mwan_applied_generation"] == 101 and s["sync_reason"] == "ok"
    assert s["config"]["dl_rate_bps"] == 16250000 and s["config"]["ul_rate_bps"] == 1875000
    (root / "mwan_stats.json").unlink()
    for expected in ["holding", "holding", "missing"]:
        s = next_tick()
        assert s["sync_reason"] == expected, s["sync_reason"]
        assert not s["rates_valid"] and s["global"]["ul_bps"] is None and not s["history"]
        assert s["config"]["dl_rate_bps"] == (12500000 if expected == "missing" else 16250000)
        print("MWAN", expected, s["config"]["dl_rate_bps"], "B/s; upstream sample null")
    root = folder.parent / "campuswrt"
    root.mkdir(mode=0o700)
    budget = {"schema_version": 1, "boot_id": boot, "tier_mib": 256, "reserve_kib": 32768, "pressure": "critical"}
    publish(root / "budget.json", budget)
    s = next_tick()
    assert s["pressure"] == "critical" and not s["clients_valid"]
    policy.write_text("request_id=" + "d"*32 + "\nmwan_sync=0\ndl_mbps=25\nul_mbps=2\n")
    os.kill(pid, 1)
    s = next_tick()
    assert s["accepted_request"] == "c"*32 and s["config"]["dl_rate_bps"] == 12500000
    budget["pressure"] = "normal"
    publish(root / "budget.json", budget)
    for i in range(10):
        s = next_tick()
        assert s["pressure"] == ("recovering" if i < 9 else "normal")
    assert s["accepted_request"] == "d"*32 and s["config"]["dl_rate_bps"] == 3125000
    print("critical preserved cap 12500000 B/s, deferred reload applied after 10 good ticks")

    # The Guard counter may be behind the existing standalone counter.
    operation = {"schema_version": 1, "boot_id": boot, "request_id": "1"*32, "operation_id": "2"*32,
                 "base_generation": 0, "desired_generation": 1, "owner_generation": 0, "topology_generation": 0}
    publish(root / "operation.json", operation)
    for _ in range(2):
        header = run(sys.argv[1], "--policy-identity")
        policy.write_text(header + "mwan_sync=0\n")
        identity = dict(line.split("=", 1) for line in header.splitlines())
        token = identity["reload_id"]
        check = [sys.argv[1], "--check-receipt", policy, token]
        assert subprocess.run(check, timeout=5, check=False).returncode == 1, "old receipt accepted"
        os.kill(pid, 1)
        wait_for(lambda cmd=check: subprocess.run(cmd, timeout=5, check=False).returncode == 0)
        receipt = json.loads((folder / "receipt.json").read_text())
        assert all(receipt[k] == v for k, v in operation.items())
        assert receipt["reload_id"] == token and receipt["applied_generation"] == 1
        wait_for(lambda expected=token: stats().get("reload_id") == expected)
    print("managed generation 1, zero owner/topology, same-operation reload rejects stale receipt")

    guard = folder.parent / "campusguard"
    guard.mkdir(mode=0o700)
    claim = {"decision": "cpu_required", "state": "verified", "ecn_policy": "qos_managed",
             "effective_ecn_owner": "campus-qos", "clear_ecn_effective": False, "conflict": False}
    index = int(Path("/sys/class/net/brtest/ifindex").read_text())
    scopes = [dict(claim, ifindex=index, family=family, direction=direction, backend="cpu",
                   rules_generation=operation["desired_generation"], path_epoch=operation["topology_generation"])
              for family in (4, 6) for direction in ("up", "down")]
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000
    admission = dict(operation, **claim, scopes=scopes, qos_instance_id=receipt["instance_id"],
                     monotonic_ms=now, expires_ms=now+10000)
    publish(guard / "admission.json", admission)
    wait_for(lambda: stats()["ecn_policy"] == "qos_managed")
    s = stats()
    assert s["effective_ecn_owner"] == "campus-qos" and s["clear_ecn_effective"] is False
    assert s["counter_source"] == "tc" and s["operation_id"] == operation["operation_id"]
    publish(guard / "admission.json", dict(admission, state="uncertain"))
    wait_for(lambda: stats()["ecn_policy"] == "unknown")
    s = stats()
    assert s["effective_ecn_owner"] == "unknown" and s["clear_ecn_effective"] is None
    print("verified admission exported campus-qos/false, uncertain exported unknown/null")



def main():
    for ns in ("net", "mnt"):
        if os.readlink("/proc/self/ns/" + ns) == os.readlink("/proc/1/ns/" + ns):
            sys.exit("isolated network and mount namespaces required")
    run("mount", "-t", "sysfs", "sys", "/sys")
    if scratch := os.environ.get("QOS_TEST_TMP"):
        run("mount", "--bind", scratch, "/tmp")
    else:
        run("mount", "-t", "tmpfs", "-o", "mode=1777", "tmpfs", "/tmp")
    os.umask(0o077)
    folder = Path("/tmp/campus-qos")
    folder.mkdir(mode=0o700)
    # bpftool link show walks system-wide TCX IDs, resolving ifindices
    # against the caller's namespace. Keep duplicate-hook detection intact
    # when another isolated daemon also owns the usual ifindex 2.
    run("ip", "link", "add", "name", "brtest", "index", str(10000 + os.getpid()), "type", "dummy")
    run("ip", "link", "set", "brtest", "up")
    print(os.uname().release, run("grep", "CapEff", "/proc/self/status"))
    policy = folder / "policy.conf"
    policy.write_text("request_id=" + "a" * 32 + "\nmwan_sync=0\ndl_mbps=12.350\nul_mbps=0.5\n"
                      "game_ports=udp:53\nclient 192.0.2.10 1 0 gaming\n")
    with subprocess.Popen([sys.argv[1], "--iface", "brtest", "--policy", policy,
                           "--ebpf", "openwrt/campus-qos/files/qos-ebpf", "--no-tuner"]) as daemon:
        try:
            probe(daemon, folder, "baseline" in sys.argv)
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)


if __name__ == "__main__":
    main()
