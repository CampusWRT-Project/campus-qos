"""Pass the daemon for ICMP/netem, or add 200 or 1000 for live MWAN cadence."""
import json
import sys
import time
from pathlib import Path

import traffic
from netns import run, wait_for

MWAN = Path("/tmp/campus-mwan")


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000


def publish(name, row):
    tmp = MWAN / "temp"
    tmp.write_text(json.dumps(row))
    tmp.replace(MWAN / name)


def receipt(snapshot):
    keys = ("boot_id", "instance_id", "operation_id", "role", "applied_generation",
            "topology_generation", "owner_generation")
    common = {k: snapshot[k] for k in keys}
    publish("receipt.json", dict(common, schema_version=1, owner="campus-mwan",
                                 ready=True, phase="applied"))


def fixture(interval):
    MWAN.mkdir()
    for dev in ("wan0", "wan1"):
        run("ip", "link", "add", dev, "type", "dummy")
        run("ip", "link", "set", dev, "up")
    common = {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "instance_id": "a" * 32, "operation_id": "c" * 32, "role": "main",
        "applied_generation": 1, "topology_generation": 1, "owner_generation": 1,
    }
    receipt(common)
    wans = [{
        "slot": i, "line_id": f"w{i}", "dev": f"wan{i}", "path_epoch": 10 + i, "enabled": True,
        "ifindex": int(Path(f"/sys/class/net/wan{i}/ifindex").read_text()),
        "up": True, "route_ready": True, "accept_new": True, "retain_existing": True,
        "maturity": "mature", "group_id": 0, "counter_id": i, "dl_Bps": 10000000, "ul_Bps": 1000000,
    } for i in (0, 1)]
    snapshot = dict(common, schema_version=2, producer="campus-mwan", instance_start_ms=now()-50,
                    interval_ms=interval, valid_for_ms=10000, enabled=True, mode="failover",
                    validity={"topology": True, "capacity": True}, wans=wans,
                    groups=[{"group_id": 0, "dl_Bps": 10000000, "ul_Bps": 1000000}])
    snapshot["global"] = {"healthy_wans": 2, "configured_wans": 2}
    return snapshot


def select(snapshot, seq, slot):
    local = {k: snapshot["wans"][slot][k] for k in ("slot", "path_epoch", "ifindex")}
    t = now()
    publish("mwan_stats.json", dict(snapshot, seq=seq, selected_slot=slot, local_out=local,
                                    monotonic_ms=t, published_ms=t))


def cadence(_peer, _senders):
    period = int(sys.argv[2])
    snapshot = fixture(period)
    traffic.POLICY.write_text(traffic.BASE.replace("mwan_sync=0", "mwan_sync=1") + "ul_mbps=10\n")
    seq, slot, previous = 1, 0, None
    select(snapshot, seq, slot)
    due = now() + period

    def observe():
        nonlocal seq, due, previous
        deadline = now() + 3000
        while now() < deadline:
            if now() >= due:
                seq += 1
                select(snapshot, seq, slot)
                due += period
            row = traffic.stats()
            current = row["observation_id"]
            if current != previous:
                assert previous is None or current == previous + 1, (previous, current)
                previous = current
                return row
            time.sleep(.01)
        raise AssertionError("no new controller observation")

    def warmup():
        for _ in range(7):
            row = observe()
            if row["rates_valid"]:
                return
        raise AssertionError(("no valid rates", row["reason"]))

    def reset(event, epoch):
        for _ in range(3):
            row = observe()
            if row["reason"] == "stale_topology":
                break
        assert row["reason"] == "stale_topology" and not row["rates_valid"], event
        assert row["sync_reason"] == "ok", (event, row["sync_reason"])
        assert row["directions"]["up"]["path_epoch"] == epoch, event
        baseline = observe()
        assert baseline["reason"] == "baseline" and not baseline["rates_valid"], (
            event, baseline["reason"], baseline["mwan_age_ms"])
        warmup()
        print(period, "ms", event, "stale_topology -> baseline -> valid", flush=True)

    with traffic.process(*traffic.args(sys.argv[1], traffic.ELF)):
        wait_for(lambda: (traffic.ROOT / "qos_stats.json").exists())
        # Use a settled controller boundary, independent of attachment time.
        # Keep the producer a quarter tick ahead of each read so the skipped
        # tick tests the timestamp jump, not an already overdue duplicate.
        observe()
        due = observe()["interval_end_ms"] + 3 * period // 4
        warmup()
        start = seq
        rows = [observe() for _ in range(10)]
        stale = sum(s["reason"] == "stale_topology" for s in rows)
        valid = sum(s["rates_valid"] for s in rows)
        print(period, "ms", seq - start, "publications,", valid, "/ 10 valid,",
              stale, "stale_topology, ages", [s["mwan_age_ms"] for s in rows], flush=True)
        assert valid == 10 and stale == 0, [s["reason"] for s in rows]
        assert abs(seq - start - 10000 // period) <= 1
        assert all(s["sync_reason"] == "ok" and s["counter_source"] == "tc" for s in rows)
        due += period  # Lose one producer tick without advancing its sequence.
        reset("missed tick", 10)
        snapshot["topology_generation"] += 1
        receipt(snapshot)
        reset("topology", 10)
        slot = 1
        reset("path", 11)


def exercise(peer, _):
    snapshot = fixture(5000)

    def delay(micros):
        run("tc", "qdisc", "replace", "dev", "lo", "root", "netem", "delay", f"{micros}us")

    def steady(epoch, base):
        def ready():
            s = traffic.stats()
            return (s["rates_valid"] and s["directions"]["up"]["path_epoch"] == epoch
                    and s["latency"]["samples"] >= 4)
        wait_for(ready)
        s = traffic.stats()
        print(epoch, "RTT", s["latency"], "load", s["global"]["ul_bps"], flush=True)
        assert s["autorate"]["adjustments"] == 0
        assert abs(s["latency"]["base_ms"] - base) < 12
        assert s["global"]["ul_bps"] > 125000
    traffic.POLICY.write_text(traffic.BASE.replace("mwan_sync=0", "mwan_sync=1")
                              + "autorate=1\nul_min_mbps=2\nul_max_mbps=6\nreflectors=127.0.0.1\n")
    delay(2500)
    select(snapshot, 1, 0)
    with traffic.process(*traffic.args(sys.argv[1], traffic.ELF)), traffic.process(
            *peer, "python3", "-c", traffic.SENDER, "45000", "900", traffic.CLIENT):
        wait_for(lambda: (traffic.ROOT / "qos_stats.json").exists())
        steady(10, 5)
        delay(22500)
        select(snapshot, 2, 1)
        steady(11, 45)
        delay(2500)
        select(snapshot, 3, 0)
        due = now() + snapshot["interval_ms"]
        steady(10, 5)
        start = traffic.stats()
        delay(22500)
        seq = 3

        def adjusted():
            nonlocal due, seq
            if now() >= due:
                seq += 1
                select(snapshot, seq, 0)
                due += snapshot["interval_ms"]
            return traffic.stats()["autorate"]["adjustments"] > 0

        wait_for(adjusted)
        cut = traffic.stats()
        assert not cut["converged"] and not cut["directions"]["up"]["actuator_verified"]
        assert cut["rate_revision"] > cut["observation_revision"]
        assert cut["config"]["ul_rate_bps"] < start["config"]["ul_rate_bps"]
        wait_for(lambda: traffic.stats()["observation_id"] > cut["observation_id"])
        mixed = traffic.stats()
        assert mixed["start_revision"] != mixed["observation_revision"]
        assert not mixed["converged"] and not mixed["rates_valid"]
        print("cut", cut["config"]["ul_rate_bps"], "mixed", mixed["start_revision"],
              mixed["observation_revision"], "no premature convergence, operation unchanged")
        assert start["operation_id"] == mixed["operation_id"]


if __name__ == "__main__":
    traffic.main(cadence if len(sys.argv) > 2 else exercise)
