"""Run in unshare -mn with the release binary and blocks, inodes,
split-blocks, split-inodes, or a numeric export interval in milliseconds.
Split cases need ucode with ubus and a sibling CampusWRT-CI checkout.
"""
import errno
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from netns import run, wait_for
from traffic import ELF, ROOT, args, policy, process

SNAP = ROOT / "qos_stats.json"
RECEIPT = ROOT / "receipt.json"
OBLIGATIONS = ROOT / "obligations.json"
ADMISSION = ROOT.parent / "campusguard" / "admission.json"
GUARD = (Path(__file__).resolve().parents[2] /
         "CampusWRT-CI/Packages/campusguard/campusguard/files/lib/campusguard")


def read(path=SNAP):
    return json.loads(path.read_text())


# KiB caps. Keep simulated peer replacements in flight together across an
# actual QoS renewal. Private filenames keep these fixtures out of live inputs.
STATE = {
    "uarf-main": 4, "uarf-pc": 4,
    "guard-lease": 64, "guard-operation": 16, "guard-budget": 4, "guard-boot": 4,
    "guard-admission": 32, "guard-mirror": 32,
}
# MWAN places its receipt and slot map beside its stats.
EXPORTS = {
    "uarf-main-stats": 32, "uarf-pc-stats": 32,
    "mwan-receipt": 4, "mwan-slots": 16, "mwan-stats": 64,
}


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000


def peer_record(path, kib, revision):
    body = json.dumps({"revision": revision, "expires_ms": now() + 10000})
    with path.open("xb") as f:
        f.write(body.encode().ljust(kib * 1024))


def fill(folder, resource, keep):
    free = os.statvfs(folder)
    if resource == "blocks":
        ballast = folder / f"ballast-{keep}"
        with ballast.open("xb") as f:
            f.write(bytes((free.f_bavail - keep) * free.f_frsize))
        return [ballast]
    assert resource == "inodes"
    paths = [folder / f"external-{keep}-{i}" for i in range(free.f_favail - keep)]
    for path in paths:
        path.touch(exist_ok=False)
    return paths


def constrain(folder, resource, caps, snap):
    unit = os.statvfs(folder).f_frsize
    blocks = sum((kib * 1024 + unit - 1) // unit for kib in caps)
    # Budget one metadata block per replacement or three spare inodes.
    keep = len(caps) + (blocks if resource == "blocks" else 3)
    previous = read(snap)["seq"]
    ballast = fill(folder, resource, keep)
    wait_for(lambda: read(snap)["seq"] > previous and read(snap).get("detail_shed"))
    state = read(snap)
    assert state["pressure"] == "normal" and not state["clients_valid"] and not state["history"]
    print(folder, "replacement blocks/inodes", blocks, len(caps), "free", keep, resource)
    return ballast


def publish_guard(*, refuse=False):
    # Isolate publication from queue/nft readiness, as in guard-fixture.uc.
    # Let Guard validate the live QoS proofs and serialize the admission itself.
    script = """
        import { record, qos_evidence, admission, publish } from './evidence.uc';
        let b = record('/tmp/campuswrt/budget.json', 4096);
        let q = qos_evidence(b);
        if (!q) die('invalid_qos_evidence');
        publish(ARGV[0], admission(b, q, true), 32768);
    """
    prior = ADMISSION.read_bytes() if refuse else None
    result = subprocess.run(["ucode", "-e", script, ADMISSION], cwd=GUARD,
                            check=False, capture_output=True, text=True, timeout=5)
    assert set(ADMISSION.parent.iterdir()) == {ADMISSION}
    if refuse:
        assert result.returncode > 0 and "publication_headroom" in result.stderr, result
        assert ADMISSION.read_bytes() == prior
        print("Guard exit", result.returncode,
              "publication_headroom, prior bytes intact, no temporary files")
    else:
        assert result.returncode == 0, result.stderr
        proof = read(ADMISSION)
        assert proof["state"] == "verified" and proof["qos_instance_id"] == read(RECEIPT)["instance_id"]
        assert proof["expires_ms"] > now()
        print("Guard admission verified through", proof["expires_ms"])


def renew_qos(snap):
    old = read(RECEIPT)
    staged = now()
    wait_for(lambda: read(RECEIPT)["verified_ms"] > staged)
    wait_for(lambda: read(snap)["monotonic_ms"] > staged)
    receipt, obligations, state = read(RECEIPT), read(OBLIGATIONS), read(snap)
    assert receipt["ready"] and receipt["operation_id"] == old["operation_id"]
    assert obligations["monotonic_ms"] > staged and obligations["expires_ms"] > now()
    assert state["detail_shed"] and not state["clients_valid"] and not state["history"]
    assert state["rates_valid"] and state["export_errors"] == 0
    print("QoS refresh ms", receipt["verified_ms"] - old["verified_ms"],
          "snapshot", snap.stat().st_size, "bytes")
    return state


def split_renewal(resource, mounts, peers, snap):
    ADMISSION.parent.mkdir()
    assert ADMISSION.parent.stat().st_dev == ROOT.stat().st_dev
    budget = ROOT.parent / "campuswrt" / "budget.json"
    budget.write_text(json.dumps({
        **read(budget.with_name("operation.json")), "instance_id": os.urandom(16).hex(),
        "ifindex": socket.if_nametoindex("brtest"), "qos": True, "ecn_policy": "qos_managed",
        "tier_mib": 512, "reserve_kib": 65536, "pressure": "normal",
    }))
    publish_guard()
    previous = read(ADMISSION)
    # Both mounts must retain Guard's floor even with every replacement staged.
    for path, kib in peers.items():
        peer_record(path.with_suffix(".new"), kib, 2)
    floor = 70 if resource == "blocks" else 16
    ballast = []
    for folder in mounts:
        ballast.extend(fill(folder, resource, floor))
        free = os.statvfs(folder)
        assert free.f_frsize == 4096 and free.f_bavail >= 70 and free.f_favail >= 16
        print(folder, "free blocks/inodes", free.f_bavail, free.f_favail)
    renew_qos(snap)
    publish_guard()
    assert read(ADMISSION)["expires_ms"] > previous["expires_ms"]
    # Refuse one unit below the floor and at the original QoS-only margin.
    for keep in (floor - 1, 59 if resource == "blocks" else 13):
        ballast.extend(fill(ROOT, resource, keep))
        free = os.statvfs(ADMISSION.parent)
        assert (free.f_bavail if resource == "blocks" else free.f_favail) == keep
        print("Guard state free", keep, resource)
        publish_guard(refuse=True)
    ADMISSION.unlink()
    budget.unlink()
    for path in ballast:
        path.unlink()
    for path in peers:
        path.with_suffix(".new").unlink()
    wait_for(lambda: read(snap)["clients_valid"])


def exhaust(mounts, resource, peers, snap):
    ballast = []
    for folder in mounts:
        ballast.extend(fill(folder, resource, 0))
        free = os.statvfs(folder)
        assert (free.f_bavail if resource == "blocks" else free.f_favail) == 0
    paths = [RECEIPT, OBLIGATIONS, snap, *peers]
    frozen = {p: p.read_bytes() for p in paths}
    for path, kib in peers.items():
        tmp = path.with_suffix(".new")
        try:
            peer_record(tmp, kib, 3)
        except OSError as exc:
            assert exc.errno == errno.ENOSPC, exc
        else:
            raise AssertionError(f"unexpected replacement space for {path}")
        finally:
            tmp.unlink(missing_ok=True)
    stats = read(snap)
    expiry = max(read(RECEIPT)["verified_ms"] + 10000, read(OBLIGATIONS)["expires_ms"],
                 stats["monotonic_ms"] + stats["valid_for_ms"],
                 *(read(p)["expires_ms"] for p in peers))
    wait_for(lambda: now() > expiry + 250)
    assert frozen == {p: p.read_bytes() for p in paths}
    assert all(not list(folder.glob(".tmp-*")) for folder in mounts)
    print("ENOSPC", len(paths), "records frozen through expiry", expiry, "now", now())
    return ballast


def pressure(resource, snap):
    wait_for(lambda: read(snap)["rates_valid"])
    assert read(snap)["clients_valid"]
    # QoS replaces its own 4 KiB receipt, 32 KiB obligations and 64 KiB stats.
    peers = {ROOT / name: kib for name, kib in STATE.items()}
    peers.update({snap.parent / name: kib for name, kib in EXPORTS.items()})
    mounts = {ROOT: [4, 32, *STATE.values()]}
    mounts.setdefault(snap.parent, []).extend([64, *EXPORTS.values()])
    assert len({p.stat().st_dev for p in mounts}) == len(mounts)
    foreign = [folder / "other-writer" for folder in mounts]
    for path in foreign:
        path.write_bytes(b"foreign")
    for path, kib in peers.items():
        peer_record(path, kib, 1)

    # In split mode prove that either mount alone can cause shedding.
    if len(mounts) == 2:
        split_renewal(resource, mounts, peers, snap)
        for path in constrain(ROOT, resource, mounts[ROOT], snap):
            path.unlink()
        wait_for(lambda: read(snap)["clients_valid"])
    ballast = []
    for folder in reversed(mounts):
        ballast.extend(constrain(folder, resource, mounts[folder], snap))

    for path, kib in peers.items():
        peer_record(path.with_suffix(".new"), kib, 2)
    state = renew_qos(snap)
    for path in peers:
        assert read(path)["revision"] == 1
        path.with_suffix(".new").replace(path)
        assert read(path)["revision"] == 2 and read(path)["expires_ms"] > now()
    print(resource, len(mounts), "mounts,", len(peers), "concurrent peer replacements")
    ballast.extend(exhaust(mounts, resource, peers, snap))
    released = now()
    for path in ballast:
        path.unlink()
    wait_for(lambda: read(RECEIPT)["verified_ms"] > released)
    wait_for(lambda: read(snap)["clients_valid"] and read(snap)["rates_valid"])
    assert read(RECEIPT)["ready"] and read(OBLIGATIONS)["monotonic_ms"] > released
    assert read(snap)["export_errors"] > state["export_errors"]
    assert all(p.read_bytes() == b"foreign" for p in foreign)
    print(resource, "fresh proof, detail and rates recovered, foreign files preserved")


def clock(period):
    # Skip baseline and both warm-up intervals. Poll until a full 60-point
    # sample window is exported, independent of the publication frequency.
    deadline = time.monotonic() + 88
    previous = {}
    while time.monotonic() < deadline:
        s = read()
        sample = s["observation_id"]
        fields = (s["interval_end_ms"], s["interval_start_ms"], s["global"]["tx_pps"],
                  s["global"]["dl_bps"], s["history"])
        assert fields == previous.setdefault(sample, fields)
        assert s["monotonic_ms"] == s["interval_end_ms"] <= s["published_ms"]
        assert s["valid_for_ms"] == 5000 and s["export_interval_ms"] == period
        hist = s["history"]
        if len(hist) == 60 and all(p[0] is not None for p in hist):
            ends = [p[5] for p in hist]
            assert len(set(ends)) == 60 and ends == sorted(ends) and ends[-1] == s["interval_end_ms"]
            assert s["history_span_ms"] == ends[-1] - ends[0]
            assert 58000 < s["history_span_ms"] < 60000
            assert all(p[0] == p[1] == 0 for p in hist)
            print(period, "ms: seq", s["seq"], "id", sample, "points", len(ends),
                  "span ms", s["history_span_ms"], "expiry ms", s["valid_for_ms"])
            return
        time.sleep(.07)
    raise AssertionError("no complete observation ring")


def main(binary, mode):
    for kind in ("net", "mnt"):
        assert os.readlink("/proc/self/ns/" + kind) != os.readlink("/proc/1/ns/" + kind)
    os.umask(0o077)
    run("mount", "-t", "sysfs", "sys", "/sys")
    run("mount", "-t", "tmpfs", "-o", "size=2M,nr_inodes=128", "tmpfs", "/tmp")
    ROOT.mkdir()
    run("ip", "link", "add", "spare", "type", "dummy")
    run("ip", "link", "add", "brtest", "type", "dummy")
    run("ip", "link", "set", "brtest", "up")
    request = policy("ul_mbps=10\n")
    if not mode.isdigit():
        # Give the live receipt a Guard-verifiable operation and generations.
        plan = ROOT.parent / "campuswrt" / "operation.json"
        plan.parent.mkdir()
        with open("/proc/sys/kernel/random/boot_id") as boot:
            plan.write_text(json.dumps({
                "schema_version": 1, "boot_id": boot.read().strip(), "request_id": request,
                "operation_id": os.urandom(16).hex(), "desired_generation": 1,
                "owner_generation": 1, "topology_generation": 1,
            }))
    period = int(mode) if mode.isdigit() else 1000
    snap = SNAP
    if mode.startswith("split-"):
        folder = ROOT.parent / "qos-exports"
        folder.mkdir()
        run("mount", "-t", "tmpfs", "-o", "mode=0700,size=2M,nr_inodes=128", "tmpfs", folder)
        snap = folder / SNAP.name
    with process(*args(binary, ELF)[:-1], str(period), "--stats-file", snap):
        wait_for(snap.exists)
        if mode.isdigit():
            clock(period)
        else:
            pressure(mode.removeprefix("split-"), snap)


if __name__ == "__main__":
    main(*sys.argv[1:])
