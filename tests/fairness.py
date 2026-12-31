"""Paired host test in the same isolated topology as traffic.py.

Pass only the v3 daemon path. The default is 10s warm-up + 60s measured
per row. The two hosts send independently of the daemon, with a fixed
per-flow offer exceeding the host cap. This deliberately overloads the
policer. Loss in these rows is reported, not treated as a capacity pass.
"""
import argparse
import json
import math
import random
import select
import socket
import struct
import subprocess
import sys
import time
from collections import Counter

import traffic

HOSTS = (traffic.CLIENT, "10.0.0.3")
PROBE = "10.0.0.4"
CAP = 125000
SEED = 422014


def sender(flows, size, percent, begin, end):
    rng = random.Random(SEED)
    sockets = []
    for ip, count in zip(HOSTS, (1, flows)):
        for index in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((ip, 43000 + index))
            sockets.append(s)
    ping = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ping.bind((PROBE, 43200))
    ping.setblocking(False)
    next_probe = time.monotonic()
    # Establish an idle echo reference before starting either generator.
    start = next_probe + 1
    tick = start
    period = (size + 42) / (CAP * percent / 100)
    sent = Counter()
    echo = [[], []]
    probes = 0
    while (now := time.monotonic()) < end:
        if now >= next_probe:
            ping.sendto(struct.pack("!d", now) + bytes(52), (traffic.DEST, 7500))
            probes += int(now >= begin)
            next_probe += .02
        if now >= tick:
            rng.shuffle(sockets)
            for s in sockets:
                s.sendto(struct.pack("!d", now) + bytes(size - 8), (traffic.DEST, 42556))
                if now >= begin:
                    sent[s.getsockname()[0]] += size
            tick += period
        if select.select([ping], [], [], max(0, min(tick, next_probe) - time.monotonic()))[0]:
            stamp, = struct.unpack("!d", ping.recv(128)[:8])
            if stamp < start or stamp >= begin:
                echo[int(stamp >= begin)].append((time.monotonic() - stamp) * 1000)
    def p99(samples):
        assert samples
        return round(sorted(samples)[math.ceil(len(samples) * .99) - 1], 3)
    print(json.dumps([sent, *map(p99, echo), probes - len(echo[1])]))


def measure(peer, flows, capped, options):
    received = Counter()
    previous = {}
    gaps = Counter()
    begin = time.monotonic() + 1.5 + options.warm
    end = begin + options.seconds
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as bulk, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM) as echo:
        bulk.bind((traffic.DEST, 42556))
        echo.bind((traffic.DEST, 7500))
        args = [flows, options.size, options.percent, begin, end]
        cmd = [*peer, "python3", __file__, "send", *map(str, args)]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as sender_process:
            while time.monotonic() < end + .2:
                for sock in select.select([echo, bulk], [], [], .1)[0]:
                    data, (ip, port) = sock.recvfrom(2048)
                    if sock is echo:
                        echo.sendto(data, (ip, port))
                        continue
                    stamp, = struct.unpack("!d", data[:8])
                    if begin <= stamp < end:
                        now = time.monotonic()
                        gaps[ip] = max(gaps[ip], now - previous.get(ip, begin))
                        previous[ip] = now
                        received[ip] += len(data)
            out, _ = sender_process.communicate(timeout=5)
            assert sender_process.returncode == 0
    sent, idle, game, missed = json.loads(out)
    size = options.size
    for ip, n in zip(HOSTS, (1, flows)):
        offered = sent[ip] * (size + 42) / size / options.seconds
        assert offered >= CAP * options.percent / 100 * n * .97, ("generator limited", offered)
        assert received[ip] > 0
        gaps[ip] = max(gaps[ip], end - previous[ip])
    a, b = (received[ip] for ip in HOSTS)
    jain = (a + b) ** 2 / (2 * (a * a + b * b))
    loss = 1 - (a + b) / sum(sent.values())
    row = {"flows": flows, "capped": capped, "payload": size, "offer_percent": options.percent,
           "measured_s": options.seconds, "seed": SEED, "sent_B": sent, "receiver_B": received,
           "jain": round(jain, 6), "app_loss_pct": round(100 * loss, 3),
           "busy_p99_ms": game, "idle_p99_ms": idle, "missing_echo": missed,
           "longest_gap_ms": round(max(gaps.values()) * 1000, 2),
           "capacity_pass": capped and jain >= .95 and loss <= .01 and game <= idle + 15 and not missed}
    print(json.dumps(row), flush=True)
    if options.percent >= 110:
        if capped:
            assert jain >= .95, row
            assert all(.94 <= x * (size + 42) / size / options.seconds / CAP <= 1.03 for x in (a, b))
        elif flows == 8:
            assert jain < .75, row
    return row


def run(options):
    def matrix(peer, _):
        text = "".join(f"client {ip} 0 125 normal\n" for ip in HOSTS)
        rows = []
        for capped in (False, True):
            traffic.policy(text if capped else "")
            with traffic.process(*traffic.args(options.daemon, traffic.ELF)) as daemon:
                traffic.wait_for(lambda: (traffic.ROOT / "qos_stats.json").exists()
                                 and traffic.stats()["pid"] == daemon.pid)
                for flows in ([options.flows] if options.flows else [1, 8]):
                    rows.append(measure(peer, flows, capped, options))
                    assert daemon.poll() is None
        print("capacity-qualified rows", sum(r["capacity_pass"] for r in rows), "of", len(rows))
    traffic.main(matrix, 90 + 4 * (options.warm + options.seconds))


if __name__ == "__main__":
    if sys.argv[1] == "send":
        sender(*map(int, sys.argv[2:5]), *map(float, sys.argv[5:]))
    else:
        parser = argparse.ArgumentParser()
        parser.add_argument("daemon")
        parser.add_argument("--warm", type=int, default=10)
        parser.add_argument("--seconds", type=int, default=60)
        parser.add_argument("--percent", type=int, default=120)
        parser.add_argument("--flows", type=int, choices=[1, 8])
        parser.add_argument("--size", type=int, default=900)
        run(parser.parse_args())
