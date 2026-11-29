"""Scripted SSH brute-force bots for the Bantime lab. LAB SIMULATION ONLY.

Every simulated attacker gets its own source address (an alias on this container's
interface), so the lab servers see distinct IPs spread over distinct /24 networks.

Behaviours (none of them reacts to which arm it is in; they do not learn):

  scanner   one burst of password guesses against each target, then never comes back
  returner  a burst against each target, then comes back every `--return-every` lab hours
  worker    a slow, steady credential list: one guess every few lab minutes, all run long
  admin     the operator's own address (in the trusted network) mistyping a password

Each guess is one TCP connection with one password attempt, as most bots do. A banned
address sees its SYN dropped (connect timeout); a tarpitted one gets a server that never
sends its SSH banner (login timeout). Bots wait `--timeout` seconds and move on.

Lab time: --time-scale N means one real hour is 3600/N seconds here.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import os
import random
import subprocess
import sys
import time
from collections import Counter

import asyncssh

USERS = ["root", "admin", "ubuntu", "test", "oracle", "postgres", "user", "git", "pi", "deploy"]
PASSWORDS = ["123456", "password", "admin", "root", "qwerty", "12345678", "toor", "1q2w3e4r",
             "letmein", "changeme", "P@ssw0rd", "dragon", "111111", "abc123", "raspberry"]

outcomes: Counter = Counter()


def build_pool(spec: str, host_offset: int = 0) -> list[str]:
    """'172.29.10.0/24x150:1' -> one address in each of 150 consecutive /24s starting there.
    '172.29.200.0/24x30:3' -> three addresses in each of 30 /24s. Several specs: comma-separated."""
    out: list[str] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        net_part, per = part.split(":")
        net_text, count = net_part.split("x")
        start = ipaddress.ip_network(net_text, strict=False)
        for i in range(int(count)):
            base = int(start.network_address) + i * 256
            for j in range(int(per)):
                out.append(str(ipaddress.IPv4Address(base + 10 + host_offset + j)))
    return out


def add_aliases(ips: list[str], dev: str = "eth0") -> None:
    script = "".join(f"address add {ip}/32 dev {dev}\n" for ip in ips)
    subprocess.run(["ip", "-batch", "-", "-force"], input=script, text=True, check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


async def attempt(src: str, host: str, port: int, timeout: float, rng: random.Random) -> str:
    user = rng.choice(USERS)
    password = rng.choice(PASSWORDS) + str(rng.randint(0, 99))
    try:
        conn = await asyncio.wait_for(
            asyncssh.connect(host, port=port, username=user, password=password, known_hosts=None,
                             local_addr=(src, 0), client_keys=None, agent_path=None,
                             preferred_auth="password", connect_timeout=timeout, login_timeout=timeout),
            timeout=timeout + 2)
        conn.close()  # never expected: every account has a strong random password
        result = "LOGGED_IN"
    except asyncssh.PermissionDenied:
        result = "denied"
    except (asyncio.TimeoutError, TimeoutError):
        result = "timeout"
    except ConnectionRefusedError:
        result = "refused"
    except (asyncssh.Error, OSError) as exc:
        result = type(exc).__name__
    outcomes[result] += 1
    return result


async def burst(src, targets, n, timeout, rng, sem, gap):
    for host, port in targets:
        for _ in range(n):
            async with sem:
                r = await attempt(src, host, port, timeout, rng)
            if r == "timeout":
                break  # banned or stuck: a typical bot gives up on this host for now
            await asyncio.sleep(gap)


async def scanner(src, a, rng, sem):
    await asyncio.sleep(rng.uniform(0, a.spread))
    await burst(src, a.targets, a.guesses, a.timeout, rng, sem, gap=rng.uniform(0.05, 0.4))


async def returner(src, a, rng, sem):
    hour = 3600.0 / a.time_scale
    await asyncio.sleep(rng.uniform(0, a.spread))
    end = a.t0 + a.duration
    while time.time() < end:
        await burst(src, a.targets, a.guesses, a.timeout, rng, sem, gap=rng.uniform(0.05, 0.4))
        await asyncio.sleep(rng.uniform(0.5, 1.5) * a.return_every * hour)


async def worker(src, a, rng, sem):
    minute = 60.0 / a.time_scale
    await asyncio.sleep(rng.uniform(0, a.spread))
    end = a.t0 + a.duration
    while time.time() < end:
        host, port = rng.choice(a.targets)
        async with sem:
            await attempt(src, host, port, a.timeout, rng)
        await asyncio.sleep(max(1.0, rng.uniform(0.5, 1.5) * a.worker_every * minute))


async def admin(src, a, rng, sem):
    end = a.t0 + a.duration
    while time.time() < end:
        for host, port in a.targets:
            async with sem:
                await attempt(src, host, port, a.timeout, rng)
        await asyncio.sleep(2.0)


BEHAVIOURS = {"scanner": scanner, "returner": returner, "worker": worker, "admin": admin}


async def main_async(a) -> None:
    ips = build_pool(a.pool, a.host_offset) if a.pool else [a.source]
    if a.pool:
        add_aliases(ips)
    rng = random.Random(a.seed)
    sem = asyncio.Semaphore(a.concurrency)
    a.t0 = time.time()
    fn = BEHAVIOURS[a.behaviour]
    print(json.dumps({"behaviour": a.behaviour, "addresses": len(ips),
                      "networks_24": len({ip.rsplit('.', 1)[0] for ip in ips}),
                      "targets": [f"{h}:{p}" for h, p in a.targets], "time_scale": a.time_scale,
                      "lab_simulation": True}), flush=True)

    async def report():
        while True:
            await asyncio.sleep(15)
            print(json.dumps({"behaviour": a.behaviour, "elapsed": round(time.time() - a.t0),
                              "outcomes": dict(outcomes)}), flush=True)

    rep = asyncio.create_task(report())
    tasks = [asyncio.create_task(fn(ip, a, random.Random(rng.random()), sem)) for ip in ips]
    await asyncio.wait(tasks, timeout=a.duration + a.timeout + 30)
    rep.cancel()
    print(json.dumps({"behaviour": a.behaviour, "done": True, "outcomes": dict(outcomes)}), flush=True)
    if outcomes.get("LOGGED_IN"):
        print("ERROR: a simulated attacker logged in", file=sys.stderr)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--behaviour", choices=sorted(BEHAVIOURS), required=True)
    ap.add_argument("--pool", default="", help="address pool spec, see build_pool()")
    ap.add_argument("--source", default="", help="single source address (no aliases), for admin")
    ap.add_argument("--targets", required=True, help="comma-separated host[:port]")
    ap.add_argument("--time-scale", type=float, default=360.0)
    ap.add_argument("--duration", type=float, default=420.0, help="seconds this bot population runs")
    ap.add_argument("--spread", type=float, default=60.0, help="start times spread over this many seconds")
    ap.add_argument("--guesses", type=int, default=6)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--return-every", type=float, default=8.0, help="lab hours between returner visits")
    ap.add_argument("--worker-every", type=float, default=30.0, help="lab minutes between worker guesses")
    ap.add_argument("--concurrency", type=int, default=64)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--start-delay", type=float, default=0.0)
    ap.add_argument("--host-offset", type=int, default=0, help="shift every address within its /24 (a new wave of bots)")
    a = ap.parse_args()
    a.targets = [(t.split(":")[0], int(t.split(":")[1]) if ":" in t else 22) for t in a.targets.split(",")]
    logging.basicConfig(level=logging.CRITICAL)
    logging.getLogger("asyncssh").setLevel(logging.CRITICAL)
    if a.start_delay:
        time.sleep(a.start_delay)
    asyncio.run(main_async(a))


if __name__ == "__main__":
    main()
