#!/usr/bin/env python3
"""Drill di stato condiviso (W0/T3) contro una replica Redis vera.

Due prove, entrambe sul percorso che il brain usa davvero
(`app.services.event_dedup.is_duplicate`, lo stesso chiamato da /report):

1. **idempotenza fra worker**: lo stesso `event_id` inviato da due processi
   distinti (due worker) viene accettato una volta sola e la chiave esiste una
   volta sola su master e replica;
2. **perdita della replica**: con la replica ferma, 100 eventi nuovi vengono
   accettati senza perdite (il master continua a servire), e quando la replica
   torna su si riallinea e contiene tutti gli eventi accettati.

La replica e' definita in `docker-compose.ha.yml`. Alla fine il contenitore e
il suo volume vengono rimossi (`--keep` li lascia): il drill deve poter girare
su un host condiviso senza lasciare stato.

Uso: python scripts/redis_ha_drill.py [--keep]
Exit: 0 tutte le prove passate; 1 una prova fallita; 2 ambiente non pronto.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT = os.getenv("COMPOSE_PROJECT", "aegis")
MASTER = "aegis-redis"
REPLICA = "aegis-redis-replica"
COMPOSE = ["docker", "compose", "-p", PROJECT,
           "-f", "docker-compose.yml", "-f", "docker-compose.ha.yml"]
EVIDENCE = ROOT / "docs" / "benchmarks" / "5.0" / "raw" / "redis-ha-drill.json"

DEDUP_CODE = r"""
import asyncio, json, sys
from app.services.event_dedup import is_duplicate

async def main():
    agent, prefix, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
    out = []
    for i in range(n):
        out.append(await is_duplicate(agent, f"{prefix}-{i}"))
    print(json.dumps(out))

asyncio.run(main())
"""


def sh(cmd: list[str], *, check: bool = True, timeout: int = 180):
    return subprocess.run(cmd, cwd=ROOT, check=check, capture_output=True,
                          text=True, encoding="utf-8", errors="replace",
                          timeout=timeout)


def password() -> str:
    return sh(["docker", "exec", MASTER, "printenv", "REDIS_PASSWORD"]).stdout.strip()


def cli(container: str, *args: str) -> str:
    # REDISCLI_AUTH evita che la password compaia in argv (visibile in ps).
    return sh(["docker", "exec", "-e", f"REDISCLI_AUTH={password()}",
               container, "redis-cli", "--no-auth-warning", *args]).stdout.strip()


def replication(container: str) -> dict[str, str]:
    info = cli(container, "INFO", "replication")
    return dict(
        line.split(":", 1) for line in info.splitlines()
        if ":" in line and not line.startswith("#")
    )


def wait_for(description: str, predicate, timeout: int = 90, interval: float = 1.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as exc:  # docker in avvio: si riprova
            last = exc
        time.sleep(interval)
    raise SystemExit(f"timeout: {description} (ultimo valore: {last!r})")


def dedup(agent: str, prefix: str, count: int) -> list[bool]:
    proc = sh(["docker", "exec", "-w", "/app", "-e", "PYTHONPATH=/app",
               "aegis-brain", "python", "-c", DEDUP_CODE,
               agent, prefix, str(count)])
    return json.loads(proc.stdout.strip().splitlines()[-1])


def keys(container: str, agent: str, prefix: str) -> int:
    pattern = f"dedup:{agent}:{prefix}-*"
    out = cli(container, "--scan", "--pattern", pattern)
    return len([line for line in out.splitlines() if line.strip()])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Redis shared-state drill (W0/T3)")
    ap.add_argument("--keep", action="store_true", help="lascia la replica attiva")
    args = ap.parse_args(argv)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    agent = f"drill-{stamp}"
    report: dict = {
        "date": stamp,
        "commit": sh(["git", "rev-parse", "HEAD"]).stdout.strip(),
        "agent": agent,
        "commands": [],
        "results": {},
    }

    report["commands"].append(" ".join(COMPOSE + ["up", "-d", "aegis-redis-replica"]))
    up = sh(COMPOSE + ["up", "-d", "aegis-redis-replica"], check=False)
    if up.returncode != 0:
        print(up.stdout, up.stderr, file=sys.stderr)
        return 2

    try:
        link = wait_for(
            "replica collegata al master",
            lambda: replication(REPLICA).get("master_link_status") == "up",
        )
        report["results"]["replica_link"] = replication(REPLICA)

        # 1. Stesso event_id da due worker distinti.
        first = dedup(agent, f"{stamp}-same", 1)
        second = dedup(agent, f"{stamp}-same", 1)
        master_n = keys(MASTER, agent, f"{stamp}-same")
        wait_for("chiave replicata", lambda: keys(REPLICA, agent, f"{stamp}-same") == 1)
        replica_n = keys(REPLICA, agent, f"{stamp}-same")
        report["results"]["same_event_id"] = {
            "first_worker": first, "second_worker": second,
            "master_keys": master_n, "replica_keys": replica_n,
        }
        idempotent = first == [False] and second == [True] and master_n == replica_n == 1

        # 2. 100 eventi accettati, poi la replica muore, poi altri 100.
        base = f"{stamp}-loss"
        accepted_before = dedup(agent, base, 100)
        wait_for("100 chiavi replicate",
                 lambda: keys(REPLICA, agent, base) == 100, timeout=120)
        sh(["docker", "stop", REPLICA])
        fresh = f"{stamp}-after"
        accepted_after = dedup(agent, fresh, 100)
        master_after = keys(MASTER, agent, fresh)
        report["results"]["replica_loss"] = {
            "accepted_before": sum(1 for x in accepted_before if x is False),
            "accepted_while_replica_down": sum(1 for x in accepted_after if x is False),
            "master_keys_while_replica_down": master_after,
        }
        no_loss = (sum(1 for x in accepted_before if x is False) == 100
                   and sum(1 for x in accepted_after if x is False) == 100
                   and master_after == 100)

        sh(["docker", "start", REPLICA])
        wait_for("replica riallineata",
                 lambda: replication(REPLICA).get("master_link_status") == "up",
                 timeout=90)
        wait_for("chiavi riallineate",
                 lambda: keys(REPLICA, agent, fresh) == 100, timeout=120)
        report["results"]["replica_resync"] = {
            "link": replication(REPLICA).get("master_link_status"),
            "replica_keys": keys(REPLICA, agent, fresh),
            "master_keys": keys(MASTER, agent, fresh),
        }
        resync = (report["results"]["replica_resync"]["replica_keys"]
                  == report["results"]["replica_resync"]["master_keys"] == 100)

        report["passed"] = bool(idempotent and no_loss and resync)
    finally:
        if not args.keep:
            sh(COMPOSE + ["rm", "-sf", "aegis-redis-replica"], check=False)
            sh(["docker", "volume", "rm", f"{PROJECT}_redis_replica_data"], check=False)

    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["results"], indent=2))
    print(f"evidence: {EVIDENCE.relative_to(ROOT)}")
    print("PASS" if report.get("passed") else "FAIL")
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
