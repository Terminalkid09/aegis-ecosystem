"""Run one sample through the optional CAPEv2 adapter and save bounded evidence.

Requires DETONATION_ENABLED=true, DETONATION_PROVIDER=cape and CAPE_URL in the
environment.  The script only talks to the configured CAPE API; it never
executes the sample locally.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.services.cape_adapter import run_cape_v2_adapter  # noqa: E402


async def _fetch_report(base: str, run_id: str, headers: dict[str, str]) -> dict | None:
    try:
        async with httpx.AsyncClient(timeout=60.0, follow_redirects=False) as client:
            status = await client.get(f"{base}/apiv2/tasks/status/{run_id}/", headers=headers)
            report = await client.get(f"{base}/apiv2/tasks/get/report/{run_id}/json/", headers=headers)
    except (httpx.HTTPError, OSError):
        return None
    out: dict = {
        "status_http": status.status_code,
        "status_json": status.json() if status.status_code == 200 else None,
        "report_http": report.status_code,
    }
    if report.status_code == 200:
        try:
            out["report_json"] = report.json()
        except Exception:
            out["report_json"] = None
    return out


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--timeout", type=float, default=420.0)
    parser.add_argument("--poll-interval", type=float, default=3.0)
    args = parser.parse_args()

    sample = Path(args.sample)
    raw = sample.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sample.bin").write_bytes(raw)

    result = await run_cape_v2_adapter(
        str(sample),
        sample.name,
        sha,
        timeout_s=args.timeout,
        poll_interval_s=args.poll_interval,
    )
    (out_dir / "kraken-adapter-result.json").write_text(
        json.dumps(result, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    record: dict = {
        "sample": sample.name,
        "sha256": sha,
        "size": len(raw),
        "cape_url_configured": bool(settings.CAPE_URL),
        "cape_machine": settings.CAPE_MACHINE,
        "timeout_s": args.timeout,
        "adapter_status": result.get("status"),
        "run_id": result.get("run_id"),
        "verdict": result.get("verdict"),
        "score": result.get("score"),
    }
    run_id = result.get("run_id")
    base = (settings.CAPE_URL or "").rstrip("/")
    if run_id and base:
        headers = {}
        if settings.CAPE_API_TOKEN:
            headers["Authorization"] = f"Token {settings.CAPE_API_TOKEN}"
        fetched = await _fetch_report(base, str(run_id), headers)
        if fetched:
            record["status_http"] = fetched.get("status_http")
            record["report_http"] = fetched.get("report_http")
            if fetched.get("report_json") is not None:
                (out_dir / "cape-report.json").write_text(
                    json.dumps(fetched["report_json"], indent=1) + "\n", encoding="utf-8"
                )
            if fetched.get("status_json") is not None:
                (out_dir / "cape-status.json").write_text(
                    json.dumps(fetched["status_json"], indent=2) + "\n", encoding="utf-8"
                )
    (out_dir / "probe-summary.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(record, indent=2))
    return 0 if result.get("status") == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
