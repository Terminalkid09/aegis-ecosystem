"""K2 real S3 proof on isolated Docker PostgreSQL, Redis and MinIO.

Starts disposable containers (unique token, dedicated network/volumes and
loopback ports), applies PostgreSQL migrations, starts the Kraken API with
``OBJECT_STORE_BACKEND=s3`` pointed at MinIO, then verifies end to end:

- upload via API -> object stored in the real S3-compatible bucket;
- static analysis materializes the object from S3 and completes;
- ``GET /ops/storage`` reports S3 usage;
- verified DELETE removes the object and records an audit row;
- retention by age removes an expired job/object from S3 with audit;
- with MinIO stopped, upload fails explicitly (503), storage reports the
  error, while health, DB panels, event ingest and existing job reads keep
  working (failure isolation).

Only resources created by this run are removed; cleanup is verified and the
shared stack container list is compared before/after.

Prerequisite (not built from the shared stack):
    docker pull elestio/minio:latest

Run from services/kraken:
    python scripts/k2_s3_real_integration.py
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import alembic  # noqa: E402,F401
import alembic.command  # noqa: E402
import alembic.config  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
from isolated_docker import IsolatedEnv, docker, docker_available, free_port, shared_containers  # noqa: E402

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

CALCULATOR_CPP = b"""\
#include <iostream>
class Calculator {
public:
    int add(int a, int b) { return a + b; }
};
int main() { Calculator c; std::cout << c.add(1, 2) << std::endl; return 0; }
"""


def _alembic_cfg():
    cfg = alembic.config.Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    return cfg


def _s3_client(endpoint: str, access_key: str, secret_key: str):
    import boto3
    from botocore.config import Config

    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name="us-east-1",
        config=Config(
            s3={"addressing_style": "path"},
            connect_timeout=3,
            read_timeout=15,
            retries={"max_attempts": 2, "mode": "standard"},
        ),
    )


async def _wait_http(url: str, timeout: float = 45.0) -> float:
    import httpx

    started = time.perf_counter()
    deadline = started + timeout
    last_error = None
    async with httpx.AsyncClient(timeout=2.0) as client:
        while time.perf_counter() < deadline:
            try:
                resp = await client.get(url)
                if resp.status_code < 500:
                    return time.perf_counter() - started
                last_error = f"HTTP {resp.status_code}"
            except Exception as exc:
                last_error = type(exc).__name__
            await asyncio.sleep(0.3)
    raise RuntimeError(f"API did not become ready: {last_error}")


async def _wait_job(client, job_id: str, headers: dict, timeout: float = 30.0) -> dict:
    deadline = time.perf_counter() + timeout
    last = None
    while time.perf_counter() < deadline:
        resp = await client.get(f"/api/v1/ops/analysis-jobs/{job_id}", headers=headers)
        resp.raise_for_status()
        last = resp.json()
        if last.get("status") in ("completed", "failed"):
            return last
        await asyncio.sleep(0.25)
    raise RuntimeError(f"analysis job {job_id} did not finish: {last}")


async def _main() -> dict:
    import asyncpg
    import httpx

    if not docker_available():
        raise RuntimeError("Docker daemon is not available")
    evidence: dict = {"started_at": datetime.now(timezone.utc).isoformat()}
    env_res = IsolatedEnv(prefix="kraken-s3it")
    tmp_root = Path(tempfile.mkdtemp(prefix="kraken-s3it-data-"))
    samples_dir = tmp_root / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    sample_path = tmp_root / "calculator.cpp"
    sample_path.write_bytes(CALCULATOR_CPP)
    api_log = tmp_root / "api.log"
    api_proc = None
    log_handle = None
    before_containers = shared_containers()
    minio_user = "kraken_minio"
    minio_password = "kraken_minio_pass_123"
    bucket = "kraken-samples"
    prefix = "kraken-samples"
    env_res.create_network()
    try:
        pg_name, pg_port = env_res.start_postgres()
        redis_name, redis_port = env_res.start_redis()
        minio_name, minio_port = env_res.start_minio(user=minio_user, password=minio_password)
        endpoint = f"http://127.0.0.1:{minio_port}"
        image_id = docker(
            "image", "inspect", "elestio/minio:latest", "--format", "{{.Id}}"
        ).stdout.strip()
        evidence["resources"] = {
            "network": env_res.network,
            "postgres": {"container": pg_name, "host_port": pg_port},
            "redis": {"container": redis_name, "host_port": redis_port},
            "minio": {"container": minio_name, "host_port": minio_port},
            "images": {
                "postgres": "postgres:16-alpine",
                "redis": "redis:7-alpine",
                "minio": "elestio/minio:latest",
                "minio_id": image_id,
            },
        }

        s3 = _s3_client(endpoint, minio_user, minio_password)
        await asyncio.to_thread(s3.create_bucket, Bucket=bucket)
        buckets_resp = await asyncio.to_thread(s3.list_buckets)
        buckets = [b["Name"] for b in buckets_resp["Buckets"]]
        assert bucket in buckets, buckets
        evidence["s3_bucket"] = {"bucket": bucket, "prefix": prefix, "created": True}

        db_url = f"postgresql+asyncpg://kraken:kraken_it_pass@127.0.0.1:{pg_port}/krakendb"
        redis_url = f"redis://127.0.0.1:{redis_port}/0"
        app_env = os.environ.copy()
        app_env.update({
            "DATABASE_URL": db_url,
            "REDIS_URL": redis_url,
            "DEBUG": "true",
            "SECRET_KEY": "k2-s3-real-secret-key-32-characters-minimum",
            "INTERNAL_API_KEY": "k2-s3-real-internal-key-32-characters-minimum",
            "DATA_DIR": str(tmp_root / "appdata"),
            "MALWARE_DIR": str(tmp_root / "appdata" / "malware"),
            "LOGS_DIR": str(tmp_root / "appdata" / "logs"),
            "SIEM_LOG_FILE": str(tmp_root / "appdata" / "logs" / "siem.jsonl"),
            "FILE_ANALYSIS_STORAGE_DIR": str(samples_dir),
            "OBJECT_STORE_BACKEND": "s3",
            "OBJECT_STORE_S3_BUCKET": bucket,
            "OBJECT_STORE_S3_PREFIX": prefix,
            "OBJECT_STORE_S3_ENDPOINT": endpoint,
            "OBJECT_STORE_S3_ACCESS_KEY": minio_user,
            "OBJECT_STORE_S3_SECRET_KEY": minio_password,
            "OBJECT_STORE_S3_REGION": "us-east-1",
            "OBJECT_STORE_S3_USE_SSL": "false",
            "FILE_ANALYSIS_ENABLED": "true",
            "RETENTION_ENABLED": "false",
            "AEGIS_INGEST_ENABLED": "false",
            "RATE_LIMIT_LOGIN": "1000/minute",
            "RATE_LIMIT_INGEST": "100000/minute",
            "RATE_LIMIT_DEFAULT": "100000/minute",
        })
        os.environ.update(app_env)

        await asyncio.to_thread(alembic.command.upgrade, _alembic_cfg(), "head")

        from app.core.security import hash_password

        conn = await asyncpg.connect(
            user="kraken", password="kraken_it_pass", host="127.0.0.1",
            port=pg_port, database="krakendb",
        )
        try:
            await conn.execute(
                "INSERT INTO users (username, hashed_password, is_active, is_admin, role, token_version) "
                "VALUES ('s3-admin', $1, true, true, 'admin', 0)",
                hash_password("S3Pass123!"),
            )
        finally:
            await conn.close()

        log_handle = open(api_log, "w", encoding="utf-8")
        api_port = free_port()
        api_proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(api_port), "--log-level", "warning"],
            cwd=str(ROOT), env=app_env, stdout=log_handle, stderr=subprocess.STDOUT,
        )
        base_url = f"http://127.0.0.1:{api_port}"
        api_start_s = await _wait_http(f"{base_url}/api/v1/health")
        evidence["api_start_s"] = round(api_start_s, 3)

        async with httpx.AsyncClient(base_url=base_url, timeout=30.0) as client:
            login = await client.post(
                "/api/v1/auth/login",
                json={"username": "s3-admin", "password": "S3Pass123!"},
            )
            assert login.status_code == 200, login.text
            auth = {"Authorization": f"Bearer {login.json()['access_token']}"}
            internal = {"X-Internal-API-Key": app_env["INTERNAL_API_KEY"]}

            async def upload(name: str = "calculator.cpp") -> dict:
                with open(sample_path, "rb") as fh:
                    resp = await client.post(
                        "/api/v1/ops/analysis-jobs", headers=auth,
                        files={"file": (name, fh, "text/x-c++src")},
                    )
                if resp.status_code != 202:
                    raise RuntimeError(f"upload failed: {resp.status_code} {resp.text}")
                return resp.json()

            # 1) Upload -> analysis from S3 -> storage usage.
            created = await upload()
            job_id = created["job_id"]
            sha = created["sha256"]
            completed = await _wait_job(client, job_id, auth)
            assert completed["status"] == "completed", completed
            report = completed.get("report") or {}
            triage = report.get("static_triage") or {}
            assert triage.get("file_type") == "source_cpp", triage
            assert triage.get("status") == "complete", triage
            assert triage.get("verdict") == "no_indicators_in_declared_checks", triage
            listed = await asyncio.to_thread(
                s3.list_objects_v2, Bucket=bucket, Prefix=f"{prefix}/{job_id}/"
            )
            contents = listed.get("Contents") or []
            assert len(contents) == 1, contents
            object_key = contents[0]["Key"]
            assert object_key == f"{prefix}/{job_id}/{sha}", object_key
            assert int(contents[0]["Size"]) == len(CALCULATOR_CPP)
            head = await asyncio.to_thread(s3.head_object, Bucket=bucket, Key=object_key)
            assert int(head["ContentLength"]) == len(CALCULATOR_CPP)
            storage = (await client.get("/api/v1/ops/storage", headers=auth)).json()
            fa = storage["file_analysis"]
            assert fa["backend"] == "s3", fa
            assert fa["used_bytes"] is not None and fa["used_bytes"] >= len(CALCULATOR_CPP), fa
            assert not fa["error"], fa
            evidence["s3_upload_analysis"] = {
                "job_id": job_id,
                "sha256": sha,
                "object_key": object_key,
                "object_bytes": int(head["ContentLength"]),
                "file_type": triage.get("file_type"),
                "analysis_status": triage.get("status"),
                "verdict": triage.get("verdict"),
                "storage_backend": fa["backend"],
                "storage_used_bytes": fa["used_bytes"],
            }

            # 2) Verified delete via API removes the object and audits it.
            deleted = await client.delete(f"/api/v1/ops/analysis-jobs/{job_id}", headers=auth)
            assert deleted.status_code == 200, deleted.text
            assert deleted.json().get("verified") is True
            remaining = await asyncio.to_thread(
                s3.list_objects_v2, Bucket=bucket, Prefix=f"{prefix}/{job_id}/"
            )
            assert not (remaining.get("Contents") or []), remaining
            missing = False
            try:
                await asyncio.to_thread(s3.head_object, Bucket=bucket, Key=object_key)
            except Exception as exc:
                code = str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
                missing = code in ("404", "NoSuchKey", "NotFound")
            assert missing, "object still present after verified delete"
            job_after = (await client.get(f"/api/v1/ops/analysis-jobs/{job_id}", headers=auth)).json()
            assert job_after["status"] == "deleted", job_after
            audit = (await client.get(
                "/api/v1/ops/audit?action=analysis_job.delete&limit=10", headers=auth
            )).json()
            assert any(row["target_id"] == job_id for row in audit), audit
            evidence["s3_delete_verified"] = {
                "job_id": job_id,
                "api_verified": True,
                "object_absent": missing,
                "status": job_after["status"],
                "audit_rows": sum(1 for row in audit if row["target_id"] == job_id),
            }

            # 3) Retention by age removes an expired job/object from real S3.
            fresh = await upload("fresh.cpp")
            fresh_id = fresh["job_id"]
            await _wait_job(client, fresh_id, auth)
            expired = await upload("expired.cpp")
            expired_id = expired["job_id"]
            await _wait_job(client, expired_id, auth)
            conn = await asyncpg.connect(
                user="kraken", password="kraken_it_pass", host="127.0.0.1",
                port=pg_port, database="krakendb",
            )
            try:
                await conn.execute(
                    "UPDATE analysis_jobs SET created_at = $1 WHERE job_id = $2",
                    datetime.now(timezone.utc) - timedelta(days=120), expired_id,
                )
            finally:
                await conn.close()

            from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

            from app.services.retention import enforce_analysis_retention

            engine = create_async_engine(db_url, pool_pre_ping=True)
            Session = async_sessionmaker(engine, expire_on_commit=False)
            try:
                async with Session() as db:
                    report = await enforce_analysis_retention(
                        db, retention_days=90,
                        max_total_bytes=10 * 1024 * 1024,
                        now=datetime.now(timezone.utc),
                    )
                    await db.commit()
            finally:
                await engine.dispose()
            assert expired_id in report["deleted_jobs_age"], report
            assert fresh_id not in report["deleted_job_ids"], report
            assert not report["errors"], report["errors"]
            expired_list = await asyncio.to_thread(
                s3.list_objects_v2, Bucket=bucket, Prefix=f"{prefix}/{expired_id}/"
            )
            assert not (expired_list.get("Contents") or []), expired_list
            fresh_list = await asyncio.to_thread(
                s3.list_objects_v2, Bucket=bucket, Prefix=f"{prefix}/{fresh_id}/"
            )
            assert len(fresh_list.get("Contents") or []) == 1, fresh_list
            retention_audit = (await client.get(
                "/api/v1/ops/audit?action=retention.analysis_job.delete&limit=10", headers=auth
            )).json()
            assert any(row["target_id"] == expired_id for row in retention_audit)
            fresh_job = (await client.get(
                f"/api/v1/ops/analysis-jobs/{fresh_id}", headers=auth
            )).json()
            assert fresh_job["status"] == "completed", fresh_job
            evidence["s3_retention"] = {
                "expired_job": expired_id,
                "fresh_job": fresh_id,
                "deleted_jobs_age": report["deleted_jobs_age"],
                "deleted_objects": report["deleted_objects"],
                "deleted_bytes": report["deleted_bytes"],
                "expired_object_absent": True,
                "fresh_object_kept": True,
                "audit_rows": sum(1 for row in retention_audit if row["target_id"] == expired_id),
            }

            # 4) Failure isolation: stop MinIO. Upload fails explicitly while
            # the rest of the API keeps serving.
            docker("stop", minio_name, timeout=30)
            t0 = time.perf_counter()
            failed_upload = await client.post(
                "/api/v1/ops/analysis-jobs", headers=auth,
                files={"file": ("down.txt", b"payload", "text/plain")},
                timeout=90.0,
            )
            upload_fail_s = round(time.perf_counter() - t0, 3)
            assert failed_upload.status_code == 503, (failed_upload.status_code, failed_upload.text)
            assert "Object storage unavailable" in failed_upload.text, failed_upload.text

            t0 = time.perf_counter()
            storage_down = await client.get(
                "/api/v1/ops/storage", headers=auth, timeout=90.0
            )
            storage_fail_s = round(time.perf_counter() - t0, 3)
            assert storage_down.status_code == 200, storage_down.text
            fa_down = storage_down.json()["file_analysis"]
            assert fa_down["used_bytes"] is None, fa_down
            assert fa_down["error"], fa_down
            assert "S3" in fa_down["error"], fa_down

            health = await client.get("/api/v1/health")
            assert health.status_code == 200
            campaigns = await client.get("/api/v1/ops/campaigns", headers=auth)
            assert campaigns.status_code == 200
            jobs = await client.get("/api/v1/ops/analysis-jobs", headers=auth)
            assert jobs.status_code == 200 and any(j["job_id"] == fresh_id for j in jobs.json())
            job_read = await client.get(f"/api/v1/ops/analysis-jobs/{fresh_id}", headers=auth)
            assert job_read.status_code == 200 and job_read.json()["status"] == "completed"
            ingest = await client.post(
                "/api/v1/events/ingest", headers=internal,
                json={
                    "sensor_type": "http", "attacker_ip": "203.0.113.88",
                    "attacker_port": 45678, "sensor_port": 8080,
                    "session_id": "s3-minio-down-fixture", "commands": ["GET / HTTP/1.1"],
                },
            )
            assert ingest.status_code == 201, ingest.text
            events = await client.get("/api/v1/events/?limit=5", headers=auth)
            assert events.status_code == 200
            evidence["failure_isolation_minio_down"] = {
                "upload_status": failed_upload.status_code,
                "upload_error": failed_upload.json().get("detail", "")[:160],
                "upload_seconds": upload_fail_s,
                "storage_status": storage_down.status_code,
                "storage_used_bytes": fa_down["used_bytes"],
                "storage_error": fa_down["error"][:160],
                "storage_seconds": storage_fail_s,
                "health_status": health.status_code,
                "campaigns_status": campaigns.status_code,
                "jobs_list_status": jobs.status_code,
                "job_read_status": job_read.status_code,
                "event_ingest_status": ingest.status_code,
                "events_list_status": events.status_code,
            }
    finally:
        if api_proc is not None:
            api_proc.terminate()
            try:
                await asyncio.to_thread(api_proc.wait, 8)
            except Exception:
                api_proc.kill()
        if log_handle is not None:
            log_handle.close()
        env_res.cleanup()
        after_containers = shared_containers()
        leftovers = env_res.leftovers()
        evidence["shared_stack"] = {
            "before": len(before_containers),
            "after": len(after_containers),
            "unchanged": before_containers == after_containers,
        }
        evidence["cleanup"] = {"leftovers": leftovers, "clean": not any(leftovers.values())}
        shutil.rmtree(tmp_root, ignore_errors=True)
    assert evidence["shared_stack"]["unchanged"], "shared stack container set changed"
    assert evidence["cleanup"]["clean"], evidence["cleanup"]["leftovers"]
    evidence["finished_at"] = datetime.now(timezone.utc).isoformat()
    return evidence


if __name__ == "__main__":
    out = asyncio.run(_main())
    print(json.dumps(out, indent=2, default=str))
