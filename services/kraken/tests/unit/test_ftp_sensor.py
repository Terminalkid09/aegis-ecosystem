import asyncio
import ftplib
import io
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.config import settings
from honeypot.sensors import ftp_sensor
from honeypot.sensors.ftp_sensor import FTPSensor


@pytest.mark.asyncio
async def test_real_ftp_engine_accepts_any_login_and_serves_decoys(monkeypatch):
    events = []

    async def fake_ingest(payload):
        events.append(payload)

    monkeypatch.setattr(ftp_sensor, "_post_ingest", fake_ingest)
    settings.FTP_PASV_MIN_PORT = 30200
    settings.FTP_PASV_MAX_PORT = 30220
    sensor = FTPSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())
    for _ in range(50):
        if sensor.bound_port:
            break
        await asyncio.sleep(0.1)
    assert sensor.bound_port

    def client():
        ftp = ftplib.FTP()
        ftp.connect("127.0.0.1", sensor.bound_port, timeout=5)
        ftp.login("alice", "s3cret")
        assert ftp.pwd() == "/"
        assert "README.txt" in ftp.nlst()
        ftp.storbinary("STOR upload.txt", io.BytesIO(b"captured"))
        buf = io.BytesIO()
        ftp.retrbinary("RETR upload.txt", buf.write)
        assert buf.getvalue() == b"captured"
        ftp.quit()

    await asyncio.to_thread(client)
    for _ in range(50):
        if events:
            break
        await asyncio.sleep(0.1)

    assert events
    event = events[0]
    assert event["sensor_type"] == "ftp"
    assert event["username"] == "alice"
    assert event["password"] == "s3cret"
    assert any("STOR upload.txt" in command for command in event["commands"])

    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


def test_inside_root_rejects_sibling_prefix_and_parent_escape(tmp_path):
    root = tmp_path / "ftp_root"
    root.mkdir()
    inside = root / "note.txt"
    inside.write_text("ok", encoding="utf-8")
    sibling = tmp_path / "ftp_root_evil"
    sibling.mkdir()
    outside = sibling / "secret.txt"
    outside.write_text("no", encoding="utf-8")

    handler = object.__new__(ftp_sensor._KrakenFTPHandler)
    handler.authorizer = SimpleNamespace(home=str(root))
    assert handler._inside_root(str(inside)) == inside.resolve()
    assert handler._inside_root(str(outside)) is None
    assert handler._inside_root(str(root / ".." / "escape.txt")) is None


async def _wait_for_port(sensor):
    for _ in range(50):
        if sensor.bound_port:
            return
        await asyncio.sleep(0.1)
    raise AssertionError("FTP sensor did not bind a port")


@pytest.mark.asyncio
async def test_upload_over_per_file_limit_is_rejected_and_partial_removed(
    monkeypatch, tmp_path
):
    async def fake_ingest(payload):
        pass

    monkeypatch.setattr(ftp_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FTP_PASV_MIN_PORT", 30230)
    monkeypatch.setattr(settings, "FTP_PASV_MAX_PORT", 30240)
    monkeypatch.setattr(ftp_sensor, "MAX_UPLOAD_BYTES", 64)
    monkeypatch.setattr(ftp_sensor, "MAX_ROOT_BYTES", 1024 * 1024)
    sensor = FTPSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())
    try:
        await _wait_for_port(sensor)

        def client():
            ftp = ftplib.FTP()
            ftp.connect("127.0.0.1", sensor.bound_port, timeout=5)
            ftp.login("alice", "s3cret")
            with pytest.raises(ftplib.Error):
                ftp.storbinary("STOR big.bin", io.BytesIO(b"x" * 65))
            time.sleep(0.1)
            assert "big.bin" not in ftp.nlst()
            assert not (Path(tmp_path) / "ftp_root" / "big.bin").exists()
            ftp.storbinary("STOR small.bin", io.BytesIO(b"y" * 32))
            assert "small.bin" in ftp.nlst()
            ftp.quit()

        await asyncio.to_thread(client)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_upload_rejected_when_root_quota_is_exceeded(monkeypatch, tmp_path):
    async def fake_ingest(payload):
        pass

    monkeypatch.setattr(ftp_sensor, "_post_ingest", fake_ingest)
    monkeypatch.setattr(settings, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "FTP_PASV_MIN_PORT", 30250)
    monkeypatch.setattr(settings, "FTP_PASV_MAX_PORT", 30260)
    monkeypatch.setattr(ftp_sensor, "MAX_UPLOAD_BYTES", 1024)
    monkeypatch.setattr(ftp_sensor, "MAX_ROOT_BYTES", 10)
    sensor = FTPSensor(host="127.0.0.1", port=0)
    task = asyncio.create_task(sensor.start())
    try:
        await _wait_for_port(sensor)

        def client():
            ftp = ftplib.FTP()
            ftp.connect("127.0.0.1", sensor.bound_port, timeout=5)
            ftp.login("alice", "s3cret")
            with pytest.raises(ftplib.Error):
                ftp.storbinary("STOR quota.bin", io.BytesIO(b"z" * 16))
            time.sleep(0.1)
            assert "quota.bin" not in ftp.nlst()
            assert not (Path(tmp_path) / "ftp_root" / "quota.bin").exists()
            ftp.quit()

        await asyncio.to_thread(client)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
def test_quota_file_writelines_is_bounded(monkeypatch, tmp_path):
    monkeypatch.setattr(ftp_sensor, "MAX_UPLOAD_BYTES", 8)
    handler = object.__new__(ftp_sensor._KrakenFTPHandler)
    handler.authorizer = SimpleNamespace(home=str(tmp_path))
    target = tmp_path / "upload.txt"
    with target.open("wb") as handle:
        quota = ftp_sensor._QuotaFile(handle, handler, 0)
        with pytest.raises(OSError):
            quota.writelines([b"abcd", b"efgh", b"i"])
