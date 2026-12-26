"""Unit tests for the S3 object-store backup/restore helper (fake S3 client)."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import object_store_backup as osb  # noqa: E402

SECRET = "super-secret-s3-key-value"


class FakeClientError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeS3:
    def __init__(self, objects: dict[str, bytes] | None = None, *, page_size: int = 1,
                 bad_head: bool = False):
        self.objects = dict(objects or {})
        self.page_size = page_size
        self.bad_head = bad_head
        self.downloaded: list[str] = []
        self.uploaded: list[str] = []

    def list_objects_v2(self, Bucket, Prefix="", ContinuationToken=None):
        keys = sorted(k for k in self.objects if k.startswith(Prefix))
        start = int(ContinuationToken or 0)
        page = keys[start:start + self.page_size]
        truncated = start + self.page_size < len(keys)
        response = {"Contents": [{"Key": k, "Size": len(self.objects[k])} for k in page],
                    "IsTruncated": truncated}
        if truncated:
            response["NextContinuationToken"] = str(start + self.page_size)
        return response

    def download_file(self, bucket, key, path):
        if key not in self.objects:
            raise FakeClientError("NoSuchKey")
        self.downloaded.append(key)
        Path(path).write_bytes(self.objects[key])

    def upload_file(self, path, bucket, key):
        self.objects[key] = Path(path).read_bytes()
        self.uploaded.append(key)

    def head_object(self, Bucket, Key):
        if Key not in self.objects:
            raise FakeClientError("NoSuchKey")
        size = len(self.objects[Key]) - (1 if self.bad_head else 0)
        return {"ContentLength": size}


def _env(**overrides):
    env = {
        "OBJECT_STORE_BACKEND": "s3",
        "OBJECT_STORE_S3_BUCKET": "kraken-samples",
        "OBJECT_STORE_S3_PREFIX": "kraken-samples",
        "OBJECT_STORE_S3_ENDPOINT": "http://127.0.0.1:9000",
        "OBJECT_STORE_S3_ACCESS_KEY": "kraken_minio",
        "OBJECT_STORE_S3_SECRET_KEY": SECRET,
        "OBJECT_STORE_S3_REGION": "us-east-1",
        "OBJECT_STORE_S3_USE_SSL": "false",
    }
    env.update(overrides)
    return env


def _fixture_objects():
    return {
        "kraken-samples/job-a/" + "a" * 64: b"alpha-object-bytes",
        "kraken-samples/job-b/" + "b" * 64: b"beta-object-bytes-longer",
        "kraken-samples/other/small.bin": b"x",
        "other-prefix/do-not-touch.bin": b"outside",
    }


def test_export_paginates_filters_prefix_and_writes_manifest(tmp_path, capsys):
    fake = FakeS3(_fixture_objects(), page_size=1)
    out = tmp_path / "s3-export"
    code = osb.main(["export", "--output", str(out)], env=_env(),
                    client_factory=lambda cfg: fake)
    captured = capsys.readouterr()
    assert code == 0, captured.err
    summary = json.loads(captured.out)
    assert summary["objects"] == 3
    assert summary["prefix"] == "kraken-samples"
    assert SECRET not in captured.out and SECRET not in captured.err
    assert sorted(fake.downloaded) == sorted(
        k for k in _fixture_objects() if k.startswith("kraken-samples/")
    )

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["format"] == osb.FORMAT
    assert manifest["bucket"] == "kraken-samples"
    assert manifest["prefix"] == "kraken-samples"
    assert manifest["object_count"] == 3
    assert manifest["total_bytes"] == sum(
        len(v) for k, v in _fixture_objects().items() if k.startswith("kraken-samples/")
    )
    for entry in manifest["objects"]:
        assert entry["file"] == osb.object_file_name(entry["key"])
        data = (out / entry["file"]).read_bytes()
        assert len(data) == entry["size"]
        assert hashlib.sha256(data).hexdigest() == entry["sha256"]
        assert entry["key"].startswith("kraken-samples/")


def test_export_into_non_empty_directory_is_rejected(tmp_path):
    out = tmp_path / "s3-export"
    out.mkdir()
    (out / "stale").write_text("x", encoding="utf-8")
    fake = FakeS3(_fixture_objects())
    rc = osb.main(["export", "--output", str(out)], env=_env(),
                  client_factory=lambda cfg: fake)
    assert rc == 1
    assert fake.downloaded == []


def test_roundtrip_export_then_import_restores_objects(tmp_path, capsys):
    fake = FakeS3(_fixture_objects())
    out = tmp_path / "s3-export"
    assert osb.main(["export", "--output", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 0
    expected = {k: v for k, v in _fixture_objects().items()
                if k.startswith("kraken-samples/")}
    fake.objects = {k: v for k, v in _fixture_objects().items()
                    if k.startswith("other-prefix/")}
    fake.uploaded.clear()
    capsys.readouterr()

    code = osb.main(["import", "--input", str(out)], env=_env(),
                    client_factory=lambda cfg: fake)
    captured = capsys.readouterr()
    assert code == 0, captured.err
    summary = json.loads(captured.out)
    assert summary["objects"] == 3
    assert summary["bytes"] == sum(len(v) for v in expected.values())
    for key, value in expected.items():
        assert fake.objects[key] == value
    assert fake.objects["other-prefix/do-not-touch.bin"] == b"outside"
    assert SECRET not in captured.out and SECRET not in captured.err


def test_import_rejects_tampered_object_before_uploading(tmp_path):
    fake = FakeS3(_fixture_objects())
    out = tmp_path / "s3-export"
    assert osb.main(["export", "--output", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 0
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    target = out / manifest["objects"][0]["file"]
    target.write_bytes(b"tampered")
    fake.objects = {}
    fake.uploaded.clear()
    assert osb.main(["import", "--input", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 1
    assert fake.uploaded == []


def test_import_rejects_key_outside_prefix_and_bad_file_path(tmp_path):
    fake = FakeS3(_fixture_objects())
    out = tmp_path / "s3-export"
    assert osb.main(["export", "--output", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 0
    manifest_path = out / "manifest.json"
    original = json.loads(manifest_path.read_text(encoding="utf-8"))

    bad_key = json.loads(json.dumps(original))
    bad_key["objects"][0]["key"] = "other-prefix/do-not-touch.bin"
    manifest_path.write_text(json.dumps(bad_key), encoding="utf-8")
    fake.objects = {}
    assert osb.main(["import", "--input", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 1
    assert fake.uploaded == []

    bad_file = json.loads(json.dumps(original))
    bad_file["objects"][0]["file"] = "../escape.bin"
    manifest_path.write_text(json.dumps(bad_file), encoding="utf-8")
    assert osb.main(["import", "--input", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 1
    assert fake.uploaded == []


def test_import_rejects_bucket_or_prefix_mismatch(tmp_path):
    fake = FakeS3(_fixture_objects())
    out = tmp_path / "s3-export"
    assert osb.main(["export", "--output", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 0
    fake.objects = {}
    assert osb.main(["import", "--input", str(out)],
                    env=_env(OBJECT_STORE_S3_BUCKET="another-bucket"),
                    client_factory=lambda cfg: fake) == 1
    assert osb.main(["import", "--input", str(out)],
                    env=_env(OBJECT_STORE_S3_PREFIX="other-prefix"),
                    client_factory=lambda cfg: fake) == 1
    assert fake.uploaded == []


def test_import_checks_head_content_length(tmp_path):
    fake = FakeS3(_fixture_objects())
    out = tmp_path / "s3-export"
    assert osb.main(["export", "--output", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 0
    fake.objects = {}
    bad_head = FakeS3({}, bad_head=True)
    assert osb.main(["import", "--input", str(out)], env=_env(),
                    client_factory=lambda cfg: bad_head) == 1
    assert len(bad_head.uploaded) == 1


def test_env_validation_and_use_ssl_default(capsys):
    for env in (
        _env(OBJECT_STORE_BACKEND="local"),
        _env(OBJECT_STORE_S3_BUCKET=""),
        _env(OBJECT_STORE_S3_PREFIX=""),
        _env(OBJECT_STORE_S3_PREFIX="a/../b"),
    ):
        assert osb.main(["export", "--output", "unused"], env=env) == 1
    config = osb._s3_env(_env(OBJECT_STORE_S3_USE_SSL="false"))
    assert config["use_ssl"] is False
    env = _env()
    env.pop("OBJECT_STORE_S3_USE_SSL")
    assert osb._s3_env(env)["use_ssl"] is True
    captured = capsys.readouterr()
    assert SECRET not in captured.out and SECRET not in captured.err


def test_key_within_prefix_rules():
    prefix = "kraken-samples"
    assert osb.key_within_prefix("kraken-samples/a", prefix)
    assert osb.key_within_prefix("kraken-samples/a/b", prefix)
    assert not osb.key_within_prefix("kraken-samples", prefix)
    assert not osb.key_within_prefix("kraken-samplesX/a", prefix)
    assert not osb.key_within_prefix("kraken-samples/../x", prefix)
    assert not osb.key_within_prefix("/kraken-samples/a", prefix)
    assert not osb.key_within_prefix("kraken-samples/a\\b", prefix)
    assert not osb.key_within_prefix("", prefix)


def test_validate_command_checks_manifest_without_creating_a_client(tmp_path, capsys):
    fake = FakeS3(_fixture_objects())
    out = tmp_path / "s3-export"
    assert osb.main(["export", "--output", str(out)], env=_env(),
                    client_factory=lambda cfg: fake) == 0
    fake.uploaded.clear()
    capsys.readouterr()

    def forbidden_factory(config):
        raise AssertionError("validate must not create an S3 client")

    code = osb.main(["validate", "--input", str(out)], env=_env(),
                    client_factory=forbidden_factory)
    captured = capsys.readouterr()
    assert code == 0, captured.err
    summary = json.loads(captured.out)
    assert summary["action"] == "validate"
    assert summary["valid"] is True
    assert summary["objects"] == 3
    assert summary["bucket"] == "kraken-samples"
    assert fake.uploaded == []
    assert SECRET not in captured.out and SECRET not in captured.err

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    target = out / manifest["objects"][0]["file"]
    target.write_bytes(b"tampered")
    assert osb.main(["validate", "--input", str(out)], env=_env(),
                    client_factory=forbidden_factory) == 1
    tampered = capsys.readouterr()
    assert SECRET not in tampered.out and SECRET not in tampered.err
    assert fake.uploaded == []


def test_unexpected_client_error_does_not_print_credentials(capsys):
    def failing_factory(config):
        raise RuntimeError(f"client failed with {SECRET} and {config['access_key']}")

    code = osb.main(["export", "--output", "unused"], env=_env(), client_factory=failing_factory)
    captured = capsys.readouterr()
    assert code == 1
    assert "RuntimeError" in captured.err
    assert SECRET not in captured.out and SECRET not in captured.err
    assert "kraken_minio" not in captured.out and "kraken_minio" not in captured.err
