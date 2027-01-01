"""Sandbox broker capture: tmpfs files via bounded exec and safe extraction."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
from pathlib import Path

from broker import main

MODULE_PATH = Path(__file__).resolve().parents[2] / "socket_proxy" / "server.py"
spec = importlib.util.spec_from_file_location("kraken_socket_proxy_capture", MODULE_PATH)
assert spec and spec.loader
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)


def _tar(files: dict[str, bytes], symlinks: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(content))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tar.addfile(info)
    return buffer.getvalue()


class _Stream:
    def __init__(self, chunks: list[bytes]):
        self._chunks = iter([(chunk, None) for chunk in chunks])
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._chunks)

    def close(self):
        self.closed = True


class _Result:
    def __init__(self, output, exit_code=None):
        self.output = output
        self.exit_code = exit_code


class _FakeContainer:
    def __init__(
        self,
        *,
        diff=None,
        diff_error: Exception | None = None,
        archives: dict[str, bytes] | None = None,
        streams: dict[str, bytes | list[bytes]] | None = None,
        exec_error: Exception | None = None,
    ):
        self._diff = diff or []
        self._diff_error = diff_error
        self._archives = archives or {}
        self._streams = streams or {}
        self._exec_error = exec_error
        self.exec_calls: list[tuple[list[str], dict]] = []
        self.opened_streams: list[_Stream] = []

    def diff(self):
        if self._diff_error:
            raise self._diff_error
        return self._diff

    def get_archive(self, path: str):
        data = self._archives[path]
        return iter([data]), {"size": len(data)}

    def exec_run(self, cmd, **kwargs):
        self.exec_calls.append((cmd, kwargs))
        if self._exec_error:
            raise self._exec_error
        directory = next(d for d in main.TMPFS_CAPTURE_DIRS if f"-C {d} " in cmd[-1])
        raw = self._streams.get(directory, b"")
        chunks = [raw] if isinstance(raw, bytes) else list(raw)
        stream = _Stream(chunks)
        self.opened_streams.append(stream)
        return _Result(stream)


def _prepare(monkeypatch, tmp_path) -> Path:
    malware = tmp_path / "malware"
    monkeypatch.setattr(main, "MALWARE_DIR", str(malware))
    monkeypatch.setattr(main, "prune_malware", lambda *args, **kwargs: None)
    return malware


def test_capture_extracts_tmpfs_files_via_bounded_exec(monkeypatch, tmp_path):
    malware = _prepare(monkeypatch, tmp_path)
    container = _FakeContainer(
        streams={
            "/tmp": _tar({"probe.txt": b"tmpfs-sample"}),
            "/home/sandbox": _tar({"note.txt": b"home-sample"}),
        }
    )

    samples = main._capture(container)

    assert {item["filename"] for item in samples} == {"probe.txt", "note.txt"}
    assert len(container.exec_calls) == 2
    for cmd, kwargs in container.exec_calls:
        assert cmd[:2] == ["sh", "-c"]
        assert kwargs == {"stream": True, "demux": True}
        assert "timeout 10 tar -cf - -C " in cmd[2]
    for content in (b"tmpfs-sample", b"home-sample"):
        target = malware / hashlib.sha256(content).hexdigest()
        assert target.read_bytes() == content
    assert all(stream.closed for stream in container.opened_streams)


def test_capture_skips_oversized_tmpfs_stream_and_closes_it(monkeypatch, tmp_path):
    malware = _prepare(monkeypatch, tmp_path)
    monkeypatch.setattr(main, "MAX_SESSION_BYTES", 32)
    archive = _tar({"big.txt": b"x" * 128})
    container = _FakeContainer(streams={"/tmp": [archive[:20], archive[20:]]})

    samples = main._capture(container)

    assert samples == []
    assert not any(malware.iterdir())
    assert all(stream.closed for stream in container.opened_streams)


def test_capture_merges_diff_archive_and_tmpfs_without_duplicates(monkeypatch, tmp_path):
    _prepare(monkeypatch, tmp_path)
    identical = b"same-content"
    container = _FakeContainer(
        diff=[{"Kind": 0, "Path": "/root/a.txt"}],
        archives={"/root/a.txt": _tar({"a.txt": identical})},
        streams={
            "/tmp": _tar({"a.txt": identical}),
            "/home/sandbox": _tar({"b.txt": b"other-content"}),
        },
    )

    samples = main._capture(container)

    assert {item["sha256"] for item in samples} == {
        hashlib.sha256(identical).hexdigest(),
        hashlib.sha256(b"other-content").hexdigest(),
    }
    assert len(samples) == 2


def test_capture_continues_to_tmpfs_when_diff_or_exec_fails(monkeypatch, tmp_path):
    _prepare(monkeypatch, tmp_path)
    container = _FakeContainer(
        diff_error=RuntimeError("diff unavailable"),
        streams={"/tmp": _tar({"probe.txt": b"tmpfs-sample"})},
    )

    samples = main._capture(container)

    assert [item["filename"] for item in samples] == ["probe.txt"]

    failing = _FakeContainer(
        diff_error=RuntimeError("diff unavailable"),
        exec_error=RuntimeError("exec denied"),
    )
    assert main._capture(failing) == []


def test_capture_rejects_traversal_and_non_regular_tar_members(monkeypatch, tmp_path):
    malware = _prepare(monkeypatch, tmp_path)
    archive = _tar(
        {"../escape.txt": b"escape", "ok.txt": b"safe"},
        symlinks={"link": "/etc/passwd"},
    )
    container = _FakeContainer(streams={"/tmp": archive})

    samples = main._capture(container)

    assert [item["filename"] for item in samples] == ["ok.txt"]
    assert not (malware.parent / "escape.txt").exists()
    assert not (malware / "link").exists()
    assert len(list(malware.iterdir())) == 1


def test_tmpfs_capture_commands_fit_proxy_exec_contract():
    for directory in main.TMPFS_CAPTURE_DIRS:
        command = main._tmpfs_capture_command(directory)
        assert len(command) <= proxy.MAX_EXEC_COMMAND_CHARS
        body = json.dumps({"Container": "sb123", "Cmd": ["sh", "-c", command]})
        proxy.validate_exec_payload(body.encode(), "sb123")


def test_exec_command_wraps_timeout_and_fits_proxy_contract(monkeypatch):
    calls = []

    class _ExecContainer:
        labels = {"kraken.managed": "true"}

        def exec_run(self, cmd, **kwargs):
            calls.append((cmd, kwargs))
            return _Result(b"ok\n", exit_code=124)

    monkeypatch.setattr(main, "_managed_container", lambda cid: _ExecContainer())
    result = main.exec_command("sb123", main.ExecRequest(cmd="echo 'x'; sleep 30"))
    assert result["output"] == "ok\n"
    assert result["exit_code"] == 124
    assert result["timed_out"] is True
    assert result["timeout_s"] == main.EXEC_TIMEOUT_S
    assert len(calls) == 1
    cmd, kwargs = calls[0]
    assert kwargs == {}
    assert cmd[:2] == ["sh", "-c"]
    assert cmd[2].startswith(f"timeout {main.EXEC_TIMEOUT_S} sh -c ")
    body = json.dumps({"Container": "sb123", "Cmd": cmd})
    proxy.validate_exec_payload(body.encode(), "sb123")


def test_exec_command_worst_case_quoting_fits_proxy_limit(monkeypatch):
    captured = []

    class _ExecContainer:
        labels = {"kraken.managed": "true"}

        def exec_run(self, cmd, **kwargs):
            captured.append(cmd)
            return _Result(b"", exit_code=0)

    monkeypatch.setattr(main, "_managed_container", lambda cid: _ExecContainer())
    payload = "'" * 512
    result = main.exec_command("sb123", main.ExecRequest(cmd=payload))
    assert result["timed_out"] is False
    cmd = captured[0]
    assert len(cmd[2]) <= proxy.MAX_EXEC_COMMAND_CHARS
    body = json.dumps({"Container": "sb123", "Cmd": cmd})
    proxy.validate_exec_payload(body.encode(), "sb123")
