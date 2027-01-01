"""Unit tests for the allowlisted Docker socket proxy policy.

Negative coverage asserts that operations outside the broker's fixed contract
are denied: arbitrary exec, host mounts, privileges, host namespaces, devices,
capabilities, image pulls/builds, volume/network management and host socket
access.  The proxy never forwards a request that fails ``decide()``.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

MODULE_PATH = Path(__file__).resolve().parents[2] / "socket_proxy" / "server.py"
spec = importlib.util.spec_from_file_location("kraken_socket_proxy", MODULE_PATH)
assert spec and spec.loader
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)

ACTIVATION = {"aegis-kraken-sensors", "aegis-kraken-rdp", "aegis-kraken-broker"}
SANDBOX_IMAGES = {"kraken_sandbox"}
MANAGED_LABELS = {"kraken.managed": "true", "kraken.session": "session-1234"}


def _host_config(**overrides):
    host = {
        "Memory": 134217728,
        "ReadonlyRootfs": True,
        "NetworkMode": "none",
        "CapDrop": ["ALL"],
        "SecurityOpt": ["no-new-privileges:true"],
        "CpuQuota": 25000,
        "CpuPeriod": 100000,
        "Tmpfs": {
            "/tmp": "rw,noexec,nosuid,size=64m,mode=1777",
            "/home/sandbox": "rw,noexec,nosuid,size=64m,uid=1000,gid=1000,mode=0700",
        },
        "PidsLimit": 64,
    }
    host.update(overrides)
    return host


def _create_body(**overrides):
    body = {
        "Hostname": None,
        "Domainname": None,
        "ExposedPorts": None,
        "User": None,
        "Tty": False,
        "OpenStdin": False,
        "StdinOnce": False,
        "AttachStdin": False,
        "AttachStdout": False,
        "AttachStderr": False,
        "Env": None,
        "Cmd": None,
        "Image": "kraken_sandbox",
        "Volumes": None,
        "NetworkDisabled": False,
        "Entrypoint": None,
        "WorkingDir": None,
        "HostConfig": _host_config(),
        "NetworkingConfig": None,
        "MacAddress": None,
        "Labels": dict(MANAGED_LABELS),
        "StopSignal": None,
        "Healthcheck": None,
        "StopTimeout": None,
        "Runtime": None,
    }
    body.update(overrides)
    return body


def _decide(method, path, query="", body=b"", inspect_fn=None, **kwargs):
    return proxy.decide(
        method,
        path,
        query,
        body,
        inspect_fn,
        sandbox_images=SANDBOX_IMAGES,
        activation_names=ACTIVATION,
        **kwargs,
    )


def _inspect_result(labels=None, *, image="kraken_sandbox", host_extra=None):
    host = {
        "NetworkMode": "none",
        "Privileged": False,
        "ReadonlyRootfs": True,
        "CapDrop": ["ALL"],
        "CapAdd": None,
        "Binds": None,
        "Devices": [],
        "PidMode": "",
        "IpcMode": "private",
        "UsernsMode": "",
        "UTSMode": "",
        "SecurityOpt": ["no-new-privileges:true"],
        "Memory": proxy.SANDBOX_MEMORY_BYTES,
        "PidsLimit": proxy.SANDBOX_PIDS_LIMIT,
        "CpuPeriod": proxy.SANDBOX_CPU_PERIOD,
        "CpuQuota": proxy.SANDBOX_CPU_QUOTA,
        "Tmpfs": dict(proxy.SANDBOX_TMPFS),
    }
    host.update(host_extra or {})
    return {
        "Config": {
            "Image": image,
            "Labels": MANAGED_LABELS if labels is None else labels,
        },
        "HostConfig": host,
    }


MANAGED = _inspect_result()
UNMANAGED = _inspect_result({"app": "caddy"})


def _exec_body(**overrides):
    body = {
        "Container": "sb123",
        "User": "",
        "Privileged": False,
        "Tty": False,
        "AttachStdin": False,
        "AttachStdout": True,
        "AttachStderr": True,
        "Cmd": ["sh", "-c", "id"],
        "Env": None,
    }
    body.update(overrides)
    return body


def test_ping_and_version_are_allowed():
    assert _decide("GET", "/_ping")["action"] == "ping"
    assert _decide("HEAD", "/_ping")["action"] == "ping"
    assert _decide("GET", "/v1.45/_ping")["action"] == "ping"
    assert _decide("GET", "/v1.45/version")["action"] == "version"


def test_create_sandbox_policy_accepts_fixed_payload():
    body = json.dumps(_create_body()).encode()
    route = _decide("POST", "/v1.45/containers/create", "name=kraken_sb_abc123", body)
    assert route["action"] == "create_sandbox"
    hyphen = _decide(
        "POST", "/v1.45/containers/create", "name=kraken_sb_session-1234", body
    )
    assert hyphen["action"] == "create_sandbox"


def test_proxy_policy_matches_broker_sandbox_policy():
    from app.services.sandbox_policy import SANDBOX_RUN_KWARGS

    assert SANDBOX_RUN_KWARGS["mem_limit"] == "128m"
    assert proxy.SANDBOX_MEMORY_BYTES == 128 * 1024 * 1024
    assert proxy.SANDBOX_PIDS_LIMIT == SANDBOX_RUN_KWARGS["pids_limit"] == 64
    assert proxy.SANDBOX_CPU_PERIOD == SANDBOX_RUN_KWARGS["cpu_period"] == 100000
    assert proxy.SANDBOX_CPU_QUOTA == SANDBOX_RUN_KWARGS["cpu_quota"] == 25000
    assert proxy.SANDBOX_SECURITY_OPT == SANDBOX_RUN_KWARGS["security_opt"]
    assert proxy.SANDBOX_TMPFS == SANDBOX_RUN_KWARGS["tmpfs"]
    assert SANDBOX_RUN_KWARGS["cap_drop"] == ["ALL"]
    assert SANDBOX_RUN_KWARGS["network_mode"] == "none"
    assert SANDBOX_RUN_KWARGS["read_only"] is True


@pytest.mark.parametrize(
    "mutate",
    [
        # Privileges, namespaces and host access.
        lambda d: d["HostConfig"].update(Privileged=True),
        lambda d: d["HostConfig"].update(CapAdd=["SYS_ADMIN"]),
        lambda d: d["HostConfig"].update(Binds=["/:/host"]),
        lambda d: d["HostConfig"].update(Mounts=[{"Type": "bind", "Source": "/", "Target": "/host"}]),
        lambda d: d["HostConfig"].update(Devices=[{"PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda"}]),
        lambda d: d["HostConfig"].update(DeviceRequests=[{"Driver": "nvidia"}]),
        lambda d: d["HostConfig"].update(NetworkMode="bridge"),
        lambda d: d["HostConfig"].update(NetworkMode="host"),
        lambda d: d["HostConfig"].update(PidMode="host"),
        lambda d: d["HostConfig"].update(IpcMode="host"),
        lambda d: d["HostConfig"].update(UsernsMode="host"),
        lambda d: d["HostConfig"].update(UTSMode="host"),
        lambda d: d["HostConfig"].update(CgroupnsMode="host"),
        lambda d: d["HostConfig"].update(GroupAdd=["docker"]),
        lambda d: d["HostConfig"].update(PortBindings={"80/tcp": [{"HostPort": "80"}]}),
        lambda d: d["HostConfig"].update(PublishAllPorts=True),
        lambda d: d["HostConfig"].update(ExtraHosts=["host.docker.internal:host-gateway"]),
        lambda d: d["HostConfig"].update(Dns=["8.8.8.8"]),
        lambda d: d["HostConfig"].update(Links=["other:alias"]),
        lambda d: d["HostConfig"].update(AutoRemove=True),
        lambda d: d["HostConfig"].update(RestartPolicy={"Name": "always"}),
        lambda d: d["HostConfig"].update(Sysctls={"kernel.unprivileged_userns_clone": "1"}),
        lambda d: d["HostConfig"].update(Ulimits=[{"Name": "nofile", "Soft": 65536, "Hard": 65536}]),
        lambda d: d["HostConfig"].update(LogConfig={"Type": "journald"}),
        lambda d: d["HostConfig"].update(CgroupParent="parent"),
        # Hardening and quotas are exact, not ranges.
        lambda d: d["HostConfig"].update(CapDrop=[]),
        lambda d: d["HostConfig"].update(SecurityOpt=[]),
        lambda d: d["HostConfig"].update(SecurityOpt=["no-new-privileges:true", "seccomp=unconfined"]),
        lambda d: d["HostConfig"].update(SecurityOpt=["no-new-privileges:true", "apparmor=unconfined"]),
        lambda d: d["HostConfig"].update(SecurityOpt=["no-new-privileges:true", "label=disable"]),
        lambda d: d["HostConfig"].update(ReadonlyRootfs=False),
        lambda d: d["HostConfig"].update(Memory=2 * 1024 ** 3),
        lambda d: d["HostConfig"].update(Memory=64 * 1024 ** 2),
        lambda d: d["HostConfig"].update(Memory=True),
        lambda d: d["HostConfig"].update(PidsLimit=5000),
        lambda d: d["HostConfig"].update(PidsLimit=256),
        lambda d: d["HostConfig"].update(CpuQuota=200000),
        lambda d: d["HostConfig"].update(CpuPeriod=50000),
        lambda d: d["HostConfig"]["Tmpfs"].update({"/tmp": "rw,size=64m"}),
        lambda d: d["HostConfig"]["Tmpfs"].update({"/tmp": "rw,noexec,nosuid,size=128m"}),
        lambda d: d["HostConfig"]["Tmpfs"].update({"/var/run": "rw,noexec,nosuid,size=1m"}),
        lambda d: d["HostConfig"]["Tmpfs"].pop("/home/sandbox"),
        # Container identity and unsupported create fields.
        lambda d: d.update(Image="postgres:15"),
        lambda d: d.update(Image="kraken_sandbox:latest"),
        lambda d: d.update(Labels={"kraken.managed": "false"}),
        lambda d: d.update(Labels={"kraken.managed": "true"}),
        lambda d: d.update(Labels={**MANAGED_LABELS, "extra": "x"}),
        lambda d: d.update(Labels={"kraken.managed": "true", "kraken.session": "short"}),
        lambda d: d.update(Labels={"kraken.managed": "true", "kraken.session": "bad/session"}),
        lambda d: d.update(Labels={"kraken.managed": "true", "kraken.session": 12345678}),
        lambda d: d.update(Cmd=["sh", "-c", "id"]),
        lambda d: d.update(Entrypoint=["/bin/sh"]),
        lambda d: d.update(Env=["KRAKEN_INTERNAL_API_KEY=leak"]),
        lambda d: d.update(Volumes={"/host": {}}),
        lambda d: d.update(User="root"),
        lambda d: d.update(User="0"),
        lambda d: d.update(Hostname="host"),
        lambda d: d.update(Domainname="example.com"),
        lambda d: d.update(ExposedPorts={"80/tcp": {}}),
        lambda d: d.update(WorkingDir="/host"),
        lambda d: d.update(NetworkingConfig={"EndpointsConfig": {"bridge": {}}}),
        lambda d: d.update(MacAddress="02:42:ac:11:00:02"),
        lambda d: d.update(Healthcheck={"Test": ["CMD", "true"]}),
        lambda d: d.update(StopSignal="SIGKILL"),
        lambda d: d.update(StopTimeout=1),
        lambda d: d.update(Runtime="runsc"),
        lambda d: d.update(Tty=True),
        lambda d: d.update(OpenStdin=True),
        lambda d: d.update(StdinOnce=True),
        lambda d: d.update(AttachStdin=True),
        lambda d: d.update(AttachStdout=True),
        lambda d: d.update(AttachStderr=True),
        lambda d: d.update(NetworkDisabled=True),
        lambda d: d.update(ExtraField="ignored-by-docker"),
    ],
)
def test_create_sandbox_policy_rejects_unsafe_payloads(mutate):
    data = _create_body()
    mutate(data)
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST",
            "/v1.45/containers/create",
            "name=kraken_sb_abc123",
            json.dumps(data).encode(),
        )


@pytest.mark.parametrize("name", ["", "other", "kraken_sb_", "kraken_sb_a/b", "kraken_sb_a.b", "aegis-kraken"])
def test_create_sandbox_rejects_other_names(name):
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST",
            "/v1.45/containers/create",
            f"name={name}",
            json.dumps(_create_body()).encode(),
        )


def test_create_sandbox_rejects_extra_query_or_body_fields():
    body = json.dumps(_create_body()).encode()
    with pytest.raises(proxy.ProxyDenied):
        _decide("POST", "/v1.45/containers/create", "name=kraken_sb_abc&platform=x", body)
    with pytest.raises(proxy.ProxyDenied):
        _decide("POST", "/v1.45/containers/create", "name=kraken_sb_abc&name=dup", body)
    for invalid in (b"", b"[]", b"{not json", b"\xff"):
        with pytest.raises(proxy.ProxyDenied):
            _decide("POST", "/v1.45/containers/create", "name=kraken_sb_abc", invalid)
    no_host = _create_body()
    no_host["HostConfig"] = "none"
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST",
            "/v1.45/containers/create",
            "name=kraken_sb_abc",
            json.dumps(no_host).encode(),
        )


def test_container_list_forces_managed_label_and_rejects_other_filters():
    route = _decide(
        "GET", "/v1.45/containers/json",
        "limit=-1&all=1&size=0&trunc_cmd=0&filters=%7B%22label%22%3A%5B%22kraken.session%3Ds1%22%5D%7D",
    )
    assert route["target"].startswith("/v1.45/containers/json?")
    assert route["target"].count("/containers/json") == 1
    assert "kraken.managed%3Dtrue" in route["target"]
    with pytest.raises(proxy.ProxyDenied):
        _decide("GET", "/v1.45/containers/json", "filters=%7B%22name%22%3A%22aegis%22%7D")
    with pytest.raises(proxy.ProxyDenied):
        _decide("GET", "/v1.45/containers/json", "all=1&size=2")
    with pytest.raises(proxy.ProxyDenied):
        _decide("GET", "/v1.45/containers/json", "all=1&limit=abc")


def test_inspect_and_lifecycle_are_scoped_to_activation_or_managed_sandboxes():
    assert _decide(
        "GET", "/v1.45/containers/aegis-kraken-sensors/json", inspect_fn=lambda _: UNMANAGED
    )["action"] == "inspect_container"
    assert _decide(
        "POST", "/v1.45/containers/aegis-kraken-rdp/start", inspect_fn=lambda _: UNMANAGED
    )["action"] == "start"
    assert _decide(
        "POST", "/v1.45/containers/aegis-kraken-rdp/stop?t=5", inspect_fn=lambda _: UNMANAGED
    )["action"] == "stop"
    with pytest.raises(proxy.ProxyDenied):
        _decide("GET", "/v1.45/containers/aegis-kraken/json", inspect_fn=lambda _: UNMANAGED)
    with pytest.raises(proxy.ProxyDenied):
        _decide("DELETE", "/v1.45/containers/aegis-kraken-sensors", inspect_fn=lambda _: UNMANAGED)
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST", "/v1.45/containers/aegis-kraken-sensors/exec",
            body=json.dumps(_exec_body(Container="aegis-kraken-sensors")).encode(),
            inspect_fn=lambda _: UNMANAGED,
        )
    with pytest.raises(proxy.ProxyDenied):
        _decide("DELETE", "/v1.45/containers/sb123", inspect_fn=lambda _: UNMANAGED)
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "GET", "/v1.45/containers/sb123/changes", inspect_fn=lambda _: UNMANAGED
        )
    assert _decide(
        "POST", "/v1.45/containers/sb123/stop?t=5", inspect_fn=lambda _: MANAGED
    )["action"] == "stop"
    assert _decide(
        "POST", "/v1.45/containers/sb123/start", inspect_fn=lambda _: MANAGED
    )["action"] == "start"
    assert _decide(
        "DELETE", "/v1.45/containers/sb123?force=True", inspect_fn=lambda _: MANAGED
    )["action"] == "delete_sandbox"
    assert _decide(
        "GET", "/v1.45/containers/sb123/changes", inspect_fn=lambda _: MANAGED
    )["action"] == "changes"
    assert _decide(
        "GET", "/v1.45/containers/sb123/archive", "path=/tmp/sample.bin",
        inspect_fn=lambda _: MANAGED,
    )["action"] == "archive"
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "GET", "/v1.45/containers/sb123/archive", "path=relative",
            inspect_fn=lambda _: MANAGED,
        )
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST", "/v1.45/containers/sb123/stop", "t=abc", inspect_fn=lambda _: MANAGED
        )
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST", "/v1.45/containers/sb123/start", "checkpoint=x", inspect_fn=lambda _: MANAGED
        )


@pytest.mark.parametrize(
    "attrs",
    [
        _inspect_result(image="postgres:15"),
        _inspect_result(image="kraken_sandbox:latest"),
        _inspect_result({"kraken.managed": "false", "kraken.session": "session-1234"}),
        _inspect_result({"kraken.managed": "true", "kraken.session": "short"}),
        _inspect_result({"kraken.managed": "true", "kraken.session": "bad/session"}),
        _inspect_result(host_extra={"NetworkMode": "bridge"}),
        _inspect_result(host_extra={"NetworkMode": "host"}),
        _inspect_result(host_extra={"Privileged": True}),
        _inspect_result(host_extra={"ReadonlyRootfs": False}),
        _inspect_result(host_extra={"CapDrop": []}),
        _inspect_result(host_extra={"CapDrop": ["ALL"], "CapAdd": ["NET_RAW"]}),
        _inspect_result(host_extra={"Binds": ["/:/host"]}),
        _inspect_result(host_extra={"Devices": [{"PathOnHost": "/dev/sda"}]}),
        _inspect_result(host_extra={"PidMode": "host"}),
        _inspect_result(host_extra={"IpcMode": "host"}),
        _inspect_result(host_extra={"UsernsMode": "host"}),
        _inspect_result(host_extra={"UTSMode": "host"}),
        _inspect_result(host_extra={"SecurityOpt": []}),
        _inspect_result(host_extra={"SecurityOpt": ["no-new-privileges:true", "seccomp=unconfined"]}),
        _inspect_result(host_extra={"Memory": 2 * 1024 ** 3}),
        _inspect_result(host_extra={"Memory": True}),
        _inspect_result(host_extra={"PidsLimit": 5000}),
        _inspect_result(host_extra={"CpuPeriod": 50000}),
        _inspect_result(host_extra={"CpuQuota": 200000}),
        _inspect_result(host_extra={"Tmpfs": {"/tmp": "rw,size=64m"}}),
        _inspect_result(host_extra={"CapDrop": ["ALL", "NET_RAW"]}),
        _inspect_result(host_extra={"PortBindings": {"80/tcp": [{"HostPort": "80"}]}}),
        _inspect_result(host_extra={"Mounts": [{"Type": "bind", "Source": "/", "Target": "/host"}]}),
        _inspect_result(host_extra={"Runtime": "runsc"}),
        _inspect_result(host_extra={"RestartPolicy": {"Name": "always"}}),
        _inspect_result(host_extra={"Sysctls": {"net.ipv4.ip_forward": "1"}}),
        {"Config": {"Labels": MANAGED_LABELS}, "HostConfig": {}},
        {"Config": {"Image": "kraken_sandbox", "Labels": MANAGED_LABELS}},
    ],
)
def test_unsafe_managed_containers_are_not_recognised_as_sandboxes(attrs):
    fn = lambda _: attrs
    with pytest.raises(proxy.ProxyDenied):
        _decide("GET", "/v1.45/containers/sb123/json", inspect_fn=fn)
    with pytest.raises(proxy.ProxyDenied):
        _decide("DELETE", "/v1.45/containers/sb123?force=True", inspect_fn=fn)
    with pytest.raises(proxy.ProxyDenied):
        _decide("GET", "/v1.45/containers/sb123/changes", inspect_fn=fn)
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST", "/v1.45/containers/sb123/exec",
            body=json.dumps(_exec_body()).encode(), inspect_fn=fn,
        )


@pytest.mark.parametrize(
    "path",
    ["/tmp/sample.bin", "/tmp/dir/file", "/var/tmp/out", "/root/out", "/home/sandbox/out"],
)
def test_archive_paths_inside_capture_prefixes_are_allowed(path):
    route = _decide(
        "GET", "/v1.45/containers/sb123/archive", f"path={path}", inspect_fn=lambda _: MANAGED
    )
    assert route["action"] == "archive"


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/var/run/docker.sock",
        "/tmp",
        "/tmp/",
        "/tmp/../etc/passwd",
        "/tmp/..",
        "/tmp/./file",
        "/var/tmp",
        "/root",
        "/home/sandbox",
        "/home/sandbox/../etc/passwd",
        "/tmp//file",
        "/tmp/file\\name",
        "relative",
        "tmp/file",
        "",
    ],
)
def test_archive_paths_outside_capture_prefixes_are_rejected(path):
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "GET", "/v1.45/containers/sb123/archive", f"path={path}", inspect_fn=lambda _: MANAGED
        )


def test_archive_rejects_extra_or_missing_query():
    for query in ("", "path=/tmp/a&path=/tmp/b", "path=/tmp/a&download=1", "other=/tmp/a"):
        with pytest.raises(proxy.ProxyDenied):
            _decide(
                "GET", "/v1.45/containers/sb123/archive", query, inspect_fn=lambda _: MANAGED
            )


def test_exec_create_and_start_require_managed_container_and_issued_id():
    body = json.dumps(_exec_body()).encode()
    assert _decide(
        "POST", "/v1.45/containers/sb123/exec", body=body, inspect_fn=lambda _: MANAGED
    )["track_exec"] is True
    bad_bodies = [
        _exec_body(Container="other"),
        _exec_body(Container=None),
        _exec_body(Container=123),
        {k: v for k, v in _exec_body().items() if k != "Container"},
        _exec_body(Env=["SECRET=x"]),
        _exec_body(AttachStdin=True),
        _exec_body(Tty=True),
        _exec_body(WorkingDir="/etc"),
        _exec_body(Detach=True),
        _exec_body(User="root"),
        _exec_body(User="0"),
        _exec_body(Privileged=True),
        _exec_body(detachKeys="ctrl-p"),
        _exec_body(ExtraField="x"),
        _exec_body(Cmd=["id"]),
        _exec_body(Cmd=["sh", "-c"]),
        _exec_body(Cmd=["sh", "-c", "id", "extra"]),
        _exec_body(Cmd=["python", "-c", "id"]),
        _exec_body(Cmd=["bash", "-c", "id"]),
        _exec_body(Cmd=["sh", "-c", ""]),
                    _exec_body(Cmd=["sh", "-c", "x" * (proxy.MAX_EXEC_COMMAND_CHARS + 1)]),
        _exec_body(Cmd=["sh", "-c", "id\x00x"]),
        _exec_body(Cmd="id"),
        _exec_body(Cmd=[]),
    ]
    for bad in bad_bodies:
        with pytest.raises(proxy.ProxyDenied):
            _decide(
                "POST", "/v1.45/containers/sb123/exec",
                body=json.dumps(bad).encode(),
                inspect_fn=lambda _: MANAGED,
            )
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST", "/v1.45/containers/aegis-kraken-sensors/exec",
            body=json.dumps(_exec_body(Container="aegis-kraken-sensors")).encode(),
            inspect_fn=lambda _: UNMANAGED,
        )
    with pytest.raises(proxy.ProxyDenied):
        _decide(
            "POST", "/v1.45/containers/sb123/exec", "detach=1",
            body=body, inspect_fn=lambda _: MANAGED,
        )
    with pytest.raises(proxy.ProxyDenied):
        _decide("POST", "/v1.45/exec/abcdef123456/start", exec_ids=set())
    route = _decide(
        "POST", "/v1.45/exec/abcdef123456/start",
        body=json.dumps({"Detach": False, "Tty": False}).encode(),
        exec_ids={"abcdef123456"},
    )
    assert route["action"] == "exec_start"
    assert _decide("POST", "/v1.45/exec/abcdef123456/start", exec_ids={"abcdef123456"})[
        "action"
    ] == "exec_start"
    inspect = _decide("GET", "/v1.45/exec/abcdef123456/json", exec_ids={"abcdef123456"})
    assert inspect["action"] == "exec_inspect"
    with pytest.raises(proxy.ProxyDenied):
        _decide("GET", "/v1.45/exec/abcdef123456/json", exec_ids=set())
    for bad_start in (
        {"Detach": True},
        {"Tty": True},
        {"Detach": False, "Tty": False, "Extra": 1},
        {"Detach": False, "Tty": False, "Cmd": ["id"]},
    ):
        with pytest.raises(proxy.ProxyDenied):
            _decide(
                "POST", "/v1.45/exec/abcdef123456/start",
                body=json.dumps(bad_start).encode(),
                exec_ids={"abcdef123456"},
            )
    for bad_query in ("detach=1", "tty=1", "x=1"):
        with pytest.raises(proxy.ProxyDenied):
            _decide(
                "POST", "/v1.45/exec/abcdef123456/start", bad_query,
                exec_ids={"abcdef123456"},
            )
        with pytest.raises(proxy.ProxyDenied):
            _decide(
                "GET", "/v1.45/exec/abcdef123456/json", bad_query,
                exec_ids={"abcdef123456"},
            )
    for bad_id in ("ABC123", "abc", "a" * 129, "abcdef12345g"):
        with pytest.raises(proxy.ProxyDenied):
            _decide("GET", f"/v1.45/exec/{bad_id}/json", exec_ids={"abcdef123456"})


def test_dangerous_endpoints_are_denied():
    for method, path, query in [
        ("GET", "/images/json", ""),
        ("GET", "/images/kraken_sandbox/json", ""),
        ("DELETE", "/images/kraken_sandbox", ""),
        ("POST", "/images/create", "fromImage=alpine"),
        ("POST", "/build", "t=evil"),
        ("POST", "/commit", "container=sb123"),
        ("POST", "/auth", ""),
        ("GET", "/info", ""),
        ("GET", "/events", ""),
        ("GET", "/system/df", ""),
        ("POST", "/containers/prune", ""),
        ("POST", "/volumes/create", ""),
        ("GET", "/volumes", ""),
        ("DELETE", "/volumes/data", ""),
        ("POST", "/networks/create", ""),
        ("GET", "/networks", ""),
        ("POST", "/networks/bridge/connect", ""),
        ("DELETE", "/networks/bridge", ""),
        ("POST", "/containers/sb123/update", ""),
        ("POST", "/containers/sb123/rename", "name=x"),
        ("POST", "/containers/sb123/kill", ""),
        ("POST", "/containers/sb123/pause", ""),
        ("POST", "/containers/sb123/restart", ""),
        ("GET", "/containers/sb123/logs", ""),
        ("GET", "/containers/sb123/export", ""),
        ("GET", "/containers/sb123/top", ""),
        ("GET", "/containers/sb123/stats", ""),
        ("POST", "/containers/sb123/wait", ""),
        ("POST", "/containers/sb123/resize", ""),
        ("GET", "/containers/sb123/port", ""),
        ("GET", "/containers/sb123/attach", ""),
        ("PUT", "/containers/sb123/archive", "path=/tmp/x"),
        ("POST", "/services/create", ""),
        ("GET", "/swarm", ""),
        ("GET", "/secrets", ""),
        ("GET", "/configs", ""),
        ("GET", "/plugins", ""),
        ("POST", "/exec/abcdef123456/resize", ""),
    ]:
        with pytest.raises(proxy.ProxyDenied):
            _decide(method, path, query, inspect_fn=lambda _: MANAGED, exec_ids={"abcdef123456"})


def test_path_tricks_are_rejected():
    for path in [
        "/v1.45/../containers/json",
        "/containers//json",
        "/containers/%2e%2e/json",
        "/containers/sb123/json%5c",
        "/var/run/docker.sock",
        "http://docker/containers/json",
        "/containers/sb123/json\\",
        "/containers/sb123/exec/",
        "/v1.45/containers/sb123/../../images/json",
    ]:
        with pytest.raises(proxy.ProxyDenied):
            _decide("GET", path, inspect_fn=lambda _: MANAGED)
