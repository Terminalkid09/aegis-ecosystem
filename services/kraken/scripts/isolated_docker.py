"""Isolated Docker resources for Kraken real-dependency proofs.

Every resource name includes a random run token and the label
``kraken.test=<token>``. Only resources created by the instance are removed,
and cleanup is verified. The shared Aegis/Kraken stack is never touched.
"""
from __future__ import annotations

import secrets
import socket
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field


def run_cmd(args: list[str], *, check: bool = True, capture: bool = True,
            timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        args, check=check, text=True, timeout=timeout,
        capture_output=capture,
    )


def docker(*args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    return run_cmd(["docker", *args], check=check, timeout=timeout)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def docker_available() -> bool:
    try:
        return docker("info", "--format", "{{.ServerVersion}}").returncode == 0
    except Exception:
        return False


def image_exists(image: str) -> bool:
    return docker("image", "inspect", image, check=False).returncode == 0


def shared_containers() -> list[str]:
    out = docker("ps", "--format", "{{.Names}}").stdout.splitlines()
    return sorted(name.strip() for name in out if name.strip())


def cleanup_evidence(
    prefix: str,
    before: list[str],
    after: list[str],
    leftovers: dict,
) -> dict:
    """Summarize cleanup without failing on unrelated stack changes.

    The shared Docker host can change during a run because of other activity.
    Only resources owned by this run (its label leftovers or names with the
    run prefix) make cleanup fail; the external before/after diff is recorded
    as evidence instead.
    """
    own_running = sorted(
        name for name in after
        if name == prefix or name.startswith(f"{prefix}-")
    )
    return {
        "shared_stack": {
            "before": len(before),
            "after": len(after),
            "unchanged": before == after,
            "added_outside": sorted(set(after) - set(before)),
            "removed_outside": sorted(set(before) - set(after)),
        },
        "cleanup": {
            "leftovers": leftovers,
            "own_running": own_running,
            "clean": not any(leftovers.values()) and not own_running,
        },
    }


@dataclass
class IsolatedEnv:
    prefix: str = "kraken-it"
    token: str = field(default_factory=lambda: secrets.token_hex(4))
    network: str = ""
    labels: dict = field(default_factory=dict)
    containers: list[str] = field(default_factory=list)
    volumes: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.network = f"{self.prefix}-{self.token}-net"
        self.labels = {"kraken.test": self.token}

    def label_args(self) -> list[str]:
        args: list[str] = []
        for key, value in self.labels.items():
            args += ["--label", f"{key}={value}"]
        return args

    def create_network(self) -> None:
        docker("network", "create", *self.label_args(), self.network)

    def start_postgres(self, *, user: str = "kraken", password: str = "kraken_it_pass",
                       db: str = "krakendb", image: str = "postgres:16-alpine") -> tuple[str, int]:
        if not image_exists(image):
            raise RuntimeError(f"local image not available: {image}")
        name = f"{self.prefix}-{self.token}-pg"
        volume = f"{self.prefix}-{self.token}-pgdata"
        port = free_port()
        docker("volume", "create", *self.label_args(), volume)
        self.volumes.append(volume)
        docker(
            "run", "-d", "--name", name, *self.label_args(),
            "--network", self.network,
            "-p", f"127.0.0.1:{port}:5432",
            "-e", f"POSTGRES_USER={user}",
            "-e", f"POSTGRES_PASSWORD={password}",
            "-e", f"POSTGRES_DB={db}",
            "-v", f"{volume}:/var/lib/postgresql/data",
            image,
        )
        self.containers.append(name)
        deadline = time.time() + 90
        while time.time() < deadline:
            probe = docker(
                "exec", "-e", f"PGPASSWORD={password}", name,
                "psql", "-U", user, "-d", db, "-tAc", "SELECT 1", check=False,
            )
            # The entrypoint runs a temporary init server: only a real
            # post-init query proves the final server accepts connections.
            if probe.returncode == 0 and probe.stdout.strip() == "1":
                time.sleep(0.3)
                return name, port
            time.sleep(1)
        raise RuntimeError(f"postgres container did not become ready: {name}")

    def start_redis(self, *, image: str = "redis:7-alpine") -> tuple[str, int]:
        if not image_exists(image):
            raise RuntimeError(f"local image not available: {image}")
        name = f"{self.prefix}-{self.token}-redis"
        port = free_port()
        docker(
            "run", "-d", "--name", name, *self.label_args(),
            "--network", self.network,
            "-p", f"127.0.0.1:{port}:6379",
            image, "redis-server", "--save", "", "--appendonly", "no",
        )
        self.containers.append(name)
        deadline = time.time() + 30
        while time.time() < deadline:
            probe = docker("exec", name, "redis-cli", "ping", check=False)
            if probe.returncode == 0 and "PONG" in probe.stdout:
                return name, port
            time.sleep(0.5)
        raise RuntimeError(f"redis container did not become ready: {name}")

    def start_minio(self, *, user: str = "kraken_minio", password: str = "kraken_minio_pass",
                    image: str = "elestio/minio:latest") -> tuple[str, int]:
        """Start an isolated MinIO (S3-compatible) instance on a loopback port."""
        if not image_exists(image):
            raise RuntimeError(
                f"local image not available: {image} (docker pull {image})"
            )
        name = f"{self.prefix}-{self.token}-minio"
        volume = f"{self.prefix}-{self.token}-miniodata"
        port = free_port()
        docker("volume", "create", *self.label_args(), volume)
        self.volumes.append(volume)
        docker(
            "run", "-d", "--name", name, *self.label_args(),
            "--network", self.network,
            "-p", f"127.0.0.1:{port}:9000",
            "-e", f"MINIO_ROOT_USER={user}",
            "-e", f"MINIO_ROOT_PASSWORD={password}",
            "-v", f"{volume}:/data",
            image, "server", "/data",
        )
        self.containers.append(name)
        deadline = time.time() + 60
        url = f"http://127.0.0.1:{port}/minio/health/ready"
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=2) as resp:
                    if resp.status == 200:
                        return name, port
            except Exception:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"minio container did not become ready: {name}")

    def cleanup(self) -> None:
        for name in self.containers:
            docker("rm", "-f", name, check=False)
        for volume in self.volumes:
            docker("volume", "rm", "-f", volume, check=False)
        docker("network", "rm", self.network, check=False)

    def leftovers(self) -> dict:
        """Return any Docker resources still carrying this run's label/name."""
        by_label = self.label_args()
        containers = docker("ps", "-a", "--filter", f"label=kraken.test={self.token}",
                            "--format", "{{.Names}}").stdout.split()
        volumes = docker("volume", "ls", "--filter", f"label=kraken.test={self.token}",
                         "--format", "{{.Name}}").stdout.split()
        networks = docker("network", "ls", "--filter", f"label=kraken.test={self.token}",
                          "--format", "{{.Name}}").stdout.split()
        name_filter = [name for name in self.containers
                       if name in docker("ps", "-a", "--format", "{{.Names}}").stdout.split()]
        del by_label  # labels already filtered above
        return {
            "containers": sorted(set(containers + name_filter)),
            "volumes": sorted(set(volumes)),
            "networks": sorted(set(networks)),
        }
